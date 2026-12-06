"""Bounded, read-only tools. All file access passes through Scope."""
import json
import os
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from . import virustotal
from .extended_tools import ExtendedTools, definitions
from .worker import UnavailableError

MAX_FILE_BYTES = 256_000
MAX_OUTPUT_CHARS = 16_000
DENIED = {".git", ".aws", ".ssh", ".codex", ".agents", "node_modules", ".venv", "__pycache__"}


class Scope:
    def __init__(self, root):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Scope must be a directory")

    def resolve(self, name):
        raw = Path(name)
        if raw.is_absolute() or raw.drive or ".." in raw.parts:
            raise PermissionError("Use a relative path inside the scope")
        if any(p.lower() in DENIED or p.lower().startswith(".env") for p in raw.parts):
            raise PermissionError("Protected path")
        candidate = self.root / raw
        # Reject aliases and Windows junctions as well as paths escaping the root.
        for part in [candidate, *candidate.parents]:
            if part == self.root:
                break
            if part.is_symlink() or getattr(part, "is_junction", lambda: False)():
                raise PermissionError("Linked paths are not permitted")
        resolved = candidate.resolve(strict=True)
        if not resolved.is_relative_to(self.root):
            raise PermissionError("Path is outside scope")
        return resolved

    def read(self, name):
        path = self.resolve(name)
        if not path.is_file():
            raise ValueError("Expected a file")
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError("File exceeds 256 KB; supply a smaller artifact")
        if b"\x00" in data:
            raise ValueError("Binary files are not supported")
        return data.decode("utf-8", errors="replace")


def schema(name, description, properties, required):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties,
                       "required": required, "additionalProperties": False}}}


STRING = {"type": "string"}
TOOLS = [
    schema("list_files", "List up to 200 accessible files under a relative directory.",
           {"path": STRING}, []),
    schema("read_file", "Read numbered UTF-8 lines; at most 100 lines per call.",
           {"path": STRING, "start": {"type": "integer"}, "limit": {"type": "integer"}}, ["path"]),
    schema("search_text", "Literal case-insensitive search in one file, returning numbered lines.",
           {"path": STRING, "text": STRING}, ["path", "text"]),
    schema("inspect_har", "Summarize up to 100 exchanges in a saved HAR. Does not send requests.",
           {"path": STRING}, ["path"]),
    schema("search_files", "Search a literal across scoped files; returns file paths and numbered matches.",
           {"text": STRING, "path": STRING}, ["text"]),
    schema("triage_artifacts", "Prioritize investigation leads across local artifacts. Heuristics are not verified vulnerabilities.",
           {"path": STRING}, []),
    schema("analyze_auth_log", "Correlate key=value login events by account and source, preserving line evidence.",
           {"path": STRING, "window_seconds": {"type": "integer"}}, ["path"]),
] + definitions()


class ToolRegistry(ExtendedTools):
    def __init__(self, scope, **extensions):
        self.scope = scope
        self.configure_extensions(**extensions)

    def available_tools(self, selected=None):
        if selected is not None:
            unknown = set(selected) - {tool["function"]["name"] for tool in TOOLS}
            if unknown:
                raise ValueError("Unknown selected tools: " + ", ".join(sorted(unknown)))
            names = set(selected)
        else:
            names = {"list_files", "read_file", "search_text", "inspect_har", "search_files",
                     "triage_artifacts", "analyze_auth_log", "compare_files", "tool_status", "semgrep_scan"}
            if self.store:
                names.update({"save_finding", "generate_report"})
            if self.network.targets:
                names.update({"http_request", "read_http_response", "compare_responses", "browser_visit", "nmap_scan", "burp_import_xml"})
                if self.network.dns_server:
                    names.add("dns_lookup")
                if self.zap_endpoint:
                    names.update({"zap_import_har", "zap_alerts", "zap_messages"})
                if self.burp_endpoint:
                    names.update({"burp_history", "burp_scanner_issues", "burp_repeater"})
            if self.burp_endpoint:
                names.add("burp_status")
            if self.network.osv_enabled:
                names.add("dependency_scan")
            if self.network.virustotal_enabled and virustotal.key_configured():
                names.add("virustotal_lookup")
        return [tool for tool in TOOLS if tool["function"]["name"] in names]

    def execute(self, name, args):
        try:
            definition = next((t["function"] for t in TOOLS if t["function"]["name"] == name), None)
            if definition is None:
                raise ValueError("Unknown tool")
            spec = definition["parameters"]
            if not isinstance(args, dict) or set(args) - set(spec["properties"]):
                raise ValueError("Invalid tool arguments")
            if not set(spec["required"]).issubset(args):
                raise ValueError("Missing required arguments")
            for key, value in args.items():
                expected = {"string": str, "integer": int, "boolean": bool}[spec["properties"][key]["type"]]
                if type(value) is not expected:
                    raise ValueError(f"Invalid type for {key}")
                if isinstance(value, str) and len(value) > 4096:
                    raise ValueError("Argument exceeds size limit")
            data = getattr(self, name)(**args)
            encoded = json.dumps(data, ensure_ascii=True)
            if len(encoded) > MAX_OUTPUT_CHARS:
                return {"status": "ok", "truncated": True, "preview": encoded[:MAX_OUTPUT_CHARS]}
            return {"status": "ok", "data": data}
        except PermissionError as exc:
            return {"status": "blocked", "error": str(exc), **({"observations": exc.observations} if getattr(exc, "observations", None) else {})}
        except UnavailableError as exc:
            return {"status": "unavailable", "error": str(exc)[:1000]}
        except Exception as exc:
            return {"status": "error", "error": str(exc)[:500], **({"observations": exc.observations} if getattr(exc, "observations", None) else {})}

    def list_files(self, path="."):
        base = self.scope.resolve(path)
        if not base.is_dir():
            raise ValueError("Expected a directory")
        files, visited = [], 0
        for current, dirs, names in os.walk(base, followlinks=False):
            visited += 1
            if visited > 500:
                return {"files": files, "truncated": True}
            dirs[:] = sorted(d for d in dirs if d.lower() not in DENIED and not d.lower().startswith(".env")
                             and not (Path(current) / d).is_symlink()
                             and not getattr(Path(current) / d, "is_junction", lambda: False)())
            for name in sorted(names):
                relative = (Path(current) / name).relative_to(self.scope.root).as_posix()
                try:
                    self.scope.resolve(relative)
                except (PermissionError, OSError):
                    continue
                files.append(relative)
                if len(files) >= 200:
                    return {"files": files, "truncated": True}
        return {"files": files, "truncated": False}

    def read_file(self, path, start=1, limit=60):
        if start < 1 or not 1 <= limit <= 100:
            raise ValueError("start >= 1 and 1 <= limit <= 100 required")
        lines = self.scope.read(path).splitlines()
        return {"path": path, "total_lines": len(lines), "lines": [
            {"line": i + 1, "text": lines[i]} for i in range(start - 1, min(len(lines), start - 1 + limit))]}

    def search_text(self, path, text):
        if not text:
            raise ValueError("Search text cannot be empty")
        matches = [{"line": i, "text": line} for i, line in enumerate(self.scope.read(path).splitlines(), 1)
                   if text.casefold() in line.casefold()]
        return {"path": path, "total_matches": len(matches), "matches": matches[:100]}

    def inspect_har(self, path):
        entries = json.loads(self.scope.read(path))["log"]["entries"]
        if not isinstance(entries, list):
            raise ValueError("HAR entries must be a list")
        return {"total_exchanges": len(entries), "exchanges": [
            {"index": i, "method": e["request"]["method"], "url": e["request"]["url"],
             "status": e["response"]["status"],
             "mime_type": e["response"].get("content", {}).get("mimeType", "")}
            for i, e in enumerate(entries[:100])]}

    def search_files(self, text, path="."):
        if not text:
            raise ValueError("Search text cannot be empty")
        inventory = self.list_files(path)
        matches, skipped, scanned = [], [], 0
        for name in inventory["files"]:
            try:
                lines = self.scope.read(name).splitlines()
            except (OSError, ValueError):
                skipped.append(name)
                continue
            scanned += 1
            for number, line in enumerate(lines, 1):
                if text.casefold() in line.casefold():
                    matches.append({"path": name, "line": number, "text": line[:500]})
                    if len(matches) == 50:
                        return {"matches": matches, "files_scanned": scanned, "skipped": skipped,
                                "truncated": True}
        return {"matches": matches, "files_scanned": scanned, "skipped": skipped,
                "truncated": inventory["truncated"]}

    def triage_artifacts(self, path="."):
        rules = [
            ("high", "dynamic execution", re.compile(r"\b(?:eval|exec)\s*\("),
             "Trace whether untrusted input reaches this call; inspect validation and execution context."),
            ("high", "shell invocation", re.compile(r"shell\s*=\s*True|os\.system\s*\("),
             "Trace command construction and input origins; determine whether arguments are controllable."),
            ("medium", "SQL construction", re.compile(r"(?:execute|executemany)\s*\(\s*f[\"']", re.I),
             "Inspect interpolated values and parameterization; interpolation alone does not establish exploitation."),
            ("medium", "authentication failure", re.compile(r"\b(?:failed|invalid password|authentication failure)\b", re.I),
             "Correlate account, source and event order with successful logins."),
            ("medium", "server error", re.compile(r"Traceback \(most recent call last\)|Internal Server Error", re.I),
             "Inspect surrounding events and whether diagnostic details reached a client."),
            ("low", "TLS verification disabled", re.compile(r"verify\s*=\s*False"),
             "Check whether this affects an actual network request and which environment uses it."),
        ]
        inventory = self.list_files(path)
        leads, skipped, scanned = [], [], 0
        counts = Counter()
        for name in inventory["files"]:
            try:
                lines = self.scope.read(name).splitlines()
            except (OSError, ValueError):
                skipped.append(name)
                continue
            scanned += 1
            for number, line in enumerate(lines, 1):
                for priority, title, pattern, follow_up in rules:
                    if pattern.search(line):
                        counts[title] += 1
                        # Keep representative examples while counting all matches.
                        if sum(l["category"] == title for l in leads) < 5:
                            leads.append({"priority": priority, "category": title, "path": name,
                                          "line": number, "excerpt": line[:240], "next_step": follow_up})
        rank = {"high": 0, "medium": 1, "low": 2}
        leads.sort(key=lambda lead: rank[lead["priority"]])
        return {"assessment": "Heuristic leads only; priority is investigation order, not vulnerability severity.",
                "leads": leads, "category_counts": dict(counts), "files_scanned": scanned,
                "skipped": skipped, "truncated": inventory["truncated"]}

    def analyze_auth_log(self, path, window_seconds=300):
        if not 1 <= window_seconds <= 86400:
            raise ValueError("window_seconds must be 1..86400")
        events, failures, successes = [], Counter(), Counter()
        history = defaultdict(deque)
        correlations = []
        for number, line in enumerate(self.scope.read(path).splitlines(), 1):
            fields = dict(re.findall(r"\b(account|source|action|result)=([^\s]+)", line))
            if fields.get("action") != "login" or fields.get("result") not in {"failed", "success"}:
                continue
            account, source = fields.get("account", "unknown"), fields.get("source", "unknown")
            timestamp = None
            try:
                parsed = datetime.fromisoformat(line.split()[0].replace("Z", "+00:00"))
                if parsed.tzinfo is not None:
                    timestamp = parsed.astimezone(timezone.utc)
            except ValueError:
                pass
            events.append({"line": number, "account": account, "source": source,
                           "result": fields["result"], "timestamp": timestamp})
        timed = bool(events) and all(event["timestamp"] is not None for event in events)
        if timed:
            events.sort(key=lambda event: (event["timestamp"], event["line"]))
        for event in events:
            account, source, number = event["account"], event["source"], event["line"]
            previous = history[account]
            if timed:
                while previous and (event["timestamp"] - previous[0]["timestamp"]).total_seconds() > window_seconds:
                    previous.popleft()
            if event["result"] == "failed":
                failures[(account, source)] += 1
                previous.append(event)
            else:
                successes[(account, source)] += 1
                if previous and len(correlations) < 30:
                    correlations.append({"account": account, "success_source": source, "success_line": number,
                                         "earlier_failure_lines": [e["line"] for e in list(previous)[-10:]],
                                         "same_source_seen": any(e["source"] == source for e in previous)})
        def groups(counter):
            return [{"account": account, "source": source, "count": count}
                    for (account, source), count in counter.most_common(30)]
        return {"path": path, "failed_logins": sum(failures.values()), "successful_logins": sum(successes.values()),
                "failure_groups": groups(failures), "success_groups": groups(successes),
                "events": [{**event, "timestamp": event["timestamp"].isoformat() if event["timestamp"] else None}
                           for event in events[:50]], "ordering": "timestamp" if timed else "file",
                "window_seconds": window_seconds if timed else None,
                "success_after_failure": correlations,
                "limitations": "Timestamp order and a time window are used only when all supported events have "
                                "timezone-aware ISO timestamps; otherwise file order is used without a time window. "
                                "Only key=value login events are supported. Correlation does not prove compromise. "
                                "Events capped at 50, groups at 30, correlations at 30, failure references at 10 per correlation."}
