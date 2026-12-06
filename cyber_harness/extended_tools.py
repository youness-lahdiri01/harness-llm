"""Network, scanner, browser, comparison, dependency and reporting adapters."""
import difflib
import ipaddress
import json
import os
import re
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlencode, urlsplit

from . import dns_tools, virustotal
from .burp import BurpTools, validate_endpoint
from .network import HTTPClient, NetworkPolicy, exchange, origin
from .worker import DockerWorker


def definitions():
    text = {"type": "string"}
    integer = {"type": "integer"}
    boolean = {"type": "boolean"}
    entries = [
        ("tool_status", "Check configured target scope and availability of the Docker worker and ZAP.", {}, []),
        ("http_request", "Send a scoped HTTP request; save its response as R0001 etc. Credentials can come from a scoped JSON headers file.",
         {"url": text, "method": text, "headers_path": text, "body": text, "follow_redirects": boolean}, ["url"]),
        ("read_http_response", "Read a saved response's numbered text lines and metadata.",
         {"response_id": text, "start": integer, "limit": integer}, ["response_id"]),
        ("compare_files", "Compare two scoped text files with a bounded unified diff.",
         {"first": text, "second": text}, ["first", "second"]),
        ("compare_responses", "Compare two saved R response IDs, including status, headers and body. Differences do not prove broken authorization.",
         {"first": text, "second": text}, ["first", "second"]),
        ("dns_lookup", "Query A, AAAA, MX, TXT, NS or CNAME for an authorized host via the configured DNS resolver.",
         {"host": text, "record_type": text}, ["host"]),
        ("browser_visit", "Navigate in an isolated Chromium worker. Optional actions is a JSON list of fill/click/wait actions; all HTTP requests obey target policy.",
         {"url": text, "actions": text, "headers_path": text}, ["url"]),
        ("nmap_scan", "Run a bounded TCP connect scan of an authorized host and explicit comma-separated ports; no scripts or arbitrary flags.",
         {"host": text, "ports": text}, ["host", "ports"]),
        ("semgrep_scan", "Scan scoped source files with four bundled Python/JS rules in an offline Docker worker.",
         {"path": text}, []),
        ("dependency_scan", "Audit pinned requirements.txt or package-lock.json packages against OSV. Requires services.osv=true; no packages are installed.",
         {"path": text}, ["path"]),
        ("virustotal_lookup", "Get the last existing VirusTotal report for a file SHA-256. Only the digest is sent. Missing reports and zero detections do not establish safety.",
         {"sha256": text}, ["sha256"]),
        ("zap_import_har", "Import captured traffic into a local ZAP instance for passive checks. Never replays requests.",
         {"path": text}, ["path"]),
        ("zap_alerts", "Read existing ZAP alerts filtered to an authorized base URL.", {"url": text}, ["url"]),
        ("zap_messages", "Read metadata for captured ZAP messages filtered to an authorized base URL.", {"url": text}, ["url"]),
        ("burp_status", "Check a local Burp MCP connection and supported integration tools.", {}, []),
        ("burp_history", "Read a page of existing Burp proxy history, filter to scoped URL prefix, and save captured responses.",
         {"url": text, "count": integer, "offset": integer}, ["url"]),
        ("burp_scanner_issues", "Read existing Burp scanner issues within scoped URL prefix; requires a supported Burp edition.",
         {"url": text, "count": integer, "offset": integer}, ["url"]),
        ("burp_repeater", "Prepare an HTTP/1.1 Repeater tab for manual review. Does not send the request.",
         {"url": text, "method": text, "headers_path": text, "body": text, "tab_name": text}, ["url"]),
        ("burp_import_xml", "Import scoped request/response captures from a Burp Save items XML export without a running Burp instance.",
         {"path": text}, ["path"]),
        ("save_finding", "Save an evidence-linked finding for a draft report. Confidence is a model assessment, not an independent verification.",
         {"title": text, "description": text, "severity": text, "confidence": text,
          "evidence_ids": text, "steps": text, "impact": text}, ["title", "description", "evidence_ids"]),
        ("generate_report", "Generate findings.md from saved evidence-linked findings. Does not submit reports.", {"title": text}, []),
    ]
    return [{"type": "function", "function": {"name": name, "description": description,
             "parameters": {"type": "object", "properties": props, "required": required,
                            "additionalProperties": False}}} for name, description, props, required in entries]


def diff(first, second):
    lines = list(difflib.unified_diff(first.splitlines(), second.splitlines(), fromfile="first", tofile="second", lineterm=""))
    return {"identical": first == second, "differences": [line[:500] for line in lines[:60]],
            "truncated": len(lines) > 60 or any(len(line) > 500 for line in lines[:60])}


class ExtendedTools(BurpTools):
    def configure_extensions(self, policy=None, store=None, worker=None, zap_endpoint=None, burp_endpoint=None):
        self.network = policy or NetworkPolicy()
        self.http = HTTPClient(self.network)
        self.store = store
        self.worker = worker or DockerWorker()
        self.zap_endpoint = zap_endpoint
        self.burp_endpoint = validate_endpoint(burp_endpoint) if burp_endpoint else None
        self.responses = {}
        self.response_count = 0
        self.deadline = None
        if zap_endpoint:
            p = urlsplit(zap_endpoint)
            if origin(zap_endpoint)[1] not in {"127.0.0.1", "localhost", "::1"} or p.scheme != "http" or p.path not in {"", "/"} or p.query or p.fragment:
                raise ValueError("ZAP endpoint must be a local HTTP origin")

    def set_deadline(self, deadline):
        self.deadline = deadline
        self.network.deadline = deadline

    def remaining(self, maximum):
        remaining = self.deadline - time.monotonic() if self.deadline is not None else maximum
        if remaining <= 0:
            raise TimeoutError("Investigation time budget exhausted")
        return min(maximum, remaining)

    def tool_status(self):
        return {"worker": self.worker.availability(), "zap_endpoint": self.zap_endpoint,
                "burp_endpoint": self.burp_endpoint,
                "targets": [list(t["identity"]) for t in self.network.targets],
                "network_requests_remaining": self.network.limit - self.network.used,
                "dns_configured": bool(self.network.dns_server), "osv_enabled": self.network.osv_enabled,
                "virustotal_enabled": self.network.virustotal_enabled,
                "virustotal_key_configured": virustotal.key_configured()}

    def _headers(self, path):
        if not path:
            return {}
        headers = json.loads(self.scope.read(path))
        if not isinstance(headers, dict) or len(headers) > 30 or any(not isinstance(v, str) for v in headers.values()):
            raise ValueError("Headers file must be a JSON object with at most 30 string values")
        return headers

    def _capture(self, response):
        if self.store:
            response_id = self.store.save_response(response)
        else:
            self.response_count += 1
            response_id = f"R{self.response_count:04d}"
            self.responses[response_id] = response
            if len(self.responses) > 100:
                del self.responses[next(iter(self.responses))]
        return response_id

    def _response(self, response_id):
        if not re.fullmatch(r"R[0-9]{4,}", response_id):
            raise ValueError("Expected a saved response ID such as R0001")
        if self.store:
            return self.store.get_response(response_id)
        if response_id not in self.responses:
            raise ValueError("Unknown response ID")
        return self.responses[response_id]

    def http_request(self, url, method="GET", headers_path="", body="", follow_redirects=False):
        self.http.observations = []
        try:
            response = self.http.request(url, method, self._headers(headers_path), body, follow_redirects,
                                         on_response=self._capture)
        except Exception as exc:
            exc.observations = self.http.observations
            raise
        response_id = response["response_id"]
        return {"response_id": response_id, **{k: response[k] for k in
                ["url", "method", "peer_address", "status_code", "sha256", "body_truncated", "elapsed_ms", "redirects"]},
                "headers": {k: v[:200] for k, v in list(response["headers"].items())[:20]},
                "body_preview": response["body"][:1000], "preview_truncated": len(response["body"]) > 1000}

    def read_http_response(self, response_id, start=1, limit=40):
        if start < 1 or not 1 <= limit <= 100:
            raise ValueError("start >= 1 and 1 <= limit <= 100 required")
        response = self._response(response_id)
        lines = response["body"].splitlines()
        return {"response_id": response_id, "url": response["url"], "status_code": response["status_code"],
                "body_truncated": response["body_truncated"], "total_lines": len(lines),
                "lines": [{"line": i + 1, "text": lines[i][:1000]}
                          for i in range(start - 1, min(len(lines), start - 1 + limit))]}

    def compare_files(self, first, second):
        return diff(self.scope.read(first), self.scope.read(second))

    def compare_responses(self, first, second):
        a, b = self._response(first), self._response(second)
        ah = {k.lower(): v for k, v in a["headers"].items()}
        bh = {k.lower(): v for k, v in b["headers"].items()}
        return {"first": first, "second": second, "status_codes": [a["status_code"], b["status_code"]],
                "changed_headers": [{"name": k, "first": ah.get(k, "")[:200], "second": bh.get(k, "")[:200]}
                                    for k in sorted(ah.keys() | bh.keys()) if ah.get(k) != bh.get(k)][:20],
                "body_comparison": diff(a["body"], b["body"]), "same_body_hash": a["sha256"] == b["sha256"],
                "incomplete": a["body_truncated"] or b["body_truncated"],
                "limitations": "Differences alone do not prove an authorization vulnerability. Truncated bodies are incomplete evidence."}

    def dns_lookup(self, host, record_type="A"):
        return dns_tools.lookup(self.network, host, record_type)

    def virustotal_lookup(self, sha256):
        return virustotal.lookup(self.network, sha256)

    def browser_visit(self, url, actions="[]", headers_path=""):
        self.network.target(url)
        actions = json.loads(actions)
        if not isinstance(actions, list) or len(actions) > 10:
            raise ValueError("Browser actions must be a JSON list of at most 10 actions")
        for action in actions:
            if not isinstance(action, dict):
                raise ValueError("Invalid browser action")
            kind = action.get("action")
            expected = {"fill": {"action", "selector", "value"}, "click": {"action", "selector"},
                        "wait": {"action", "milliseconds"}}.get(kind)
            if expected is None or set(action) != expected:
                raise ValueError("Only fill, click and wait actions are supported")
            if kind == "wait":
                if type(action["milliseconds"]) is not int or not 0 <= action["milliseconds"] <= 2000:
                    raise ValueError("Browser wait must be 0..2000 milliseconds")
            elif any(not isinstance(action[k], str) or len(action[k]) > 1000 for k in expected - {"action"}):
                raise ValueError("Browser selectors and values must be short strings")
        initial_headers = self._headers(headers_path)
        transcript = []
        timeout = self.remaining(60)
        previous_deadline = self.network.deadline
        self.network.deadline = min(previous_deadline or float("inf"), time.monotonic() + timeout)

        def broker(request):
            try:
                headers = {k: v for k, v in request.get("headers", {}).items()
                           if k.lower() in {"accept", "content-type", "cookie", "authorization", "origin", "referer", "user-agent"}}
                if origin(request["url"]) == origin(url):
                    headers.update(initial_headers)
                result = self.http.request(request["url"], request["method"], headers, request.get("body", ""))
                if result["body_truncated"]:
                    raise ValueError("Browser response exceeds body size limit")
                response_id = self._capture(result)
                transcript.append({"response_id": response_id, "url": result["url"], "method": result["method"],
                                   "status_code": result["status_code"]})
                return {k: result[k] for k in ["status_code", "headers", "body_base64"]}
            except Exception as exc:
                transcript.append({"url": request.get("url", ""), "error": str(exc)[:200]})
                return {"error": str(exc)[:200]}
        try:
            result = self.worker.run("browser", {"url": url, "actions": actions}, timeout=timeout, on_request=broker)
            return {**result, "requests": transcript[:60]}
        finally:
            self.network.deadline = previous_deadline

    def nmap_scan(self, host, ports):
        if not re.fullmatch(r"[0-9]+(?:,[0-9]+){0,31}", ports):
            raise ValueError("Specify 1..32 individual comma-separated TCP ports")
        selected = sorted(set(map(int, ports.split(","))))
        if any(not 1 <= port <= 65535 for port in selected):
            raise ValueError("Ports must be 1..65535")
        matches = self.network.host(host)
        permitted = [t for t in matches if set(selected).issubset(t["tcp_ports"])]
        if not permitted:
            raise PermissionError("Requested TCP ports are outside target policy")
        address = permitted[0]["addresses"][0] if host not in permitted[0]["addresses"] else host
        ip = ipaddress.ip_address(address)
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise ValueError("Nmap worker requires a non-loopback unicast IPv4 target")
        self.network.consume(len(selected))
        data = self.worker.run("nmap", {"address": str(ip), "ports": selected}, timeout=self.remaining(40))
        xml = data["xml"]
        if "<!ENTITY" in xml or len(xml) > 1_000_000:
            raise ValueError("Invalid scanner XML")
        root = ET.fromstring(xml)
        return {"host": host, "address": str(ip), "ports": [
            {"port": int(p.attrib["portid"]), "protocol": p.attrib.get("protocol"),
             "state": p.find("state").attrib["state"],
             "service": p.find("service").attrib.get("name") if p.find("service") is not None else None}
            for p in root.findall("./host/ports/port")],
            "finished": root.find("./runstats/finished").attrib if root.find("./runstats/finished") is not None else {},
            "limitations": "Bounded TCP connect scan only; no scripts, UDP, OS detection or exploitation."}

    def semgrep_scan(self, path="."):
        inventory = self.list_files(path)
        files, skipped = [], []
        extensions = {".py", ".js", ".jsx", ".ts", ".tsx"}
        for relative in inventory["files"]:
            if not any(relative.endswith(extension) for extension in extensions):
                continue
            try:
                self.scope.read(relative)
                files.append(relative)
            except (OSError, ValueError):
                skipped.append(relative)
        if not files:
            return {"results": [], "files_scanned": 0, "skipped": skipped, "message": "No supported source files"}
        result = self.worker.run("semgrep", {}, self.scope, files, timeout=self.remaining(65))
        return {**result, "files_staged": len(files), "inventory_truncated": inventory["truncated"], "skipped": skipped}

    def dependency_scan(self, path):
        source = self.scope.read(path)
        packages, skipped = [], []
        if path.endswith(".txt"):
            for number, line in enumerate(source.splitlines(), 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9.!+_-]*)(?:\s+#.*)?", line)
                if match:
                    packages.append({"name": match[1], "version": match[2], "ecosystem": "PyPI"})
                else:
                    skipped.append({"line": number, "reason": "Requires an exact name==version pin; no includes, URLs or build execution"})
        elif path.endswith("package-lock.json"):
            lock = json.loads(source)
            if not isinstance(lock.get("packages"), dict):
                raise ValueError("Requires an npm package-lock with a packages object (lockfile v2/v3)")
            for location, item in lock["packages"].items():
                if not location:
                    continue
                name = item.get("name") or location.rsplit("node_modules/", 1)[-1]
                version = item.get("version", "")
                if "node_modules/" not in location or not re.fullmatch(r"(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+", name) or not re.fullmatch(r"\d[^\s/]*", version):
                    skipped.append({"package": location, "reason": "Unsupported local/link or unversioned entry"})
                    continue
                packages.append({"name": name, "version": version, "ecosystem": "npm"})
        else:
            raise ValueError("Supported manifests: pinned requirements .txt files and npm package-lock.json")
        packages = list({(p["ecosystem"], p["name"], p["version"]): p for p in packages}.values())
        truncated = len(packages) > 200
        packages = packages[:200]
        results = []
        for offset in range(0, len(packages), 50):
            batch = packages[offset:offset + 50]
            response = self.http.osv_query([{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in batch])
            rows = response["results"]
            if len(rows) != len(batch):
                raise ValueError("Advisory response does not match the queried packages")
            for package, row in zip(batch, rows):
                results.append({**package, "vulnerability_ids": [v["id"] for v in row.get("vulns", [])][:30],
                                "incomplete": bool(row.get("next_page_token")) or len(row.get("vulns", [])) > 30})
        return {"packages": results, "skipped": skipped[:30], "skipped_count": len(skipped),
                "incomplete": truncated or bool(skipped) or any(r["incomplete"] for r in results),
                "limitations": "Known OSV advisory matches for listed versions only. No package installation or dependency resolution. Pagination is flagged as incomplete."}

    def _zap(self, component, kind, operation, parameters=None, post=False):
        if not self.zap_endpoint:
            raise PermissionError("Configure --zap-endpoint for a running local ZAP instance")
        fields = dict(parameters or {})
        key = os.environ.get("CYBER_HARNESS_ZAP_API_KEY")
        if key:
            fields["apikey"] = key
        encoded = urlencode(fields)
        url = self.zap_endpoint.rstrip("/") + f"/JSON/{component}/{kind}/{operation}/"
        if not post:
            url += "?" + encoded
        self.network.consume()
        address = "::1" if origin(url)[1] == "::1" else "127.0.0.1"
        response = exchange(url, address, "POST" if post else "GET",
                            {"Content-Type": "application/x-www-form-urlencoded"} if post else {},
                            encoded.encode() if post else b"", self.remaining(15))
        if response["status_code"] != 200 or response["body_truncated"]:
            raise ValueError("ZAP API returned an error or oversized response")
        data = json.loads(response["body"])
        if "code" in data:
            raise ValueError("ZAP API error: " + str(data.get("message", data["code"])))
        return data

    def zap_import_har(self, path):
        source = self.scope.read(path)
        har = json.loads(source)
        entries = har["log"]["entries"]
        if not isinstance(entries, list) or len(entries) > 100:
            raise ValueError("HAR import supports at most 100 exchanges")
        for entry in entries:
            # Import is offline; check origin/path but do not require the original HTTP method to be enabled.
            url = entry["request"]["url"]
            target = next((t for t in self.network.targets if t["identity"] == origin(url)), None)
            if target is None:
                raise PermissionError("HAR contains an out-of-scope origin")
            self.network.target(url, target["methods"][0])
        result = self._zap("exim", "action", "importHar", {"data": source, "sendRequests": "false", "maxMessages": 100}, post=True)
        return {"result": result, "exchanges_imported": len(entries),
                "limitations": "Offline import only; passive analysis may be asynchronous. No active scan or replay is started."}

    def zap_alerts(self, url):
        self.network.target(url)
        result = self._zap("core", "view", "alerts", {"baseurl": url, "start": 0, "count": 50})
        alerts = []
        for alert in result.get("alerts", []):
            try:
                self.network.target(alert["url"])
                if origin(alert["url"]) != origin(url):
                    continue
            except (PermissionError, ValueError):
                continue
            alerts.append({k: str(alert.get(k, ""))[:500] for k in
                           ["alert", "risk", "confidence", "url", "param", "evidence", "description", "solution"]})
        return {"alerts": alerts, "limit": 50, "limitations": "Existing scanner alerts require validation; results are capped, and passive processing may still be running."}

    def zap_messages(self, url):
        self.network.target(url)
        result = self._zap("core", "view", "messages", {"baseurl": url, "start": 0, "count": 30})
        messages = []
        for message in result.get("messages", [])[:30]:
            header = str(message.get("requestHeader", ""))
            try:
                first_line = header.splitlines()[0].split()
                requested = first_line[1]
                if not requested.startswith(("http://", "https://")):
                    hosts = [line.split(":", 1)[1].strip() for line in header.splitlines()[1:]
                             if line.lower().startswith("host:")]
                    if len(hosts) != 1 or not requested.startswith("/"):
                        continue
                    requested = urlsplit(url).scheme + "://" + hosts[0] + requested
                self.network.target(requested)
                if origin(requested) != origin(url):
                    continue
            except (PermissionError, ValueError, IndexError):
                continue
            messages.append({"id": message.get("id"), "url": requested, "request_header": header[:500],
                             "response_header": str(message.get("responseHeader", ""))[:500]})
        return {"messages": messages, "limit": 30}

    def save_finding(self, title, description, evidence_ids, severity="informational", confidence="low", steps="", impact=""):
        if not self.store:
            raise ValueError("Finding storage requires a run store")
        if severity not in {"informational", "low", "medium", "high", "critical"} or confidence not in {"low", "medium", "high"}:
            raise ValueError("Invalid severity or confidence")
        references = [value.strip() for value in evidence_ids.split(",") if value.strip()]
        if not references:
            raise ValueError("At least one evidence ID is required")
        for reference in references:
            record = self.store.get_evidence(reference)
            if record["result"].get("status") != "ok":
                raise ValueError("Findings must cite successful observations")
        finding_id = self.store.save_finding({"title": title, "description": description, "severity": severity,
                                            "confidence": confidence, "evidence_ids": references, "steps": steps,
                                            "impact": impact, "review_status": "unreviewed"})
        return {"finding_id": finding_id, "review_status": "unreviewed"}

    def generate_report(self, title="Security investigation findings"):
        if not self.store:
            raise ValueError("Report generation requires a run store")
        return self.store.generate_findings_report(title)
