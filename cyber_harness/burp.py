"""Burp desktop integration: bounded local MCP, scoped captures and Repeater staging."""
import base64
import hashlib
import http.client
import json
import socket
import threading
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from .network import PinnedHTTP, origin, prefix_matches, prepare_headers, safe_path
from .worker import UnavailableError

ALLOWED_TOOLS = {"get_proxy_http_history", "get_scanner_issues", "create_repeater_tab"}
MAX_RPC_BYTES = 256_000


def validate_endpoint(endpoint):
    p = urlsplit(endpoint)
    if origin(endpoint)[1] not in {"localhost", "127.0.0.1", "::1"} or p.scheme != "http":
        raise ValueError("Burp MCP must use a local HTTP origin")
    if p.path not in {"", "/", "/mcp", "/mcp/"} or p.query or p.fragment:
        raise ValueError("Use Burp's Streamable HTTP /mcp endpoint")
    return endpoint.rstrip("/") if p.path.startswith("/mcp") else endpoint.rstrip("/") + "/mcp"


class BurpMCP:
    """Small Streamable HTTP client; JSON and SSE responses, no arbitrary remote tools."""
    def __init__(self, endpoint, timeout=30):
        self.endpoint = validate_endpoint(endpoint)
        self.deadline = time.monotonic() + timeout
        self.session_id = None
        self.protocol = "2025-03-26"
        self.sequence = 0

    def rpc(self, method, parameters=None, notification=False):
        self.sequence += 1
        request_id = self.sequence
        payload = {"jsonrpc": "2.0", "method": method, "params": parameters or {}}
        if not notification:
            payload["id"] = request_id
        raw = json.dumps(payload).encode()
        if len(raw) > 64_000:
            raise ValueError("Burp request exceeds size limit")
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Burp MCP time budget exhausted; check pending approvals in Burp")
        _, host, port = origin(self.endpoint)
        address = "::1" if host == "::1" else "127.0.0.1"
        connection = PinnedHTTP(host, port, address, timeout=remaining)
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        if method != "initialize":
            headers["MCP-Protocol-Version"] = self.protocol
        timer = None
        try:
            connection.connect()
            live_socket = connection.sock
            def cancel():
                try:
                    live_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = threading.Timer(max(0.01, self.deadline - time.monotonic()), cancel)
            timer.daemon = True
            timer.start()
            connection.request("POST", urlsplit(self.endpoint).path, raw, headers)
            response = connection.getresponse()
            if 300 <= response.status < 400:
                raise PermissionError("Burp MCP redirects are blocked")
            if response.status not in {200, 202}:
                raise UnavailableError(f"Burp MCP returned HTTP {response.status}; enable an extension version with /mcp support")
            if sum(len(k) + len(v) for k, v in response.getheaders()) > 32_000:
                raise ValueError("Burp response headers exceed size limit")
            session = response.getheader("Mcp-Session-Id")
            if session:
                if len(session) > 256 or any(not 33 <= ord(c) <= 126 for c in session):
                    raise ValueError("Invalid MCP session identifier")
                self.session_id = session
            if notification:
                return None
            if response.status == 202:
                raise ValueError("Burp accepted the request without returning a result")
            is_sse = response.getheader("Content-Type", "").lower().startswith("text/event-stream")
            if not is_sse:
                data = response.read(MAX_RPC_BYTES + 1)
                if len(data) > MAX_RPC_BYTES:
                    raise ValueError("Burp result too large; request a smaller page or export selected items")
                return self._result(json.loads(data), request_id)
            buffer, total = b"", 0
            while True:
                chunk = response.read1(8192)
                if not chunk:
                    raise ValueError("Burp stream ended without the requested result")
                total += len(chunk)
                if total > MAX_RPC_BYTES:
                    raise ValueError("Burp stream exceeds size limit")
                buffer += chunk
                # Normalize only complete lines so a CRLF split across reads is preserved.
                buffer = buffer.replace(b"\r\n", b"\n")
                while b"\n\n" in buffer:
                    event, buffer = buffer.split(b"\n\n", 1)
                    data = b"\n".join(line[5:].lstrip(b" ") for line in event.split(b"\n") if line.startswith(b"data:"))
                    if not data:
                        continue
                    message = json.loads(data)
                    if isinstance(message, dict) and type(message.get("id")) is int and message["id"] == request_id:
                        return self._result(message, request_id)
        except PermissionError:
            raise
        except (ConnectionError, OSError, http.client.HTTPException) as exc:
            raise UnavailableError("Burp MCP connection failed or timed out; enable the extension and check its approval dialog") from exc
        finally:
            if timer:
                timer.cancel()
            connection.close()

    @staticmethod
    def _result(message, expected_id):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or type(message.get("id")) is not int or message["id"] != expected_id:
            raise ValueError("MCP response ID or envelope mismatch")
        if "error" in message:
            raise RuntimeError("Burp MCP error: " + str(message["error"].get("message", "Unknown error"))[:500])
        if "result" not in message:
            raise ValueError("MCP result missing")
        return message["result"]

    def initialize(self):
        result = self.rpc("initialize", {"protocolVersion": self.protocol, "capabilities": {},
                                          "clientInfo": {"name": "cyber-harness", "version": "0.3.0"}})
        protocol = result.get("protocolVersion")
        if protocol not in {"2025-03-26", "2025-06-18", "2025-11-25"}:
            raise ValueError("Unsupported MCP protocol version; update the Burp extension or client")
        self.protocol = protocol
        self.rpc("notifications/initialized", notification=True)

    def tools(self):
        result = self.rpc("tools/list")
        return result.get("tools", [])

    def call(self, name, arguments):
        if name not in ALLOWED_TOOLS:
            raise PermissionError("This Burp MCP tool is not exposed by the harness")
        if name not in {t.get("name") for t in self.tools()}:
            raise UnavailableError(f"Burp tool {name} is unavailable; check the extension version and Burp edition")
        result = self.rpc("tools/call", {"name": name, "arguments": arguments})
        text = "\n\n".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        if result.get("isError"):
            raise RuntimeError("Burp tool failed: " + text[:500])
        if text.strip() in {"HTTP history access denied by Burp Suite", "Send HTTP request denied by Burp Suite"}:
            raise PermissionError(text.strip())
        return text

    def close(self):
        if not self.session_id:
            return
        _, host, port = origin(self.endpoint)
        connection = PinnedHTTP(host, port, "::1" if host == "::1" else "127.0.0.1", timeout=1)
        timer = None
        try:
            connection.connect()
            live_socket = connection.sock
            def cancel():
                try:
                    live_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = threading.Timer(1, cancel)
            timer.daemon = True
            timer.start()
            connection.request("DELETE", urlsplit(self.endpoint).path,
                               headers={"Mcp-Session-Id": self.session_id, "MCP-Protocol-Version": self.protocol})
            connection.getresponse().close()
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            if timer:
                timer.cancel()
            connection.close()


def records(text):
    if text.strip() == "Reached end of items":
        return []
    decoder, result = json.JSONDecoder(), []
    while text.strip():
        item, end = decoder.raw_decode(text.lstrip())
        if not isinstance(item, dict):
            raise ValueError("Expected Burp JSON records")
        result.append(item)
        text = text.lstrip()[end:]
        if len(result) > 10:
            raise ValueError("Burp returned more records than the page limit")
    return result


def parse_raw_response(url, method, raw, request=""):
    separator = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    header, found, body = raw.partition(separator)
    lines = header.decode("iso-8859-1").splitlines()
    if not found or not lines or not lines[0].startswith("HTTP/"):
        raise ValueError("Missing or incomplete HTTP response")
    status = int(lines[0].split()[1])
    headers = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
    return {"url": url, "method": method, "peer_address": None, "status_code": status,
            "headers": {k.strip(): v.strip() for k, v in headers.items()},
            "body_base64": base64.b64encode(body).decode(), "body": body.decode("utf-8", errors="replace"),
            "body_truncated": b"... (truncated)" in raw, "sha256": hashlib.sha256(body).hexdigest(),
            "elapsed_ms": None, "redirects": [], "request": request, "source": "burp capture",
            "limitations": "Captured bytes, not a new request. Transfer/content encodings are not decoded."}


class BurpTools:
    def _burp_client(self):
        if not self.burp_endpoint:
            raise PermissionError("Configure --burp-endpoint http://127.0.0.1:9876/mcp")
        self.network.consume()
        client = BurpMCP(self.burp_endpoint, timeout=self.remaining(30))
        return client

    def _burp_call(self, name, arguments):
        client = self._burp_client()
        try:
            client.initialize()
            return client.call(name, arguments)
        finally:
            client.close()

    def _artifact_url(self, url):
        target = next((t for t in self.network.targets if t["identity"] == origin(url)), None)
        if target is None:
            raise PermissionError("Burp item origin is outside target policy")
        self.network.target(url, target["methods"][0])

    def _capture_url(self, request, base_url):
        header = request.replace("\r\n", "\n").split("\n\n", 1)[0]
        lines = header.splitlines()
        method, path, _ = lines[0].split(" ", 2)
        hosts = [line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("host:")]
        if len(hosts) != 1:
            raise ValueError("Burp capture needs a single Host header")
        if path.startswith(("http://", "https://")):
            candidate = path
            if origin(candidate) != origin(urlsplit(base_url).scheme + "://" + hosts[0]):
                raise PermissionError("Burp request target and Host header disagree")
        elif path.startswith("/"):
            candidate = urlsplit(base_url).scheme + "://" + hosts[0] + path
        else:
            raise ValueError("Unsupported request target")
        if origin(candidate) != origin(base_url) or not prefix_matches(safe_path(candidate), safe_path(base_url)):
            raise PermissionError("Burp capture is outside the requested URL prefix")
        self._artifact_url(candidate)
        return method, candidate

    def burp_status(self):
        client = self._burp_client()
        try:
            client.initialize()
            tools = client.tools()
            names = {t.get("name") for t in tools}
            return {"connected": True, "endpoint": self.burp_endpoint,
                    "supported_tools": sorted(names & ALLOWED_TOOLS), "protocol": client.protocol}
        finally:
            client.close()

    def burp_history(self, url, count=5, offset=0):
        self._artifact_url(url)
        if not 1 <= count <= 10 or not 0 <= offset <= 10000:
            raise ValueError("count must be 1..10 and offset 0..10000")
        page = records(self._burp_call("get_proxy_http_history", {"count": count, "offset": offset}))
        accepted, filtered = [], 0
        for item in page:
            try:
                method, candidate = self._capture_url(item.get("request") or "", url)
            except (PermissionError, ValueError, IndexError):
                filtered += 1
                continue
            raw = (item.get("response") or "").encode("utf-8")
            try:
                response = parse_raw_response(candidate, method, raw, item["request"])
                response_id = self._capture(response)
                accepted.append({"url": candidate, "method": method, "response_id": response_id,
                                 "status_code": response["status_code"], "incomplete": response["body_truncated"]})
            except (ValueError, IndexError):
                accepted.append({"url": candidate, "method": method, "response_id": None,
                                 "incomplete": True, "reason": "Missing or incomplete captured response"})
        return {"items": accepted, "filtered": filtered, "next_offset": offset + len(page), "page_size": len(page),
                "limitations": "Offset applies to Burp's unfiltered history. Request origin-form has no scheme; the caller's URL supplies it. MCP history may be truncated; export XML for byte-preserving captures."}

    def burp_scanner_issues(self, url, count=5, offset=0):
        self._artifact_url(url)
        if not 1 <= count <= 10 or not 0 <= offset <= 10000:
            raise ValueError("count must be 1..10 and offset 0..10000")
        page = records(self._burp_call("get_scanner_issues", {"count": count, "offset": offset}))
        accepted = []
        for item in page:
            candidate = item.get("baseUrl") or ""
            try:
                self._artifact_url(candidate)
                if origin(candidate) != origin(url) or not prefix_matches(safe_path(candidate), safe_path(url)):
                    continue
            except (PermissionError, ValueError):
                continue
            accepted.append({"url": candidate, **{k: str(item.get(k, ""))[:1000]
                                                   for k in ["name", "severity", "confidence", "detail", "remediation"]}})
        return {"issues": accepted, "next_offset": offset + len(page), "page_size": len(page),
                "limitations": "Reads existing issues only. Requires the scanner tool in the connected Burp edition. Scanner conclusions require review."}

    def burp_repeater(self, url, method="GET", headers_path="", body="", tab_name="Harness review"):
        self.network.target(url, method)
        p = urlsplit(url)
        headers = prepare_headers(self._headers(headers_path))
        headers["Host"] = p.netloc
        if body:
            headers["Content-Length"] = str(len(body.encode("utf-8")))
        path = (p.path or "/") + (("?" + p.query) if p.query else "")
        content = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers.items()) + "\r\n\r\n" + body
        result = self._burp_call("create_repeater_tab", {"tabName": tab_name[:100], "content": content,
                                 "targetHostname": origin(url)[1], "targetPort": origin(url)[2], "usesHttps": p.scheme == "https"})
        return {"url": url, "method": method, "tab_name": tab_name[:100], "result": result[:500],
                "sent": False, "next_step": "Review the prepared tab in Burp before sending. Burp manages networking for manual sends."}

    def burp_import_xml(self, path):
        source = self.scope.read(path)
        if "<!ENTITY" in source:
            raise ValueError("XML entity declarations are not permitted")
        root = ET.fromstring(source)
        if root.tag != "items":
            raise ValueError("Expected a Burp Save items XML export with an items root")
        items = root.findall("item")
        if len(items) > 100:
            raise ValueError("Export at most 100 selected items per file")
        imported, skipped = [], 0
        for item in items:
            url = item.findtext("url", "")
            try:
                self._artifact_url(url)
            except (PermissionError, ValueError):
                skipped += 1
                continue
            def decode(element):
                if element is None:
                    return b""
                value = element.text or ""
                if element.get("base64", "false").lower() == "true":
                    return base64.b64decode("".join(value.split()), validate=True)
                return value.encode("utf-8")
            raw_request = decode(item.find("request"))
            raw_response = decode(item.find("response"))
            request = raw_request.decode("utf-8", errors="replace")
            method = item.findtext("method") or (request.split(" ", 1)[0] if request else "GET")
            try:
                response = parse_raw_response(url, method, raw_response, request)
            except (ValueError, IndexError):
                imported.append({"url": url, "response_id": None, "incomplete": True})
                continue
            response.update(raw_request_base64=base64.b64encode(raw_request).decode(),
                            raw_response_base64=base64.b64encode(raw_response).decode())
            imported.append({"url": url, "method": method, "response_id": self._capture(response),
                             "status_code": response["status_code"]})
        return {"items": imported, "out_of_scope_skipped": skipped,
                "limitations": "Offline import; no requests sent. Files remain subject to the 256 KB artifact limit."}
