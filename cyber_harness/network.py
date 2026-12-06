"""Explicit target policy and IP-pinned HTTP transport; no ambient proxies."""
import base64
import hashlib
import http.client
import ipaddress
import json
import re
import queue
import socket
import ssl
import threading
import time
from urllib.parse import unquote, urljoin, urlsplit

MAX_BODY = 256_000


def origin(url):
    p = urlsplit(url)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username is not None or p.password is not None:
        raise PermissionError("Expected an HTTP(S) URL without embedded credentials")
    if any(ord(c) < 33 or ord(c) == 127 for c in url) or "\\" in url:
        raise PermissionError("Invalid URL characters")
    host = p.hostname.encode("idna").decode("ascii").lower()
    port = p.port if p.port is not None else (443 if p.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid URL port")
    return p.scheme, host, port


def safe_path(url):
    p = urlsplit(url)
    decoded = unquote(p.path or "/", errors="strict")
    if "\\" in decoded or "%" in decoded or any(ord(c) < 32 or ord(c) == 127 for c in decoded):
        raise PermissionError("Ambiguous URL path")
    if any(part in {".", ".."} for part in decoded.split("/")) or "//" in decoded:
        raise PermissionError("Ambiguous URL path")
    return decoded


def prefix_matches(path, prefix):
    return prefix == "/" or path == prefix or path.startswith(prefix.rstrip("/") + "/")


class NetworkPolicy:
    def __init__(self, config=None):
        config = config or {}
        if not isinstance(config, dict):
            raise ValueError("Network policy must be a JSON object")
        if set(config) - {"targets", "request_limit", "min_interval_seconds", "services", "dns_server"}:
            raise ValueError("Unknown network policy setting")
        if not isinstance(config.get("targets", []), list) or len(config.get("targets", [])) > 64:
            raise ValueError("targets must be a list of at most 64 origins")
        services = config.get("services", {})
        if (not isinstance(services, dict) or set(services) - {"osv", "virustotal"}
                or any(type(enabled) is not bool for enabled in services.values())):
            raise ValueError("services accepts boolean settings for osv and virustotal")
        self.targets = []
        for item in config.get("targets", []):
            if not isinstance(item, dict) or set(item) - {"origin", "addresses", "methods", "paths", "excluded_paths", "tcp_ports"}:
                raise ValueError("Invalid target policy fields")
            if not isinstance(item.get("origin"), str) or not isinstance(item.get("addresses"), list):
                raise ValueError("Each target needs an origin string and addresses list")
            parsed = urlsplit(item["origin"])
            if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
                raise ValueError("Each target origin must have no path, query or fragment")
            identity = origin(item["origin"])
            if any(t["identity"] == identity for t in self.targets):
                raise ValueError("Duplicate target origin")
            addresses = [str(ipaddress.ip_address(a)) for a in item["addresses"]]
            if not addresses or len(addresses) > 8:
                raise ValueError("Configure 1 to 8 pinned addresses per target")
            if any(ipaddress.ip_address(a).is_unspecified or ipaddress.ip_address(a).is_multicast for a in addresses):
                raise ValueError("Target addresses must be unicast addresses")
            methods = item.get("methods", ["GET", "HEAD", "OPTIONS"])
            if not isinstance(methods, list) or not methods or any(m not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"} for m in methods):
                raise ValueError("Invalid allowed methods")
            paths = item.get("paths", ["/"])
            excluded = item.get("excluded_paths", [])
            if not isinstance(paths, list) or not paths or not isinstance(excluded, list):
                raise ValueError("paths must be a nonempty list; excluded_paths must be a list")
            for value in paths + excluded:
                if not isinstance(value, str) or not value.startswith("/") or "?" in value or "#" in value:
                    raise ValueError("Policy paths must be absolute URL path prefixes")
                safe_path("http://policy.test" + value)
            ports = item.get("tcp_ports", [identity[2]])
            if not isinstance(ports, list) or len(ports) > 32 or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
                raise ValueError("tcp_ports must contain at most 32 valid port numbers")
            self.targets.append({"identity": identity, "addresses": addresses, "methods": methods,
                                 "paths": paths, "excluded_paths": excluded, "tcp_ports": ports})
        self.limit = config.get("request_limit", 100)
        self.interval = config.get("min_interval_seconds", 0.25)
        if type(self.limit) is not int or not 1 <= self.limit <= 500:
            raise ValueError("request_limit must be 1..500")
        if type(self.interval) not in {int, float} or not 0 <= self.interval <= 5:
            raise ValueError("min_interval_seconds must be 0..5")
        self.used = 0
        self.last_request = 0
        self.deadline = None
        self.osv_enabled = services.get("osv", False)
        self.virustotal_enabled = services.get("virustotal", False)
        self.dns_server = config.get("dns_server")
        if self.dns_server:
            self.dns_server = str(ipaddress.ip_address(self.dns_server))

    @classmethod
    def load(cls, path):
        with open(path, "rb") as handle:
            raw = handle.read(128_001)
        if len(raw) > 128_000:
            raise ValueError("Policy file too large")
        return cls(json.loads(raw))

    def timeout(self, default=10):
        remaining = self.deadline - time.monotonic() if self.deadline is not None else default
        if remaining <= 0:
            raise TimeoutError("Investigation time budget exhausted")
        return min(default, remaining)

    def consume(self, count=1):
        if self.used + count > self.limit:
            raise PermissionError("Network request budget exhausted")
        wait = max(0, self.last_request + self.interval - time.monotonic())
        if wait > self.timeout(max(10, wait)):
            raise TimeoutError("Time budget exhausted before next request")
        if wait:
            time.sleep(wait)
        self.used += count
        self.last_request = time.monotonic()

    def target(self, url, method="GET"):
        identity, path = origin(url), safe_path(url)
        for item in self.targets:
            if item["identity"] == identity:
                if method not in item["methods"]:
                    raise PermissionError("HTTP method is outside target policy")
                if not any(prefix_matches(path, prefix) for prefix in item["paths"]):
                    raise PermissionError("URL path is outside target policy")
                if any(prefix_matches(path, prefix) for prefix in item["excluded_paths"]):
                    raise PermissionError("URL path is excluded by policy")
                return item
        raise PermissionError("URL origin is outside target policy")

    def host(self, host):
        normalized = host.encode("idna").decode("ascii").lower()
        matches = [t for t in self.targets if t["identity"][1] == normalized or normalized in t["addresses"]]
        if not matches:
            raise PermissionError("Host is outside target policy")
        return matches

    def public_service_address(self, host):
        """Resolve a fixed service host once and return a public unicast IP for TLS pinning."""
        resolved = queue.Queue(maxsize=1)

        def resolve():
            try:
                resolved.put(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
            except OSError as exc:
                resolved.put(exc)

        threading.Thread(target=resolve, daemon=True).start()
        try:
            addresses = resolved.get(timeout=self.timeout())
        except queue.Empty as exc:
            raise TimeoutError("External service DNS lookup timed out") from exc
        if isinstance(addresses, Exception):
            raise addresses
        if not addresses:
            raise OSError("External service DNS returned no addresses")
        address = ipaddress.ip_address(addresses[0][4][0])
        if not address.is_global or address.is_multicast:
            raise PermissionError("External service resolved to a non-public address")
        return str(address)


class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, address, tls=False, timeout=10):
        super().__init__(host, port, timeout=timeout)
        self.address, self.tls = address, tls
        self.deadline = time.monotonic() + timeout

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)
        if self.tls:
            try:
                self.sock.settimeout(max(0.01, self.deadline - time.monotonic()))
                self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)
            except Exception:
                self.sock.close()
                raise


def prepare_headers(headers=None):
    request_headers = {"Accept-Encoding": "identity", "User-Agent": "CyberHarness/0.2"}
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key):
            raise ValueError("Invalid HTTP header name")
        if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Invalid HTTP header value")
        if len(value) > 4096:
            raise ValueError("HTTP header value too large")
        if key.lower() in {"host", "connection", "content-length", "transfer-encoding", "proxy-authorization", "accept-encoding", "upgrade"}:
            continue
        request_headers[key] = value
    if sum(len(k) + len(v) for k, v in request_headers.items()) > 16_000:
        raise ValueError("HTTP request headers exceed size limit")
    return request_headers


def exchange(url, address, method="GET", headers=None, body=b"", timeout=10):
    scheme, host, port = origin(url)
    p = urlsplit(url)
    request_headers = prepare_headers(headers)
    connection = PinnedHTTP(host, port, address, tls=scheme == "https", timeout=timeout)
    started = time.monotonic()
    timer = None
    try:
        connection.connect()
        live_socket = connection.sock

        def cancel():
            try:
                live_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(max(0.01, started + timeout - time.monotonic()), cancel)
        timer.daemon = True
        timer.start()
        request_path = (p.path or "/") + (("?" + p.query) if p.query else "")
        connection.request(method, request_path,
                           body=body or None, headers=request_headers)
        response = connection.getresponse()
        if sum(len(k) + len(v) for k, v in response.getheaders()) > 32_000:
            raise ValueError("HTTP response headers exceed size limit")
        data = response.read(MAX_BODY + 1)
        return {"url": url, "method": method, "peer_address": address, "status_code": response.status,
                "headers": dict(response.getheaders()), "body_base64": base64.b64encode(data[:MAX_BODY]).decode(),
                "body": data[:MAX_BODY].decode("utf-8", errors="replace"),
                "body_truncated": len(data) > MAX_BODY, "sha256": hashlib.sha256(data[:MAX_BODY]).hexdigest(),
                "elapsed_ms": round((time.monotonic() - started) * 1000)}
    finally:
        if timer:
            timer.cancel()
        connection.close()


class HTTPClient:
    def __init__(self, policy):
        self.policy = policy

    def request(self, url, method="GET", headers=None, body="", follow_redirects=False, on_response=None):
        self.observations = []
        if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Unsupported HTTP method")
        if len(body.encode()) > 16_000:
            raise ValueError("Request body exceeds 16 KB")
        history = []
        for _ in range(6):
            target = self.policy.target(url, method)
            self.policy.consume()
            result = exchange(url, target["addresses"][0], method, headers, body.encode(), self.policy.timeout())
            result["redirects"] = list(history)
            if on_response:
                result["response_id"] = on_response(result)
                self.observations.append({"response_id": result["response_id"], "url": url, "status_code": result["status_code"]})
            location = next((v for k, v in result["headers"].items() if k.lower() == "location"), None)
            if not follow_redirects or result["status_code"] not in {301, 302, 303, 307, 308} or not location:
                return result
            next_url = urljoin(url, location)
            # Validate every hop before connecting; never forward credentials to another origin.
            next_method = "GET" if result["status_code"] == 303 and method != "HEAD" else method
            self.policy.target(next_url, next_method)
            if origin(next_url) != origin(url):
                headers = {}
                if method not in {"GET", "HEAD"}:
                    raise PermissionError("Cross-origin redirects with request bodies are blocked")
            if next_method != method:
                body = ""
                headers = {k: v for k, v in (headers or {}).items() if k.lower() not in {"content-type", "content-length"}}
            history.append({"url": url, "status_code": result["status_code"]})
            url, method = next_url, next_method
        raise ValueError("Redirect limit exceeded")

    def osv_query(self, queries):
        if not self.policy.osv_enabled:
            raise PermissionError("Dependency advisory queries require services.osv=true in the policy")
        self.policy.consume()
        address = self.policy.public_service_address("api.osv.dev")
        result = exchange("https://api.osv.dev/v1/querybatch", address, "POST", {"Content-Type": "application/json"},
                          json.dumps({"queries": queries}).encode(), self.policy.timeout())
        if result["status_code"] != 200 or result["body_truncated"]:
            raise ValueError("Advisory service returned an error or oversized response")
        return json.loads(result["body"])
