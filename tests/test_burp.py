import base64
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cyber_harness.burp import BurpMCP, validate_endpoint
from cyber_harness.network import NetworkPolicy
from cyber_harness.storage import RunStore
from cyber_harness.tools import Scope, ToolRegistry


class MCPFixture(BaseHTTPRequestHandler):
    calls = []
    use_sse = False
    denied = False
    missing_scanner = False
    wrong_id = False
    deletes = 0

    def log_message(self, *args):
        pass

    def do_DELETE(self):
        type(self).deletes += 1
        self.send_response(204)
        self.end_headers()

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(raw)
        type(self).calls.append((request, self.headers.get("Mcp-Session-Id")))
        if request["method"] == "notifications/initialized":
            self.send_response(202)
            self.end_headers()
            return
        if request["method"] == "initialize":
            result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "fixture", "version": "1"}}
        elif request["method"] == "tools/list":
            names = ["get_proxy_http_history", "create_repeater_tab"]
            if not type(self).missing_scanner:
                names.append("get_scanner_issues")
            result = {"tools": [{"name": name, "inputSchema": {"type": "object"}} for name in names]}
        elif request["method"] == "tools/call":
            name = request["params"]["name"]
            if name == "get_proxy_http_history":
                items = [{"request": "GET /account HTTP/1.1\r\nHost: app.test:8081\r\n\r\n",
                          "response": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nalice record\n", "notes": "fixture"},
                         {"request": "GET /private HTTP/1.1\r\nHost: other.test\r\n\r\n",
                          "response": "HTTP/1.1 200 OK\r\n\r\nother data"}]
                text = "HTTP history access denied by Burp Suite" if type(self).denied else "\n\n".join(json.dumps(item) for item in items)
            elif name == "get_scanner_issues":
                text = json.dumps({"baseUrl": "http://app.test:8081/account", "name": "Review candidate",
                                   "severity": "LOW", "confidence": "TENTATIVE", "detail": "fixture"})
            elif name == "create_repeater_tab":
                text = "Executed tool"
            else:
                text = "unsupported"
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        else:
            result = {}
        response = {"jsonrpc": "2.0", "id": 9999 if type(self).wrong_id else request["id"], "result": result}
        encoded = json.dumps(response).encode()
        if type(self).use_sse:
            encoded = b": heartbeat\n\nevent: message\ndata: " + encoded + b"\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if type(self).use_sse else "application/json")
        self.send_header("Mcp-Session-Id", "fixture-session")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class BurpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MCPFixture)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.endpoint = f"http://127.0.0.1:{cls.server.server_port}/mcp"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        MCPFixture.calls.clear()
        MCPFixture.use_sse = MCPFixture.denied = MCPFixture.missing_scanner = MCPFixture.wrong_id = False
        MCPFixture.deletes = 0
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name) / "input"
        root.mkdir()
        self.root = root
        self.store = RunStore(Path(self.temp.name) / "runs", "Burp fixture", root)
        self.addCleanup(self.store.close)
        policy = NetworkPolicy({"targets": [{"origin": "http://app.test:8081", "addresses": ["127.0.0.1"]}],
                                "min_interval_seconds": 0})
        self.registry = ToolRegistry(Scope(root), policy=policy, store=self.store, burp_endpoint=self.endpoint)

    def test_initialize_session_headers_discovery_and_cleanup(self):
        result = self.registry.execute("burp_status", {})
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["data"]["connected"])
        self.assertIn("get_proxy_http_history", result["data"]["supported_tools"])
        self.assertEqual(MCPFixture.calls[0][0]["method"], "initialize")
        self.assertIsNone(MCPFixture.calls[0][1])
        self.assertTrue(all(session == "fixture-session" for _, session in MCPFixture.calls[1:]))
        self.assertEqual(MCPFixture.deletes, 1)

    def test_sse_transport_and_history_scope_filter(self):
        MCPFixture.use_sse = True
        result = self.registry.execute("burp_history", {"url": "http://app.test:8081/"})
        self.assertEqual(result["status"], "ok")
        data = result["data"]
        self.assertEqual(data["filtered"], 1)
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(self.store.get_response(data["items"][0]["response_id"])["body"], "alice record\n")

    def test_burp_denial_is_not_reported_as_success(self):
        MCPFixture.denied = True
        self.assertEqual(self.registry.execute("burp_history", {"url": "http://app.test:8081/"})["status"], "blocked")

    def test_repeater_prepares_without_sending_or_exposing_arbitrary_tools(self):
        result = self.registry.execute("burp_repeater", {"url": "http://app.test:8081/account"})
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result["data"]["sent"])
        calls = [request["params"] for request, _ in MCPFixture.calls if request["method"] == "tools/call"]
        self.assertEqual([call["name"] for call in calls], ["create_repeater_tab"])
        self.assertIn("Host: app.test:8081\r\n", calls[0]["arguments"]["content"])
        with self.assertRaises(PermissionError):
            BurpMCP(self.endpoint).call("send_http1_request", {})

    def test_repeater_rejects_out_of_scope_before_contacting_burp(self):
        result = self.registry.execute("burp_repeater", {"url": "http://other.test/"})
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(MCPFixture.calls, [])

    def test_existing_scanner_issue_and_missing_edition_tool(self):
        result = self.registry.execute("burp_scanner_issues", {"url": "http://app.test:8081/"})
        self.assertEqual(result["data"]["issues"][0]["name"], "Review candidate")
        MCPFixture.missing_scanner = True
        self.assertEqual(self.registry.execute("burp_scanner_issues", {"url": "http://app.test:8081/"})["status"], "unavailable")

    def test_rpc_id_mismatch_rejected(self):
        MCPFixture.wrong_id = True
        self.assertEqual(self.registry.execute("burp_status", {})["status"], "error")

    def test_remote_and_legacy_endpoints_rejected(self):
        for endpoint in ["http://remote.test/mcp", "http://127.0.0.1/sse", "http://user:pw@localhost/mcp", "http://localhost/mcp?x=y"]:
            with self.assertRaises((ValueError, PermissionError)):
                validate_endpoint(endpoint)

    def test_offline_xml_import_preserves_bytes_without_mcp(self):
        raw_request = b"GET /account HTTP/1.1\r\nHost: app.test:8081\r\n\r\n"
        raw_response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n\x00\xfffixture"
        xml = ('<?xml version="1.0"?><items><item><url>http://app.test:8081/account</url><method>GET</method>'
               '<request base64="true">' + base64.b64encode(raw_request).decode() + '</request>'
               '<response base64="true">' + base64.b64encode(raw_response).decode() + '</response></item></items>')
        (self.root / "burp.xml").write_text(xml)
        result = self.registry.execute("burp_import_xml", {"path": "burp.xml"})
        self.assertEqual(result["status"], "ok")
        response = self.store.get_response(result["data"]["items"][0]["response_id"])
        self.assertEqual(base64.b64decode(response["raw_response_base64"]), raw_response)
        self.assertEqual(base64.b64decode(response["raw_request_base64"]), raw_request)
        self.assertEqual(MCPFixture.calls, [])

    def test_xml_entities_and_out_of_scope_items(self):
        (self.root / "evil.xml").write_text('<!DOCTYPE items [<!ENTITY x "bad">]><items/>')
        self.assertEqual(self.registry.execute("burp_import_xml", {"path": "evil.xml"})["status"], "error")
        (self.root / "other.xml").write_text('<items><item><url>http://other.test/</url></item></items>')
        result = self.registry.execute("burp_import_xml", {"path": "other.xml"})
        self.assertEqual(result["data"]["out_of_scope_skipped"], 1)
        self.assertEqual(result["data"]["items"], [])


if __name__ == "__main__":
    unittest.main()
