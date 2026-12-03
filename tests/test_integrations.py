import contextlib
import importlib.util
import io
import json
import socket
import struct
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from cyber_harness.dns_tools import parse_response
from cyber_harness.cli import main
from cyber_harness.network import NetworkPolicy
from cyber_harness.storage import RunStore
from cyber_harness.tools import Scope, ToolRegistry
from cyber_harness.worker import UnavailableError


class LocalHandler(BaseHTTPRequestHandler):
    visits = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).visits.append((self.path, self.headers.get("Host"), self.headers.get("Authorization")))
        if self.path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", "http://unapproved.invalid/private")
            self.end_headers()
            return
        if self.path == "/redirect-in":
            self.send_response(302)
            self.send_header("Location", "/account")
            self.end_headers()
            return
        if self.path == "/redirect-other":
            self.send_response(302)
            self.send_header("Location", f"http://other.invalid:{self.server.server_port}/account")
            self.end_headers()
            return
        payload = b"account=alice\nprivate record\n" if self.headers.get("Authorization") == "Bearer alice" else b"authentication required\n"
        self.send_response(200 if self.headers.get("Authorization") else 401)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://target.invalid:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "input"
        self.root.mkdir()
        self.policy = NetworkPolicy({"targets": [{"origin": self.url, "addresses": ["127.0.0.1"],
                                                  "excluded_paths": ["/excluded"], "tcp_ports": [80, 443]}],
                                     "min_interval_seconds": 0, "request_limit": 40})
        self.store = RunStore(Path(self.temp.name) / "runs", "test", self.root)
        self.addCleanup(self.store.close)
        self.registry = ToolRegistry(Scope(self.root), policy=self.policy, store=self.store)
        LocalHandler.visits.clear()

    def test_live_http_pins_address_preserves_host_and_saves_response(self):
        # target.invalid has no DNS record. A successful request proves the configured IP is used.
        result = self.registry.execute("http_request", {"url": self.url + "/account"})
        self.assertEqual(result["status"], "ok")
        data = result["data"]
        self.assertEqual(data["status_code"], 401)
        self.assertEqual(LocalHandler.visits[0][1], f"target.invalid:{self.server.server_port}")
        saved = self.store.get_response(data["response_id"])
        self.assertEqual(saved["body"], "authentication required\n")

    def test_credentials_and_response_comparison(self):
        (self.root / "alice.json").write_text('{"Authorization":"Bearer alice"}')
        first = self.registry.execute("http_request", {"url": self.url + "/account"})["data"]["response_id"]
        second = self.registry.execute("http_request", {"url": self.url + "/account", "headers_path": "alice.json"})["data"]["response_id"]
        result = self.registry.execute("compare_responses", {"first": first, "second": second})["data"]
        self.assertEqual(result["status_codes"], [401, 200])
        self.assertFalse(result["same_body_hash"])
        lines = self.registry.execute("read_http_response", {"response_id": second})["data"]["lines"]
        self.assertEqual(lines[0], {"line": 1, "text": "account=alice"})

    def test_redirect_out_of_scope_is_blocked_before_second_connection(self):
        result = self.registry.execute("http_request", {"url": self.url + "/redirect-out", "follow_redirects": True})
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(len(LocalHandler.visits), 1)
        self.assertEqual(result["observations"][0]["status_code"], 302)
        self.assertEqual(self.store.get_response(result["observations"][0]["response_id"])["status_code"], 302)

    def test_redirect_in_scope_follows_and_records_history(self):
        result = self.registry.execute("http_request", {"url": self.url + "/redirect-in", "follow_redirects": True})
        self.assertEqual(result["data"]["status_code"], 401)
        self.assertEqual(len(result["data"]["redirects"]), 1)
        self.assertEqual(len(LocalHandler.visits), 2)

    def test_cross_origin_redirect_strips_credentials(self):
        self.policy.targets.append({**self.policy.targets[0], "identity": ("http", "other.invalid", self.server.server_port)})
        (self.root / "alice.json").write_text('{"Authorization":"Bearer alice"}')
        result = self.registry.execute("http_request", {"url": self.url + "/redirect-other", "headers_path": "alice.json", "follow_redirects": True})
        self.assertEqual(result["data"]["status_code"], 401)
        self.assertEqual(LocalHandler.visits[0][2], "Bearer alice")
        self.assertIsNone(LocalHandler.visits[-1][2])

    def test_method_exclusion_and_budget_enforced(self):
        for args in [{"url": self.url + "/account", "method": "POST"}, {"url": self.url + "/excluded/item"}]:
            self.assertEqual(self.registry.execute("http_request", args)["status"], "blocked")
        self.policy.used = self.policy.limit
        self.assertEqual(self.registry.execute("http_request", {"url": self.url + "/account"})["status"], "blocked")
        self.assertEqual(LocalHandler.visits, [])

    def test_ambiguous_paths_and_credential_urls_blocked(self):
        for path in ["/%2e%2e/private", "/%252e%252e/private", "/a%5cb", "/a//b"]:
            self.assertEqual(self.registry.execute("http_request", {"url": self.url + path})["status"], "blocked")
        self.assertEqual(self.registry.execute("http_request", {"url": "http://user:pw@target.invalid/"})["status"], "blocked")
        self.assertEqual(LocalHandler.visits, [])

    def test_bad_header_cannot_inject_request(self):
        (self.root / "headers.json").write_text(json.dumps({"X-Test": "value\r\nHost: evil.invalid"}))
        result = self.registry.execute("http_request", {"url": self.url, "headers_path": "headers.json"})
        self.assertEqual(result["status"], "error")
        self.assertEqual(LocalHandler.visits, [])

    def test_browser_broker_blocks_unapproved_subresources(self):
        registry = self.registry

        class BrowserFixture:
            def run(self, operation, payload, **kwargs):
                if operation != "browser":
                    raise AssertionError("Wrong worker operation")
                allowed = kwargs["on_request"]({"url": payload["url"], "method": "GET", "headers": {}, "body": ""})
                blocked = kwargs["on_request"]({"url": "http://unapproved.invalid/data", "method": "GET", "headers": {}, "body": ""})
                if allowed.get("status_code") != 401 or "error" not in blocked:
                    raise AssertionError("Broker policy failure")
                return {"title": "fixture", "text": "fixture output"}
        registry.worker = BrowserFixture()
        result = registry.execute("browser_visit", {"url": self.url + "/account"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["data"]["requests"]), 2)
        self.assertIn("error", result["data"]["requests"][1])
        self.assertEqual(len(LocalHandler.visits), 1)

    def test_browser_rejects_script_actions(self):
        result = self.registry.execute("browser_visit", {"url": self.url, "actions": '[{"action":"evaluate","code":"alert(1)"}]'})
        self.assertEqual(result["status"], "error")

    def test_nmap_scope_and_xml_parsing(self):
        policy = NetworkPolicy({"targets": [{"origin": "https://scan.invalid", "addresses": ["192.0.2.10"], "tcp_ports": [80, 443]}],
                                "min_interval_seconds": 0})

        class NmapFixture:
            def run(self, operation, payload, **kwargs):
                if operation != "nmap" or payload != {"address": "192.0.2.10", "ports": [443]}:
                    raise AssertionError("Unexpected scanner input")
                return {"xml": '<nmaprun><host><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'}
        self.registry.network = policy
        self.registry.worker = NmapFixture()
        result = self.registry.execute("nmap_scan", {"host": "scan.invalid", "ports": "443"})
        self.assertEqual(result["data"]["ports"][0]["state"], "open")
        self.assertEqual(self.registry.execute("nmap_scan", {"host": "scan.invalid", "ports": "22"})["status"], "blocked")
        self.assertEqual(self.registry.execute("nmap_scan", {"host": "scan.invalid", "ports": "443 --script all"})["status"], "error")

    def test_semgrep_stages_only_scoped_supported_files(self):
        (self.root / "app.py").write_text("eval(value)\n")
        (self.root / ".env").write_text("SECRET=value")
        (self.root / "notes.txt").write_text("notes")

        class SemgrepFixture:
            def run(self, operation, payload, scope, files, **kwargs):
                if files != ["app.py"] or operation != "semgrep":
                    raise AssertionError("Unexpected files staged")
                return {"results": [{"rule": "python-dynamic-eval", "line": 1, "path": "app.py"}]}
        self.registry.worker = SemgrepFixture()
        result = self.registry.execute("semgrep_scan", {})
        self.assertEqual(result["data"]["files_staged"], 1)

    def test_worker_unavailable_is_explicit(self):
        (self.root / "app.py").write_text("eval(value)")

        class Missing:
            def run(self, *args, **kwargs):
                raise UnavailableError("Start Docker Desktop")
        self.registry.worker = Missing()
        self.assertEqual(self.registry.execute("semgrep_scan", {})["status"], "unavailable")

    def test_dependency_pins_and_advisory_contract(self):
        (self.root / "requirements.txt").write_text("demo==1.0\n-r other.txt\npackage>=2\n")
        def query(queries):
            self.assertEqual(queries, [{"package": {"name": "demo", "ecosystem": "PyPI"}, "version": "1.0"}])
            return {"results": [{"vulns": [{"id": "TEST-123"}]}]}
        with patch.object(self.registry.http, "osv_query", side_effect=query):
            result = self.registry.execute("dependency_scan", {"path": "requirements.txt"})["data"]
        self.assertEqual(result["packages"][0]["vulnerability_ids"], ["TEST-123"])
        self.assertTrue(result["incomplete"])
        self.assertEqual(result["skipped_count"], 2)

    def test_npm_lock_and_advisory_pagination_flag(self):
        (self.root / "package-lock.json").write_text(json.dumps({"packages": {
            "": {"name": "root"}, "node_modules/@org/pkg": {"version": "1.2.3"}}}))
        with patch.object(self.registry.http, "osv_query", return_value={"results": [{"next_page_token": "more"}]}):
            result = self.registry.execute("dependency_scan", {"path": "package-lock.json"})["data"]
        self.assertEqual(result["packages"][0]["name"], "@org/pkg")
        self.assertTrue(result["incomplete"])

    def test_advisory_requests_require_opt_in(self):
        (self.root / "requirements.txt").write_text("demo==1.0\n")
        self.assertEqual(self.registry.execute("dependency_scan", {"path": "requirements.txt"})["status"], "blocked")

    def test_zap_import_never_sends_captured_requests(self):
        (self.root / "traffic.har").write_text(json.dumps({"log": {"entries": [
            {"request": {"method": "POST", "url": self.url + "/account"}, "response": {"status": 200}}]}}))
        with patch.object(self.registry, "_zap", return_value={"Result": "OK"}) as zap:
            result = self.registry.execute("zap_import_har", {"path": "traffic.har"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(zap.call_args.args[3]["sendRequests"], "false")

    def test_zap_filters_out_of_scope_alerts_and_messages(self):
        with patch.object(self.registry, "_zap", return_value={"alerts": [
            {"url": self.url + "/account", "alert": "fixture"}, {"url": "http://unapproved.invalid", "alert": "other"}]}):
            self.assertEqual(len(self.registry.execute("zap_alerts", {"url": self.url})["data"]["alerts"]), 1)
        host = f"target.invalid:{self.server.server_port}"
        with patch.object(self.registry, "_zap", return_value={"messages": [
            {"id": "1", "requestHeader": f"GET /account HTTP/1.1\r\nHost: {host}\r\n"},
            {"id": "2", "requestHeader": "GET / HTTP/1.1\r\nHost: unapproved.invalid\r\n"}]}):
            messages = self.registry.execute("zap_messages", {"url": self.url})["data"]["messages"]
        self.assertEqual([m["id"] for m in messages], ["1"])

    def test_file_comparison(self):
        (self.root / "first.txt").write_text("public\n")
        (self.root / "second.txt").write_text("private\n")
        result = self.registry.execute("compare_files", {"first": "first.txt", "second": "second.txt"})
        self.assertFalse(result["data"]["identical"])
        self.assertIn("-public", result["data"]["differences"])

    def test_evidence_linked_finding_and_report(self):
        reference = self.store.record("read_file", {"path": "fixture.py"}, {"status": "ok", "data": "fixture"})
        result = self.registry.execute("save_finding", {"title": "Review candidate", "description": "Observation requiring validation",
                                                       "evidence_ids": reference, "severity": "low"})
        self.assertEqual(result["data"]["review_status"], "unreviewed")
        report = self.registry.execute("generate_report", {})["data"]
        text = Path(report["path"]).read_text(encoding="utf-8")
        self.assertIn("[E0001]", text)
        self.assertIn("Review: unreviewed", text)
        self.assertEqual(self.registry.execute("save_finding", {"title": "bad", "description": "bad", "evidence_ids": "E9999"})["status"], "error")

    def test_dns_parser_accepts_matching_record_and_rejects_wrong_transaction(self):
        name = b"\x06target\x07invalid\x00"
        packet = struct.pack("!6H", 1234, 0x8180, 1, 1, 0, 0) + name + struct.pack("!HH", 1, 1)
        packet += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.10")
        result = parse_response(packet, 1234, "target.invalid", "A")
        self.assertEqual(result["answers"][0]["value"], "192.0.2.10")
        with self.assertRaises(ValueError):
            parse_response(packet, 4321, "target.invalid", "A")

    def test_dns_scope_and_resolver_required(self):
        self.assertEqual(self.registry.execute("dns_lookup", {"host": "unapproved.invalid"})["status"], "blocked")
        self.assertEqual(self.registry.execute("dns_lookup", {"host": "target.invalid"})["status"], "blocked")

    def test_log_time_window_uses_timestamps_not_file_order(self):
        (self.root / "timed.log").write_text(
            "2026-11-27T10:00:30Z account=a source=192.0.2.1 action=login result=success\n"
            "2026-11-27T10:00:00Z account=a source=192.0.2.1 action=login result=failed\n"
            "2026-11-27T11:00:00Z account=a source=192.0.2.1 action=login result=success\n")
        result = self.registry.execute("analyze_auth_log", {"path": "timed.log", "window_seconds": 60})["data"]
        self.assertEqual(result["ordering"], "timestamp")
        self.assertEqual(len(result["success_after_failure"]), 1)
        self.assertEqual(result["success_after_failure"][0]["success_line"], 1)
        self.assertEqual(result["success_after_failure"][0]["earlier_failure_lines"], [2])

    def test_direct_cli_requires_no_model_and_writes_evidence(self):
        (self.root / "note.txt").write_text("fixture")
        output = Path(self.temp.name) / "cli-runs"
        with contextlib.redirect_stdout(io.StringIO()):
            code = main(["--tool", "read_file", "--arguments", '{"path":"note.txt"}', "--scope", str(self.root), "--output", str(output)])
        self.assertEqual(code, 0)
        self.assertEqual(len(list(output.glob("*/report.md"))), 1)

    def test_policy_typos_rejected(self):
        for config in [{"target": []}, {"targets": [{"origin": self.url, "addresses": ["127.0.0.1"], "excluded_path": []}]},
                       {"services": {"osv": "yes"}}, {"request_limit": True}]:
            with self.assertRaises(ValueError):
                NetworkPolicy(config)

    def test_nmap_worker_firewall_failure_prevents_scanner_execution(self):
        import subprocess
        spec = importlib.util.spec_from_file_location("worker_fixture", Path(__file__).resolve().parents[1] / "docker" / "worker_main.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch.object(module.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "iptables")) as runner:
            with self.assertRaises(subprocess.CalledProcessError):
                module.nmap({"address": "192.0.2.10", "ports": [443]})
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(runner.call_args.args[0][0], "iptables")


if __name__ == "__main__":
    unittest.main()
