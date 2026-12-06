import json
import os
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from cyber_harness.network import NetworkPolicy
from cyber_harness.tools import Scope, ToolRegistry


class VirusTotalTests(unittest.TestCase):
    digest = "ab" * 32
    api_key = "1" * 64

    def setUp(self):
        self.scope = Scope(Path(__file__).resolve().parent)
        self.enterContext(patch.dict(os.environ, VIRUSTOTAL_API_KEY=self.api_key))
        self.resolve = self.enterContext(patch("cyber_harness.network.socket.getaddrinfo"))
        self.resolve.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))]
        self.exchange = self.enterContext(patch("cyber_harness.network.exchange", autospec=True))

    def registry(self, **policy_options):
        policy = NetworkPolicy({"services": {"virustotal": True}, "min_interval_seconds": 0, **policy_options})
        return ToolRegistry(self.scope, policy=policy)

    def test_lookup_requires_explicit_service_permission(self):
        registry = ToolRegistry(self.scope)
        names = {tool["function"]["name"] for tool in registry.available_tools()}
        self.assertNotIn("virustotal_lookup", names)
        result = registry.execute("virustotal_lookup", {"sha256": self.digest})
        self.assertEqual(result["status"], "blocked")
        self.resolve.assert_not_called()
        self.exchange.assert_not_called()

    def test_lookup_rejects_missing_key_and_invalid_digest_before_network_access(self):
        with patch.dict(os.environ, VIRUSTOTAL_API_KEY=""):
            registry = self.registry()
            self.assertNotIn("virustotal_lookup", [t["function"]["name"] for t in registry.available_tools()])
            result = registry.execute("virustotal_lookup", {"sha256": self.digest})
            self.assertEqual(result["status"], "unavailable")
        registry = self.registry()
        for value in (self.digest[:-1], "g" * 64, self.digest + "/details", self.digest + "\n"):
            with self.subTest(value=value):
                result = registry.execute("virustotal_lookup", {"sha256": value})
                self.assertEqual(result["status"], "error")
        self.resolve.assert_not_called()
        self.exchange.assert_not_called()

    def test_private_dns_and_exhausted_request_budget_block_transmission(self):
        registry = self.registry(request_limit=1)
        self.resolve.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        self.assertEqual(registry.execute("virustotal_lookup", {"sha256": self.digest})["status"], "blocked")
        self.resolve.reset_mock()
        registry.network.used = registry.network.limit
        self.assertEqual(registry.execute("virustotal_lookup", {"sha256": self.digest})["status"], "blocked")
        self.resolve.assert_not_called()
        self.exchange.assert_not_called()

    def test_service_setting_is_a_boolean(self):
        with self.assertRaises(ValueError):
            NetworkPolicy({"services": {"virustotal": "yes"}})

    def test_lookup_sends_only_hash_and_returns_aggregate_statistics(self):
        registry = self.registry()
        self.assertIn("virustotal_lookup", [t["function"]["name"] for t in registry.available_tools()])
        with patch.object(registry.worker, "availability", return_value={}):
            status = registry.tool_status()
        self.assertIs(status["virustotal_enabled"], True)
        self.assertIs(status["virustotal_key_configured"], True)
        self.assertNotIn(self.api_key, json.dumps(status))

        stats = {"malicious": 2, "suspicious": 0, "undetected": 54}
        def report(url, address, method="GET", headers=None, body=b"", timeout=10):
            self.assertEqual(url, f"https://www.virustotal.com/api/v3/files/{self.digest}")
            self.assertEqual(address, "1.1.1.1")
            self.assertEqual(method, "GET")
            self.assertFalse(body)
            self.assertEqual({k.lower(): v for k, v in headers.items()}["x-apikey"], self.api_key)
            attributes = {"last_analysis_stats": stats, "last_analysis_date": 1700000000,
                          "last_analysis_results": {"UntrustedEngine": {"result": "omit raw engine output"}}}
            document = {"data": {"type": "file", "id": self.digest, "attributes": attributes}}
            return {"status_code": 200, "body": json.dumps(document), "body_truncated": False}
        self.exchange.side_effect = report
        result = registry.execute("virustotal_lookup", {"sha256": self.digest.upper()})
        self.assertEqual(result["status"], "ok", result)
        data = result["data"]
        self.assertIs(data["found"], True)
        self.assertEqual(data["sha256"], self.digest)
        self.assertEqual(data["last_analysis_stats"], stats)
        self.assertEqual(data["last_analysis_date"], 1700000000)
        self.assertEqual(registry.network.used, 1)
        self.assertNotIn("UntrustedEngine", json.dumps(result))
        self.assertNotIn(self.api_key, json.dumps(result))

    def test_unknown_hash_is_distinct_from_known_with_missing_statistics(self):
        registry = self.registry()
        self.exchange.return_value = {"status_code": 404, "body": "{}", "body_truncated": False}
        unknown = registry.execute("virustotal_lookup", {"sha256": self.digest})
        self.assertEqual(unknown["status"], "ok", unknown)
        self.assertIs(unknown["data"]["found"], False)
        self.assertIsNone(unknown["data"].get("last_analysis_stats"))
        resource = {"type": "file", "id": self.digest, "attributes": {}}
        self.exchange.return_value = {"status_code": 200, "body": json.dumps({"data": resource}), "body_truncated": False}
        known = registry.execute("virustotal_lookup", {"sha256": self.digest})
        self.assertEqual(known["status"], "ok", known)
        self.assertIs(known["data"]["found"], True)
        self.assertIsNone(known["data"]["last_analysis_stats"])

    def test_service_errors_preserve_secret_and_skip_retries_and_redirects(self):
        registry = self.registry()
        for code, expected in [(401, "unavailable"), (403, "unavailable"), (429, "unavailable"), (302, "error")]:
            with self.subTest(code=code):
                self.exchange.reset_mock()
                self.exchange.return_value = {"status_code": code, "body": self.api_key, "body_truncated": False,
                                              "headers": {"Location": "https://other.invalid/"}}
                result = registry.execute("virustotal_lookup", {"sha256": self.digest})
                self.assertEqual(result["status"], expected, result)
                self.assertNotIn(self.api_key, json.dumps(result))
                self.exchange.assert_called_once()

    def test_mismatched_response_identity_is_rejected(self):
        registry = self.registry()
        for object_type, object_id in [("url", self.digest), ("file", "c" * 64)]:
            with self.subTest(object_type=object_type, object_id=object_id):
                document = {"data": {"type": object_type, "id": object_id, "attributes": {}}}
                self.exchange.return_value = {"status_code": 200, "body": json.dumps(document), "body_truncated": False}
                self.assertEqual(registry.execute("virustotal_lookup", {"sha256": self.digest})["status"], "error")

    def test_invalid_counts_and_unreadable_reports_do_not_echo_upstream_values(self):
        registry = self.registry()
        marker = "untrusted upstream value"
        resource = {"type": "file", "id": self.digest, "attributes": {"last_analysis_stats": {"malicious": marker}}}
        for body, truncated in [(json.dumps({"data": resource}), False), (marker, True), (marker, False)]:
            with self.subTest(body=body, truncated=truncated):
                self.exchange.return_value = {"status_code": 200, "body": body, "body_truncated": truncated}
                result = registry.execute("virustotal_lookup", {"sha256": self.digest})
                self.assertEqual(result["status"], "error", result)
                self.assertNotIn(marker, json.dumps(result))
