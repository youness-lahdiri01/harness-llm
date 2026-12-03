import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cyber_harness.agent import investigate
from cyber_harness.providers import OllamaProvider
from cyber_harness.storage import RunStore
from cyber_harness.tools import Scope, ToolRegistry


class OllamaFixture(BaseHTTPRequestHandler):
    delay = 0
    last_request = None
    truncated = False

    def log_message(self, *args):
        pass

    def do_POST(self):
        type(self).last_request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        delay, truncated = type(self).delay, type(self).truncated
        if delay:
            threading.Event().wait(delay)
        body = json.dumps({"message": {"role": "assistant", "content": "Fixture answer"}, "done": True,
                           "done_reason": "length" if truncated else "stop", "eval_count": 2}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass


class OllamaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), OllamaFixture)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.endpoint = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        OllamaFixture.delay = 0
        OllamaFixture.truncated = False
        OllamaFixture.last_request = None

    def test_output_context_configuration_and_progress(self):
        events = []
        provider = OllamaProvider("fixture", self.endpoint, timeout=2, context_size=8192, num_predict=512)
        provider.configure_run(time.monotonic() + 5, events.append)
        response = provider.respond([{"role": "user", "content": "hello"}], [])
        self.assertEqual(response["content"], "Fixture answer")
        self.assertEqual(OllamaFixture.last_request["options"]["num_ctx"], 8192)
        self.assertEqual(OllamaFixture.last_request["options"]["num_predict"], 512)
        self.assertTrue(events[0].startswith("Requesting fixture"))
        self.assertTrue(events[-1].startswith("Ollama responded"))

    def test_model_request_timeout_has_actionable_error(self):
        OllamaFixture.delay = 0.2
        provider = OllamaProvider("fixture", self.endpoint, timeout=0.05)
        with self.assertRaisesRegex(TimeoutError, "--model-timeout"):
            provider.respond([], [])

    def test_longer_timeout_allows_slow_response(self):
        OllamaFixture.delay = 0.15
        provider = OllamaProvider("fixture", self.endpoint, timeout=1)
        self.assertEqual(provider.respond([], [])["content"], "Fixture answer")

    def test_remaining_run_deadline_caps_request_timeout(self):
        OllamaFixture.delay = 0.2
        provider = OllamaProvider("fixture", self.endpoint, timeout=2)
        provider.configure_run(time.monotonic() + 0.05, lambda event: None)
        with self.assertRaises(TimeoutError):
            provider.respond([], [])

    def test_truncated_generation_is_not_reported_as_finished(self):
        OllamaFixture.truncated = True
        provider = OllamaProvider("fixture", self.endpoint)
        with self.assertRaisesRegex(ValueError, "--num-predict"):
            provider.respond([], [])

    def test_selected_tools_are_enforced_on_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "input"
            root.mkdir()
            registry = ToolRegistry(Scope(root))
            store = RunStore(Path(directory) / "runs", "fixture", root)
            class Unexpected:
                def respond(self, messages, tools):
                    results = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
                    if results:
                        if results[-1]["status"] != "blocked":
                            raise AssertionError("Unselected tool executed")
                        return {"role": "assistant", "content": "Action blocked [E0001]."}
                    return {"role": "assistant", "tool_calls": [{"function": {"name": "list_files", "arguments": {}}}]}
            try:
                status, _ = investigate("fixture", Unexpected(), registry, store,
                                        tools=registry.available_tools(["read_file"]), on_event=lambda event: None)
                self.assertEqual(status, "completed")
            finally:
                store.close()

    def test_unconfigured_integrations_not_in_default_tool_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            registry = ToolRegistry(Scope(directory))
            names = {t["function"]["name"] for t in registry.available_tools()}
            self.assertIn("analyze_auth_log", names)
            self.assertNotIn("burp_history", names)
            self.assertNotIn("http_request", names)
            with self.assertRaises(ValueError):
                registry.available_tools(["not_a_tool"])


if __name__ == "__main__":
    unittest.main()
