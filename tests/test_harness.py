import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stderr
from io import StringIO
from pathlib import Path

from cyber_harness.agent import investigate
from cyber_harness.cli import main
from cyber_harness.providers import DemoProvider, OllamaProvider
from cyber_harness.storage import RunStore
from cyber_harness.tools import Scope, ToolRegistry


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "input"
        self.root.mkdir()
        (self.root / "auth.log").write_text("login failed\nlogin success\nlogin failed\n", encoding="utf-8")
        self.registry = ToolRegistry(Scope(self.root))

    def run_agent(self, provider, **kwargs):
        store = RunStore(self.base / "output", "Investigate log", self.root)
        try:
            status, report = investigate("Investigate log", provider, self.registry, store,
                                         on_event=lambda event: None, **kwargs)
            return status, report, store.directory
        finally:
            store.close()

    def test_demo_records_actual_evidence(self):
        status, report, directory = self.run_agent(DemoProvider())
        self.assertEqual(status, "completed")
        self.assertIn("2 lines", report)
        self.assertIn("[E0001]", report)
        with closing(sqlite3.connect(directory / "evidence.sqlite3")) as db:
            row = db.execute("SELECT tool, result FROM evidence").fetchone()
        self.assertEqual(row[0], "search_text")
        self.assertEqual(json.loads(row[1])["data"]["total_matches"], 2)
        self.assertEqual(json.loads((directory / "run.json").read_text())["status"], "completed")

    def test_traversal_and_absolute_paths_blocked(self):
        for path in ["../secret.txt", str(self.base / "secret.txt")]:
            self.assertEqual(self.registry.execute("read_file", {"path": path})["status"], "blocked")

    def test_protected_files_blocked_and_hidden(self):
        (self.root / ".env").write_text("SECRET=value")
        (self.root / ".ssh").mkdir()
        (self.root / ".ssh" / "key").write_text("private")
        self.assertEqual(self.registry.execute("read_file", {"path": ".env"})["status"], "blocked")
        self.assertEqual(self.registry.execute("read_file", {"path": ".ssh/key"})["status"], "blocked")
        files = self.registry.execute("list_files", {})["data"]["files"]
        self.assertEqual(files, ["auth.log"])

    def test_link_escape_blocked(self):
        outside = self.base / "outside.txt"
        outside.write_text("private")
        try:
            (self.root / "alias.txt").symlink_to(outside)
        except OSError:
            self.skipTest("OS requires additional privileges to create symlinks")
        self.assertEqual(self.registry.execute("read_file", {"path": "alias.txt"})["status"], "blocked")

    def test_schema_validation(self):
        for name, args in [("shell", {}), ("read_file", {}), ("read_file", {"path": 5}),
                           ("read_file", {"path": "auth.log", "start": True}),
                           ("list_files", {"unexpected": "x"}), ("list_files", [])]:
            self.assertEqual(self.registry.execute(name, args)["status"], "error")

    def test_read_limits_and_missing_files(self):
        self.assertEqual(self.registry.execute("read_file", {"path": "missing"})["status"], "error")
        self.assertEqual(self.registry.execute("read_file", {"path": "auth.log", "limit": 101})["status"], "error")
        (self.root / "large.txt").write_bytes(b"a" * 256001)
        self.assertEqual(self.registry.execute("read_file", {"path": "large.txt"})["status"], "error")
        result = self.registry.execute("read_file", {"path": "auth.log", "start": 2, "limit": 1})
        self.assertEqual(result["data"]["lines"], [{"line": 2, "text": "login success"}])

    def test_har_and_malformed_har(self):
        (self.root / "bad.har").write_text('{"log":{"entries":{}}}')
        self.assertEqual(self.registry.execute("inspect_har", {"path": "bad.har"})["status"], "error")
        (self.root / "ok.har").write_text(json.dumps({"log": {"entries": [
            {"request": {"method": "GET", "url": "https://example.test"}, "response": {"status": 401}}
        ]}}))
        result = self.registry.execute("inspect_har", {"path": "ok.har"})
        self.assertEqual(result["data"]["exchanges"][0]["status"], 401)

    def test_step_exhaustion_preserves_evidence(self):
        status, report, directory = self.run_agent(DemoProvider(), max_steps=1)
        self.assertEqual(status, "partial")
        self.assertTrue((directory / "report.md").exists())
        with closing(sqlite3.connect(directory / "evidence.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM evidence").fetchone()[0], 1)

    def test_provider_failure_saved(self):
        class Broken:
            def respond(self, messages, tools):
                raise ConnectionError("Local model unavailable")
        status, report, directory = self.run_agent(Broken())
        self.assertEqual(status, "failed")
        self.assertIn("ConnectionError", report)
        self.assertTrue((directory / "report.md").exists())

    def test_unknown_citation_flagged(self):
        class Fabricated:
            def respond(self, messages, tools):
                return {"role": "assistant", "content": "Claim [E9999]"}
        self.assertEqual(self.run_agent(Fabricated())[0], "needs_review")

    def test_bare_evidence_reference_is_accepted(self):
        class Bare(DemoProvider):
            def respond(self, messages, tools):
                response = super().respond(messages, tools)
                if "tool_calls" not in response:
                    response["content"] = response["content"].replace("[E0001]", "E0001")
                return response
        self.assertEqual(self.run_agent(Bare())[0], "completed")

    def test_unknown_bare_evidence_reference_is_flagged(self):
        class Unknown:
            def respond(self, messages, tools):
                return {"role": "assistant", "content": "Evidence ID: E9999"}
        self.assertEqual(self.run_agent(Unknown())[0], "needs_review")

    def test_missing_citation_flagged(self):
        class Uncited(DemoProvider):
            def respond(self, messages, tools):
                if any(m["role"] == "tool" for m in messages):
                    return {"role": "assistant", "content": "There were failed logins."}
                return super().respond(messages, tools)
        self.assertEqual(self.run_agent(Uncited())[0], "needs_review")

    def test_missing_citation_gets_one_tool_free_repair(self):
        class Repair(DemoProvider):
            def __init__(self):
                self.repair_calls = 0

            def respond(self, messages, tools):
                if messages[-1]["role"] == "user" and "Revise the draft once" in messages[-1]["content"]:
                    if tools:
                        raise AssertionError("Repair must not expose executable tools")
                    self.repair_calls += 1
                    return {"role": "assistant", "content": "Two failed login lines were observed [E0001]."}
                response = super().respond(messages, tools)
                if "tool_calls" not in response:
                    response["content"] = "Two failed login lines were observed."
                return response
        provider = Repair()
        status, report, directory = self.run_agent(provider)
        self.assertEqual(status, "completed")
        self.assertEqual(provider.repair_calls, 1)
        self.assertIn("[E0001]", report)
        self.assertTrue((directory / "draft-01.md").exists())
        with closing(sqlite3.connect(directory / "evidence.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM model_turns").fetchone()[0], 3)

    def test_failed_repair_remains_flagged_without_looping(self):
        class NeverCites(DemoProvider):
            calls = 0
            def respond(self, messages, tools):
                self.calls += 1
                if any(m["role"] == "tool" for m in messages):
                    return {"role": "assistant", "content": "Uncited draft."}
                return super().respond(messages, tools)
        provider = NeverCites()
        status, _, _ = self.run_agent(provider)
        self.assertEqual(status, "needs_review")
        self.assertEqual(provider.calls, 3)

    def test_repair_timeout_keeps_the_original_draft(self):
        class Slow(DemoProvider):
            def respond(self, messages, tools):
                if messages[-1]["role"] == "user" and "Revise the draft once" in messages[-1]["content"]:
                    raise TimeoutError("fixture timeout")
                if any(m["role"] == "tool" for m in messages):
                    return {"role": "assistant", "content": "Original uncited draft."}
                return super().respond(messages, tools)
        status, report, directory = self.run_agent(Slow())
        self.assertEqual(status, "failed")
        self.assertIn("Original uncited draft.", report)
        self.assertTrue((directory / "draft-01.md").exists())

    def test_repair_cannot_execute_requested_tools(self):
        class ToolDuringRepair(DemoProvider):
            def respond(self, messages, tools):
                if messages[-1]["role"] == "user" and "Revise the draft once" in messages[-1]["content"]:
                    return {"role": "assistant", "tool_calls": [{"function": {"name": "read_file", "arguments": {"path": "missing"}}}]}
                if any(m["role"] == "tool" for m in messages):
                    return {"role": "assistant", "content": "Uncited draft."}
                return super().respond(messages, tools)
        status, _, directory = self.run_agent(ToolDuringRepair())
        self.assertEqual(status, "needs_review")
        with closing(sqlite3.connect(directory / "evidence.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM evidence").fetchone()[0], 1)

    def test_repair_respects_model_turn_budget(self):
        class Uncited(DemoProvider):
            def respond(self, messages, tools):
                response = super().respond(messages, tools)
                if "tool_calls" not in response:
                    response["content"] = "Uncited draft."
                return response
        status, _, directory = self.run_agent(Uncited(), max_steps=2)
        self.assertEqual(status, "needs_review")
        self.assertTrue((directory / "draft-01.md").exists())

    def test_elapsed_budget_stops_before_model_call(self):
        class MustNotRun:
            def respond(self, messages, tools):
                raise AssertionError("Should not call a model with exhausted budget")
        self.assertEqual(self.run_agent(MustNotRun(), max_seconds=0)[0], "partial")

    def test_blocked_tool_result_returned_to_model(self):
        class Traversal:
            def respond(self, messages, tools):
                results = [json.loads(m["content"]) for m in messages if m["role"] == "tool"]
                if not results:
                    return {"role": "assistant", "tool_calls": [{"function": {
                        "name": "read_file", "arguments": {"path": "../secret"}}}]}
                if results[0]["status"] != "blocked":
                    raise AssertionError("Scope check failed")
                return {"role": "assistant", "content": "The read was blocked [E0001]."}
        self.assertEqual(self.run_agent(Traversal())[0], "completed")

    def test_excessive_tool_batch_rejected(self):
        class Flood:
            def respond(self, messages, tools):
                return {"role": "assistant", "tool_calls": [{}] * 9}
        self.assertEqual(self.run_agent(Flood())[0], "failed")

    def test_model_endpoint_restrictions(self):
        for endpoint in ["https://remote.example", "http://example.test", "http://localhost:11434/path",
                         "http://user:password@localhost:11434"]:
            with self.assertRaises(ValueError):
                OllamaProvider("model", endpoint)

    def test_output_cannot_feed_back_into_scope(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            main(["--demo", "--scope", str(self.root), "--output", str(self.root / "runs")])

    def test_cross_file_search_reports_sources_and_excludes_secrets(self):
        (self.root / "other.log").write_text("LOGIN FAILED\n")
        (self.root / ".env").write_text("login failed secret\n")
        result = self.registry.execute("search_files", {"text": "login failed"})["data"]
        self.assertEqual(len(result["matches"]), 3)
        self.assertEqual({m["path"] for m in result["matches"]}, {"auth.log", "other.log"})
        self.assertTrue(all(m["line"] >= 1 for m in result["matches"]))
        self.assertEqual(self.registry.execute("search_files", {"text": "x", "path": ".."})["status"], "blocked")

    def test_triage_prioritizes_code_leads_with_followups(self):
        (self.root / "app.py").write_text('value = eval(user_input)\nresponse = request(url, verify=False)\n')
        result = self.registry.execute("triage_artifacts", {})["data"]
        self.assertEqual(result["leads"][0]["priority"], "high")
        self.assertEqual(result["leads"][0]["path"], "app.py")
        self.assertEqual(result["leads"][0]["line"], 1)
        self.assertIn("Heuristic", result["assessment"])
        self.assertIn("next_step", result["leads"][0])

    def test_auth_correlates_accounts_without_claiming_compromise(self):
        (self.root / "events.log").write_text(
            "account=alice source=192.0.2.1 action=login result=failed\n"
            "account=bob source=192.0.2.2 action=login result=success\n"
            "account=alice source=192.0.2.3 action=login result=success\n"
            "account=alice source=192.0.2.1 action=login result=success\n")
        result = self.registry.execute("analyze_auth_log", {"path": "events.log"})["data"]
        self.assertEqual(result["failed_logins"], 1)
        self.assertEqual(result["successful_logins"], 3)
        correlations = result["success_after_failure"]
        self.assertEqual(len(correlations), 2)
        self.assertEqual(correlations[0]["success_line"], 3)
        self.assertFalse(correlations[0]["same_source_seen"])
        self.assertTrue(correlations[1]["same_source_seen"])
        self.assertEqual(correlations[0]["earlier_failure_lines"], [1])
        self.assertIn("does not prove compromise", result["limitations"])

    def test_aggressive_runs_preflight_and_verification(self):
        class Observe(DemoProvider):
            def __init__(self):
                self.saw_review = False
                self.saw_triage = False

            def respond(self, messages, tools):
                self.saw_triage |= any(m.get("tool_name") == "triage_artifacts" for m in messages)
                self.saw_review |= any(m["role"] == "user" and "Review your draft" in m["content"]
                                       for m in messages)
                return super().respond(messages, tools)
        provider = Observe()
        status, report, directory = self.run_agent(provider, aggressive=True)
        self.assertEqual(status, "completed")
        self.assertTrue(provider.saw_triage)
        self.assertTrue(provider.saw_review)
        self.assertIn("[E0002]", report)
        with closing(sqlite3.connect(directory / "evidence.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT tool FROM evidence ORDER BY id").fetchall(),
                             [("triage_artifacts",), ("search_text",)])

    def test_aggressive_preserves_draft_when_review_budget_exhausted(self):
        status, report, _ = self.run_agent(DemoProvider(), aggressive=True, max_steps=2)
        self.assertEqual(status, "partial")
        self.assertIn("Unverified draft", report)
        self.assertIn("2 lines", report)


if __name__ == "__main__":
    unittest.main()
