import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


class RunStore:
    def __init__(self, output, task, scope):
        self.directory = Path(output) / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid4().hex[:8])
        self.directory.mkdir(parents=True)
        self.db = sqlite3.connect(self.directory / "evidence.sqlite3")
        self.db.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY, tool TEXT, arguments TEXT, result TEXT)")
        self.db.execute("CREATE TABLE responses (id INTEGER PRIMARY KEY, data TEXT)")
        self.db.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, data TEXT)")
        self.db.execute("CREATE TABLE model_turns (id INTEGER PRIMARY KEY, seconds REAL, metrics TEXT, error TEXT)")
        self.draft_count = 0
        self.metadata = {"task": task, "scope": str(scope), "status": "running", "started": datetime.now(timezone.utc).isoformat()}
        self._write_metadata()

    def _write_metadata(self):
        (self.directory / "run.json").write_text(json.dumps(self.metadata, indent=2), encoding="utf-8")

    def configure(self, **settings):
        self.metadata.update(settings)
        self._write_metadata()

    def record(self, name, arguments, result):
        cursor = self.db.execute("INSERT INTO evidence (tool, arguments, result) VALUES (?, ?, ?)",
                                 (name, json.dumps(arguments), json.dumps(result)))
        self.db.commit()
        return f"E{cursor.lastrowid:04d}"

    def record_model_turn(self, seconds, metrics, error=None):
        self.db.execute("INSERT INTO model_turns (seconds, metrics, error) VALUES (?, ?, ?)",
                        (seconds, json.dumps(metrics), error))
        self.db.commit()

    def save_draft(self, report):
        self.draft_count += 1
        path = self.directory / f"draft-{self.draft_count:02d}.md"
        path.write_text(report, encoding="utf-8")
        return str(path)

    def get_evidence(self, reference):
        if not re.fullmatch(r"E[0-9]{4,}", reference):
            raise ValueError("Expected an evidence ID such as E0001")
        row = self.db.execute("SELECT tool, arguments, result FROM evidence WHERE id=?", (int(reference[1:]),)).fetchone()
        if row is None:
            raise ValueError("Unknown evidence ID")
        return {"tool": row[0], "arguments": json.loads(row[1]), "result": json.loads(row[2])}

    def save_response(self, response):
        cursor = self.db.execute("INSERT INTO responses (data) VALUES (?)", (json.dumps(response),))
        self.db.commit()
        return f"R{cursor.lastrowid:04d}"

    def get_response(self, reference):
        if not re.fullmatch(r"R[0-9]{4,}", reference):
            raise ValueError("Invalid response ID")
        row = self.db.execute("SELECT data FROM responses WHERE id=?", (int(reference[1:]),)).fetchone()
        if row is None:
            raise ValueError("Unknown response ID")
        return json.loads(row[0])

    def save_finding(self, finding):
        cursor = self.db.execute("INSERT INTO findings (data) VALUES (?)", (json.dumps(finding),))
        self.db.commit()
        return f"F{cursor.lastrowid:04d}"

    def generate_findings_report(self, title):
        rows = self.db.execute("SELECT id, data FROM findings ORDER BY id").fetchall()
        lines = [f"# {title}", "", "Draft findings — all require researcher review before submission.", ""]
        for ident, data in rows:
            finding = json.loads(data)
            lines += [f"## F{ident:04d}: {finding['title']}", "",
                      f"Severity: {finding['severity']} | Confidence: {finding['confidence']} | Review: unreviewed", "",
                      finding["description"], "", "Evidence: " + ", ".join(f"[{r}]" for r in finding["evidence_ids"]), "",
                      "### Reproduction steps", "", finding["steps"] or "Not established.", "",
                      "### Impact", "", finding["impact"] or "Not established.", ""]
        if not rows:
            lines += ["No findings have been saved.", ""]
        path = self.directory / "findings.md"
        path.write_text("\n".join(lines), encoding="utf-8")
        return {"path": str(path.resolve()), "findings": len(rows), "review_status": "unreviewed"}

    def finish(self, report, status):
        self.metadata.update(status=status, finished=datetime.now(timezone.utc).isoformat())
        self._write_metadata()
        (self.directory / "report.md").write_text(report, encoding="utf-8")

    def close(self):
        self.db.close()
