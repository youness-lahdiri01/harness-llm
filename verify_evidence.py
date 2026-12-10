"""Check whether Markdown evidence citations resolve in a local Harness run."""
import argparse
import re
import sqlite3
from contextlib import closing
from pathlib import Path

CITATION = re.compile(r"\[(E[0-9]{4,})\]")


def check(run, report):
    citations = set(CITATION.findall(report.read_text(encoding="utf-8")))
    database = (run / "evidence.sqlite3").resolve().as_uri()
    with closing(sqlite3.connect(f"{database}?mode=ro", uri=True)) as connection:
        known = {f"E{row[0]:04d}" for row in connection.execute("SELECT id FROM evidence")}
    return sorted(citations & known), sorted(citations - known)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="Directory containing evidence.sqlite3")
    parser.add_argument("--findings", action="store_true", help="Check findings.md")
    args = parser.parse_args()
    report = args.run / ("findings.md" if args.findings else "report.md")
    try:
        resolved, missing = check(args.run, report)
    except (OSError, UnicodeError, sqlite3.Error) as error:
        parser.error(str(error))
    print(f"Resolved citations: {', '.join(resolved) or 'none'}")
    print(f"Missing citations: {', '.join(missing) or 'none'}")
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
