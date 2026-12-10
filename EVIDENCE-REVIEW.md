# Offline evidence review

After a local Harness run, verify that bracketed evidence references in the Markdown report resolve to records in the run's SQLite database.

```sh
python verify_evidence.py path/to/run-directory
python verify_evidence.py path/to/run-directory --findings
```

The script reports resolved and missing IDs, with exit status 1 when a citation is missing and 2 when the files cannot be read. It opens SQLite in read-only mode and prints IDs only. A resolved ID confirms that a record exists. Review the associated evidence separately to determine whether it supports the claim.
