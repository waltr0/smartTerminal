import tempfile
import unittest
from pathlib import Path

from cybershell.audit import AuditLog, redact_command


class RedactionTests(unittest.TestCase):
    def test_redacts_secret_assignment(self) -> None:
        redacted = redact_command("AWS_SECRET_ACCESS_KEY=abcd1234 aws s3 ls")
        self.assertIn("AWS_SECRET_ACCESS_KEY=<redacted>", redacted)
        self.assertNotIn("abcd1234", redacted)

    def test_redacts_password_flag(self) -> None:
        redacted = redact_command("mysql --password=hunter2 -u root")
        self.assertNotIn("hunter2", redacted)

    def test_redacts_aws_access_key_id(self) -> None:
        redacted = redact_command("echo AKIAIOSFODNN7EXAMPLE")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redacted)
        self.assertIn("<redacted-key>", redacted)

    def test_leaves_benign_command_untouched(self) -> None:
        self.assertEqual(redact_command("ss -tulpn"), "ss -tulpn")


class SummarizeTests(unittest.TestCase):
    def test_summarize_missing_file_returns_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = AuditLog(Path(tmp) / "nope.jsonl").summarize()
            self.assertEqual(report["events"], 0)

    def test_summarize_skips_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            path.write_text(
                '{"decision": "allow", "matched_rules": ["r1"]}\n'
                "this is not json\n"  # a truncated/corrupt line must be skipped
                '{"decision": "block", "matched_rules": ["r1", "r2"]}\n',
                encoding="utf-8",
            )
            report = AuditLog(path).summarize()
            # Two valid events counted, the corrupt line ignored rather than fatal.
            self.assertEqual(report["events"], 2)
            self.assertEqual(report["by_decision"], {"allow": 1, "block": 1})
            self.assertEqual(report["by_rule"]["r1"], 2)


if __name__ == "__main__":
    unittest.main()
