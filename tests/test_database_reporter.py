"""Offline unit tests for SQLite upserts, historical diffing, and reporting."""

import json
import tempfile
import unittest
from pathlib import Path

from modules.database import Database, HttpRecord, PortRecord, ServiceRecord
from modules.reporter import AuditLogger, escape_md, write_markdown_diff
from modules.scope import ScopeManager


class TestHistoryAndReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = Database(self.root / "easm_history.db")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_historical_diff(self):
        scan1 = self.db.create_scan()
        self.db.record_scan(
            scan1,
            hosts=["198.51.100.10", "198.51.100.20"],
            ports=[PortRecord("198.51.100.10", 80), PortRecord("198.51.100.10", 443),
                   PortRecord("198.51.100.20", 22)],
            services=[ServiceRecord("198.51.100.10", 80, name="http", product="nginx", version="1.20"),
                      ServiceRecord("198.51.100.20", 22, name="ssh", product="OpenSSH", version="8.0")],
            http=[HttpRecord("198.51.100.10", 80, "http://198.51.100.10:80", status_code=200,
                             title="Welcome", technologies=("nginx",))],
        )
        self.db.finish_scan(scan1, status="completed")

        scan2 = self.db.create_scan()
        self.db.record_scan(
            scan2,
            hosts=["198.51.100.10", "198.51.100.30"],
            ports=[PortRecord("198.51.100.10", 80), PortRecord("198.51.100.10", 8443),
                   PortRecord("198.51.100.30", 443)],
            services=[ServiceRecord("198.51.100.10", 80, name="http", product="nginx", version="1.24"),
                      ServiceRecord("198.51.100.10", 8443, name="https", product="envoy", version="1.29")],
            http=[HttpRecord("198.51.100.10", 80, "http://198.51.100.10:80", status_code=301,
                             title="Moved", technologies=("nginx",)),
                  HttpRecord("198.51.100.30", 443, "https://198.51.100.30:443", status_code=200,
                             title="New")],
        )
        self.db.finish_scan(scan2, status="completed")
        diff = self.db.diff(scan1, scan2)

        self.assertEqual(diff.new_hosts, ["198.51.100.30"])
        self.assertEqual(diff.removed_hosts, ["198.51.100.20"])
        self.assertIn("198.51.100.10:8443/tcp", diff.new_ports)
        self.assertIn("198.51.100.20:22/tcp", diff.closed_ports)
        self.assertIn(("198.51.100.10:80/tcp", "http nginx 1.20", "http nginx 1.24"),
                      diff.changed_services)
        self.assertIn(("http://198.51.100.10:80", 200, 301), diff.new_http_status_codes)
        self.assertIn(("https://198.51.100.30:443", None, 200), diff.new_http_status_codes)

        report = write_markdown_diff(diff, self.root / "diff.md")
        text = report.read_text(encoding="utf-8")
        self.assertIn("Changed Service Versions", text)
        self.assertIn("1.20", text)
        self.assertIn("1.24", text)
        self.assertIn("200", text)
        self.assertIn("301", text)

    def test_audit_and_escape(self):
        audit = AuditLogger(self.root / "logs" / "audit.jsonl")
        audit.log_drop("domain", "evil.example.com", "out-of-scope-domain")
        audit.log_command("nmap", ["nmap", "-sV", "-Pn", "-T3"], dry_run=True)
        events = [json.loads(line) for line in audit.path.read_text().splitlines()]
        self.assertEqual(events[0]["event"], "scope_drop")
        self.assertEqual(events[1]["dry_run"], True)
        self.assertEqual(escape_md("a|b`c\nd"), "a\\|b\\`c d")


if __name__ == "__main__":
    unittest.main()
