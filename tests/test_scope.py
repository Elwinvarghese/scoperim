"""Offline unit tests for the authorization boundary."""

import tempfile
import unittest
from pathlib import Path

from modules.scope import ScopeError, ScopeManager, normalize_domain, parse_ip_network


class TestScope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.scope = self.root / "scope.txt"
        self.exclude = self.root / "exclude.txt"
        self.scope.write_text(
            "example.com\n198.51.100.0/24\n203.0.113.10\n", encoding="utf-8"
        )
        self.exclude.write_text("legacy.example.com\n198.51.100.128/25\n", encoding="utf-8")
        self.drops = []
        self.manager = ScopeManager(
            self.scope, self.exclude, on_drop=lambda cat, tgt, why: self.drops.append((cat, tgt, why))
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_strict_domain_suffix(self):
        self.assertTrue(self.manager.check_domain("example.com").allowed)
        self.assertTrue(self.manager.check_domain("a.b.example.com").allowed)
        self.assertFalse(self.manager.check_domain("notexample.com").allowed)
        self.assertFalse(self.manager.check_domain("example.com.evil.net").allowed)
        self.assertFalse(self.manager.check_domain("legacy.example.com").allowed)

    def test_malformed_targets_rejected(self):
        for bad in ("*.example.com", "http://example.com", "example.com:443",
                    "-bad.example.com", "bad-.example.com", "1.2.3.4",
                    "a..example.com", "x" * 260):
            self.assertIsNone(normalize_domain(bad), bad)
            self.assertFalse(self.manager.check_domain(bad).allowed, bad)
        self.assertTrue(self.drops)

    def test_ip_and_cidr_matching(self):
        self.assertTrue(self.manager.check_ip("198.51.100.1").allowed)
        self.assertFalse(self.manager.check_ip("198.51.100.129").allowed)  # excluded /25
        self.assertTrue(self.manager.check_ip("203.0.113.10").allowed)
        self.assertFalse(self.manager.check_ip("203.0.113.11").allowed)
        self.assertFalse(self.manager.check_ip("192.0.2.5").allowed)
        self.assertFalse(self.manager.check_ip("not-an-ip").allowed)
        self.assertEqual(str(parse_ip_network("198.51.100.5/24")), "198.51.100.0/24")

    def test_third_party_resolved_ip_blocked(self):
        validation = self.manager.validate_host("cdn.example.com", ["192.0.2.99"])
        self.assertFalse(validation.allowed)
        self.assertEqual(validation.reason, "no-authorized-resolved-ip")
        ok = self.manager.validate_host("api.example.com", ["198.51.100.5", "192.0.2.99"])
        self.assertTrue(ok.allowed)
        self.assertEqual(ok.allowed_ips, ("198.51.100.5",))
        self.assertTrue(ok.dropped_ips)

    def test_domain_only_scope_allows_any_resolved_ip(self):
        scope = self.root / "domain_only.txt"
        scope.write_text("example.com\n", encoding="utf-8")
        mgr = ScopeManager(scope, require_ip_in_scope_for_domains=True)
        self.assertTrue(mgr.validate_host("api.example.com", ["192.0.2.10"]).allowed)

    def test_missing_scope_refused(self):
        with self.assertRaises(ScopeError):
            ScopeManager(self.root / "missing.txt")

    def test_dry_run_ips_excludes_blocklist(self):
        ips = self.manager.dry_run_ips()
        self.assertIn("198.51.100.1", ips)
        self.assertNotIn("198.51.100.129", ips)
        self.assertIn("203.0.113.10", ips)

    def test_active_target_gate(self):
        self.assertTrue(self.manager.validate_active_target("198.51.100.7").allowed)
        self.assertFalse(
            self.manager.validate_active_target("192.0.2.7", hostname="api.example.com").allowed
        )


if __name__ == "__main__":
    unittest.main()
