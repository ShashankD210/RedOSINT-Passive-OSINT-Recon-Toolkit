"""Opt-in smoke/contract tests against public provider APIs.

These tests are intentionally excluded from normal CI because public services
can rate-limit, change availability, or return different data over time.
Run with REDOSINT_LIVE_TESTS=1 and only against the fixed, benign fixtures below.
"""
import os
import unittest

import osint_recon


@unittest.skipUnless(
    os.environ.get("REDOSINT_LIVE_TESTS") == "1",
    "set REDOSINT_LIVE_TESTS=1 to enable live provider contract tests",
)
class LiveProviderContractTests(unittest.TestCase):
    def test_crtsh_returns_domain_scoped_string_list(self):
        names = osint_recon.run_crtsh_subdomains("example.com")
        self.assertIsInstance(names, list)
        self.assertTrue(all(isinstance(name, str) for name in names))
        self.assertTrue(
            all(name == "example.com" or name.endswith(".example.com") for name in names)
        )

    def test_wayback_returns_url_list(self):
        urls = osint_recon.get_wayback_urls("example.com", limit=10)
        self.assertIsInstance(urls, list)
        self.assertTrue(all(isinstance(url, str) and url.startswith("http") for url in urls))

    def test_internetdb_returns_documented_result_shape(self):
        result = osint_recon.query_internetdb("8.8.8.8")
        self.assertIsInstance(result, dict)
        self.assertIn("found", result)
        self.assertIsInstance(result["found"], bool)
        if result["found"]:
            for field in ("ports", "hostnames", "cpes", "vulns"):
                self.assertIn(field, result)
                self.assertIsInstance(result[field], list)


if __name__ == "__main__":
    unittest.main()
