import unittest
from unittest.mock import Mock, patch

import osint_recon


class ProviderIntegrationTests(unittest.TestCase):
    def test_crtsh_response_is_filtered_to_target_domain(self):
        response = Mock()
        response.json.return_value = [{"name_value": "www.example.com\nnotexample.com\nexample.com.attacker.test"}]
        with patch.object(osint_recon.requests, "get", return_value=response):
            names = osint_recon.run_crtsh_subdomains("example.com")
        self.assertEqual(names, ["www.example.com"])

    def test_wayback_response_extracts_original_urls(self):
        response = Mock()
        response.json.return_value = [["original"], ["https://example.com/a"], ["https://example.com/b"]]
        with patch.object(osint_recon.requests, "get", return_value=response):
            urls = osint_recon.get_wayback_urls("example.com")
        self.assertEqual(urls, ["https://example.com/a", "https://example.com/b"])

    def test_exposure_lookup_collects_provider_failures(self):
        failures = []
        with patch.object(osint_recon, "query_internetdb", return_value={
            "error": "InternetDB lookup failed", "provider": "Shodan InternetDB",
            "error_type": "Timeout", "retryable": True,
        }), patch.object(osint_recon, "query_shodan", return_value={
            "error": "Shodan lookup failed", "provider": "Shodan",
            "error_type": "HTTPError", "retryable": False,
        }), patch.object(osint_recon.time, "sleep"):
            result = osint_recon.run_exposure_lookups(
                ["8.8.8.8"], True, "secret-key", None, None, failures=failures
            )
        self.assertIn("internetdb", result["8.8.8.8"])
        self.assertIn("shodan", result["8.8.8.8"])
        self.assertEqual(len(failures), 2)
        self.assertNotIn("secret-key", str(failures))


if __name__ == "__main__":
    unittest.main()
