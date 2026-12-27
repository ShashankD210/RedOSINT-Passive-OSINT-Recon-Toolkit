import unittest
from unittest.mock import Mock, patch

import osint_recon


class MockedProviderIntegrationTests(unittest.TestCase):
    def test_certificate_transparency_response_is_domain_scoped(self):
        response = Mock()
        response.json.return_value = [
            {"name_value": "www.example.com\nattacker-example.com\nexample.com.attacker.test"}
        ]
        response.raise_for_status.return_value = None
        with patch.object(osint_recon.requests, "get", return_value=response) as get:
            result = osint_recon.run_crtsh_subdomains("example.com")
        self.assertEqual(result, ["www.example.com"])
        self.assertIn("crt.sh", get.call_args.args[0])

    def test_wayback_api_rows_are_normalized(self):
        response = Mock()
        response.json.return_value = [
            ["original"],
            ["https://example.com/"],
            ["https://example.com/about"],
            ["https://example.com/"],
        ]
        response.raise_for_status.return_value = None
        with patch.object(osint_recon.requests, "get", return_value=response):
            result = osint_recon.get_wayback_urls("example.com")
        self.assertEqual(result, ["https://example.com/", "https://example.com/about"])

    def test_internetdb_not_found_is_a_normal_empty_result(self):
        response = Mock(status_code=404)
        with patch.object(osint_recon.requests, "get", return_value=response):
            self.assertEqual(osint_recon.query_internetdb("8.8.8.8"), {"found": False})

    def test_internetdb_response_is_reduced_to_report_fields(self):
        response = Mock(status_code=200)
        response.json.return_value = {
            "ports": [443, 80], "hostnames": ["dns.google"],
            "cpes": ["cpe:/a:example"], "vulns": ["CVE-2024-0001"],
            "unrelated": "not copied",
        }
        response.raise_for_status.return_value = None
        with patch.object(osint_recon.requests, "get", return_value=response):
            result = osint_recon.query_internetdb("8.8.8.8")
        self.assertEqual(result["ports"], [443, 80])
        self.assertNotIn("unrelated", result)


if __name__ == "__main__":
    unittest.main()
