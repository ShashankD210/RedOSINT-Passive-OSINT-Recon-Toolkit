import json
import os
import tempfile
from email.message import Message
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import osint_recon


class DomainValidationTests(unittest.TestCase):
    def test_normalizes_domain_and_idna(self):
        self.assertEqual(osint_recon.normalize_domain("Exämple.COM."), "xn--exmple-cua.com")

    def test_rejects_urls_paths_and_ip_literals(self):
        for value in ("https://example.com", "../example.com", "example.com/path",
                      "example..com", "127.0.0.1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                osint_recon.normalize_domain(value)

    def test_report_stem_cannot_escape_output_directory(self):
        self.assertNotIn("/", osint_recon.report_stem("../../tmp/report"))


class PassiveSecurityPostureTests(unittest.TestCase):
    def posture_for(self, dns_records=None, fingerprint=None):
        result = osint_recon.ReconResult(
            target_domain="example.com",
            dns_records=dns_records or {},
            tech_fingerprint=fingerprint or {},
        )
        return osint_recon.build_security_posture(result)

    def test_spf_missing_and_duplicate_records_need_review(self):
        missing = self.posture_for({"TXT": ["google-site-verification=token"]})
        duplicate = self.posture_for({
            "TXT": ["v=spf1 include:mail.example -all", "v=spf1 include:other.example -all"]
        })
        self.assertIn("SPF record not observed", [check["title"] for check in missing])
        self.assertIn("Multiple SPF records observed", [check["title"] for check in duplicate])

    def test_spf_permissive_all_is_detected_and_strict_all_is_observed(self):
        for ending in ("+all", "?all"):
            with self.subTest(ending=ending):
                checks = self.posture_for({"TXT": [f"v=spf1 {ending}"]})
                self.assertIn(
                    "SPF policy uses a permissive all mechanism",
                    [check["title"] for check in checks],
                )
        strict = self.posture_for({"TXT": ['"v=spf1 include:mail.example " "-all"']})
        self.assertEqual(strict[0]["status"], "observed")

    def test_dmarc_absent_monitoring_and_enforcing_policies(self):
        absent = self.posture_for({"DMARC": []})
        monitoring = self.posture_for({"DMARC": ["v=DMARC1; rua=mailto:dmarc@example.com; p=none"]})
        enforcing = self.posture_for({"DMARC": ["v=DMARC1; p=reject; pct=100"]})
        self.assertEqual(absent[0]["title"], "DMARC policy not observed")
        self.assertEqual(monitoring[0]["title"], "DMARC is in monitoring mode")
        self.assertEqual(enforcing[0]["status"], "observed")

    def test_duplicate_dmarc_and_caa_observations(self):
        duplicate = self.posture_for({"DMARC": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]})
        self.assertEqual(duplicate[0]["title"], "Multiple DMARC policies observed")
        observed = self.posture_for({"CAA": ['0 issue "ca.example"']})
        absent = self.posture_for({"CAA": []})
        self.assertEqual(observed[0]["status"], "observed")
        self.assertEqual(absent[0]["status"], "info")

    def test_dns_lookup_errors_do_not_report_missing_policies(self):
        checks = self.posture_for({
            "TXT": [],
            "DMARC": [],
            "CAA": [],
            "lookup_errors": {
                "TXT": "DNS query failed",
                "DMARC": "DNS query failed",
                "CAA": "DNS query failed",
            },
        })
        titles = [check["title"] for check in checks]
        self.assertIn("SPF lookup unavailable", titles)
        self.assertIn("DMARC lookup unavailable", titles)
        self.assertIn("CAA lookup unavailable", titles)
        self.assertNotIn("SPF record not observed", titles)
        self.assertNotIn("DMARC policy not observed", titles)
        self.assertNotIn("No CAA record observed", titles)

    def test_http_header_review_and_clickjacking_alternative(self):
        missing = self.posture_for(fingerprint={
            "www.example.com": {
                "url": "https://www.example.com",
                "headers_of_interest": {},
            }
        })
        observed = self.posture_for(fingerprint={
            "www.example.com": {
                "url": "https://www.example.com",
                "headers_of_interest": {
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                },
            }
        })
        self.assertEqual(missing[0]["status"], "review")
        self.assertEqual(observed[0]["status"], "observed")


class NetworkSafetyTests(unittest.TestCase):
    def test_certificate_names_must_be_within_domain_boundary(self):
        response = Mock()
        response.json.return_value = [{
            "name_value": "www.example.com\nnotexample.com\nevil-example.com\nexample.com.attacker.test"
        }]
        with patch.object(osint_recon.requests, "get", return_value=response):
            names = osint_recon.run_crtsh_subdomains("example.com")
        self.assertEqual(names, ["www.example.com"])

    def test_fingerprint_refuses_private_ip_before_request(self):
        with patch.object(osint_recon.requests, "get") as get:
            result = osint_recon.fingerprint_host("127.0.0.1")
        self.assertIn("public IP addresses", result["error"])
        get.assert_not_called()

    def test_fingerprint_never_follows_redirects(self):
        response = Mock()
        response.status = 302
        response.headers = Message()
        response.headers["Location"] = "http://127.0.0.1/"
        with patch.object(osint_recon, "resolve_public_addresses", return_value=["8.8.8.8"]), \
                patch.object(osint_recon, "_request_pinned_http", return_value=(response, b"")) as request:
            result = osint_recon.fingerprint_host("example.com")
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(request.call_count, 1)
        self.assertEqual(request.call_args.args[:3], ("example.com", "8.8.8.8", "https"))

    def test_fingerprint_body_limit_is_enforced_by_pinned_reader(self):
        response = Mock()
        response.read.return_value = b"x" * 100

        class FakeConnection(osint_recon.http.client.HTTPConnection):
            def request(self, method, path, headers=None):
                self.request_args = (method, path, headers)
            def getresponse(self):
                return response
            def close(self):
                pass

        with patch.object(osint_recon.http.client, "HTTPConnection", FakeConnection), \
                patch.object(osint_recon.socket, "create_connection", return_value=Mock()):
            result, body = osint_recon._request_pinned_http("example.com", "8.8.8.8", "http", 3)
        response.read.assert_called_once_with(osint_recon.MAX_FINGERPRINT_BYTES)
        self.assertEqual(len(body), 100)

    def test_dns_resolution_rejects_mixed_public_and_private_addresses(self):
        public = ("8.8.8.8", 0)
        private = ("127.0.0.1", 0)
        records = [
            (2, 1, 6, "", (public[0], 0)),
            (2, 1, 6, "", (private[0], 0)),
        ]
        with patch.object(osint_recon.socket, "getaddrinfo", return_value=records):
            self.assertEqual(osint_recon.resolve_public_addresses("rebinding.example"), [])

    def test_github_token_is_passed_as_authorization_header(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"items": []}
        with patch.object(osint_recon.requests, "get", return_value=response) as get, \
                patch.object(osint_recon.time, "sleep"):
            osint_recon.search_github_code("example.com", None, "test-token")
        self.assertEqual(get.call_args.kwargs["headers"]["Authorization"], "Bearer test-token")

    def test_shodan_errors_do_not_expose_api_key(self):
        api_key = "private-test-key"
        with patch.object(osint_recon.requests, "get",
                          side_effect=RuntimeError(f"request failed for ?key={api_key}")):
            result = osint_recon.query_shodan("8.8.8.8", api_key)
        self.assertNotIn(api_key, json.dumps(result))
        self.assertEqual(result["provider"], "Shodan")

    def test_censys_errors_do_not_expose_credentials(self):
        secret = "private-censys-secret"
        with patch.object(osint_recon.requests, "get",
                          side_effect=RuntimeError(f"auth failed: {secret}")):
            result = osint_recon.query_censys("8.8.8.8", "private-id", secret)
        self.assertNotIn(secret, json.dumps(result))
        self.assertEqual(result["provider"], "Censys")

    def test_provider_failure_marks_transient_errors_retryable(self):
        failure = osint_recon.provider_failure(
            "Wayback Machine", osint_recon.requests.Timeout("private query value")
        )
        self.assertTrue(failure["retryable"])
        self.assertNotIn("private query value", json.dumps(failure))


class ReportSafetyTests(unittest.TestCase):
    def test_report_files_stay_in_output_directory_and_are_private(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "reports"
            result = osint_recon.ReconResult(target_domain="../../outside")
            osint_recon.write_reports(result, output_dir)
            files = list(output_dir.iterdir())
            self.assertEqual({path.suffix for path in files}, {".json", ".md", ".html"})
            self.assertTrue(all(path.parent == output_dir for path in files))
            if osint_recon.os.name == "posix":
                self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in files))
            report = json.loads((output_dir / "_.._outside_recon.json").read_text())
            self.assertTrue(report["advisor_recommendations"])

    def test_html_report_escapes_untrusted_report_values(self):
        result = osint_recon.ReconResult(
            target_domain="<img src=x onerror=alert(1)>",
            advisor_recommendations=[{
                "priority": "high",
                "title": "<script>alert(1)</script>",
                "evidence": "test",
                "action": "review",
            }],
        )
        report = osint_recon.build_html_report(result)
        self.assertNotIn("<img src=x", report)
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)

    def test_report_retention_removes_only_expired_generated_artifacts(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir)
            expired = output_dir / "old_recon.json"
            unrelated = output_dir / "notes.txt"
            fresh = output_dir / "new_recon.json"
            for path in (expired, unrelated, fresh):
                path.write_text("fixture")
            old_time = osint_recon.time.time() - 45 * 86400
            os.utime(expired, (old_time, old_time))
            os.utime(unrelated, (old_time, old_time))
            removed = osint_recon.cleanup_old_reports(output_dir, retention_days=30)
            self.assertEqual([path.name for path in removed], ["old_recon.json"])
            self.assertFalse(expired.exists())
            self.assertTrue(unrelated.exists())
            self.assertTrue(fresh.exists())

    def test_zero_report_retention_disables_cleanup(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "old_recon.json"
            path.write_text("fixture")
            old_time = osint_recon.time.time() - 365 * 86400
            os.utime(path, (old_time, old_time))
            self.assertEqual(osint_recon.cleanup_old_reports(Path(temp_dir), 0), [])
            self.assertTrue(path.exists())

    def test_reports_include_security_posture_checks(self):
        result = osint_recon.ReconResult(
            target_domain="example.com",
            dns_records={"DMARC": []},
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            osint_recon.write_reports(result, Path(temp_dir))
            output_dir = Path(temp_dir)
            report = json.loads((output_dir / "example.com_recon.json").read_text())
            html_report = (output_dir / "example.com_recon.html").read_text()
        self.assertEqual(report["security_posture"][0]["title"], "DMARC policy not observed")
        self.assertIn("DMARC policy not observed", html_report)


class CliTargetSelectionTests(unittest.TestCase):
    def test_rejects_missing_target(self):
        with patch("sys.argv", ["osint_recon.py"]), self.assertRaises(SystemExit) as error:
            osint_recon.main()
        self.assertEqual(error.exception.code, 2)

    def test_rejects_domain_and_ip_together(self):
        with patch("sys.argv", ["osint_recon.py", "--domain", "example.com", "--ip", "8.8.8.8"]), self.assertRaises(SystemExit) as error:
            osint_recon.main()
        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
