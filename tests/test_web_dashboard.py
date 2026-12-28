import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

import osint_recon
import web_dashboard


class TargetParsingTests(unittest.TestCase):
    def test_accepts_domain_url_and_ip_targets(self):
        self.assertEqual(web_dashboard.parse_target(" EXAMPLE.com. "), ("domain", "example.com"))
        self.assertEqual(
            web_dashboard.parse_target("https://Exämple.com/path"),
            ("domain", "xn--exmple-cua.com"),
        )
        self.assertEqual(
            web_dashboard.parse_target("https://example.com/path?token=not-sent#section"),
            ("domain", "example.com"),
        )
        self.assertEqual(web_dashboard.parse_target("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(
            web_dashboard.parse_target("https://[2001:4860:4860::8888]/"),
            ("ip", "2001:4860:4860::8888"),
        )

    def test_rejects_unsafe_urls_and_malformed_targets(self):
        for value in (
            "",
            "../example.com",
            "https://user:password@example.com/",
            "https://example.com:8443/",
            "ftp://example.com/",
            "example.com/path",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                web_dashboard.parse_target(value)


class LocalDashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_dir = Path(self.temp_dir.name) / "reports"
        self.token = "test-local-token"
        self.server = web_dashboard.BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            web_dashboard.make_handler(self.token, self.output_dir),
        )
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp_dir.cleanup()

    def request(self, path, payload=None, headers=None):
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(
            self.origin + path,
            data=data,
            headers=headers or {},
            method="GET" if data is None else "POST",
        )
        return urllib.request.urlopen(request)

    def test_serves_dashboard_with_local_security_headers_and_token(self):
        with self.request("/") as response:
            page = response.read().decode()
            self.assertIn(f"window.REDOSINT_LOCAL_TOKEN='{self.token}'", page)
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
            self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])

    def test_rejects_untrusted_host_header(self):
        headers = {
            "Content-Type": "application/json",
            "Origin": self.origin,
            "X-RedOSINT-Token": self.token,
            "Host": "attacker.test",
        }
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.request("/api/scan", {"target": "example.com"}, headers)
        self.assertEqual(error.exception.code, 403)

    def test_rejects_scan_without_same_origin_authorization(self):
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.request(
                "/api/scan",
                {"target": "example.com"},
                {"Content-Type": "application/json", "Origin": "https://attacker.test"},
            )
        self.assertEqual(error.exception.code, 403)

    def test_rejects_duplicate_and_malformed_content_length(self):
        body = b'{"target":"example.com"}'
        header_sets = (
            f"Host: 127.0.0.1:{self.server.server_port}\r\n"
            f"Origin: {self.origin}\r\nX-RedOSINT-Token: {self.token}\r\n"
            "Content-Type: application/json\r\nContent-Length: 1\r\nContent-Length: 1\r\n",
            f"Host: 127.0.0.1:{self.server.server_port}\r\n"
            f"Origin: {self.origin}\r\nX-RedOSINT-Token: {self.token}\r\n"
            "Content-Type: application/json\r\nContent-Length: nope\r\n",
        )
        for headers in header_sets:
            request = ("POST /api/scan HTTP/1.1\r\n" + headers + "\r\n" + body.decode()).encode()
            with socket.create_connection(("127.0.0.1", self.server.server_port)) as client:
                client.sendall(request)
                response = client.recv(4096)
            self.assertIn(b"400", response.split(b"\r\n", 1)[0])

    def test_rejects_incomplete_request_body(self):
        request = (
            f"POST /api/scan HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.server.server_port}\r\n"
            f"Origin: {self.origin}\r\n"
            f"X-RedOSINT-Token: {self.token}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 100\r\n\r\n{}"
        ).encode()
        with socket.create_connection(("127.0.0.1", self.server.server_port)) as client:
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            response = client.recv(4096)
        self.assertIn(b"400", response.split(b"\r\n", 1)[0])

    def test_authorized_request_runs_existing_cli_and_returns_report(self):
        def fake_run(command, **kwargs):
            output_index = command.index("--output") + 1
            target_index = command.index("--domain") + 1
            report = osint_recon.ReconResult(target_domain=command[target_index])
            report_path = Path(command[output_index]) / (
                f"{osint_recon.report_stem(report.target_domain)}_recon.json"
            )
            report_path.write_text(json.dumps(osint_recon.asdict(report)))
            return type("Completed", (), {"returncode": 0})()

        headers = {
            "Content-Type": "application/json",
            "Origin": self.origin,
            "X-RedOSINT-Token": self.token,
        }
        with patch.object(web_dashboard.subprocess, "run", side_effect=fake_run) as run:
            with self.request(
                "/api/scan",
                {
                    "target": "https://Example.com/path",
                    "fingerprint": True,
                    "security_posture": True,
                },
                headers,
            ) as response:
                body = json.loads(response.read())

        self.assertEqual(body["report"]["target_domain"], "example.com")
        command = run.call_args.args[0]
        self.assertIn("--domain", command)
        self.assertIn("example.com", command)
        self.assertIn("--fingerprint", command)
        self.assertIn("--security-posture", command)
        self.assertTrue(run.call_args.kwargs["capture_output"])
        self.assertTrue(run.call_args.kwargs["timeout"] <= web_dashboard.SCAN_TIMEOUT_SECONDS)
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_dashboard_rejects_ambiguous_report_files_and_cleans_workspace(self):
        def fake_run(command, **kwargs):
            output_dir = Path(command[command.index("--output") + 1])
            report = osint_recon.ReconResult(target_domain="example.com")
            report_path = output_dir / "example.com_recon.json"
            report_path.write_text(json.dumps(osint_recon.asdict(report)))
            (output_dir / "unexpected_recon.json").write_text("{}")
            return type("Completed", (), {"returncode": 0})()

        headers = {
            "Content-Type": "application/json",
            "Origin": self.origin,
            "X-RedOSINT-Token": self.token,
        }
        with patch.object(web_dashboard.subprocess, "run", side_effect=fake_run):
            with self.assertRaises(urllib.error.HTTPError) as error:
                self.request("/api/scan", {"target": "example.com"}, headers)
        self.assertEqual(error.exception.code, 500)
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_scan_workspace_is_cleaned_after_timeout_and_process_failure(self):
        headers = {
            "Content-Type": "application/json",
            "Origin": self.origin,
            "X-RedOSINT-Token": self.token,
        }
        outcomes = (
            (web_dashboard.subprocess.TimeoutExpired(cmd=["recon"], timeout=1), 504),
            (type("Completed", (), {"returncode": 1})(), 500),
        )
        for outcome, expected_status in outcomes:
            with self.subTest(status=expected_status):
                if isinstance(outcome, Exception):
                    patcher = patch.object(
                        web_dashboard.subprocess, "run", side_effect=outcome
                    )
                else:
                    patcher = patch.object(
                        web_dashboard.subprocess, "run", return_value=outcome
                    )
                with patcher:
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        self.request(
                            "/api/scan",
                            {"target": "example.com"},
                            headers,
                        )
                self.assertEqual(error.exception.code, expected_status)
                self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_rejects_non_boolean_security_posture_option(self):
        headers = {
            "Content-Type": "application/json",
            "Origin": self.origin,
            "X-RedOSINT-Token": self.token,
        }
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.request(
                "/api/scan",
                {"target": "example.com", "security_posture": "true"},
                headers,
            )
        self.assertEqual(error.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
