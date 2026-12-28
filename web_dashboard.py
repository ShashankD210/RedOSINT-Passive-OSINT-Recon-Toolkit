#!/usr/bin/env python3
"""Serve the local dashboard and its loopback-only passive scan endpoint."""

import argparse
import hmac
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import logging
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import osint_recon


ROOT = Path(__file__).resolve().parent
MAX_REQUEST_BYTES = 16 * 1024
SCAN_TIMEOUT_SECONDS = 600
LOGGER = logging.getLogger("redosint.dashboard")


def parse_target(value: str) -> tuple[str, str]:
    """Return a validated (target type, normalized hostname/IP) pair."""
    if not isinstance(value, str):
        raise ValueError("Target must be a hostname, URL, or IP address.")
    target = value.strip()
    if not target:
        raise ValueError("Enter a domain, URL, or IP address.")

    if "://" in target:
        try:
            parsed = urlsplit(target)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise ValueError
            if parsed.username is not None or parsed.password is not None:
                raise ValueError
            port = parsed.port
            if port is not None and port != (443 if parsed.scheme.lower() == "https" else 80):
                raise ValueError
            target = parsed.hostname
        except ValueError as exc:
            raise ValueError(
                "Use a plain hostname/IP or an HTTP(S) URL without credentials, "
                "or a nonstandard port."
            ) from exc

    try:
        return "ip", str(ipaddress.ip_address(target.strip("[]")))
    except ValueError:
        return "domain", osint_recon.normalize_domain(target)


def make_handler(token: str, output_dir: Path):
    class DashboardHandler(BaseHTTPRequestHandler):
        server_version = "RedOSINTLocal/1.0"
        sys_version = ""
        scan_lock = threading.Lock()

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, format_string, *args):
            LOGGER.info("HTTP request", extra={"client_ip": self.client_address[0], "request": format_string % args})

        def _send(self, status: int, body: bytes, content_type: str):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; connect-src 'self'; "
                "img-src data:; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict):
            self._send(
                status,
                json.dumps(payload).encode("utf-8"),
                "application/json; charset=utf-8",
            )

        def _is_local_request(self) -> bool:
            expected_host = f"127.0.0.1:{self.server.server_port}"
            try:
                client_ip = ipaddress.ip_address(self.client_address[0])
                if isinstance(client_ip, ipaddress.IPv6Address) and client_ip.ipv4_mapped is not None:
                    client_ip = client_ip.ipv4_mapped
            except ValueError:
                return False
            return client_ip.is_loopback and self.headers.get("Host", "").strip().lower() == expected_host

        def do_GET(self):
            if not self._is_local_request():
                self._json(403, {"error": "Local access only."})
                return
            if self.path not in ("/", "/osint_dashboard.html"):
                self._json(404, {"error": "Not found."})
                return
            page = (ROOT / "osint_dashboard.html").read_text(encoding="utf-8")
            token_script = f"<script>window.REDOSINT_LOCAL_TOKEN='{token}';</script>"
            page = page.replace("</head>", f"{token_script}</head>", 1)
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")

        def do_POST(self):
            expected_origin = f"http://127.0.0.1:{self.server.server_port}"
            if (
                not self._is_local_request()
                or self.headers.get("Origin") != expected_origin
                or not hmac.compare_digest(
                    self.headers.get("X-RedOSINT-Token", ""), token
                )
            ):
                self._json(403, {"error": "Local dashboard authorization required."})
                return
            if self.path != "/api/scan":
                self._json(404, {"error": "Not found."})
                return
            if self.headers.get_content_type() != "application/json":
                self._json(415, {"error": "Content-Type must be application/json."})
                return
            content_lengths = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") is not None or len(content_lengths) != 1:
                self._json(400, {"error": "Exactly one Content-Length header is required."})
                return
            raw_length = content_lengths[0].strip()
            if not raw_length.isascii() or not raw_length.isdecimal():
                self._json(400, {"error": "Content-Length must be a positive decimal integer."})
                return
            length = int(raw_length)
            if length < 1:
                self._json(400, {"error": "Request body cannot be empty."})
                return
            if length > MAX_REQUEST_BYTES:
                self._json(413, {"error": "Request body exceeds the size limit."})
                return
            try:
                body = self.rfile.read(length)
                if len(body) != length:
                    self._json(400, {"error": "Request body is incomplete."})
                    return
                payload = json.loads(body)
                if not isinstance(payload, dict):
                    raise ValueError
                target_type, target = parse_target(payload.get("target", ""))
                fingerprint = payload.get("fingerprint", False)
                internetdb = payload.get("internetdb", False)
                security_posture = payload.get("security_posture", False)
                if (
                    not isinstance(fingerprint, bool)
                    or not isinstance(internetdb, bool)
                    or not isinstance(security_posture, bool)
                ):
                    raise ValueError("Scan options must be boolean values.")
            except TimeoutError:
                self._json(408, {"error": "Request body read timed out."})
                return
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(400, {"error": "Request body must be valid JSON."})
                return
            except (TypeError, ValueError) as exc:
                self._json(400, {"error": str(exc) or "Invalid scan request."})
                return

            if not self.scan_lock.acquire(blocking=False):
                self._json(409, {"error": "A dashboard scan is already running."})
                return
            try:
                self._run_scan(
                    target_type, target, fingerprint, internetdb, security_posture
                )
            finally:
                self.scan_lock.release()

        def _run_scan(
            self,
            target_type: str,
            target: str,
            fingerprint: bool,
            internetdb: bool,
            security_posture: bool,
        ):
            output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            job_dir = Path(tempfile.mkdtemp(prefix="scan-", dir=output_dir))
            status = 500
            payload = {"error": "The scan failed. Check the local server output."}
            try:
                command = [
                    sys.executable,
                    str(ROOT / "osint_recon.py"),
                    f"--{target_type}",
                    target,
                    "--output",
                    str(job_dir),
                ]
                if fingerprint:
                    command.append("--fingerprint")
                if internetdb:
                    command.append("--internetdb")
                if security_posture and target_type == "domain":
                    command.append("--security-posture")
                try:
                    completed = subprocess.run(
                        command,
                        cwd=ROOT,
                        env=os.environ.copy(),
                        capture_output=True,
                        text=True,
                        timeout=SCAN_TIMEOUT_SECONDS,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    status = 504
                    payload = {"error": "Scan exceeded the 10-minute time limit."}
                    LOGGER.warning("Dashboard scan timed out", extra={"target": target})
                else:
                    if completed.returncode != 0:
                        LOGGER.error("Dashboard scan process failed", extra={
                            "target": target, "return_code": completed.returncode,
                        })
                    else:
                        report_paths = sorted(job_dir.glob("*_recon.json"))
                        try:
                            if len(report_paths) != 1:
                                raise OSError("Expected exactly one JSON report in the scan workspace.")
                            report = json.loads(report_paths[0].read_text(encoding="utf-8"))
                        except (OSError, json.JSONDecodeError):
                            LOGGER.exception(
                                "Dashboard scan report could not be read",
                                extra={"target": target},
                            )
                            payload = {
                                "error": "The scan completed but its report could not be read."
                            }
                        else:
                            status = 200
                            payload = {"report": report}
            finally:
                # Complete cleanup before responding, so clients and tests never
                # observe a successful response while temporary data still exists.
                shutil.rmtree(job_dir, ignore_errors=True)
            self._json(status, payload)

        def do_OPTIONS(self):
            self._json(405, {"error": "Method not allowed."})

    return DashboardHandler


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Cap concurrent request handlers to avoid unbounded thread creation."""

    max_workers = 16

    def __init__(self, *args, **kwargs):
        self._worker_slots = threading.BoundedSemaphore(self.max_workers)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._worker_slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()


def main():
    osint_recon.configure_logging()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=8765, help="Local dashboard port")
    parser.add_argument(
        "--output",
        default=str(Path.home() / ".local" / "share" / "redosint" / "reports"),
        help="Directory for generated reports",
    )
    args = parser.parse_args()
    if args.host != "127.0.0.1":
        parser.error("The dashboard server can only bind to 127.0.0.1.")
    if not 0 < args.port < 65536:
        parser.error("--port must be between 1 and 65535.")

    output_dir = Path(args.output).expanduser().resolve()
    token = secrets.token_urlsafe(32)
    server = BoundedThreadingHTTPServer(
        (args.host, args.port), make_handler(token, output_dir)
    )
    server.daemon_threads = True
    LOGGER.info("dashboard server started", extra={
        "event": "dashboard_started",
        "target_host": args.host,
        "port": server.server_port,
    })
    print(f"Dashboard: http://127.0.0.1:{server.server_port}/")
    print(f"Reports:   {output_dir}")
    print("Press Ctrl-C to stop the local dashboard.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping local dashboard.")
    finally:
        server.server_close()
        LOGGER.info("dashboard server stopped", extra={
            "event": "dashboard_stopped",
            "target_host": args.host,
            "port": server.server_port,
        })


if __name__ == "__main__":
    main()
