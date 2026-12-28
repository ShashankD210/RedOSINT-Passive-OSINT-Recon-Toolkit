import json
import logging
import sys
import unittest

import osint_recon


class JsonLoggingTests(unittest.TestCase):
    def test_formatter_emits_structured_context(self):
        record = logging.LogRecord(
            "redosint", logging.INFO, __file__, 12, "recon started", (), None
        )
        record.target = "example.com"
        record.event = "recon_started"
        record.mode = "domain"

        payload = json.loads(osint_recon.JsonLogFormatter().format(record))

        self.assertEqual(payload["level"], "INFO")
        self.assertEqual(payload["message"], "recon started")
        self.assertEqual(payload["target"], "example.com")
        self.assertEqual(payload["event"], "recon_started")
        self.assertEqual(payload["mode"], "domain")
        self.assertTrue(payload["timestamp"].endswith("+00:00"))

    def test_formatter_does_not_emit_exception_message_or_secret(self):
        try:
            raise RuntimeError("request failed with token=do-not-log-this")
        except RuntimeError:
            record = logging.LogRecord(
                "redosint", logging.ERROR, __file__, 20, "provider failed", (), sys.exc_info()
            )

        rendered = osint_recon.JsonLogFormatter().format(record)
        payload = json.loads(rendered)
        self.assertEqual(payload["error_type"], "RuntimeError")
        self.assertNotIn("do-not-log-this", rendered)
        self.assertNotIn("token=", rendered)


if __name__ == "__main__":
    unittest.main()
