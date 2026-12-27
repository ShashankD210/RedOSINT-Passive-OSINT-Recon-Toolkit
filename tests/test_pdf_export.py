import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import osint_recon


class OptionalPDFDependencyTests(unittest.TestCase):
    def test_pdf_export_fails_closed_when_reportlab_is_unavailable(self):
        result = osint_recon.ReconResult(target_domain="example.com")
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory)
            output = io.StringIO()
            with patch.object(osint_recon, "HAVE_REPORTLAB", False):
                with contextlib.redirect_stdout(output):
                    osint_recon.write_pdf_report(result, output_dir)

            self.assertIn("Skipping PDF export: reportlab not installed", output.getvalue())
            self.assertEqual(list(output_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
