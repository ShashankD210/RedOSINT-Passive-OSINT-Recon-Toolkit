import os
import tempfile
import unittest
from pathlib import Path

import osint_recon


@unittest.skipUnless(osint_recon.HAVE_REPORTLAB, "optional ReportLab dependency is not installed")
class PDFExportTests(unittest.TestCase):
    def test_pdf_report_is_created_and_restricted(self):
        result = osint_recon.ReconResult(
            target_domain="example.com",
            whois={"registrar": "Example Registrar"},
            dns_records={"A": ["93.184.216.34"]},
            subdomains=["www.example.com"],
            notes=["Synthetic fixture; no network requests."],
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_dir = Path(temporary_directory)
            osint_recon.write_pdf_report(result, output_dir)
            pdf_path = output_dir / "example.com_recon.pdf"

            self.assertTrue(pdf_path.is_file())
            self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF-"))
            if os.name == "posix":
                self.assertEqual(pdf_path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
