import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ReleaseWorkflowSecurityTests(unittest.TestCase):
    def test_dispatch_tag_is_not_interpolated_into_shell_scripts(self):
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        run_blocks = re.findall(
            r"(?ms)^        run: \|\n(.*?)(?=^      - name:|\Z)",
            workflow,
        )
        shell_scripts = "\n".join(run_blocks)
        self.assertNotIn("${{ inputs.tag }}", shell_scripts)
        self.assertIn("RELEASE_TAG:", workflow)
        self.assertIn('tag="${RELEASE_TAG}"', shell_scripts)
        self.assertIn('gh release create "${RELEASE_TAG}"', shell_scripts)

    def test_release_tag_is_strictly_validated_before_publish(self):
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            r"^v[0-9]+\.[0-9]+\.[0-9]+$",
            workflow,
        )
        self.assertIn('"${tag}" != "v${version}"', workflow)

    def test_release_attaches_sbom_reproducible_archive_and_checksums(self):
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("anchore/sbom-action@", workflow)
        self.assertIn("format: spdx-json", workflow)
        self.assertIn('git archive --format=tar', workflow)
        self.assertIn("gzip -n", workflow)
        self.assertIn("sha256sum", workflow)
        self.assertIn("dist/SHA256SUMS", workflow)
        self.assertIn("redosint-sbom.spdx.json", workflow)


if __name__ == "__main__":
    unittest.main()
