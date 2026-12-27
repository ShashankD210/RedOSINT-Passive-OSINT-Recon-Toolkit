"""Unit tests for the Pillow security release watcher."""

import unittest

from scripts.pillow_security_watch import is_fixed_release, parse_stable_version


class PillowSecurityWatchTests(unittest.TestCase):
    def test_versions_before_fix_are_not_fixed(self):
        for version in ("12.4.0", "13.0.0"):
            with self.subTest(version=version):
                self.assertFalse(is_fixed_release(version))

    def test_fix_threshold_and_newer_versions_are_fixed(self):
        for version in ("13.1.0", "13.2.0", "14.0.0"):
            with self.subTest(version=version):
                self.assertTrue(is_fixed_release(version))

    def test_prereleases_and_noncanonical_versions_are_rejected(self):
        for version in ("13.1.0rc1", "13.1.0.dev1", "13.1", "v13.1.0", "latest"):
            with self.subTest(version=version):
                self.assertFalse(is_fixed_release(version))
                self.assertIsNone(parse_stable_version(version))

    def test_numeric_comparison_does_not_use_lexicographic_order(self):
        self.assertTrue(is_fixed_release("13.10.0"))
        self.assertEqual(parse_stable_version("13.10.0"), (13, 10, 0))


if __name__ == "__main__":
    unittest.main()
