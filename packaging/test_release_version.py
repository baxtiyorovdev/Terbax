"""Run with: python3 -m unittest discover -s packaging"""

import unittest

from release_version import metadata, next_tag


class NextTag(unittest.TestCase):
    def test_adds_one_to_the_newest_release(self):
        self.assertEqual(next_tag(["v0.1.1", "v0.1.10", "v0.1.9"], "0.1.0"), "v0.1.11")

    def test_continues_after_the_old_build_numbers(self):
        self.assertEqual(next_tag(["v0.1.0-build.4", "v0.1.0-build.14"], "0.1.0"), "v0.1.1")

    def test_raising_cargo_toml_starts_a_new_series(self):
        self.assertEqual(next_tag(["v0.1.7"], "0.2.0"), "v0.2.0")
        self.assertEqual(next_tag(["v0.1.7", "v0.2.0"], "0.2.0"), "v0.2.1")

    def test_a_prerelease_is_followed_by_its_final_release(self):
        self.assertEqual(next_tag(["v0.9.3", "v1.0.0-rc.2"], "0.1.0"), "v1.0.0")

    def test_ignores_other_tags(self):
        self.assertEqual(next_tag(["nightly", "v9", "v9.9.9-test"], "0.1.0"), "v0.1.0")


class Metadata(unittest.TestCase):
    def test_release(self):
        got = metadata("v1.2.3")
        self.assertEqual(got["version"], "1.2.3")
        self.assertEqual(got["msi_version"], "1.2.3.0")
        self.assertEqual(got["deb_version"], "1.2.3")
        self.assertEqual(got["android_version_code"], 1_002_003)
        self.assertEqual(got["prerelease"], "false")

    def test_prerelease(self):
        got = metadata("v1.2.3-rc.1")
        self.assertEqual(got["deb_version"], "1.2.3~rc.1")
        self.assertEqual(got["prerelease"], "true")

    def test_rejects_what_the_updater_cannot_read(self):
        for tag in ["1.2.3", "v1.2", "v1.2.3-test", "v1.2.3;id", "v1.1000.0"]:
            with self.assertRaises(SystemExit):
                metadata(tag)


if __name__ == "__main__":
    unittest.main()
