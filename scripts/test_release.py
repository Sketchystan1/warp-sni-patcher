import unittest

from prepare_release import release_entry, release_plan


class ReleaseTests(unittest.TestCase):
    def plan(self, **overrides):
        args = dict(version="1.2.0", event="push", ref_type="branch", ref_name="master",
                    requested_tag="", prerelease=False, existing_sha=None, head_sha="new")
        args.update(overrides)
        return release_plan(**args)

    def test_notes_include_subversions_from_the_same_minor(self):
        entries = ["## [2.1.1] - 2026-11-18\n\n- Latest changes.",
                   "## [2.1.0] - 2026-11-18\n\n- Bug fix.",
                   "## [2.0.0] - 2026-11-17\n\n- Version 2.",
                   "## [1.16.0] - 2026-11-07\n\n- Legacy changes."]
        for newline in ("\n", "\r\n"):
            for index, expected_version in enumerate(("2.1.1", "2.1.0", "2.0.0", "1.16.0")):
                with self.subTest(newline=repr(newline), version=expected_version):
                    changelog = "# Changelog\n\n## [Unreleased]\n\n- Future changes.\n\n"
                    changelog += "\n\n".join(entries[index:]) + "\n"
                    version, notes = release_entry(changelog.replace("\n", newline))
                    self.assertEqual(version, expected_version)
                    expected = "\n\n".join(entries[index:2] if index < 2 else entries[index:index + 1])
                    self.assertEqual(notes, expected.replace("\n", newline))

    def test_notes_stop_at_unversioned_heading_or_other_minor(self):
        latest = "## [2.1.1]\n- Latest changes."
        for boundary in ("## [Unreleased]", "## Other notes", "## [2.0.0]", "## [2.10.0]", "## [1.16.0]"):
            with self.subTest(boundary=boundary):
                version, notes = release_entry(f"{latest}\n\n{boundary}\n- Excluded.\n\n## [2.1.0]\n- Also excluded.\n")
                self.assertEqual(version, "2.1.1")
                self.assertEqual(notes, latest)

    def test_empty_notes_and_missing_version_rejected(self):
        for text in ("# Changelog", "## [Unreleased]\n- Future", "## [1.2.0]\n",
                     "## [1.2.0]\n\n## [1.1.0]\n- Old",
                     "## [1.2.0]\n\n## [Unreleased]\n- Future"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                release_entry(text)

    def test_new_version_releases(self):
        plan = self.plan()
        self.assertEqual(plan["should_release"], "true")
        self.assertEqual(plan["tag"], "v1.2.0")
        self.assertEqual(plan["is_prerelease"], "false")

    def test_existing_version_skips_branch_push(self):
        self.assertEqual(self.plan(existing_sha="old")["should_release"], "false")

    def test_tag_push_and_manual_rerun_use_same_commit(self):
        tagged = self.plan(ref_type="tag", ref_name="v1.2.0", existing_sha="new")
        manual = self.plan(event="workflow_dispatch", existing_sha="new")
        self.assertEqual(tagged["should_release"], "true")
        self.assertEqual(manual["should_release"], "true")

    def test_other_commit_cannot_replace_release(self):
        with self.assertRaises(ValueError):
            self.plan(event="workflow_dispatch", existing_sha="old")
        with self.assertRaises(ValueError):
            self.plan(ref_type="tag", ref_name="v1.2.0", existing_sha="old")

    def test_mismatched_or_injected_tags_rejected(self):
        for tag in ("v1.1.0", "v1.2.0\nshould_release=true", "v1.2.0; echo bad"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                self.plan(event="workflow_dispatch", requested_tag=tag)

    def test_prerelease_version_and_explicit_flag(self):
        version, _ = release_entry("## [1.2.0-rc.1]\n- Candidate\n")
        self.assertEqual(self.plan(version=version)["is_prerelease"], "true")
        self.assertEqual(self.plan(prerelease=True)["is_prerelease"], "true")


if __name__ == "__main__":
    unittest.main()
