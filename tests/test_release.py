import unittest
import sys
import os
import json
from pathlib import Path
import stat
import tempfile
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from release import release_entry, release_plan
import build


class ApplicationArchiveTests(unittest.TestCase):
    @staticmethod
    def app_bundle(directory):
        app = directory / "warp-sni-patcher.app"
        contents = app / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        (contents / "_CodeSignature").mkdir()
        (contents / "Info.plist").write_bytes(b"application manifest")
        executable = contents / "MacOS/warp-sni-patcher"
        executable.write_bytes(b"signed universal executable")
        executable.chmod(0o755)
        (contents / "_CodeSignature/CodeResources").write_bytes(b"sealed resource manifest")
        return app

    @unittest.skipIf(os.name == "nt", "Unix app executable permissions")
    def test_mac_zip_opens_directly_to_the_application_and_keeps_signed_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            app = self.app_bundle(directory)
            archive = directory / "application.zip"
            build.build_mac_archive(app, archive)
            with zipfile.ZipFile(archive) as package:
                self.assertEqual({name.split("/")[0] for name in package.namelist()}, {app.name})
                self.assertFalse(any(name.endswith(".dmg") for name in package.namelist()))
                self.assertEqual(package.read(app.name + "/Contents/MacOS/warp-sni-patcher"), b"signed universal executable")
                self.assertEqual(package.read(app.name + "/Contents/_CodeSignature/CodeResources"), b"sealed resource manifest")
                mode = package.getinfo(app.name + "/Contents/MacOS/warp-sni-patcher").external_attr >> 16
                self.assertTrue(stat.S_ISREG(mode) and mode & 0o111)

    @unittest.skipIf(os.name == "nt", "Unix app bundle symlinks and permissions")
    def test_framework_links_remain_links_and_executables_keep_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            app = self.app_bundle(directory)
            framework = app / "Contents/Frameworks/Test.framework"
            version = framework / "Versions/A"
            version.mkdir(parents=True)
            (version / "Test").write_bytes(b"signed framework")
            (version / "Test").chmod(0o755)
            (framework / "Versions/Current").symlink_to("A")
            (framework / "Test").symlink_to("Versions/Current/Test")
            archive = directory / "application.zip"
            build.build_mac_archive(app, archive)
            with zipfile.ZipFile(archive) as package:
                name = app.name + "/Contents/Frameworks/Test.framework/Test"
                self.assertTrue(stat.S_ISLNK(package.getinfo(name).external_attr >> 16))
                self.assertEqual(package.read(name), b"Versions/Current/Test")
                name = app.name + "/Contents/Frameworks/Test.framework/Versions/A/Test"
                self.assertEqual(package.getinfo(name).external_attr >> 16, stat.S_IFREG | 0o755)

    @unittest.skipIf(os.name == "nt", "Unix app bundle symlinks")
    def test_link_outside_app_is_rejected_before_archiving(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            app = self.app_bundle(directory)
            outside = directory / "unrelated"
            outside.write_bytes(b"must not be distributed")
            (app / "Contents/escape").symlink_to("../../unrelated")
            with self.assertRaisesRegex(RuntimeError, "outside"):
                build.build_mac_archive(app, directory / "application.zip")

    def test_windows_and_linux_build_folder_contains_only_zip_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            executable = directory / "input"
            executable.write_bytes(b"published executable")
            with patch.multiple(build, ROOT=directory, OUTPUT=directory / "build",
                                DETAILS=directory / ".cache/build/details"):
                expected = set()
                for target, member in (("windows", "warp-sni-patcher.exe"), ("linux", "warp-sni-patcher")):
                    with self.subTest(target=target):
                        archive = build.archive_application(executable, target, "x64", "standalone")
                        expected.add(archive.name)
                        with zipfile.ZipFile(archive) as package:
                            self.assertEqual(package.namelist(), [member])
                            self.assertEqual(package.read(member), executable.read_bytes())
                            if target == "linux":
                                self.assertEqual(package.getinfo(member).external_attr >> 16, stat.S_IFREG | 0o755)
                        self.assertEqual({path.name for path in build.OUTPUT.iterdir()}, expected)
                        self.assertFalse((directory / ".cache").exists())

    def test_details_keep_matching_application_zip_hashes_and_report_outside_build(self):
        for target, suffix in (("windows", ".exe"), ("linux", "")):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                executable = directory / "input"
                executable.write_bytes(b"published executable")
                with patch.multiple(build, ROOT=directory, OUTPUT=directory / "build",
                                    DETAILS=directory / ".cache/build/details"):
                    archive = build.archive_application(executable, target, "x64", "standalone", keep_details=True)
                    self.assertEqual(list(build.OUTPUT.iterdir()), [archive])
                    stem = archive.stem
                    self.assertEqual({path.name for path in build.DETAILS.iterdir()},
                                     {stem + ending for ending in (suffix, ".zip", ".json", ".sha256")})
                    artifact = build.DETAILS / (stem + suffix)
                    report = json.loads((build.DETAILS / (stem + ".json")).read_text())
                    self.assertEqual(artifact.read_bytes(), executable.read_bytes())
                    self.assertEqual((build.DETAILS / archive.name).read_bytes(), archive.read_bytes())
                    self.assertEqual(report["application"], artifact.name)
                    self.assertEqual(report["application_sha256"], build.sha256(artifact))
                    self.assertEqual(report["archive_sha256"], build.sha256(archive))
                    self.assertEqual(report["application_bytes"], artifact.stat().st_size)
                    self.assertEqual(report["archive_bytes"], archive.stat().st_size)
                    self.assertEqual((build.DETAILS / (stem + ".sha256")).read_text(),
                                     f"{build.sha256(artifact)}  {artifact.name}\n{build.sha256(archive)}  {archive.name}\n")

    @unittest.skipIf(os.name == "nt", "Unix app executable permissions")
    def test_mac_details_keep_disk_image_while_build_contains_the_app_zip_only(self):
        for keep_details in (False, True):
            with self.subTest(keep_details=keep_details), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                app = self.app_bundle(directory)
                image = directory / "application.dmg"
                image.write_bytes(b"verified disk image")
                with patch.multiple(build, ROOT=directory, OUTPUT=directory / "build",
                                    DETAILS=directory / ".cache/build/details"):
                    archive = build.archive_application(image, "macos", "universal", "standalone", app, keep_details)
                    self.assertEqual(list(build.OUTPUT.iterdir()), [archive])
                    self.assertEqual(build.verify_mac_archive(archive), build.mac_bundle_manifest(app))
                    if keep_details:
                        stem = archive.stem
                        self.assertEqual({path.name for path in build.DETAILS.iterdir()},
                                         {stem + ending for ending in (".dmg", ".zip", ".json", ".sha256")})
                        self.assertEqual((build.DETAILS / (stem + ".dmg")).read_bytes(), image.read_bytes())
                        report = json.loads((build.DETAILS / (stem + ".json")).read_text())
                        self.assertEqual(report["application_sha256"], build.sha256(image))
                        self.assertEqual(report["archive_sha256"], build.sha256(archive))
                    else:
                        self.assertFalse((directory / ".cache").exists())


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
