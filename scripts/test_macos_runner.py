import subprocess
import unittest
from unittest.mock import patch

import test_macos


class MacosRunnerTests(unittest.TestCase):
    def test_sip_status_by_architecture(self):
        for architecture, status, accepted in (("arm64", "enabled", True),
                                               ("arm64", "disabled", True),
                                               ("arm64", "unknown", False),
                                               ("x86_64", "enabled", True),
                                               ("x86_64", "disabled", True),
                                               ("x86_64", "unknown", False)):
            with (
                self.subTest(architecture=architecture, status=status),
                patch("test_macos.sys.platform", "darwin"),
                patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}),
                patch("test_macos.platform.machine", return_value=architecture),
                patch("test_macos.run", return_value=subprocess.CompletedProcess(
                    ["csrutil", "status"], 0, f"System Integrity Protection status: {status}.\n", "")),
                patch("test_macos.Path.glob", return_value=[]),
                patch("test_macos.print"),
            ):
                error = "Expected exactly one macOS package" if accepted else "Could not determine System Integrity"
                with self.assertRaisesRegex(RuntimeError, error):
                    test_macos.main()

    def test_integration_test_requires_disposable_macos_actions_runner(self):
        for operating_system, actions in (("win32", "true"), ("darwin", "false")):
            with (
                self.subTest(operating_system=operating_system, actions=actions),
                patch("test_macos.sys.platform", operating_system),
                patch.dict("os.environ", {"GITHUB_ACTIONS": actions}),
                patch("test_macos.run") as run,
            ):
                with self.assertRaisesRegex(RuntimeError, "requires a disposable macOS Actions runner"):
                    test_macos.main()
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
