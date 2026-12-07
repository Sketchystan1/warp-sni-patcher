#!/usr/bin/env python3
"""Exercise a packaged native MAUI/GTK window against a private ELF fixture.

Run on Linux (or WSL) with a .NET 11 runtime, GTK >= 4.12 and xdotool:
  xvfb-run -a python3 tests/test_linux.py path/to/linux-package.zip

The test uses Python's standard library and xdotool. PNG capture is optional:
ImageMagick's import command or Pillow's ImageGrab enables visual evidence.
No installed WARP files, service, registration, or tunnel are modified.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

from test_cli import elf_fixture


ROOT = Path(__file__).resolve().parent.parent
TITLE = "WARP SNI Patcher"
MASQUE_NAMES = (
    b"consumer-masque.cloudflareclient.com",
    b"consumer-masque-proxy.cloudflareclient.com",
    b"zt-masque.cloudflareclient.com",
    b"zt-masque-proxy.cloudflareclient.com",
)
MASQUE_OFFSETS = (0x500, 0x530, 0x560, 0x590)


def ui_fixture() -> bytes:
    """Use the shared pristine ELF fixture for both packaged GUI and CLI checks."""
    return elf_fixture()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def extract_package(archive: Path, destination: Path) -> Path:
    with zipfile.ZipFile(archive) as package:
        for info in package.infolist():
            path = (destination / info.filename).resolve()
            require(path.is_relative_to(destination.resolve()), "Archive contains a path outside its destination.")
        package.extractall(destination)
        for info in package.infolist():
            path = destination / info.filename
            if path.is_file() and info.external_attr >> 16:
                path.chmod((info.external_attr >> 16) & 0o777)
    executable = destination / "warp-sni-patcher"
    require(executable.is_file(), "The package does not contain the native Linux GUI executable.")
    executable.chmod(executable.stat().st_mode | 0o100)
    return executable


class Clipboard:
    """Read the X11 clipboard without requiring xclip, Xlib Python, or a toolkit."""

    class SelectionEvent(ctypes.Structure):
        _fields_ = [("type", ctypes.c_int), ("serial", ctypes.c_ulong),
                    ("send_event", ctypes.c_int), ("display", ctypes.c_void_p),
                    ("requestor", ctypes.c_ulong), ("selection", ctypes.c_ulong),
                    ("target", ctypes.c_ulong), ("property", ctypes.c_ulong),
                    ("time", ctypes.c_ulong)]

    class Event(ctypes.Union):
        _fields_ = [("type", ctypes.c_int), ("padding", ctypes.c_long * 24)]

    @classmethod
    def read(cls, timeout: float = 3) -> str:
        library = ctypes.util.find_library("X11")
        if not library:
            raise RuntimeError("xdotool requires X11, but libX11 could not be located for clipboard assertions.")
        x11 = ctypes.CDLL(library)
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        x11.XDefaultRootWindow.restype = ctypes.c_ulong
        x11.XCreateSimpleWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
                                          ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong]
        x11.XCreateSimpleWindow.restype = ctypes.c_ulong
        x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        x11.XInternAtom.restype = ctypes.c_ulong
        x11.XConvertSelection.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
                                         ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        x11.XFlush.argtypes = [ctypes.c_void_p]
        x11.XPending.argtypes = [ctypes.c_void_p]
        x11.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.POINTER(cls.Event)]
        x11.XGetWindowProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
                                          ctypes.c_long, ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
                                          ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
                                          ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
                                          ctypes.POINTER(ctypes.c_void_p)]
        x11.XFree.argtypes = [ctypes.c_void_p]
        x11.XDestroyWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
        display = x11.XOpenDisplay(None)
        require(bool(display), "Cannot connect to DISPLAY for clipboard assertions.")
        window = x11.XCreateSimpleWindow(display, x11.XDefaultRootWindow(display), 0, 0, 1, 1, 0, 0, 0)
        try:
            selection = x11.XInternAtom(display, b"CLIPBOARD", 0)
            target = x11.XInternAtom(display, b"UTF8_STRING", 0)
            property_atom = x11.XInternAtom(display, b"WARP_UI_TEST_CLIPBOARD", 0)
            x11.XConvertSelection(display, selection, target, property_atom, window, 0)
            x11.XFlush(display)
            deadline = time.monotonic() + timeout
            event = cls.Event()
            while time.monotonic() < deadline:
                if not x11.XPending(display):
                    time.sleep(0.02)
                    continue
                x11.XNextEvent(display, ctypes.byref(event))
                if event.type != 31:  # SelectionNotify
                    continue
                selection_event = ctypes.cast(ctypes.byref(event), ctypes.POINTER(cls.SelectionEvent)).contents
                if selection_event.property == 0:
                    # The UI may still be updating its buffer/selection.
                    return ""
                actual_type, count, remaining = ctypes.c_ulong(), ctypes.c_ulong(), ctypes.c_ulong()
                actual_format, data = ctypes.c_int(), ctypes.c_void_p()
                status = x11.XGetWindowProperty(display, window, property_atom, 0, 262144, 0, 0,
                                                ctypes.byref(actual_type), ctypes.byref(actual_format),
                                                ctypes.byref(count), ctypes.byref(remaining), ctypes.byref(data))
                require(status == 0 and actual_format.value == 8, "The GUI clipboard did not return UTF-8 text.")
                try:
                    return ctypes.string_at(data, count.value).decode("utf-8")
                finally:
                    x11.XFree(data)
            raise TimeoutError("Timed out reading text copied from the real GTK window.")
        finally:
            x11.XDestroyWindow(display, window)
            x11.XCloseDisplay(display)


class Gui:
    def __init__(self, executable: Path, target: Path, artifacts: Path, runtime: Path | None, timeout: float):
        self.artifacts, self.timeout = artifacts, timeout
        self.log_path = artifacts / "application.log"
        self.log = self.log_path.open("w", encoding="utf-8")
        environment = os.environ.copy()
        environment.update(GDK_BACKEND="x11", WARP_PATCHER_LANG="en", LC_ALL="C.UTF-8")
        if runtime:
            environment["DOTNET_ROOT"] = str(runtime)
            environment["DOTNET_ROOT_X64"] = str(runtime)
        self.process = subprocess.Popen([str(executable), "--target", str(target), "--en"],
                                        cwd=executable.parent, env=environment,
                                        stdout=self.log, stderr=subprocess.STDOUT)
        self.window = ""
        self.last_log = ""
        self.wait(self._find_window, "The packaged GUI did not create its native GTK window.")
        self.x("windowfocus", "--sync", self.window)
        time.sleep(0.4)

    def x(self, *arguments: str) -> str:
        result = subprocess.run(["xdotool", *map(str, arguments)], text=True, capture_output=True, timeout=10)
        require(result.returncode == 0, "xdotool failed: " + result.stderr.strip())
        return result.stdout.strip()

    def _find_window(self) -> bool:
        result = subprocess.run(["xdotool", "search", "--onlyvisible", "--pid", str(self.process.pid),
                                 "--name", "^" + TITLE + "$"], text=True, capture_output=True)
        if result.returncode == 0 and result.stdout.strip():
            self.window = result.stdout.strip().splitlines()[-1]
            return True
        return False

    def wait(self, predicate, message: str) -> None:
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            require(self.process.poll() is None,
                    f"The packaged GUI exited ({self.process.returncode}).\n" + self.log_path.read_text(errors="replace"))
            if predicate():
                return
            time.sleep(0.1)
        raise TimeoutError(message + "\n" + self.log_path.read_text(errors="replace"))

    def geometry(self) -> dict[str, int]:
        values = dict(line.split("=", 1) for line in self.x("getwindowgeometry", "--shell", self.window).splitlines())
        return {key: int(values[key]) for key in ("X", "Y", "WIDTH", "HEIGHT")}

    def click(self, x: int, y: int) -> None:
        # --sync waits forever when the pointer is already at the destination.
        self.x("mousemove", "--window", self.window, x, y, "click", "1")
        time.sleep(0.15)

    def capture(self, name: str) -> str | None:
        path = self.artifacts / (name + ".png")
        try:
            if shutil.which("import"):
                subprocess.run(["import", "-window", self.window, str(path)], check=True,
                               capture_output=True, timeout=10)
            else:
                from PIL import ImageGrab
                geometry = self.geometry()
                ImageGrab.grab().crop((geometry["X"], geometry["Y"],
                                       geometry["X"] + geometry["WIDTH"],
                                       geometry["Y"] + geometry["HEIGHT"])).save(path)
        except (ImportError, OSError, subprocess.SubprocessError) as error:
            print("Screenshot unavailable:", error, flush=True)
            return None
        return path.name

    def read_log(self) -> str:
        geometry = self.geometry()
        # Select text through the real, read-only GTK editor and X11 clipboard.
        self.click(min(200, geometry["WIDTH"] // 2), 360)
        self.x("key", "--clearmodifiers", "ctrl+a", "ctrl+c")
        time.sleep(0.1)
        self.last_log = Clipboard.read()
        return self.last_log

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.log.close()


def smoke(archive: Path, artifacts: Path, runtime: Path | None, timeout: float) -> dict:
    artifacts.mkdir(parents=True, exist_ok=True)
    report = {"archive": str(archive), "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
              "checks": [], "screenshots": [], "operation_logs": {}}
    with zipfile.ZipFile(archive) as package:
        report["archive_files"] = [info.filename for info in package.infolist() if not info.is_dir()]
    gui = None
    with tempfile.TemporaryDirectory(prefix="warp-maui-ui-") as temporary:
        directory = Path(temporary)
        executable = extract_package(archive, directory / "package")
        original = ui_fixture()
        target = directory / "warp-svc.fixture"
        target.write_bytes(original)
        backup = target.with_name(target.name + ".bak")
        state = target.with_name(target.name + ".bak.sha256")
        try:
            gui = Gui(executable, target, artifacts, runtime, timeout)
            require(gui.x("getwindowname", gui.window) == TITLE, "Unexpected native GTK window title.")
            geometry = gui.geometry()
            require(geometry["WIDTH"] >= 460 and geometry["HEIGHT"] >= 400, "Native window minimum size was lost.")
            report["initial_geometry"] = geometry
            report["checks"].append("Native GTK window title and minimum dimensions")
            report["screenshots"].append(gui.capture("01-english"))

            # These client coordinates are the shared compact desktop layout's
            # public controls; subsequent byte/log assertions verify every click.
            width = geometry["WIDTH"]
            language_x, language_y = width - 44, 28
            patch_x, action_y = width - 81, 300
            restore_x = width - 219
            check_x, masque_y, registration_y, zero_trust_y = 26, 69, 135, 201

            gui.click(language_x, language_y)
            gui.wait(lambda: gui.geometry()["HEIGHT"] > geometry["HEIGHT"], "The Russian toggle did not update the native window layout.")
            report["screenshots"].append(gui.capture("02-russian"))
            # The translated hint changes the button's vertical alignment.
            # Its keyboard focus remains on the real native language button.
            gui.x("key", "--clearmodifiers", "space")
            time.sleep(0.2)
            report["checks"].append("English/Russian toggle updates the real native layout")

            gui.click(patch_x, action_y)
            gui.wait(lambda: backup.exists() and state.exists() and target.read_bytes() != original,
                     "Clicking Patch did not patch the private ELF fixture.")
            patched = target.read_bytes()
            require(backup.read_bytes() == original, "The GUI did not preserve the byte-exact original backup.")
            require(len(patched) == len(original), "The GUI patch changed ELF image size.")
            for offset in MASQUE_OFFSETS:
                require(patched[offset:offset + 20] == b"speed.cloudflare.com", "Default GUI MASQUE selection was not applied.")
            require(struct.unpack_from("<Q", patched, 0x4C0)[0] == 27, "Default registration API length was not updated.")
            gui.wait(lambda: "Done!" in gui.read_log(), "The real GTK log did not report successful completion.")
            report["operation_logs"]["patch"] = gui.last_log
            report["screenshots"].append(gui.capture("03-patched"))
            report["checks"].append("Default Patch changes MASQUE and API bytes, saves original + SHA-256 metadata, and reports Done")

            gui.click(restore_x, action_y)
            gui.wait(lambda: target.read_bytes() == original and not backup.exists() and not state.exists(),
                     "Clicking Restore did not restore the fixture byte for byte.")
            gui.wait(lambda: "Done!" in gui.read_log(), "Restore completion was not reported in the native log.")
            require("Original file restored from backup." in gui.last_log, "Restore was not reported in the native log.")
            report["operation_logs"]["restore"] = gui.last_log
            report["screenshots"].append(gui.capture("04-restored"))
            report["checks"].append("Restore returns the exact original bytes and consumes backup metadata")

            gui.click(check_x, masque_y)
            gui.click(check_x, registration_y)
            gui.click(patch_x, action_y)
            time.sleep(0.4)
            require(target.read_bytes() == original and not backup.exists(), "Patch remained active when no hostname was selected.")
            report["screenshots"].append(gui.capture("05-no-selection"))
            report["checks"].append("Unchecking all hostname selections disables Patch")

            gui.click(check_x, zero_trust_y)
            gui.click(patch_x, action_y)
            gui.wait(lambda: backup.exists() and target.read_bytes() != original,
                     "The Zero Trust checkbox and empty-hostname fallback did not patch the fixture.")
            patched = target.read_bytes()
            require(patched[0x480:0x480 + 27] == b"api.devices.cloudflare.com.", "Empty Zero Trust field did not use the registration hostname.")
            require(struct.unpack_from("<Q", patched, 0x4C0)[0] == 25, "Unselected consumer API was changed.")
            for offset, host in zip(MASQUE_OFFSETS, MASQUE_NAMES):
                require(patched[offset:offset + len(host)] == host, "Unselected MASQUE hostname was changed.")
            gui.wait(lambda: "Done!" in gui.read_log(), "Zero Trust completion was not reported in the real GTK log.")
            report["operation_logs"]["zero_trust"] = gui.last_log
            report["screenshots"].append(gui.capture("06-zero-trust-fallback"))
            report["checks"].append("Zero Trust-only selection uses the empty-field registration fallback and preserves unchecked families")
            gui.click(restore_x, action_y)
            gui.wait(lambda: target.read_bytes() == original and not backup.exists(), "Zero Trust Restore failed.")
            gui.wait(lambda: "Done!" in gui.read_log(), "Zero Trust Restore did not complete in the native log.")

            gui.click(check_x, zero_trust_y)
            gui.click(check_x, masque_y)
            gui.click(160, masque_y + 29)
            gui.x("key", "--clearmodifiers", "ctrl+a")
            gui.x("type", "--clearmodifiers", "--delay", "20", "bad..host")
            gui.click(patch_x, action_y)
            gui.wait(lambda: "[!]" in gui.read_log(), "Invalid hostname was not rejected in the native log.")
            report["operation_logs"]["validation_error"] = gui.last_log
            require(target.read_bytes() == original and not backup.exists(), "GUI validation failure modified the target or created a backup.")
            report["screenshots"].append(gui.capture("07-validation-error"))
            report["checks"].append("Invalid GUI hostname produces an error without modifying target or backup")
            report["status"] = "passed"
        except Exception:
            if gui:
                gui.capture("failure")
            report["status"] = "failed"
            raise
        finally:
            if gui:
                gui.close()
            report["screenshots"] = [name for name in report["screenshots"] if name]
            (artifacts / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("archive", type=Path, help="Published Linux GUI ZIP archive")
    parser.add_argument("--artifacts", type=Path, default=ROOT / ".cache/maui-ui-linux")
    parser.add_argument("--dotnet-root", type=Path, help="Directory containing a privately installed .NET runtime")
    parser.add_argument("--timeout", type=float, default=30)
    arguments = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("Run this native GTK smoke test under Linux or WSL.")
    if not os.environ.get("DISPLAY"):
        parser.error("DISPLAY is absent. Start the test with xvfb-run -a.")
    if not shutil.which("xdotool"):
        parser.error("Install xdotool to exercise the native GTK window.")
    report = smoke(arguments.archive.resolve(), arguments.artifacts.resolve(), arguments.dotnet_root, arguments.timeout)
    print(json.dumps(report, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, OSError, TimeoutError, subprocess.SubprocessError) as error:
        print(f"GTK UI smoke test failed: {error}", file=sys.stderr, flush=True)
        raise SystemExit(1)
