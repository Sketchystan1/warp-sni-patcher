#!/usr/bin/env python3
"""Verify the Mac app ZIP, disk image, and GUI/CLI without changing installed WARP."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import platform
import plistlib
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

from test_cli import pe_fixture


_build_spec = importlib.util.spec_from_file_location(
    "warp_macos_build", Path(__file__).resolve().parents[1] / "scripts/macos.py")
_macos_build = importlib.util.module_from_spec(_build_spec)
_build_spec.loader.exec_module(_macos_build)


class NativeAotEhAnchorTests(unittest.TestCase):
    @staticmethod
    def fixture(anchor="mid", fields=(32, 41)):
        """A small x64 object with real CIE/FDE layouts and explicit relocations."""
        cie = bytes.fromhex("1400000000000000017a4c5200017810021b1b0c07089001")
        frames = [struct.pack("<IIiiBi", 20, start + 4, 0, 26, 4, 0) + b"\0" * 3
                  for start in (24, 48, 72)]
        unwind = bytearray(cie + b"".join(frames))
        anchor_offset = {"mid": 32, "aligned": 48, "none": 0, "last": 88}[anchor]
        names = [b"lsection1"]
        if anchor != "none":
            names.append(b"lreloc_anchor0")
        target_index = len(names)
        names.append(b"_target")
        base_index = 0 if anchor == "none" else 1
        strings = bytearray(b"\0")
        string_offsets = []
        for name in names:
            string_offsets.append(len(strings))
            strings += name + b"\0"

        segment_size = 72 + 2 * 80
        command_bytes = segment_size + 24
        text_offset = 32 + command_bytes
        text = b"\x90" * 15 + b"\xc3"
        eh_offset = text_offset + len(text)
        eh_address = len(text)
        relocations = bytearray()
        for field in sorted(fields, reverse=True):
            struct.pack_into("<i", unwind, field, anchor_offset - field)
            relocations += struct.pack("<iI", field, base_index | 0x5C000000)
            relocations += struct.pack("<iI", field, target_index | 0x0C000000)
        reloc_offset = eh_offset + len(unwind)
        symbol_offset = reloc_offset + len(relocations)
        symbols = bytearray(struct.pack("<IBBHQ", string_offsets[0], 0x0E, 2, 0x20, eh_address))
        if anchor != "none":
            symbols += struct.pack("<IBBHQ", string_offsets[1], 0x0E, 2, 0x20,
                                   eh_address + anchor_offset)
        symbols += struct.pack("<IBBHQ", string_offsets[-1], 0x0F, 1, 0, 0)
        string_offset = symbol_offset + len(symbols)

        header = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 3, 1, 2, command_bytes, 0x2000, 0)
        segment = struct.pack("<II16sQQQQIIII", 0x19, segment_size, b"__TEXT", 0,
                              len(text) + len(unwind), text_offset, len(text) + len(unwind), 7, 7, 2, 0)
        text_section = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", 0, len(text), text_offset,
                                   4, 0, 0, 0x80000400, 0, 0, 0)
        eh_section = struct.pack("<16s16sQQ8I", b"__eh_frame", b"__TEXT", eh_address, len(unwind),
                                 eh_offset, 3, reloc_offset, len(fields) * 2, 0x6800000B, 0, 0, 0)
        symbol_command = struct.pack("<6I", 2, 24, symbol_offset, len(names), string_offset, len(strings))
        data = header + segment + text_section + eh_section + symbol_command
        data += text + unwind + relocations + symbols + strings
        return data, dict(eh_offset=eh_offset, eh_address=eh_address, eh_size=len(unwind),
                          text_section=32 + 72, eh_section=32 + 72 + 80,
                          symbol_command=32 + segment_size, symbol_offset=symbol_offset,
                          string_offset=string_offset, string_size=len(strings),
                          anchor_entry=symbol_offset + 16, anchor_offset=anchor_offset,
                          anchor_name=string_offset + string_offsets[1] if anchor != "none" else None,
                          reloc_offset=reloc_offset, fields=fields)

    def test_anchor_moves_without_changing_relocations_or_other_bytes(self):
        original, layout = self.fixture()
        normalized, count = _macos_build.normalize_eh_anchors(original)
        self.assertEqual(count, 1)
        self.assertEqual(len(normalized), len(original))
        old_anchor = layout["eh_address"] + 32
        new_anchor = struct.unpack_from("<Q", normalized, layout["anchor_entry"] + 8)[0]
        self.assertEqual(new_anchor, layout["eh_address"] + 48)
        mutable = set(range(layout["anchor_entry"] + 8, layout["anchor_entry"] + 16))
        for field in layout["fields"]:
            position = layout["eh_offset"] + field
            before = struct.unpack_from("<i", original, position)[0]
            after = struct.unpack_from("<i", normalized, position)[0]
            # Evaluate the relocation independently with several final target addresses.
            for target in (0, 0x100000, 0x123456789):
                self.assertEqual(target - old_anchor + before, target - new_anchor + after)
                self.assertEqual(target - new_anchor + after, target - layout["eh_address"] - field)
            mutable.update(range(position, position + 4))
        self.assertEqual(bytes(value for index, value in enumerate(normalized) if index not in mutable),
                         bytes(value for index, value in enumerate(original) if index not in mutable))
        # Every unwind record remains present, with its original length and CIE pointer.
        for record in (0, 24, 48, 72):
            position = layout["eh_offset"] + record
            self.assertEqual(normalized[position:position + 8], original[position:position + 8])
        self.assertEqual(_macos_build.normalize_eh_anchors(normalized), (normalized, 0))

    def test_absent_or_aligned_anchors_are_unchanged(self):
        for anchor in ("none", "aligned"):
            with self.subTest(anchor=anchor):
                original, _ = self.fixture(anchor)
                self.assertEqual(_macos_build.normalize_eh_anchors(original), (original, 0))

    def test_rejects_other_architectures_and_truncated_objects(self):
        original, _ = self.fixture()
        arm64 = bytearray(original)
        struct.pack_into("<I", arm64, 4, 0x0100000C)
        for malformed in (b"", original[:31], original[:-1], bytes(arm64), b"\xFE\xED\xFA\xCE" + original[4:]):
            with self.subTest(length=len(malformed), header=malformed[:8].hex()):
                with self.assertRaises(ValueError):
                    _macos_build.normalize_eh_anchors(malformed)

    def test_rejects_malformed_tables_and_unwind_records(self):
        original, layout = self.fixture()
        cases = {}

        def changed(name, fmt, offset, *values):
            data = bytearray(original)
            struct.pack_into(fmt, data, offset, *values)
            cases[name] = bytes(data)

        changed("load commands exceed file", "<I", 20, len(original))
        changed("invalid segment size", "<I", 36, 8)
        changed("symbol table exceeds file", "<I", layout["symbol_command"] + 12, len(original))
        changed("string table exceeds file", "<I", layout["symbol_command"] + 20, len(original))
        changed("symbol name exceeds strings", "<I", layout["anchor_entry"], layout["string_size"])
        changed("relocations exceed file", "<I", layout["eh_section"] + 56, len(original))
        changed("unwind payload exceeds file", "<Q", layout["eh_section"] + 40, len(original))
        changed("unwind header crosses section end", "<Q", layout["eh_section"] + 40, 25)
        changed("zero record length", "<I", layout["eh_offset"] + 24, 0)
        changed("record smaller than identifier", "<I", layout["eh_offset"] + 24, 3)
        changed("record exceeds section", "<I", layout["eh_offset"] + 24, 1000)
        changed("unsupported dwarf64 record", "<I", layout["eh_offset"] + 24, 0xFFFFFFFF)
        changed("wrong unwind segment", "<16s", layout["eh_section"] + 16, b"__DATA")
        changed("zero-fill unwind section", "<I", layout["eh_section"] + 64, 0x68000001)
        changed("unsupported unwind section type", "<I", layout["eh_section"] + 64, 0x68000002)
        unterminated = bytearray(original)
        unterminated[layout["anchor_name"]:] = b"A" * (len(original) - layout["anchor_name"])
        cases["unterminated anchor name"] = bytes(unterminated)
        for name, malformed in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                _macos_build.normalize_eh_anchors(malformed)

    def test_rejects_unsupported_anchor_symbols_and_relocation_pairs(self):
        original, layout = self.fixture()
        cases = {}

        def changed(name, fmt, offset, *values):
            data = bytearray(original)
            struct.pack_into(fmt, data, offset, *values)
            cases[name] = bytes(data)

        changed("external anchor", "<B", layout["anchor_entry"] + 4, 0x0F)
        changed("unknown local symbol", "<B", layout["anchor_name"], ord("m"))
        changed("missing relocation pair", "<I", layout["eh_section"] + 60, 1)
        changed("wrong subtractor kind", "<I", layout["reloc_offset"] + 4, 0x1C000001)
        changed("pc-relative subtractor", "<I", layout["reloc_offset"] + 4, 0x5D000001)
        changed("wrong subtractor width", "<I", layout["reloc_offset"] + 4, 0x5A000001)
        changed("wrong unsigned kind", "<I", layout["reloc_offset"] + 12, 0x1C000002)
        changed("different pair address", "<i", layout["reloc_offset"] + 8, 40)
        changed("non-symbol minuend", "<I", layout["reloc_offset"] + 12, 0x04000001)
        changed("missing minuend symbol", "<I", layout["reloc_offset"] + 12, 0x0CFFFFFF)
        changed("relocation outside section", "<i", layout["reloc_offset"], layout["eh_size"] - 2)
        changed("anchor reference outside unwind", "<II", layout["text_section"] + 56,
                layout["reloc_offset"], 2)
        last_anchor, _ = self.fixture("last")
        cases["anchor has no following record"] = last_anchor
        for name, malformed in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                _macos_build.normalize_eh_anchors(malformed)

    def test_rejects_overlapping_inline_relocations(self):
        original, _ = self.fixture(fields=(32, 34))
        with self.assertRaises(ValueError):
            _macos_build.normalize_eh_anchors(original)

    def test_rejects_addends_outside_nativeaot_signed_twenty_bit_range(self):
        original, layout = self.fixture()
        for addend in (-(1 << 19) - 1, 1 << 19, (1 << 19) - 1):
            data = bytearray(original)
            struct.pack_into("<i", data, layout["eh_offset"] + 32, addend)
            with self.subTest(addend=addend), self.assertRaises(ValueError):
                _macos_build.normalize_eh_anchors(bytes(data))

    def test_file_wrapper_preserves_source_and_rejects_without_replacing_destination(self):
        original, _ = self.fixture()
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "native.o"
            destination = Path(temporary) / "native.lld.o"
            source.write_bytes(original)
            _macos_build.normalize_eh_object(source, destination)
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(destination.read_bytes(), _macos_build.normalize_eh_anchors(original)[0])
            malformed = original[:-1]
            source.write_bytes(malformed)
            destination.write_bytes(b"previous output")
            with self.assertRaises(ValueError):
                _macos_build.normalize_eh_object(source, destination)
            self.assertEqual(source.read_bytes(), malformed)
            self.assertEqual(destination.read_bytes(), b"previous output")


def print_crash_diagnostics(started: float) -> None:
    directories = (Path.home() / "Library/Logs/DiagnosticReports", Path("/Library/Logs/DiagnosticReports"))
    deadline = time.monotonic() + 5
    reports = []
    while True:
        reports = []
        for directory in directories:
            try:
                for report in directory.glob("warp-sni-patcher*.ips"):
                    try:
                        modified = report.stat().st_mtime
                        if modified >= started - 2:
                            reports.append((modified, report))
                    except OSError:
                        pass
            except OSError:
                pass
        if reports or time.monotonic() >= deadline:
            break
        time.sleep(min(0.25, max(0, deadline - time.monotonic())))
    if not reports:
        print("No new warp-sni-patcher DiagnosticReports appeared within 5 seconds.", file=sys.stderr, flush=True)
    for _, report in sorted(reports, key=lambda item: item[0], reverse=True)[:2]:
        try:
            with report.open("rb") as source:
                data = source.read(100 * 1024)
            print(f"DiagnosticReports: {report}\n" + data.decode("utf-8", errors="replace"),
                  file=sys.stderr, flush=True)
        except OSError as error:
            print(f"Could not read crash report {report}: {error}", file=sys.stderr, flush=True)


def run(*arguments: str, timeout: float = 120) -> str:
    started = time.time()
    try:
        result = subprocess.run(list(map(str, arguments)), check=True, capture_output=True, text=True, timeout=timeout)
    except subprocess.CalledProcessError as error:
        if error.returncode < 0:
            print(f"Subprocess killed by signal {-error.returncode}: " + " ".join(map(str, arguments)),
                  file=sys.stderr, flush=True)
            for name, output in (("stdout", error.stdout), ("stderr", error.stderr)):
                if output:
                    print(f"Captured {name}:\n{output}", file=sys.stderr, flush=True)
            print_crash_diagnostics(started)
        raise
    return result.stdout + result.stderr


def file_hash(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def validate_app_zip(archive: Path) -> tuple[str, int, int]:
    """Reject unsafe paths or symlinks before asking macOS ditto to extract."""
    with zipfile.ZipFile(archive) as package:
        entries = {}
        links = {}
        folded = set()
        roots = set()
        for info in package.infolist():
            name = info.filename[:-1] if info.is_dir() else info.filename
            parts = name.split("/")
            if (not name or "\\" in name or any(part in ("", ".", "..") for part in parts)
                    or info.create_system != 3 or name in entries or name.casefold() in folded):
                raise RuntimeError("The Mac ZIP contains an unsafe or duplicate path: " + info.filename)
            mode = info.external_attr >> 16
            if (not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode))
                    or info.is_dir() != stat.S_ISDIR(mode)):
                raise RuntimeError("The Mac ZIP contains an unsupported entry: " + info.filename)
            entries[name] = mode
            folded.add(name.casefold())
            roots.add(parts[0])
            if stat.S_ISLNK(mode):
                target = os.fsdecode(package.read(info))
                if not target or target.startswith("/") or "\\" in target or "\0" in target:
                    raise RuntimeError("The Mac ZIP contains an unsafe symlink: " + name)
                links[tuple(parts)] = target
        if len(roots) != 1:
            raise RuntimeError("The Mac ZIP must contain exactly one top-level .app bundle.")
        root = roots.pop()
        if not root.endswith(".app") or not stat.S_ISDIR(entries.get(root, 0)):
            raise RuntimeError("The Mac ZIP root must be a standard .app bundle directory.")
        for name in entries:
            parts = PurePosixPath(name).parts
            for count in range(1, len(parts)):
                if not stat.S_ISDIR(entries.get("/".join(parts[:count]), 0)):
                    raise RuntimeError("The Mac ZIP has a file or symlink as a parent: " + name)
        for parts, target in links.items():
            pending = list(parts[:-1]) + target.split("/")
            resolved = []
            followed = 0
            while pending:
                part = pending.pop(0)
                if part in ("", "."):
                    continue
                if part == "..":
                    if len(resolved) <= 1:
                        raise RuntimeError("A Mac ZIP symlink escapes the app bundle.")
                    resolved.pop()
                    continue
                resolved.append(part)
                nested = links.get(tuple(resolved))
                if nested is not None:
                    followed += 1
                    if followed > 40:
                        raise RuntimeError("The Mac ZIP contains a symlink loop.")
                    resolved.pop()
                    pending = nested.split("/") + pending
            if "/".join(resolved) not in entries:
                raise RuntimeError("The Mac ZIP contains a dangling symlink.")
        if package.testzip() is not None:
            raise RuntimeError("The Mac ZIP contains a corrupt bundle entry.")
        return root, len(entries), sum(not stat.S_ISDIR(mode) for mode in entries.values())


def bundle_manifest(app: Path) -> dict[str, tuple[int, str]]:
    """Read paths, Unix modes, symlinks, and file hashes without following links."""
    manifest = {}
    pending = [app]
    while pending:
        entry = pending.pop()
        mode = entry.lstat().st_mode
        name = entry.relative_to(app.parent).as_posix()
        if stat.S_ISLNK(mode):
            value = os.readlink(entry)
            if not entry.resolve(strict=True).is_relative_to(app.resolve()):
                raise RuntimeError("The extracted app has a symlink outside its bundle: " + name)
        elif stat.S_ISDIR(mode):
            value = ""
            pending.extend(entry.iterdir())
        elif stat.S_ISREG(mode):
            value = file_hash(entry)
        else:
            raise RuntimeError("The app bundle contains an unsupported entry: " + name)
        manifest[name] = (stat.S_IFMT(mode) | stat.S_IMODE(mode), value)
    return manifest


def verify_app_zip(disk_image: Path, mounted_app: Path, directory: Path, checks: list[str]) -> Path:
    archive = disk_image.with_suffix(".zip")
    root, entry_count, file_count = validate_app_zip(archive)
    report = json.loads(disk_image.with_suffix(".json").read_text(encoding="utf-8"))
    expected = {
        "application": disk_image.name, "application_bytes": disk_image.stat().st_size,
        "application_sha256": file_hash(disk_image), "archive": archive.name,
        "archive_bytes": archive.stat().st_size, "archive_sha256": file_hash(archive),
        "archive_root": root, "archive_entry_count": entry_count, "archive_file_count": file_count,
    }
    if any(report.get(name) != value for name, value in expected.items()):
        raise RuntimeError("The Mac bundle ZIP or disk image differs from its build report.")
    extracted = directory / "unpacked"
    extracted.mkdir()
    run("/usr/bin/ditto", "-x", "-k", str(archive.resolve()), str(extracted))
    contents = list(extracted.iterdir())
    app = extracted / root
    if contents != [app] or app.is_symlink() or not app.is_dir():
        raise RuntimeError("The Mac ZIP did not extract to exactly one standard app bundle.")
    zipped = bundle_manifest(app)
    imaged = bundle_manifest(mounted_app)
    if zipped != imaged:
        differing = [name for name in sorted(zipped.keys() | imaged.keys())
                     if zipped.get(name) != imaged.get(name)]
        raise RuntimeError("The ZIP and disk-image app bundles differ in paths, hashes, modes, or symlinks: "
                           + ", ".join(differing[:10]))
    run("codesign", "--verify", "--strict", "--deep", "--all-architectures", str(app))
    checks.append("ZIP contains one .app directly; ditto preserves all signed files, Unix modes, and symlinks")
    checks.append("ZIP and disk-image bundles match; Apple signatures verify after ZIP extraction")
    return app


class MacBundleZipSafetyTests(unittest.TestCase):
    @staticmethod
    def entries():
        return [("example.app/", stat.S_IFDIR | 0o755, b""),
                ("example.app/Contents/", stat.S_IFDIR | 0o755, b""),
                ("example.app/Contents/payload", stat.S_IFREG | 0o755, b"signed executable"),
                ("example.app/Contents/current", stat.S_IFLNK | 0o777, b"payload")]

    def validate(self, entries):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "bundle.zip"
            with zipfile.ZipFile(archive, "w") as package:
                for name, mode, payload in entries:
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = mode << 16
                    package.writestr(info, payload)
            return validate_app_zip(archive)

    def test_signed_bundle_layout_and_relative_symlink_are_supported(self):
        self.assertEqual(self.validate(self.entries()), ("example.app", 4, 2))

    def test_rejects_paths_and_links_escaping_bundle_before_extraction(self):
        for name, mode, payload in (
                ("../outside", stat.S_IFREG | 0o644, b""),
                ("example.app/Contents/../../outside", stat.S_IFREG | 0o644, b""),
                ("example.app/Contents/escape", stat.S_IFLNK | 0o777, b"../../outside"),
                ("example.app/Contents/escape", stat.S_IFLNK | 0o777, b"/tmp/outside"),
                ("example.app/Contents/current/outside", stat.S_IFREG | 0o644, b""),
                ("other.app/", stat.S_IFDIR | 0o755, b"")):
            with self.subTest(name=name, payload=payload), self.assertRaises(RuntimeError):
                self.validate(self.entries() + [(name, mode, payload)])

    def test_rejects_dangling_links_and_symlink_loops(self):
        for target in (b"missing", b"self"):
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                self.validate(self.entries() + [("example.app/Contents/self", stat.S_IFLNK | 0o777, target)])


def detach_image(mounted: Path) -> None:
    for attempt in range(3):
        try:
            run("hdiutil", "detach", "-quiet", str(mounted), timeout=15)
            return
        except subprocess.CalledProcessError as error:
            if error.returncode != 16:  # macOS may retain the image briefly after the GUI exits.
                raise
        except subprocess.TimeoutExpired:
            pass
        if attempt < 2:
            time.sleep(0.5 * (attempt + 1))
    run("hdiutil", "detach", "-force", "-quiet", str(mounted), timeout=15)


@contextmanager
def mounted_image(disk_image: Path):
    # Keep the mount outside the fixture directory. Its cleanup must never walk
    # a mounted image, even if macOS refuses the final forced detach.
    mounted = Path(tempfile.mkdtemp(prefix="warp-maui-mac-image-"))
    attached = False
    try:
        run("hdiutil", "attach", "-quiet", "-readonly", "-nobrowse", "-mountpoint", str(mounted), str(disk_image.resolve()))
        attached = True
        yield mounted
    finally:
        original_error = sys.exception()
        try:
            if attached:
                detach_image(mounted)
            mounted.rmdir()
        except (OSError, subprocess.SubprocessError) as cleanup_error:
            if original_error is None:
                raise
            original_error.add_note(f"Disk-image cleanup failed for {mounted}: {cleanup_error}")
            print(f"Disk-image cleanup failed for {mounted}: {cleanup_error}", file=sys.stderr)


def window_titles(process_id: int) -> list[str]:
    """Read public CoreGraphics window metadata; no screen recording/accessibility."""
    graphics = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
    foundation = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    graphics.CGWindowListCopyWindowInfo.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    graphics.CGWindowListCopyWindowInfo.restype = ctypes.c_void_p
    foundation.CFPropertyListCreateData.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long,
                                                   ctypes.c_ulong, ctypes.c_void_p]
    foundation.CFPropertyListCreateData.restype = ctypes.c_void_p
    foundation.CFDataGetLength.argtypes = [ctypes.c_void_p]
    foundation.CFDataGetLength.restype = ctypes.c_long
    foundation.CFDataGetBytePtr.argtypes = [ctypes.c_void_p]
    foundation.CFDataGetBytePtr.restype = ctypes.c_void_p
    foundation.CFRelease.argtypes = [ctypes.c_void_p]
    windows = graphics.CGWindowListCopyWindowInfo(0, 0)
    if not windows:
        return []
    try:
        data = foundation.CFPropertyListCreateData(None, windows, 100, 0, None)
        if not data:
            return []
        try:
            values = plistlib.loads(ctypes.string_at(foundation.CFDataGetBytePtr(data), foundation.CFDataGetLength(data)))
            return [value.get("kCGWindowName", "") for value in values
                    if value.get("kCGWindowOwnerPID") == process_id
                    and value.get("kCGWindowLayer", 0) == 0
                    and value.get("kCGWindowBounds", {}).get("Width", 0) >= 460]
        finally:
            foundation.CFRelease(data)
    finally:
        foundation.CFRelease(windows)


def verify_runtime(executable: Path, directory: Path, architecture: str, checks: list[str]) -> None:
    command = ["/usr/bin/arch", "-" + architecture, str(executable)]
    if "inspect|patch|restore" not in run(*command, "--help"):
        raise RuntimeError(f"The {architecture} CLI help is missing.")
    notices = run(*command, "--licenses")
    if not all(name in notices for name in ("Iced", "MAUI", "Dotnet-LICENSE")):
        raise RuntimeError(f"The {architecture} embedded license notices are missing.")
    checks.append(f"{architecture}: CLI and full licenses embedded in the same application")
    target = directory / f"private-{architecture}.fixture"
    original = pe_fixture()
    target.write_bytes(original)
    if "PE" not in run(*command, "inspect", "--target", str(target)):
        raise RuntimeError(f"The {architecture} CLI did not inspect the private fixture.")
    run(*command, "patch", "--target", str(target), "--sni", "edge.example.com")
    if target.read_bytes() == original or Path(str(target) + ".bak").read_bytes() != original:
        raise RuntimeError(f"The {architecture} fixture patch or original backup differs.")
    run(*command, "restore", "--target", str(target))
    if target.read_bytes() != original or Path(str(target) + ".bak").exists():
        raise RuntimeError(f"The {architecture} fixture restore did not recover exact original bytes.")
    checks.append(f"{architecture}: private fixture inspection, patch, backup, and exact restore")
    gui_log = directory / f"gui-{architecture}.log"
    with gui_log.open("w") as log:
        # arch replaces itself with the executable, so the window belongs to this PID.
        process = subprocess.Popen([*command, "--target", str(directory / "uninstalled-warp"), "--en"],
                                   stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"The {architecture} GUI exited before creating a window: " + gui_log.read_text())
                if window_titles(process.pid):
                    checks.append(f"{architecture}: native MAUI AppKit desktop window created")
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError(f"The {architecture} GUI did not create a native window in 45 seconds.")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("disk_image", type=Path)
    arguments = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("This test requires a Mac with a desktop session.")
    checks = []
    executed_architectures = []
    with tempfile.TemporaryDirectory(prefix="warp-maui-mac-test-") as temporary:
        directory = Path(temporary)
        run("hdiutil", "verify", "-quiet", str(arguments.disk_image.resolve()))
        with mounted_image(arguments.disk_image) as mounted:
            apps = list(mounted.glob("*.app"))
            if len(apps) != 1:
                raise RuntimeError("The disk image must contain exactly one app.")
            app = apps[0]
            run("codesign", "--verify", "--strict", "--deep", "--all-architectures", str(app))
            checks.append("Signed app bundle on a verified read-only disk image")
            app = verify_app_zip(arguments.disk_image, app, directory, checks)
            executable = app / "Contents/MacOS/warp-sni-patcher"
            architectures = set(run("lipo", "-archs", str(executable)).split())
            if "universal" in arguments.disk_image.name:
                if architectures != {"x86_64", "arm64"}:
                    raise RuntimeError("The universal Mac app must contain both Intel and Apple Silicon slices.")
                checks.append("Both Intel and Apple Silicon executable slices")
            apple_silicon = platform.machine().lower() in ("arm64", "aarch64")
            runnable = [arch for arch in ("arm64", "x86_64")
                        if arch in architectures and (apple_silicon or arch == "x86_64")]
            if not runnable:
                raise RuntimeError("The app has no executable slice supported by this Mac.")
            if apple_silicon and "x86_64" in runnable:
                try:
                    run("/usr/bin/arch", "-x86_64", "/usr/bin/true")
                except subprocess.SubprocessError as error:
                    raise RuntimeError("Rosetta is required to verify the Intel slice on this Apple Silicon Mac.") from error
            for architecture in runnable:
                print(f"Verifying {architecture} runtime, fixtures, and AppKit window from the extracted app ZIP", flush=True)
                verify_runtime(executable, directory, architecture, checks)
                executed_architectures.append(architecture)
    print(json.dumps({"status": "passed", "runtime_source": "zip-app",
                      "executed_architectures": executed_architectures, "checks": checks}, indent=2))


if __name__ == "__main__":
    main()
