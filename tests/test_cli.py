#!/usr/bin/env python3
"""Minimal cross-platform test suite for WARP SNI Patcher."""

import os
import platform
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def pe_fixture(compact_lengths=False):
    data = bytearray(0xA00)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 240, 0x22)
    struct.pack_into("<H", data, 0x98, 0x20B)
    struct.pack_into("<Q", data, 0x98 + 24, 0x140000000)
    struct.pack_into(
        "<8sIIIIIIHHI",
        data,
        0x188,
        b".rdata",
        0x800,
        0x1000,
        0x800,
        0x200,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    def put(offset, value):
        data[offset : offset + len(value)] = value

    def va(offset):
        return 0x140001000 + offset - 0x200

    put(0x200, b"zt-masque.cloudflareclient.com\0")
    struct.pack_into("<QQ", data, 0x500, va(0x200), 30)
    endpoints = [
        (0x300, b"api.cloudflareclient.com."),
        (0x380, b"api.devices.cloudflare.com."),
        (0x400, b"api.devices.fed.cloudflare.com."),
    ]
    for offset, hostname in endpoints:
        put(offset, hostname)
        struct.pack_into(
            "<QQQ",
            data,
            offset + 32,
            0xFFFFFFFFFFFFFFFF,
            va(offset),
            len(hostname),
        )
    if compact_lengths:
        data[0x590:0x598] = bytes(len(host) for _, host in endpoints).ljust(8, b"\0")
    else:
        struct.pack_into(
            "<QQQ", data, 0x580, *(len(host) for _, host in endpoints)
        )
    struct.pack_into(
        "<QQQ", data, 0x598, *(va(offset) for offset, _ in endpoints)
    )
    return bytes(data)


def elf_fixture(extra_pointer=False, compact_lengths=False):
    """Pristine WARP-shaped ELF with verified API and MASQUE compiler sequences."""
    data = bytearray(0x1000)
    base = 0x400000
    ident = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
    struct.pack_into("<16sHHIQQQIHHHHHH", data, 0,
                     ident, 3, 62, 1, base + 0x200, 64, 0xC00, 0, 64, 56, 1, 64, 8, 7)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 7, 0, base, base, len(data), len(data), 0x1000)
    names = b"\0.text\0.rodata\0.data\0.rela.dyn\0.symtab\0.strtab\0.shstrtab\0"
    data[0xA00:0xA00 + len(names)] = names
    symbols = b"\0warp_api_client ApiEndpointConfig get_client_inner\0resolve_edge_tls_config\0"
    data[0x980:0x980 + len(symbols)] = symbols
    for index, (name, kind, flags, offset, size, link, entry) in enumerate((
        (b"", 0, 0, 0, 0, 0, 0),
        (b".text", 1, 6, 0x200, 0x180, 0, 0),
        (b".rodata", 1, 2, 0x400, 0x200, 0, 0),
        (b".data", 1, 3, 0x600, 0x100, 0, 0),
        (b".rela.dyn", 4, 0, 0x800, 24 * (7 if extra_pointer else 6), 0, 24),
        (b".symtab", 2, 0, 0x900, 48, 6, 24),
        (b".strtab", 3, 0, 0x980, len(symbols), 0, 0),
        (b".shstrtab", 3, 0, 0xA00, len(names), 0, 0),
    )):
        struct.pack_into("<IIQQQQIIQQ", data, 0xC00 + 64 * index,
                         names.index(name + b"\0"), kind, flags, base + offset if flags else 0,
                         offset, size, link, 0, 8, entry)
    struct.pack_into("<IBBHQQ", data, 0x900, 1, 2, 0, 1, base + 0x200, 0x100)
    masque_pattern = bytes.fromhex(
        "48 8d 05 00 00 00 00 48 8d 0d 00 00 00 00 "
        "84 db 48 0f 45 c8 b8 2a 00 00 00 ba 24 00 00 00 48 0f 44 c2 "
        "48 8d 35 00 00 00 00 48 8d 3d 00 00 00 00 48 0f 45 fe be 1e 00 00 00 "
        "48 0f 45 f2 41 80 be 8c 00 00 00 00 48 0f 44 f9 48 0f 44 f0 "
        "49 c7 07 ff ff ff ff 49 c7 47 30 ff ff ff ff 49 89 7f 38 49 89 77 40")
    data[0x300:0x300 + len(masque_pattern)] = masque_pattern
    for offset, host in (
        (0x500, b"consumer-masque.cloudflareclient.com"),
        (0x530, b"consumer-masque-proxy.cloudflareclient.com"),
        (0x560, b"zt-masque.cloudflareclient.com"),
        (0x590, b"zt-masque-proxy.cloudflareclient.com"),
    ):
        data[offset:offset + len(host)] = host
    for instruction, target in ((0, 0x530), (7, 0x500), (34, 0x590), (41, 0x560)):
        struct.pack_into("<i", data, 0x300 + instruction + 3, target - (0x300 + instruction + 7))
    struct.pack_into("<IBBHQQ", data, 0x918, symbols.index(b"resolve_edge_tls_config"),
                     2, 0, 1, base + 0x300, len(masque_pattern))
    for offset, target in ((0x200, 0x600), (0x20B, 0x4C0)):
        data[offset:offset + 3] = b"\x48\x8d\x05"
        struct.pack_into("<i", data, offset + 3, target - offset - 7)
    data[0x207:0x20B] = b"\x48\x8b\x1c\xc8"
    if compact_lengths:
        data[0x212:0x217] = b"\x44\x0f\xb6\x3c\x01"
        for offset, target in ((0x2B0, 0x4C0), (0x2BB, 0x600)):
            data[offset:offset + 3] = b"\x48\x8d\x05"
            struct.pack_into("<i", data, offset + 3, target - offset - 7)
        data[0x2B7:0x2BB] = b"\x0f\xb6\x1c\x01"
        data[0x2C2:0x2C6] = b"\x4c\x8b\x3c\xc8"
    else:
        data[0x212:0x216] = b"\x4c\x8b\x3c\xc8"
    for index, (offset, host) in enumerate((
        (0x400, b"api.cloudflareclient.com."),
        (0x440, b"api.devices.cloudflare.com."),
        (0x480, b"api.devices.fed.cloudflare.com."),
    )):
        data[offset:offset + len(host)] = host
        if compact_lengths:
            data[0x4C0 + index] = len(host)
        else:
            struct.pack_into("<Q", data, 0x4C0 + 8 * index, len(host))
        struct.pack_into("<Q", data, 0x600 + 8 * index, base + offset)
        struct.pack_into("<QQQ", data, 0x800 + 24 * index, base + 0x600 + 8 * index, 8, base + offset)
        fat = 0x640 + 24 * index
        struct.pack_into("<QQQ", data, fat, 0xFFFFFFFFFFFFFFFF, base + offset, len(host))
        struct.pack_into("<QQQ", data, 0x800 + 24 * (index + 3), base + fat + 8, 8, base + offset)
        before, after = 0x220 + 0x30 * index, 0x230 + 0x30 * index
        data[before:before + 2] = b"\x41\xbc"
        struct.pack_into("<I", data, before + 2, len(host))
        data[before + 6:before + 9] = b"\x48\x8d\x1d"
        struct.pack_into("<i", data, before + 9, offset - before - 13)
        data[after:after + 3] = b"\x48\x8d\x2d"
        struct.pack_into("<i", data, after + 3, offset - after - 7)
        data[after + 7:after + 9] = b"\x41\xbc"
        struct.pack_into("<I", data, after + 9, len(host))
    if extra_pointer:
        struct.pack_into("<Q", data, 0x620, base + 0x440)
        struct.pack_into("<QQQ", data, 0x890, base + 0x620, 8, base + 0x440)
    return bytes(data)


class PatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        exe_name = (
            "warp-sni-patcher.exe" if os.name == "nt" else "warp-sni-patcher"
        )
        system = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}[platform.system()]
        architecture = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
        suffix = ".exe" if os.name == "nt" else ""
        candidates = sorted(Path("build").glob(f"warp-sni-patcher-v*-{system}-{architecture}{suffix}"),
                            key=lambda path: path.stat().st_mtime, reverse=True)
        candidates += [Path("build") / exe_name, Path(exe_name)]
        override = os.environ.get("WARP_PATCHER_EXE")
        if override:
            cls.cli = Path(override).resolve()
            if not cls.cli.is_file():
                raise RuntimeError(f"Executable not found: {cls.cli}")
            return
        cls.cli = None
        for c in candidates:
            if c.is_file():
                cls.cli = c.resolve()
                break
        if not cls.cli:
            cls._tmp_dir = tempfile.TemporaryDirectory()
            import zipfile
            for archive in sorted(Path("build").glob(f"warp-sni-patcher-v*-{system}-{architecture}*.zip"),
                                  key=lambda path: path.stat().st_mtime, reverse=True):
                with zipfile.ZipFile(archive) as package:
                    if package.namelist() == [exe_name]:
                        package.extract(exe_name, cls._tmp_dir.name)
                        cls.cli = Path(cls._tmp_dir.name) / exe_name
                        cls.cli.chmod(0o755)
                        break
            if not cls.cli or not cls.cli.is_file():
                cls._tmp_dir.cleanup()
                cls._tmp_dir = None

        if not cls.cli:
            raise unittest.SkipTest(f"Executable {exe_name} or archive not found; run build.bat first.")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "_tmp_dir", None):
            cls._tmp_dir.cleanup()

    def run_cli(self, *args, expected=0):
        cmd = [str(self.cli), *map(str, args)]
        p = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace", timeout=30
        )
        self.assertEqual(
            p.returncode,
            expected,
            f"Command {cmd} failed with exit code {p.returncode}:\n{p.stdout}\n{p.stderr}",
        )
        return p.stdout + p.stderr

    def test_help_and_argument_validation(self):
        out = self.run_cli("--help")
        self.assertIn("inspect|patch|restore", out)
        self.assertIn("--zt-api", out)

        for bad in [
            ("bad-subcommand",),
            ("patch", "--unknown-opt"),
            ("patch", "--sni"),
            ("patch", "--reg-api"),
            ("patch", "--zt-api"),
            ("patch", "--zt-api", ""),
            ("patch", "--zt-api", "--target", "copy.bin"),
            ("restore", "--sni", "example.com"),
            ("inspect", "--sni", "example.com"),
            ("restore", "--zt-api", "example.com"),
            ("inspect", "--zt-api", "example.com"),
        ]:
            with self.subTest(args=bad):
                self.run_cli(*bad, expected=2)

    def test_malformed_input_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            target = tmpdir / "malformed"
            target.write_bytes(b"\x7fELF" + b"\0" * 20)
            cmd = [str(self.cli), "patch", "--target", str(target)]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(p.returncode, 0)

    def test_invalid_hostname_preserves_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "warp-svc"
            original = pe_fixture()
            target.write_bytes(original)
            for option in ("--sni", "--reg-api", "--zt-api"):
                for hostname in ("https://example.com", "bad..host", "-bad.com", "has space"):
                    with self.subTest(option=option, hostname=hostname):
                        self.run_cli("patch", "--target", target, option, hostname, expected=1)
                        self.assertEqual(target.read_bytes(), original)
                        self.assertFalse(Path(str(target) + ".bak").exists())

    def test_restore_missing_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "warp-svc"
            backup = Path(str(target) + ".bak")
            original = pe_fixture()
            backup.write_bytes(original)
            self.run_cli("restore", "--target", target)
            self.assertEqual(target.read_bytes(), original)
            self.assertFalse(backup.exists())

    def test_failed_restore_keeps_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "warp-svc"
            target.mkdir()  # A directory cannot be replaced by the service executable.
            backup = Path(str(target) + ".bak")
            original = pe_fixture()
            backup.write_bytes(original)
            self.run_cli("restore", "--target", target, expected=1)
            self.assertTrue(target.is_dir())
            self.assertEqual(backup.read_bytes(), original)
            self.assertFalse(Path(str(target) + ".tmp").exists())

    @unittest.skipUnless(os.name == "nt", "Windows PE tests")
    def test_pe_inspect_patch_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            target = tmpdir / "warp-svc.exe"
            original = pe_fixture()
            target.write_bytes(original)
            backup = tmpdir / "warp-svc.exe.bak"

            # Inspect
            out = self.run_cli("inspect", "--target", target)
            self.assertIn("PE", out)

            # Patch MASQUE SNI only
            self.run_cli(
                "patch",
                "--target",
                target,
                "--sni",
                "speed.cloudflare.com",
            )
            self.assertTrue(backup.exists())
            self.assertEqual(backup.read_bytes(), original)
            patched = target.read_bytes()
            self.assertIn(b"speed.cloudflare.com", patched)
            self.assertIn(b"api.devices.cloudflare.com.", patched)
            self.assertNotEqual(patched, original)

            # Patch Registration API only
            self.run_cli(
                "patch",
                "--target",
                target,
                "--reg-api",
                "api.devices.cloudflare.com",
            )
            patched2 = target.read_bytes()
            self.assertIn(b"api.devices.cloudflare.com.", patched2)

            # Real restore
            self.run_cli("restore", "--target", target)
            self.assertEqual(target.read_bytes(), original)
            self.assertFalse(backup.exists())

    @unittest.skipUnless(os.name == "nt", "Windows PE tests")
    def test_pe_patch_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)
            target = tmpdir / "warp-svc.exe"
            original = pe_fixture()
            target.write_bytes(original)

            self.run_cli(
                "patch",
                "--target",
                target,
                "--sni",
                "speed.cloudflare.com",
                "--reg-api",
                "api.devices.cloudflare.com",
            )
            patched = target.read_bytes()
            self.assertIn(b"speed.cloudflare.com", patched)
            self.assertIn(b"api.devices.cloudflare.com.", patched)
            self.assertNotEqual(patched, original)

            self.run_cli("restore", "--target", target)
            self.assertEqual(target.read_bytes(), original)

    @unittest.skipUnless(os.name == "nt", "Windows PE tests")
    def test_pe_independent_patch_targets(self):
        for selected in range(1, 8):
            with self.subTest(selected=selected), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "warp-svc.exe"
                original = pe_fixture()
                target.write_bytes(original)
                expected = bytearray(original)
                args = []
                if selected & 1:
                    hostname = b"speed.cloudflare.com"
                    args += ["--sni", hostname.decode()]
                    expected[0x200:0x200 + len(hostname)] = hostname
                    struct.pack_into("<Q", expected, 0x508, len(hostname))
                for bit, option, hostname, entries in (
                    (2, "--reg-api", b"reg.example.com.", [(0x300, 0)]),
                    (4, "--zt-api", b"zt.example.com.", [(0x380, 1), (0x400, 2)]),
                ):
                    if not selected & bit:
                        continue
                    args += [option, hostname.decode()]
                    for offset, index in entries:
                        expected[offset:offset + 32] = hostname.ljust(32, b"\0")
                        struct.pack_into("<Q", expected, offset + 48, len(hostname))
                        struct.pack_into("<Q", expected, 0x580 + 8 * index, len(hostname))
                self.run_cli("patch", "--target", target, *args)
                self.assertEqual(target.read_bytes(), bytes(expected))
                self.assertEqual(Path(str(target) + ".bak").read_bytes(), original)
                self.run_cli("restore", "--target", target)
                self.assertEqual(target.read_bytes(), original)

    @unittest.skipUnless(os.name == "nt", "Windows PE tests")
    def test_pe_compact_registration_lengths(self):
        for valid_lengths in (True, False):
            with self.subTest(valid_lengths=valid_lengths), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "warp-svc.exe"
                original = bytearray(pe_fixture(compact_lengths=True))
                if not valid_lengths:
                    original[0x591] -= 1
                original = bytes(original)
                target.write_bytes(original)
                args = ["--reg-api", "registration.example", "--zt-api", "zt.example.com"]

                if not valid_lengths:
                    self.run_cli("patch", "--target", target, *args, expected=1)
                    self.assertEqual(target.read_bytes(), original)
                    self.assertFalse(Path(str(target) + ".bak").exists())
                    continue

                self.run_cli("patch", "--target", target, *args)
                patched = target.read_bytes()
                self.assertEqual(patched[0x300:0x300 + 21], b"registration.example.")
                self.assertEqual(patched[0x380:0x380 + 15], b"zt.example.com.")
                self.assertEqual(patched[0x400:0x400 + 15], b"zt.example.com.")
                self.assertEqual(patched[0x590:0x593], bytes((21, 15, 15)))
                self.run_cli("restore", "--target", target)
                self.assertEqual(target.read_bytes(), original)

    @unittest.skipUnless(os.name == "nt", "Windows PE tests")
    def test_pe_zero_trust_repatch_preserves_backup(self):
        for hostname in ("api.devices.cloudflare.com", "api.devices.fed.cloudflare.com"):
            with self.subTest(hostname=hostname), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "warp-svc.exe"
                original = pe_fixture()
                target.write_bytes(original)
                backup = Path(str(target) + ".bak")
                self.run_cli("patch", "--target", target, "--zt-api", hostname)
                self.assertEqual(backup.read_bytes(), original)
                for offset, index in ((0x380, 1), (0x400, 2)):
                    value = (hostname + ".").encode()
                    self.assertEqual(target.read_bytes()[offset:offset + len(value)], value)
                    self.assertEqual(struct.unpack_from("<Q", target.read_bytes(), 0x580 + 8 * index)[0], len(value))
                self.run_cli("patch", "--target", target, "--zt-api", "zt.example.com")
                self.assertEqual(backup.read_bytes(), original)
                self.run_cli("restore", "--target", target)
                self.assertEqual(target.read_bytes(), original)

    @unittest.skipUnless(os.name == "nt", "Windows PE tests")
    def test_pe_zero_trust_capacity_and_unsafe_arrays(self):
        unsafe = bytearray(pe_fixture())
        # A valid consumer/devices array must not excuse an unverified federal
        # length. The federal fat pointer remains valid, but its array is absent.
        unsafe[0x580:0x5B0] = b"\0" * 48
        struct.pack_into("<QQ", unsafe, 0x580, 25, 27)
        struct.pack_into("<QQ", unsafe, 0x590, 0x140001100, 0x140001180)
        for original, hostname in ((pe_fixture(), "a" * 29 + ".com"), (bytes(unsafe), "zt.example.com")):
            with self.subTest(hostname=hostname), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "warp-svc.exe"
                target.write_bytes(original)
                self.run_cli("patch", "--target", target, "--zt-api", hostname, expected=1)
                self.assertEqual(target.read_bytes(), original)
                self.assertFalse(Path(str(target) + ".bak").exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux ELF tests")
    def test_elf_zero_trust_patch_restore(self):
        for hostname in ("zt.example.com", "api.devices.cloudflare.com", "a" * 23 + ".com"):
            with self.subTest(hostname=hostname), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "warp-svc"
                original = elf_fixture()
                target.write_bytes(original)
                expected = bytearray(original)
                for offset, index, capacity in ((0x440, 1, 27), (0x480, 2, 31)):
                    value = (hostname + ".").encode()
                    if len(value) > capacity:
                        value = hostname.encode()
                    expected[offset:offset + len(value)] = value
                    struct.pack_into("<Q", expected, 0x4C0 + 8 * index, len(value))
                    struct.pack_into("<Q", expected, 0x650 + 24 * index, len(value))
                    struct.pack_into("<I", expected, 0x222 + 0x30 * index, len(value))
                    struct.pack_into("<I", expected, 0x239 + 0x30 * index, len(value))
                self.run_cli("patch", "--target", target, "--zt-api", hostname)
                self.assertEqual(target.read_bytes(), bytes(expected))
                self.assertEqual(Path(str(target) + ".bak").read_bytes(), original)
                self.run_cli("restore", "--target", target)
                self.assertEqual(target.read_bytes(), original)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux ELF tests")
    def test_elf_compact_api_lengths_patch_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "warp-svc"
            original = elf_fixture(compact_lengths=True)
            expected = bytearray(original)
            replacement = (b"reg.example.com.", b"zt.example.com.", b"zt.example.com.")
            for index, (offset, value) in enumerate(zip((0x400, 0x440, 0x480), replacement)):
                expected[offset:offset + len(value)] = value
                struct.pack_into("<Q", expected, 0x650 + 24 * index, len(value))
                expected[0x4C0 + index] = len(value)
                struct.pack_into("<I", expected, 0x222 + 0x30 * index, len(value))
                struct.pack_into("<I", expected, 0x239 + 0x30 * index, len(value))
            target.write_bytes(original)
            self.run_cli("patch", "--target", target, "--reg-api", "reg.example.com", "--zt-api", "zt.example.com")
            self.assertEqual(target.read_bytes(), bytes(expected))
            self.assertEqual(Path(str(target) + ".bak").read_bytes(), original)
            self.run_cli("restore", "--target", target)
            self.assertEqual(target.read_bytes(), original)
            self.assertFalse(Path(str(target) + ".bak").exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux ELF tests")
    def test_elf_zero_trust_unverified_pointer_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "warp-svc"
            original = elf_fixture(extra_pointer=True)
            target.write_bytes(original)
            out = self.run_cli("patch", "--target", target, "--zt-api", "zt.example.com", expected=1)
            self.assertIn("unexpected additional Zero Trust endpoint data reference", out)
            self.assertEqual(target.read_bytes(), original)
            self.assertFalse(Path(str(target) + ".bak").exists())


if __name__ == "__main__":
    unittest.main()
