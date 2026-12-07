#!/usr/bin/env python3
"""Experimental AppKit/NativeAOT publishing on Linux with an existing OSXCross toolchain."""

from __future__ import annotations

import base64
from bisect import bisect_right
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET

SDK_VERSION = "11.0.100"
SDK_SHA512 = "1bec9cca2ec689b1e80245b84f2b53c9441d1aa6daccf2ceb27490768bffa95954fa585bd275def31069d874d543d9ba9e6591fe9ade2dbd9f34ec5c0fd0050c"
MANIFESTS = (
    ("macos", "27.2.11039", "J+NUKHNxlSimDS5Hnid6F5aPwY2OtsHL3q7x2Ys4BPmRDeyCGAA7nmcxCL5tWx4Oqbfc34GtkeCzYzqo57Q+Yg=="),
    ("maui", "11.0.0", "MXg+diEiUVKFp+s9c7VAQgDmVZ08sAcoqujJaKO0x93Dq9rhsZsatSJSNgcNodzwwIVpBOKEISSXORkl3rHPPg=="),
)
SIGN_VERSION = "0.29.0"
SIGN_SHA256 = "dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002"
DMG_COMMIT = "7ac55ec64c96f7800d9818ce64c79670e7f02b67"
DMG_SHA256 = "56fbdc48ec110966342f0ecddd6f8f89202f4143ed2a3336e42bbf88f940850c"


def run(arguments, **options):
    command = list(map(str, arguments))
    print("+ " + subprocess.list2cmdline(command), flush=True)
    try:
        return subprocess.run(command, check=True, **options)
    except subprocess.CalledProcessError as error:
        if options.get("capture_output"):
            output = error.stderr or error.stdout or b""
            print(output.decode(errors="replace") if isinstance(output, bytes) else output, file=sys.stderr)
        raise


def digest(path: Path, algorithm="sha256") -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, algorithm).hexdigest()


def download(url: str, destination: Path, expected: str, algorithm="sha256") -> Path:
    """Keep verified downloads between builds; never execute an unchecked archive."""
    if destination.is_file() and digest(destination, algorithm) == expected:
        return destination
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as output:
                shutil.copyfileobj(response, output, length=1024 * 1024)
            if digest(partial, algorithm) != expected:
                raise RuntimeError("Downloaded archive checksum differs: " + destination.name)
            partial.replace(destination)
            return destination
        except (OSError, urllib.error.URLError, RuntimeError):
            if attempt == 2:
                raise
            time.sleep(2)
    raise RuntimeError("Download did not finish: " + destination.name)


def cache_directory() -> Path:
    default = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "warp-sni-patcher/macos"
    cache = Path(os.environ.get("WARP_MAC_CACHE", default)).expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)
    if str(cache).startswith(("/mnt/", "/media/")):
        raise RuntimeError("WARP_MAC_CACHE must use native Linux storage, outside mounted Windows drives.")
    return cache


def dotnet_sdk(cache: Path) -> tuple[Path, dict[str, str]]:
    """Install only into this app's cache; leave the host's SDK and workloads alone."""
    configured = os.environ.get("WARP_MAC_DOTNET")
    sdk = Path(configured).expanduser().resolve() if configured else cache / "dotnet"
    executable = sdk if sdk.name == "dotnet" and sdk.is_file() else sdk / "dotnet"
    sdk = executable.parent
    environment = dict(os.environ, DOTNET_ROOT=str(sdk), DOTNET_CLI_TELEMETRY_OPTOUT="1",
                       DOTNET_NOLOGO="1", DOTNET_CLI_HOME=str(cache / "dotnet-home"))
    environment["PATH"] = str(sdk) + os.pathsep + environment.get("PATH", "")
    if configured:
        if not executable.is_file():
            raise RuntimeError("WARP_MAC_DOTNET must name a .NET SDK directory or its dotnet executable.")
        return executable, environment
    marker = sdk / ".warp-appkit-workloads"
    if executable.is_file() and marker.is_file() and marker.read_text() == SDK_VERSION:
        return executable, environment
    if not executable.is_file():
        archive = download(
            f"https://builds.dotnet.microsoft.com/dotnet/Sdk/{SDK_VERSION}/dotnet-sdk-{SDK_VERSION}-linux-x64.tar.gz",
            cache / "downloads" / f"dotnet-sdk-{SDK_VERSION}-linux-x64.tar.gz", SDK_SHA512, "sha512")
        sdk.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive) as package:
            package.extractall(sdk, filter="data")
    # The stable manifests include macOS and MAUI core packs on Linux. Installing
    # maui-tizen supplies the MAUI SDK without Android, iOS, or Catalyst tooling.
    for name, version, checksum in MANIFESTS:
        package_id = f"microsoft.net.sdk.{name}.manifest-{SDK_VERSION}"
        archive = download(
            f"https://api.nuget.org/v3-flatcontainer/{package_id}/{version}/{package_id}.{version}.nupkg",
            cache / "downloads" / f"{package_id}.{version}.nupkg",
            base64.b64decode(checksum).hex(), "sha512")
        destination = sdk / "sdk-manifests" / SDK_VERSION / f"microsoft.net.sdk.{name}" / version
        destination.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as package:
            for member in package.namelist():
                if member.startswith("data/") and not member.endswith("/"):
                    relative = Path(member).relative_to("data")
                    if len(relative.parts) != 1:
                        raise RuntimeError("Unexpected workload manifest package layout.")
                    (destination / relative).write_bytes(package.read(member))
    run([executable, "workload", "install", "macos", "maui-tizen", "--skip-manifest-update"],
        cwd=cache, env=environment)
    marker.write_text(SDK_VERSION)
    return executable, environment


def apple_sdk(toolchain: Path, cache: Path) -> tuple[Path, str]:
    configured = os.environ.get("OSXCROSS_SDKROOT")
    candidates = [Path(configured).expanduser()] if configured else [
        *toolchain.glob("SDK/MacOSX*.sdk"), *cache.glob("SDK/MacOSX*.sdk")]
    compatible = []
    for candidate in candidates:
        settings = candidate / "SDKSettings.json"
        if not settings.is_file():
            continue
        version = str(json.loads(settings.read_text())["Version"])
        parts = tuple(map(int, version.split(".")))
        if parts >= (27, 2):
            compatible.append((parts, candidate.resolve(), version))
    if not compatible:
        raise RuntimeError("Set OSXCROSS_SDKROOT to a genuine macOS 27.2+ SDK exported from Xcode. "
                           "The build never downloads an Apple SDK from a third party.")
    _, sdk, version = max(compatible)
    return sdk, version


def tool_path(toolchain: Path, name: str, architecture="x86_64") -> Path:
    if name == "lipo" and (toolchain / "bin/lipo").is_file():
        return toolchain / "bin/lipo"
    pattern = re.compile(re.escape(architecture) + r"-apple-darwin\d+(?:\.\d+)*-" + re.escape(name))
    candidates = sorted(path for path in (toolchain / "bin").glob(f"{architecture}-apple-darwin*-{name}")
                        if pattern.fullmatch(path.name))
    if len(candidates) != 1:
        raise RuntimeError(f"Expected one OSXCross {architecture} {name} in {toolchain / 'bin'}.")
    return candidates[0]


def preflight(toolchain: Path, sdk: Path, cache: Path, architectures: tuple[str, ...]) -> None:
    """Reject old linkers and exercise the actual SDK before the expensive AOT build."""
    environment = dict(os.environ, OSXCROSS_ROOT=str(toolchain), OSXCROSS_SDKROOT=str(sdk))
    with tempfile.TemporaryDirectory(prefix="toolchain-check-", dir=cache) as temporary:
        workspace = Path(temporary)
        source = workspace / "appkit.mm"
        source.write_text("#import <AppKit/AppKit.h>\n#import <Foundation/Foundation.h>\n#include <string>\n"
                          "int main(void) { std::string title(\"AppKit\"); "
                          "return title.empty() || [NSApplication sharedApplication] == nil; }\n")
        for architecture in architectures:
            linker = tool_path(toolchain, "ld", architecture)
            # OSXCross's LLVM wrapper synthesizes an Apple version for -v.
            # --version identifies LLD itself; classic ld64 needs -v instead.
            version = subprocess.run([str(linker), "--version"], capture_output=True, text=True, check=False)
            identification = version.stdout + version.stderr
            if version.returncode or not re.search(r"\b(?:LLD\s+|ld64[- ])\d", identification, re.I):
                version = subprocess.run([str(linker), "-v"], capture_output=True, text=True, check=False)
                identification = version.stdout + version.stderr
            llvm = re.search(r"\bLLD\s+(\d+(?:\.\d+)*)", identification, flags=re.I)
            if not llvm or tuple(map(int, llvm[1].split("."))) < (23, 1, 3):
                raise RuntimeError("macOS 27 NativeAOT builds require OSXCross's LLVM flavor with "
                                   "ld64.lld 23.1.3 or newer. Found: " + identification.strip())
            # Exercise SDK headers, libc++, and the actual framework stubs,
            # including the SDK's arm64e.x1 architecture.
            run([tool_path(toolchain, "clang++", architecture), "-isysroot", sdk,
                 "-mmacosx-version-min=14.0", "-fuse-ld=" + str(linker), source,
                 "-framework", "AppKit", "-framework", "Foundation", "-o", workspace / architecture],
                env=environment)


def normalize_eh_anchors(original: bytes) -> tuple[bytes, int]:
    """Make NativeAOT's sparse x64 unwind anchors compatible with Mach-O LLD.

    NativeAOT places local anchors inside FDEs to limit ld-prime addends. LLD
    requires symbols at record boundaries. Moving an anchor forward by delta
    and adding delta to every subtractor addend preserves target-anchor+addend.
    Keep every unwind record and reject unfamiliar object/relocation layouts.
    """
    def require(condition, reason):
        if not condition:
            raise ValueError(reason)

    def unpack(format, offset):
        require(0 <= offset <= len(original) - struct.calcsize(format), "Truncated Mach-O field")
        return struct.unpack_from(format, original, offset)

    magic, cpu, _, kind, commands, command_bytes, _, _ = unpack("<8I", 0)
    require((magic, cpu, kind) == (0xFEEDFACF, 0x01000007, 1), "Expected an x64 Mach-O object")
    command_end = 32 + command_bytes
    require(command_end <= len(original), "Truncated Mach-O load commands")
    spans = [(0, command_end)]

    def span(offset, size):
        require(0 <= offset <= len(original) - size, "Mach-O table or section exceeds object")
        if size:
            spans.append((offset, offset + size))

    sections, symtab = [], None
    cursor = 32
    for _ in range(commands):
        command, length = unpack("<2I", cursor)
        require(length >= 8 and cursor + length <= command_end, "Invalid Mach-O load command")
        if command == 0x19:  # LC_SEGMENT_64
            require(length >= 72, "Truncated Mach-O segment")
            count, = unpack("<I", cursor + 64)
            require(length == 72 + count * 80, "Invalid Mach-O section table")
            for index in range(count):
                fields = unpack("<16s16sQQ8I", cursor + 72 + 80 * index)
                name, segment, address, size, offset, _, relocations, count, flags, _, _, _ = fields
                if flags & 0xFF not in (1, 0xC, 0x12):  # Zero-fill sections have no file bytes.
                    span(offset, size)
                span(relocations, count * 8)
                sections.append(dict(name=name.rstrip(b"\0"), segment=segment.rstrip(b"\0"),
                                     address=address, size=size, offset=offset,
                                     relocations=relocations, count=count, flags=flags))
        elif command == 2:  # LC_SYMTAB
            require(symtab is None and length == 24, "Invalid or duplicate Mach-O symbol table")
            symtab = unpack("<4I", cursor + 8)
        cursor += length
    require(cursor == command_end and symtab is not None, "Incomplete Mach-O load commands")
    symoff, nsyms, stroff, strsize = symtab
    span(symoff, 16 * nsyms)
    span(stroff, strsize)
    ordered = sorted(spans)
    require(all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])),
            "Overlapping Mach-O data and metadata")
    matches = [(i + 1, section) for i, section in enumerate(sections)
               if section["name"] == b"__eh_frame" and section["segment"] == b"__TEXT"]
    require(len(matches) == 1, "Expected one __TEXT,__eh_frame section")
    ehindex, eh = matches[0]
    require(eh["flags"] & 0xFF in (0, 0xB), "Unsupported unwind section type")
    records, cursor = {}, 0
    while cursor < eh["size"]:
        require(cursor + 8 <= eh["size"], "Truncated unwind record")
        size, cie = unpack("<2I", eh["offset"] + cursor)
        require(4 <= size < 0xFFFFFFFF and cursor + 4 + size <= eh["size"], "Invalid unwind record")
        records[cursor] = cie
        cursor += 4 + size
    boundaries = sorted(records)
    anchors = {}
    for index in range(nsyms):
        entry = symoff + 16 * index
        nameoff, symbol_type, section, _, value = unpack("<IBBHQ", entry)
        require(nameoff < strsize, "Invalid Mach-O symbol name offset")
        end = original.find(b"\0", stroff + nameoff, stroff + strsize)
        require(end >= 0, "Unterminated Mach-O symbol name")
        if section != ehindex or symbol_type & 0xE0 or symbol_type & 0x0E != 0x0E:
            continue
        relative = value - eh["address"]
        if relative in records:
            continue
        name = original[stroff + nameoff:end]
        require(symbol_type == 0x0E and re.fullmatch(rb"lreloc_anchor\d+", name),
                "Unexpected unwind symbol inside a record")
        require(0 <= relative < eh["size"], "Unwind anchor outside section")
        next_index = bisect_right(boundaries, relative)
        require(next_index < len(boundaries) and records[boundaries[next_index]] != 0,
                "Unwind anchor has no following FDE boundary")
        adjusted = boundaries[next_index]
        anchors[index] = dict(old=relative, new=adjusted, delta=adjusted - relative, entry=entry, uses=0)
    patches = []
    for section in sections:
        fields, changed_fields = {}, []
        for index in range(section["count"]):
            address, info = unpack("<iI", section["relocations"] + index * 8)
            symbol = info & 0xFFFFFF
            if section is eh:
                width = 1 << ((info >> 25) & 3)
                require(0 <= address <= eh["size"] - width, "Unwind relocation outside section")
                field = (address, address + width)
                fields[field] = fields.get(field, 0) + 1
            if not info & (1 << 27) or symbol not in anchors:
                continue
            require(section is eh and info >> 28 == 5 and (info >> 25) & 3 == 2
                    and not info & (1 << 24), "Unsupported unwind anchor relocation")
            require(index + 1 < section["count"], "Missing unwind subtractor pair")
            pair_address, pair = unpack("<iI", section["relocations"] + (index + 1) * 8)
            require(pair_address == address and pair >> 28 == 0 and (pair >> 25) & 3 == 2
                    and pair & (1 << 27) and not pair & (1 << 24)
                    and pair & 0xFFFFFF < nsyms and pair & 0xFFFFFF not in anchors,
                    "Invalid unwind subtractor pair")
            record = boundaries[bisect_right(boundaries, address) - 1]
            size, = unpack("<I", eh["offset"] + record)
            require(record + 8 <= address and address + 4 <= record + 4 + size,
                    "Unwind relocation overlaps a record header or boundary")
            addend, = unpack("<i", eh["offset"] + address)
            anchor = anchors[symbol]
            replacement = addend + anchor["delta"]
            require(-(1 << 19) <= addend < (1 << 19) and -(1 << 19) <= replacement < (1 << 19),
                    "NativeAOT unwind addend exceeds signed 20-bit range")
            require(-anchor["old"] + addend == -anchor["new"] + replacement,
                    "Unwind relocation expression changed")
            patches.append((eh["offset"] + address, "<i", replacement))
            changed_fields.append((address, address + 4))
            anchor["uses"] += 1
        if section is eh:
            ranges = sorted(fields)  # A SUBTRACTOR/UNSIGNED pair shares one field.
            require(all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:])),
                    "Overlapping unwind relocation fields")
            require(all(fields[field] == 2 for field in changed_fields), "Extra relocation at unwind anchor field")
    require(len({position for position, _, _ in patches}) == len(patches), "Duplicate unwind anchor relocation")
    for anchor in anchors.values():
        require(anchor["uses"] > 0, "Unused unwind anchor inside a record")
        patches.append((anchor["entry"] + 8, "<Q", eh["address"] + anchor["new"]))
    if not patches:
        return original, 0
    result = bytearray(original)
    for position, format, value in patches:
        struct.pack_into(format, result, position, value)
    return bytes(result), len(anchors)


def normalize_eh_object(source: Path, destination: Path) -> None:
    result, count = normalize_eh_anchors(source.read_bytes())
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=destination.name + ".", delete=False) as output:
            temporary = Path(output.name)
            output.write(result)
        temporary.chmod(stat.S_IMODE(source.stat().st_mode))
        temporary.replace(destination)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
    print(f"Normalized {count} NativeAOT unwind anchors for LLD.", flush=True)


def packaging_tools(cache: Path, jobs: int) -> dict[str, Path]:
    configured = os.environ.get("WARP_MAC_TOOLS")
    tools = Path(configured).expanduser().resolve() if configured else cache / "tools"
    signing = tools / f"apple-codesign-{SIGN_VERSION}-x86_64-unknown-linux-musl/rcodesign"
    dmg = tools / "dmg-build/dmg/dmg"
    hfs = tools / "dmg-build/hfs/hfsplus"
    if not signing.is_file() and not configured:
        archive = download(
            f"https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign/{SIGN_VERSION}/"
            f"apple-codesign-{SIGN_VERSION}-x86_64-unknown-linux-musl.tar.gz",
            cache / "downloads/rcodesign.tar.gz", SIGN_SHA256)
        tools.mkdir(parents=True, exist_ok=True)
        with tarfile.open(archive) as package:
            package.extractall(tools, filter="data")
    if (not dmg.is_file() or not hfs.is_file()) and not configured:
        if not all(shutil.which(command) for command in ("cmake", "make", "cc")):
            raise RuntimeError("Install cmake, make, a C compiler, and zlib development headers for DMG creation.")
        archive = download(f"https://codeload.github.com/planetbeing/libdmg-hfsplus/tar.gz/{DMG_COMMIT}",
                           cache / "downloads/libdmg-hfsplus.tar.gz", DMG_SHA256)
        with tarfile.open(archive) as package:
            package.extractall(tools, filter="data")
        source = tools / f"libdmg-hfsplus-{DMG_COMMIT}"
        cmake = source / "dmg/CMakeLists.txt"
        # FileVault's obsolete HMAC_CTX API does not compile with modern OpenSSL.
        # These app images are unencrypted, so omit only that optional feature.
        text = cmake.read_text()
        text, count = re.subn(r"INCLUDE\(FindOpenSSL\)", "set(OPENSSL_FOUND FALSE)", text, flags=re.I)
        if count != 1:
            raise RuntimeError("The pinned DMG source layout differs from the expected source.")
        cmake.write_text(text)
        run(["cmake", "-S", source, "-B", tools / "dmg-build", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"])
        run(["cmake", "--build", tools / "dmg-build", "--parallel", jobs])
    paths = {"sign": signing, "dmg": dmg, "hfs": hfs}
    for name in ("mkfs.hfsplus", "fsck.hfsplus"):
        located = shutil.which(name) or next((str(path) for path in
                    (Path("/sbin") / name, Path("/usr/sbin") / name) if path.is_file()), None)
        if not located:
            raise RuntimeError("Install hfsprogs to provide mkfs.hfsplus and fsck.hfsplus.")
        paths[name] = Path(located)
    if any(not path.is_file() or not os.access(path, os.X_OK) for path in paths.values()):
        raise RuntimeError("WARP_MAC_TOOLS must contain the pinned rcodesign and built dmg-build tools.")
    return paths


def check_code_pages(executable: Path, signing: Path) -> None:
    """Verify every SHA-256 code page; Apple codesign is checked separately on a Mac."""
    data = executable.read_bytes()
    if data[:4] == bytes.fromhex("cafebabe"):
        count = struct.unpack_from(">I", data, 4)[0]
        slices = [struct.unpack_from(">5I", data, 8 + 20 * index)[2:4] for index in range(count)]
    else:
        slices = [(0, len(data))]
    for index, (offset, size) in enumerate(slices):
        directory = run([signing, "--config-file", "/dev/null", "extract", "--universal-index", index,
                         "code-directory-raw", executable], capture_output=True).stdout
        if len(directory) < 44 or offset + size > len(data):
            raise RuntimeError("Invalid Mach-O signature structure: " + str(executable))
        magic, length, _, flags, hash_offset, _, _, count, limit = struct.unpack_from(">9I", directory)
        digest_size, digest_type, _, exponent = struct.unpack_from("4B", directory, 36)
        if (magic != 0xFADE0C02 or not flags & 2 or digest_size != 32 or digest_type != 2
                or exponent > 24 or length != len(directory)):
            raise RuntimeError("Unexpected ad-hoc CodeDirectory: " + str(executable))
        page_size = 1 << exponent
        if (limit > size or count != (limit + page_size - 1) // page_size
                or hash_offset + count * 32 > len(directory)):
            raise RuntimeError("Invalid signature page range: " + str(executable))
        for slot in range(count):
            page = data[offset + slot * page_size:offset + min(limit, (slot + 1) * page_size)]
            if hashlib.sha256(page).digest() != directory[hash_offset + slot * 32:hash_offset + (slot + 1) * 32]:
                raise RuntimeError("Signature code page differs: " + str(executable))


def mach_o(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as source:
        return source.read(4) in (bytes.fromhex("cffaedfe"), bytes.fromhex("cafebabe"))


def package_app(app: Path, workspace: Path, tools: dict[str, Path], entitlements: Path) -> Path:
    workspace.mkdir()
    run([tools["sign"], "--config-file", "/dev/null", "sign", "--entitlements-xml-file", entitlements, app])
    entries = [app, *sorted(app.rglob("*"), key=lambda entry: (len(entry.parts), str(entry)))]
    for entry in entries:
        if mach_o(entry):
            check_code_pages(entry, tools["sign"])
    if any(not entry.relative_to(app.parent).as_posix().isascii() for entry in entries):
        raise RuntimeError("The experimental cross DMG tool requires ASCII bundle filenames.")
    payload = sum(entry.lstat().st_size for entry in entries if entry.is_file() and not entry.is_symlink())
    size = max(64 * 1024 * 1024, (payload * 13 // 10 + 32 * 1024 * 1024 + 4095) & ~4095)
    image = workspace / "image.hfs"
    with image.open("wb") as output:
        output.truncate(size)
    run([tools["mkfs.hfsplus"], "-v", "WARP SNI Patcher", image], capture_output=True)
    for entry in entries:
        name = "/" + entry.relative_to(app.parent).as_posix()
        mode = entry.lstat().st_mode
        if stat.S_ISLNK(mode):
            run([tools["hfs"], image, "symlink", name, os.readlink(entry)], capture_output=True)
        elif stat.S_ISDIR(mode):
            run([tools["hfs"], image, "mkdir", name], capture_output=True)
        elif stat.S_ISREG(mode):
            run([tools["hfs"], image, "add", entry, name], capture_output=True)
        else:
            raise RuntimeError("Unsupported app bundle entry: " + str(entry))
        # libdmg addall loses Unix modes and symlinks. Copy entries individually.
        if not stat.S_ISLNK(mode):
            run([tools["hfs"], image, "chmod", f"{stat.S_IMODE(mode):o}", name], capture_output=True)
    run([tools["fsck.hfsplus"], "-n", image], capture_output=True)
    output = workspace / "warp-sni-patcher.dmg"
    run([tools["dmg"], "build", image, output], capture_output=True)
    roundtrip = workspace / "roundtrip.hfs"
    run([tools["dmg"], "extract", output, roundtrip], capture_output=True)
    run([tools["fsck.hfsplus"], "-n", roundtrip], capture_output=True)
    for index, entry in enumerate(entry for entry in entries if entry.is_file() and not entry.is_symlink()):
        copied = workspace / f"verified-{index}"
        run([tools["hfs"], roundtrip, "extract", "/" + entry.relative_to(app.parent).as_posix(), copied], capture_output=True)
        if digest(copied) != digest(entry):
            raise RuntimeError("The disk image roundtrip differs: " + str(entry))
    return output


def copy_source(root: Path, destination: Path) -> None:
    destination.mkdir()
    for name in ("src", "resources", "scripts"):
        shutil.copytree(root / name, destination / name,
                        ignore=shutil.ignore_patterns("bin", "obj", "__pycache__", "*.pyc"))
    for name in ("Directory.Build.props", "global.json", "CHANGELOG.md"):
        shutil.copy2(root / name, destination / name)


def app_manifest(source: Path, destination: Path) -> None:
    project = ET.parse(source / "src/App/App.csproj").getroot()
    properties = {item.tag: item.text for group in project.findall("PropertyGroup")
                  if not group.get("Condition") for item in group}
    macos = {item.tag: item.text for group in project.findall("PropertyGroup")
             if "macos" in group.get("Condition", "") for item in group}
    with (source / "src/App/Platforms/MacOS/Info.plist").open("rb") as stream:
        manifest = plistlib.load(stream)
    defaults = {
        "CFBundleExecutable": properties["AssemblyName"],
        "CFBundleIdentifier": properties["ApplicationId"],
        "CFBundleName": properties["ApplicationTitle"],
        "CFBundleVersion": properties["ApplicationVersion"],
        "CFBundleShortVersionString": properties["ApplicationDisplayVersion"],
        "CFBundlePackageType": "APPL", "CFBundleSupportedPlatforms": ["MacOSX"],
        "LSMinimumSystemVersion": macos["SupportedOSPlatformVersion"],
        "NSHighResolutionCapable": True,
    }
    for key, value in defaults.items():
        manifest.setdefault(key, value)
    with destination.open("wb") as stream:
        plistlib.dump(manifest, stream, sort_keys=False)


def merge_apps(apps: list[Path], destination: Path, toolchain: Path) -> Path:
    """Merge all native slices and require the remaining bundle files to match."""
    app = destination / apps[0].name
    shutil.copytree(apps[0], app, symlinks=True)
    if len(apps) == 1:
        return app
    entries = {path.relative_to(apps[0]) for path in apps[0].rglob("*")}
    for source in apps[1:]:
        if {path.relative_to(source) for path in source.rglob("*")} != entries:
            raise RuntimeError("The Intel and Apple Silicon app bundle layouts differ.")
    for relative in sorted(entries):
        inputs = [source / relative for source in apps]
        if all(path.is_symlink() for path in inputs):
            if len({os.readlink(path) for path in inputs}) != 1:
                raise RuntimeError("Architecture-dependent app symlink: " + str(relative))
        elif all(path.is_dir() and not path.is_symlink() for path in inputs):
            continue
        elif all(path.is_file() and not path.is_symlink() for path in inputs):
            if all(mach_o(path) for path in inputs):
                run([tool_path(toolchain, "lipo"), "-create", *inputs, "-output", app / relative])
            elif len({digest(path) for path in inputs}) != 1:
                raise RuntimeError("Architecture-dependent app resource: " + str(relative))
        else:
            raise RuntimeError("Architecture-dependent app entry type: " + str(relative))
    return app


def dispatcher(directory: Path, helper: Path) -> None:
    directory.mkdir()
    tools = directory / "dispatch"
    tools.mkdir()
    script = ("#!/usr/bin/env python3\nimport runpy,sys\nfrom pathlib import Path\n"
              "entry=Path(sys.argv[0]).name\nfunctions=runpy.run_path(" + repr(str(helper)) + ")\n"
              "functions['xcrun'](sys.argv[1:]) if entry=='xcrun' "
              "else functions['dispatch_tool'](entry,sys.argv[1:])\n")
    for name in ("xcrun", "clang", "clang++", "lipo", "nm", "strip", "install_name_tool"):
        # OSXCross locates the host clang through PATH. Compiler dispatchers
        # must stay outside PATH to avoid recursively entering the wrapper.
        path = (directory if name == "xcrun" else tools) / name
        path.write_text(script)
        path.chmod(0o755)


def dispatch_tool(name: str, arguments: list[str]) -> None:
    architecture = "arm64" if any(argument == "arm64" or "arm64-apple-" in argument for argument in arguments) else "x86_64"
    toolchain = Path(os.environ.get("OSXCROSS_ROOT", "/opt/osxcross")).resolve()
    tool = tool_path(toolchain, name, architecture)
    if name in ("clang", "clang++") and not {"-c", "-S", "-E", "--version"}.intersection(arguments):
        arguments.insert(0, "-fuse-ld=" + str(tool_path(toolchain, "ld", architecture)))
    os.execv(tool, [str(tool), *arguments])


def xcrun(arguments: list[str]) -> None:
    find = False
    while arguments and arguments[0].startswith("--"):
        option = arguments.pop(0)
        if option in ("--sdk", "--toolchain"):
            if not arguments:
                raise RuntimeError("Missing xcrun option value: " + option)
            arguments.pop(0)
        elif option == "--find":
            find = True
        elif option == "--show-sdk-path":
            print(os.environ["OSXCROSS_SDKROOT"])
            return
        elif option == "--show-sdk-version":
            print(json.loads((Path(os.environ["OSXCROSS_SDKROOT"]) / "SDKSettings.json").read_text())["Version"])
            return
        else:
            raise RuntimeError("Unsupported xcrun option: " + option)
    if not arguments or arguments[0] not in ("clang", "clang++", "lipo", "nm", "strip", "install_name_tool"):
        raise RuntimeError("Unsupported or missing xcrun tool.")
    name = arguments.pop(0)
    if find:
        print(Path(sys.argv[0]).resolve().parent / "dispatch" / name)
    else:
        dispatch_tool(name, arguments)


@contextmanager
def publish(root: Path, arguments):
    """Yield (verified disk image, architecture, signed app) while Linux staging exists."""
    if platform.system() != "Linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise RuntimeError("The experimental OSXCross build currently requires an x64 Linux host or WSL.")
    if arguments.mac_sign_identity:
        raise RuntimeError("Use --mac-host for a Mac certificate identity; OSXCross creates ad-hoc signatures.")
    cache = cache_directory()
    if cache.is_relative_to(root.resolve()):
        raise RuntimeError("WARP_MAC_CACHE must be outside the checkout.")
    toolchain = Path(os.environ.get("OSXCROSS_ROOT", "/opt/osxcross")).expanduser().resolve()
    sdk, sdk_version = apple_sdk(toolchain, cache)
    architectures = ("x86_64", "arm64") if arguments.arch is None else ("x86_64" if arguments.arch == "x64" else "arm64",)
    for architecture in architectures:
        for name in ("clang", "clang++", "ld"):
            tool_path(toolchain, name, architecture)
    utility_arch = architectures[0]
    for name in ("lipo", "strip", "otool"):
        tool_path(toolchain, name, utility_arch)
    preflight(toolchain, sdk, cache, architectures)
    dotnet, environment = dotnet_sdk(cache)
    tools = packaging_tools(cache, arguments.jobs)
    environment.update(OSXCROSS_ROOT=str(toolchain), OSXCROSS_SDKROOT=str(sdk),
                       DOTNET_PROCESSOR_COUNT=str(arguments.jobs))
    architecture = arguments.arch or "universal"
    with tempfile.TemporaryDirectory(prefix="publish-", dir=cache) as temporary:
        workspace = Path(temporary)
        source = workspace / "source"
        copy_source(root, source)
        native_tools = workspace / "native-tools"
        dispatcher(native_tools, source / "scripts/macos.py")
        environment["PATH"] = str(native_tools) + os.pathsep + environment["PATH"]
        manifest = workspace / "Info.plist"
        app_manifest(source, manifest)
        apps = []
        for target in ("x64", "arm64") if architecture == "universal" else (architecture,):
            build_source = workspace / target
            copy_source(source, build_source)
            native_arch = "x86_64" if target == "x64" else "arm64"
            published = workspace / f"publish-{target}"
            run([dotnet, "publish", "src/App/App.csproj", "-c", "Release", "-r", "osx-" + target,
                 "-o", published, f"-maxcpucount:{arguments.jobs}", "-p:DesktopPlatform=macos",
                 "-p:OsxCross=true", f"-p:OsxCrossRoot={toolchain}", f"-p:OsxCrossSdkRoot={sdk}",
                 f"-p:OsxCrossSdkVersion={sdk_version}", f"-p:OsxCrossAppManifest={manifest}",
                 "-p:PublishAot=true", "-p:IlcSingleThreaded=true", "-p:PublishReadyToRun=false",
                 "-p:DebugType=None", "-p:DebugSymbols=false", "-p:EnableCodeSigning=false",
                 "-p:EnablePackageSigning=false", "-p:CreatePackage=false", "-p:ValidateXcodeVersion=false",
                 f"-p:CppCompilerAndLinker={tool_path(toolchain, 'clang', native_arch)}",
                 f"-p:LinkerFlavor={tool_path(toolchain, 'ld', native_arch)}", f"-p:SysRoot={sdk}",
                 "-p:NativeDebugSymbols=false", "-p:StripSymbols=false", "-p:CompressSymbols=false",
                 "-p:OptimizationPreference=Size", "-p:NoDSymUtil=true", "-p:NoSymbolStrip=true",
                 "-p:CopyDSYMToPublishDirectory=false"], cwd=build_source, env=environment)
            candidates = [path for path in published.glob("*.app")
                          if (path / "Contents/MacOS/warp-sni-patcher").is_file()]
            if not candidates:
                candidates = [path for path in (build_source / "src/App/bin").rglob("*.app")
                              if (path / "Contents/MacOS/warp-sni-patcher").is_file()]
            if len(candidates) != 1:
                raise RuntimeError("AppKit did not publish exactly one graphical app bundle for " + target)
            apps.append(candidates[0])
        app = merge_apps(apps, workspace, toolchain)
        executable = app / "Contents/MacOS/warp-sni-patcher"
        executable.chmod(0o755)
        run([tool_path(toolchain, "strip", utility_arch), "-S", "-x", executable])
        actual = set(run([tool_path(toolchain, "lipo", utility_arch), "-archs", executable],
                         capture_output=True, text=True).stdout.split())
        expected = {"x86_64", "arm64"} if architecture == "universal" else {"x86_64" if architecture == "x64" else "arm64"}
        if actual != expected:
            raise RuntimeError("The Mac application does not contain the requested executable architectures.")
        imports = run([tool_path(toolchain, "otool", utility_arch), "-L", executable], capture_output=True, text=True).stdout
        for line in imports.splitlines():
            if line.startswith("\t") and not line.strip().startswith(("/usr/lib/", "/System/Library/")):
                raise RuntimeError("The standalone Mac executable imports a non-system library: " + line.strip())
        yield package_app(app, workspace / "package", tools,
                          source / "src/App/Platforms/MacOS/Entitlements.plist"), architecture, app


if __name__ == "__main__":
    tool = Path(sys.argv[0]).name
    if len(sys.argv) == 4 and sys.argv[1] == "--normalize-eh":
        normalize_eh_object(Path(sys.argv[2]), Path(sys.argv[3]))
    elif tool == "xcrun":
        xcrun(sys.argv[1:])
    elif tool in ("clang", "clang++", "lipo", "nm", "strip", "install_name_tool"):
        dispatch_tool(tool, sys.argv[1:])
    else:
        raise SystemExit("Invoke scripts/build.py --platform macos to build the application.")
