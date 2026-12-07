#!/usr/bin/env python3
"""Build Windows, Linux, and macOS desktop application ZIPs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

from release import release_entry

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache" / "build"
DETAILS = CACHE / "details"
OUTPUT = ROOT / "build"
HOST = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}[platform.system()]
VERSION = release_entry((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))[0]


def run(arguments: list[str], **options) -> subprocess.CompletedProcess:
    print("+ " + subprocess.list2cmdline(arguments), flush=True)
    return subprocess.run(arguments, cwd=ROOT, check=True, **options)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def require_output_directory(directory: Path) -> None:
    # Do not write or recursively clean through a junction outside the checkout.
    expected = ROOT.resolve() / directory.relative_to(ROOT)
    if directory.resolve() != expected:
        raise RuntimeError(f"Generated directory resolves outside its expected location: {directory}")
    directory.mkdir(parents=True, exist_ok=True)


def output_path(directory: Path, name: str) -> Path:
    destination = directory / name
    if destination.is_symlink() or destination.resolve().parent != directory.resolve():
        raise RuntimeError("The artifact destination must stay inside its generated directory: " + str(destination))
    return destination


def copy_artifact(source: Path, directory: Path, name: str | None = None) -> Path:
    require_output_directory(directory)
    destination = output_path(directory, name or source.name)
    temporary = output_path(directory, destination.name + ".part")
    shutil.copy2(source, temporary)
    temporary.replace(destination)
    return destination


def mac_bundle_manifest(app: Path) -> dict[str, tuple[int, str]]:
    if app.is_symlink() or not app.is_dir() or not app.name.endswith(".app"):
        raise RuntimeError("The Mac ZIP needs a regular .app bundle directory.")
    manifest = {}
    for entry in [app, *sorted(app.rglob("*"))]:
        name = entry.relative_to(app.parent).as_posix()
        mode = entry.lstat().st_mode
        if stat.S_ISLNK(mode):
            content = os.readlink(entry)
            if not entry.resolve().is_relative_to(app.resolve()):
                raise RuntimeError("A Mac bundle link points outside the application: " + name)
        elif stat.S_ISDIR(mode):
            content = ""
        elif stat.S_ISREG(mode):
            content = sha256(entry)
        else:
            raise RuntimeError("Unsupported Mac bundle entry: " + name)
        manifest[name] = (mode, content)
    return manifest


def verify_mac_archive(archive: Path) -> dict[str, tuple[int, str]]:
    """Check the portable ZIP layout, Unix modes, links, and all file CRCs."""
    manifest = {}
    with zipfile.ZipFile(archive) as package:
        for entry in package.infolist():
            name = entry.filename.rstrip("/")
            path = PurePosixPath(name)
            mode = entry.external_attr >> 16
            if (not name or name != path.as_posix() or path.is_absolute() or "\\" in name
                    or ".." in path.parts or not path.parts[0].endswith(".app")
                    or name in manifest or entry.create_system != 3):
                raise RuntimeError("Invalid Mac application ZIP entry: " + entry.filename)
            if stat.S_ISLNK(mode):
                content = package.read(entry).decode("utf-8")
                target = PurePosixPath(content)
                parts = list(path.parent.parts)
                if target.is_absolute() or "\\" in content or not content:
                    raise RuntimeError("Invalid Mac bundle link: " + name)
                for part in target.parts:
                    if part == "..":
                        if len(parts) <= 1:
                            raise RuntimeError("Mac bundle link escapes the application: " + name)
                        parts.pop()
                    else:
                        parts.append(part)
            elif stat.S_ISDIR(mode):
                content = ""
                if not entry.is_dir() or package.read(entry):
                    raise RuntimeError("Invalid Mac bundle directory: " + name)
            elif stat.S_ISREG(mode) and not entry.is_dir():
                with package.open(entry) as source:
                    content = hashlib.file_digest(source, "sha256").hexdigest()
            else:
                raise RuntimeError("Unsupported Mac ZIP entry type: " + name)
            manifest[name] = (mode, content)
    roots = {name.split("/")[0] for name in manifest}
    if len(roots) != 1:
        raise RuntimeError("The Mac ZIP must contain exactly one .app bundle.")
    root = roots.pop()
    for name in manifest:
        parent = PurePosixPath(name).parent
        while parent != PurePosixPath("."):
            if parent.as_posix() not in manifest or not stat.S_ISDIR(manifest[parent.as_posix()][0]):
                raise RuntimeError("A Mac ZIP entry has no directory parent: " + name)
            parent = parent.parent
    if (not stat.S_ISDIR(manifest[root][0])
            or not stat.S_ISREG(manifest.get(root + "/Contents/Info.plist", (0, ""))[0])
            or not stat.S_ISREG(manifest.get(root + "/Contents/MacOS/warp-sni-patcher", (0, ""))[0])
            or not manifest[root + "/Contents/MacOS/warp-sni-patcher"][0] & 0o111):
        raise RuntimeError("The Mac ZIP is missing its application manifest or executable.")
    return manifest


def build_mac_archive(app: Path, archive: Path) -> dict[str, tuple[int, str]]:
    expected = mac_bundle_manifest(app)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        for name, (mode, content) in expected.items():
            entry = app.parent / name
            info = zipfile.ZipInfo(name + ("/" if stat.S_ISDIR(mode) else ""),
                                   time.localtime(entry.lstat().st_mtime)[:6])
            info.create_system = 3
            info.external_attr = mode << 16
            if stat.S_ISDIR(mode):
                info.external_attr |= 0x10
            payload = content.encode("utf-8") if stat.S_ISLNK(mode) else b"" if stat.S_ISDIR(mode) else entry.read_bytes()
            package.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    actual = verify_mac_archive(archive)
    if actual != expected:
        raise RuntimeError("The archived Mac bundle differs in contents, modes, or links from the signed application.")
    return actual


def archive_application(application: Path, target: str, architecture: str, mode: str,
                        mac_bundle: Path | None = None, keep_details: bool = False) -> Path:
    require_output_directory(OUTPUT)
    stem = f"warp-sni-patcher-v{VERSION}-{target}-{architecture}"
    if mode == "compact":
        stem += "-compact"
    suffix = {"windows": ".exe", "linux": "", "macos": ".dmg"}[target]
    artifact_name = stem + suffix
    archive = output_path(OUTPUT, stem + ".zip")
    temporary_zip = output_path(OUTPUT, stem + ".zip.part")
    if target == "macos":
        if mac_bundle is None:
            raise RuntimeError("The Mac ZIP requires the signed .app bundle alongside its disk image.")
        manifest = build_mac_archive(mac_bundle, temporary_zip)
    else:
        member = "warp-sni-patcher.exe" if target == "windows" else "warp-sni-patcher"
        with zipfile.ZipFile(temporary_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as package:
            info = zipfile.ZipInfo.from_file(application, member)
            info.create_system = 3
            info.external_attr = (0o100755 if target == "linux" else 0o100644) << 16
            package.writestr(info, application.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        with zipfile.ZipFile(temporary_zip) as package:
            if package.namelist() != [member] or package.testzip() is not None:
                raise RuntimeError("The package must contain exactly one intact application file.")
            if hashlib.sha256(package.read(member)).hexdigest() != sha256(application):
                raise RuntimeError("The archived application differs from the published executable.")
    temporary_zip.replace(archive)

    prerequisites = {
        "windows": "Windows 10 1809+; .NET and Windows App SDK are included.",
        "linux": "GTK 4.12+, libgdk-pixbuf-2.0, and a Wayland/X11 desktop."
                 + (" Install the .NET 11 runtime." if mode == "compact" else " .NET is included."),
        "macos": "macOS 14+; unzip and open the AppKit app, or copy it from the disk image. The runtime is included."
    }[target]
    report = {
        "platform": target, "architecture": architecture, "mode": mode,
        "application": artifact_name, "application_bytes": application.stat().st_size,
        "application_sha256": sha256(application), "archive": archive.name,
        "archive_bytes": archive.stat().st_size, "archive_sha256": sha256(archive),
        "archive_file_count": 1, "prerequisites": prerequisites,
        "licenses": "Embedded in the application; run --licenses to read them."
    }
    if target == "macos":
        report.update(archive_root=mac_bundle.name, archive_entry_count=len(manifest),
                      archive_file_count=sum(not stat.S_ISDIR(mode) for mode, _ in manifest.values()))
        report["toolchain"] = "Xcode" if HOST == "macos" else "OSXCross"
    if keep_details:
        artifact = copy_artifact(application, DETAILS, artifact_name)
        if target == "linux":
            artifact.chmod(0o755)
        copy_artifact(archive, DETAILS)
        output_path(DETAILS, stem + ".json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        output_path(DETAILS, stem + ".sha256").write_text(
            f"{report['application_sha256']}  {artifact.name}\n{report['archive_sha256']}  {archive.name}\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)
    return archive


def publish(target: str, arguments: argparse.Namespace) -> Path:
    if target == "windows" and HOST != "windows":
        raise RuntimeError("The WinUI app must be built on Windows with the maui-windows workload.")
    if target == "macos" and HOST != "macos":
        if arguments.mac_host:
            return publish_remote_mac(arguments)
        if HOST == "windows":
            return publish_wsl_mac(arguments)
        from macos import publish as publish_cross_mac
        with publish_cross_mac(ROOT, arguments) as (application, architecture, app):
            return archive_application(application, "macos", architecture, "standalone", app, arguments.details)
    mode = arguments.mode or "standalone"
    if target in ("windows", "macos") and mode != "standalone":
        raise RuntimeError(f"{target} requires standalone deployment for a single-file application.")
    architecture = arguments.arch or ("arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64")
    if target == "macos" and arguments.arch is None:
        architecture = "universal"
    rid = {"windows": "win", "linux": "linux", "macos": "osx"}[target] + "-" + architecture
    project_file = ROOT / "src/App/App.csproj"
    require_output_directory(CACHE)

    with tempfile.TemporaryDirectory(prefix=f"{target}-{architecture}-", dir=CACHE) as temporary:
        staging = Path(temporary)
        published = staging / "publish"
        native_output = staging / "native-bin"
        standalone = mode == "standalone"
        command = ["dotnet", "publish", str(project_file), "-c", "Release", "-o", str(published),
                   f"-p:DesktopPlatform={target}", "-p:PublishReadyToRun=false", "-p:DebugType=None", "-p:DebugSymbols=false",
                   f"-maxcpucount:{arguments.jobs}"]
        if target != "macos":
            # Apple manages this per architecture. Its universal outer build
            # has no single RID and cannot restore with SelfContained=true.
            command += ["--self-contained", str(standalone).lower()]
        if architecture == "universal":
            # Declare the RID list in the project. Command-line escaping can
            # otherwise turn it into one invalid RuntimeIdentifier.
            command += ["-p:MacUniversal=true"]
        else:
            command += ["-r", rid]
        if target in ("windows", "linux"):
            # Use the standard .NET host/bundler, with native libraries and
            # resources extracted by .NET. No executable packer or custom stub.
            command += ["-p:PublishSingleFile=true", "-p:IncludeNativeLibrariesForSelfExtract=true",
                        f"-p:EnableCompressionInSingleFile={str(standalone).lower()}"]
        if target == "windows":
            command += ["-p:WindowsPackageType=None", "-p:EnableMsixTooling=true",
                        "-p:WindowsAppSDKSelfContained=true", "-p:PublishTrimmed=true",
                        "-p:IncludeAllContentForSelfExtract=true"]
        elif target == "linux":
            # The preview GTK handlers use reflection. Keep them intact.
            command += ["-p:PublishTrimmed=false"]
        else:
            command += ["-p:PublishAot=true", "-p:EnableCodeSigning=false", "-p:EnablePackageSigning=false",
                        "-p:CodesignEntitlements=Platforms/MacOS/Entitlements.plist", "-p:CreatePackage=false",
                        # Let the SDK keep the universal app and its two RID
                        # inputs separate, inside this fresh staging folder.
                        f"-p:BaseOutputPath={native_output}{os.sep}",
                        "-p:OptimizationPreference=Size", "-p:CopyDSYMToPublishDirectory=false"]
        run(command)

        if target == "macos":
            candidates = [path for path in published.glob("*.app")
                          if (path / "Contents/MacOS/warp-sni-patcher").is_file()]
            if not candidates:
                candidates = [path for path in native_output.rglob("*.app")
                              if (path / "Contents/MacOS/warp-sni-patcher").is_file()
                              and (architecture != "universal"
                                   or not {"osx-x64", "osx-arm64"}.intersection(path.relative_to(native_output).parts))]
            if len(candidates) != 1:
                raise RuntimeError("MAUI AppKit did not produce exactly one final graphical .app bundle.")
            app = candidates[0]
            executable = app / "Contents/MacOS/warp-sni-patcher"
            if not executable.is_file():
                raise RuntimeError("MAUI AppKit did not publish the graphical .app bundle.")
            if architecture == "universal":
                slices = run(["lipo", "-archs", str(executable)], capture_output=True, text=True).stdout.split()
                if set(slices) != {"x86_64", "arm64"}:
                    raise RuntimeError("The universal Mac app must contain both Intel and Apple Silicon slices.")
            identity = arguments.mac_sign_identity or "-"
            run(["codesign", "--force", "--deep", "--sign", identity,
                 "--entitlements", str(ROOT / "src/App/Platforms/MacOS/Entitlements.plist"),
                 "--options", "runtime" if arguments.mac_sign_identity else "0", str(app)])
            run(["codesign", "--verify", "--strict", "--deep", "--all-architectures", str(app)])
            disk_contents = staging / "disk"
            disk_contents.mkdir()
            app = Path(shutil.move(str(app), disk_contents / app.name))
            application = staging / "warp-sni-patcher.dmg"
            run(["hdiutil", "create", "-quiet", "-ov", "-format", "UDZO", "-volname", "WARP SNI Patcher",
                 "-srcfolder", str(disk_contents), str(application)])
            run(["hdiutil", "verify", "-quiet", str(application)])
        else:
            application = published / ("warp-sni-patcher.exe" if target == "windows" else "warp-sni-patcher")
            payloads = sorted(str(path.relative_to(published)) for path in published.rglob("*") if path.is_file())
            if payloads != [application.name]:
                raise RuntimeError("Single-file publish left external files: " + ", ".join(payloads[:20]))
            if target == "windows" and arguments.sign_thumbprint:
                signtool = shutil.which("signtool")
                if not signtool:
                    raise RuntimeError("Add the Windows SDK signtool.exe to PATH to use --sign-thumbprint.")
                run([signtool, "sign", "/sha1", arguments.sign_thumbprint, "/fd", "SHA256", "/tr",
                     "http://timestamp.digicert.com", "/td", "SHA256", str(application)])
                run([signtool, "verify", "/pa", "/all", str(application)])
        return archive_application(application, target, architecture, mode,
                                   app if target == "macos" else None, arguments.details)


def publish_wsl_mac(arguments: argparse.Namespace) -> Path:
    if not shutil.which("wsl"):
        raise RuntimeError("Install WSL with a Linux distribution and OSXCross, or use --mac-host user@mac.")
    command = ["wsl"]
    if os.environ.get("WARP_WSL_DISTRO"):
        command += ["--distribution", os.environ["WARP_WSL_DISTRO"]]
    checkout = run(command + ["--exec", "wslpath", "-a", str(ROOT)],
                   capture_output=True, text=True).stdout.strip()
    if not checkout.startswith("/") or "\n" in checkout:
        raise RuntimeError("WSL did not return an absolute checkout path.")
    # Pass configuration as arguments to env; no shell interprets paths or values.
    environment = [f"{name}={os.environ[name]}" for name in
                   ("OSXCROSS_ROOT", "OSXCROSS_SDKROOT", "WARP_MAC_CACHE", "WARP_MAC_TOOLS", "WARP_MAC_DOTNET")
                   if os.environ.get(name)]
    native = ["python3", checkout + "/scripts/build.py", "--platform", "macos", "--jobs", str(arguments.jobs)]
    if arguments.arch:
        native += ["--arch", arguments.arch]
    if arguments.details:
        native += ["--details"]
    if arguments.mac_sign_identity:
        raise RuntimeError("Use --mac-host to sign with a Mac keychain identity. OSXCross builds are ad-hoc signed.")
    run(command + ["--exec", "env", *environment, *native])
    result = OUTPUT / f"warp-sni-patcher-v{VERSION}-macos-{arguments.arch or 'universal'}.zip"
    if not result.is_file():
        raise RuntimeError("The OSXCross build did not return its expected archive.")
    return result


def publish_remote_mac(arguments: argparse.Namespace) -> Path:
    host = arguments.mac_host
    if not host:
        raise RuntimeError(
            "The MAUI AppKit build needs the .NET macOS workload and Apple native build tools. "
            "Use --mac-host user@mac with SSH access, or run "
            "'python3 scripts/build.py --platform macos' on a Mac. "
            "The GitHub Actions macOS jobs also build the MAUI app.")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*", host):
        raise RuntimeError("--mac-host must be an SSH hostname or user@hostname, without shell syntax.")
    if not shutil.which("ssh"):
        raise RuntimeError("Install OpenSSH or build directly on the Mac.")
    require_output_directory(CACHE)
    remote = subprocess.check_output(
        ["ssh", "-o", "BatchMode=yes", host, 'mktemp -d "${TMPDIR:-/tmp}/warp-maui.XXXXXX"'],
        text=True, encoding="utf-8").strip()
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+/warp-maui\.[A-Za-z0-9]+", remote) or "/../" in remote:
        raise RuntimeError("The remote Mac did not return a safe temporary workspace.")
    with tempfile.TemporaryDirectory(prefix="mac-remote-", dir=CACHE) as temporary:
        staging = Path(temporary)
        try:
            source = staging / "source.tar.gz"
            with tarfile.open(source, "w:gz") as package:
                paths = [ROOT / name for name in ("global.json", "CHANGELOG.md", "Directory.Build.props")]
                for directory in ("src", "resources"):
                    paths.extend(path for path in (ROOT / directory).rglob("*")
                                 if path.is_file() and not {"bin", "obj"}.intersection(path.relative_to(ROOT).parts))
                paths += list((ROOT / "scripts").glob("*.py"))
                for path in sorted(set(paths)):
                    if path.is_symlink() or not path.resolve().is_relative_to(ROOT.resolve()):
                        raise RuntimeError("The Mac source payload must contain regular checkout files: " + str(path))
                    package.add(path, arcname=path.relative_to(ROOT).as_posix(), recursive=False)
            with source.open("rb") as stream:
                run(["ssh", "-o", "BatchMode=yes", host, "tar -xz -C " + shlex.quote(remote)], stdin=stream)
            native = ["python3", "scripts/build.py", "--platform", "macos", "--jobs", str(arguments.jobs), "--details"]
            if arguments.arch:
                native += ["--arch", arguments.arch]
            if arguments.mac_sign_identity:
                native += ["--mac-sign-identity", arguments.mac_sign_identity]
            run(["ssh", "-o", "BatchMode=yes", host, "cd " + shlex.quote(remote) + " && " + shlex.join(native)])
            result = staging / "result.tar.gz"
            with result.open("wb") as stream:
                run(["ssh", "-o", "BatchMode=yes", host,
                     "tar -cz -C " + shlex.quote(remote + "/.cache/build/details") + " ."], stdout=stream)
            extracted = staging / "artifacts"
            with tarfile.open(result) as package:
                package.extractall(extracted, filter="data")
            require_output_directory(OUTPUT)
            artifacts = sorted(extracted.iterdir())
            stem = f"warp-sni-patcher-v{VERSION}-macos-{arguments.arch or 'universal'}"
            expected = {stem + suffix for suffix in (".dmg", ".zip", ".json", ".sha256")}
            if {path.name for path in artifacts} != expected or any(path.is_symlink() or not path.is_file() for path in artifacts):
                raise RuntimeError("The remote Mac did not return exactly the expected disk image, archive, and reports.")
            application = extracted / (stem + ".dmg")
            archive = extracted / (stem + ".zip")
            try:
                report = json.loads((extracted / (stem + ".json")).read_text(encoding="utf-8"))
                if (report["application"] != application.name or report["archive"] != archive.name
                        or report["application_bytes"] != application.stat().st_size
                        or report["application_sha256"] != sha256(application)
                        or report["archive_bytes"] != archive.stat().st_size
                        or report["archive_sha256"] != sha256(archive)):
                    raise ValueError("Artifact hashes or sizes do not match the remote build report.")
                manifest = verify_mac_archive(archive)
                if (report["archive_root"] != next(iter(manifest)).split("/")[0]
                        or report["archive_entry_count"] != len(manifest)
                        or report["archive_file_count"] != sum(not stat.S_ISDIR(mode) for mode, _ in manifest.values())):
                    raise ValueError("The Mac archive layout differs from its build report.")
            except (KeyError, TypeError, ValueError, zipfile.BadZipFile) as error:
                raise RuntimeError("Remote Mac artifact verification failed: " + str(error)) from error
            result_archive = copy_artifact(archive, OUTPUT)
            if arguments.details:
                for path in artifacts:
                    copy_artifact(path, DETAILS)
            return result_archive
        finally:
            # Delete only the exact fresh temporary workspace created above.
            # macOS aliases /var and /tmp through /private: compare resolved
            # paths on both sides before any recursive operation.
            cleanup = ("import os,pathlib,re,shutil,sys; p=pathlib.Path(sys.argv[1]); "
                       "base=pathlib.Path(os.environ.get('TMPDIR') or '/tmp').resolve(); resolved=p.resolve(); "
                       "(p.is_absolute() and not p.is_symlink() and resolved.parent == base "
                       "and re.fullmatch(r'warp-maui\\.[A-Za-z0-9]+', resolved.name)) "
                       "or sys.exit('Refusing to remove a path outside the Mac temporary workspace'); "
                       "shutil.rmtree(resolved)")
            subprocess.run(["ssh", "-o", "BatchMode=yes", host,
                            shlex.join(["python3", "-c", cleanup, remote])], check=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--platform", choices=("windows", "linux", "macos", "all"))
    selection.add_argument("--all", action="store_true", help="Build all three desktop platforms.")
    selection.add_argument("--windows-only", action="store_true", help="Build only the Windows executable.")
    selection.add_argument("--macos", action="store_true", help="Build only macOS (native, OSXCross, or SSH).")
    parser.add_argument("--mode", choices=("compact", "standalone"), help="Default: standalone. Compact Linux shares .NET 11.")
    parser.add_argument("--arch", choices=("x64", "arm64"), help="Default: host CPU; macOS defaults to universal.")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--test", action="store_true", help="Run managed fixture tests before publishing.")
    parser.add_argument("--details", action="store_true", help="Keep applications, reports, and checksums in .cache/build/details.")
    parser.add_argument("--sign-thumbprint", help="Windows Authenticode certificate-store thumbprint.")
    parser.add_argument("--mac-host", default=os.environ.get("WARP_MAC_HOST"), help="Mac with SSH, .NET 11, Xcode, and MAUI installed.")
    parser.add_argument("--mac-sign-identity", help="Existing Mac signing identity (otherwise ad-hoc signed).")
    parser.add_argument("--no-pause", "-nopause", "--batch", action="store_true", help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    if arguments.jobs < 1:
        parser.error("--jobs must be positive")
    selected = arguments.platform or ("windows" if arguments.windows_only else "macos" if arguments.macos else
                                      "all" if arguments.all or HOST == "windows" else HOST)
    targets = ("windows", "linux", "macos") if selected == "all" else (selected,)
    if arguments.mode == "compact" and any(target != "linux" for target in targets):
        parser.error("--mode compact applies to --platform linux; Windows and macOS use standalone deployment.")
    if arguments.test:
        run(["dotnet", "run", "--project", "tests", "-c", "Release"])
    failures = []
    for target in targets:
        try:
            publish(target, arguments)
        except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
            failures.append(target)
            print(f"{target} build failed: {error}", file=sys.stderr, flush=True)
    if failures:
        raise SystemExit("Build incomplete: " + ", ".join(failures))


if __name__ == "__main__":
    main()
