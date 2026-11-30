#!/usr/bin/env python3
"""Install, patch, connect, and restore real WARP on a disposable macOS Actions runner."""

import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import struct
import subprocess
import sys
import time
import zipfile

from download import Package, download_package

VERSION = "2026.8.2115.0"
SHA256 = "1b81c512e9ac1fa28c63f28ff031d2244c6a23fd8c8d500fae14f38938faea5d"
RESOURCES = Path("/Applications/Cloudflare WARP.app/Contents/Resources")
DAEMON = RESOURCES / "CloudflareWARP"
CLI = RESOURCES / "warp-cli"
PATCHER = Path(".cache/macos-smoke/warp-sni-patcher.app/Contents/MacOS/warp-sni-patcher").resolve()


def run(*args, check=True, timeout=60, show=False):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True,
                            errors="replace", timeout=timeout)
    if show:
        print(result.stdout + result.stderr, flush=True)
    if check and result.returncode:
        raise RuntimeError(f"{Path(str(args[0])).name} {args[1]} failed ({result.returncode}): "
                           + result.stdout + result.stderr)
    return result


def cli(*args, **kwargs):
    return run(CLI, "--accept-tos", *args, **kwargs)


def wait_ready():
    for _ in range(30):
        result = cli("status", check=False, timeout=5)
        if result.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("Installed WARP daemon did not answer warp-cli")


def connected(phase):
    cli("connect")
    deadline = time.monotonic() + 60
    status = ""
    while time.monotonic() < deadline:
        status = cli("status", check=False, timeout=5).stdout
        if "Registration Missing" in status:
            raise RuntimeError(f"{phase}: {status.strip()}")
        if "Connected" in status and "Disconnected" not in status:
            trace = run("curl", "--silent", "--show-error", "--max-time", "10",
                        "https://www.cloudflare.com/cdn-cgi/trace", check=False, timeout=15)
            if "warp=on" in trace.stdout or "warp=plus" in trace.stdout:
                print(f"{phase}: tunnel connected; HTTPS trace confirms WARP routing", flush=True)
                return
        time.sleep(2)
    raise RuntimeError(f"{phase}: tunnel did not carry HTTPS traffic; {status.strip()}")


def registration_diagnostics():
    # Report known error markers only, never registration records, tokens or IPs.
    print("Console user: " + run("stat", "-f", "%Su", "/dev/console").stdout.strip(), flush=True)
    logs = ""
    for path in Path("/Library/Application Support/Cloudflare").glob("cfwarp_service_log*"):
        logs += run("sudo", "tail", "-n", "2000", path, check=False).stdout
    for marker in ("Failed to load Registration", "Error reading reg cache file",
                   "Failed to store active registration to cache", "Failed to open key for mTLS",
                   "Failed to get certificate from identity", "Keychain not found",
                   "unable to determine the last active user", "Local config file missing or corrupted",
                   "Invalidating cached registration", "registration to cache"):
        for line in logs.splitlines():
            if marker in line:
                # Disposable test-account logs only; remove identifiers and credential-shaped values.
                line = re.sub(r"https?://\S+|[A-Za-z0-9_+/=-]{24,}", "[redacted]", line)
                print("Daemon diagnostic: " + line[line.index(marker):][:500], flush=True)


def signature():
    run("codesign", "--verify", "--strict", "--all-architectures", DAEMON)
    return run("codesign", "--display", "--verbose=4", DAEMON).stderr


def signing_guard(action):
    before = digest(DAEMON)
    result = run("sudo", PATCHER, action, timeout=120, check=False)
    if result.returncode != 1 or "Remove WARP registration before" not in result.stdout:
        raise RuntimeError(f"{action} did not protect the existing registration")
    if digest(DAEMON) != before or "Connected" not in cli("status").stdout:
        raise RuntimeError("Signing guard modified the daemon or interrupted its connection")
    print(f"{action}: existing registration and connection preserved by signing guard", flush=True)


def restart():
    run("sudo", "launchctl", "kickstart", "-k",
        "system/com.cloudflare.1dot1dot1dot1.macos.warp.daemon")
    wait_ready()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("This destructive integration test requires a disposable macOS Actions runner")
    print(f"Testing WARP {VERSION} on macOS {platform.mac_ver()[0]} {platform.machine()}", flush=True)
    sip = run("/usr/bin/csrutil", "status", show=True)
    if "enabled" not in sip.stdout:
        if platform.machine() != "x86_64" or "disabled" not in sip.stdout:
            raise RuntimeError("Expected SIP to be enabled on this runner so the test covers SIP-on patching")
        print("::warning::SIP is disabled on this Intel runner; SIP-enabled coverage requires the ARM runner.", flush=True)
    archives = list(Path(".cache/native").glob("warp-sni-patcher-*-macos.zip"))
    if len(archives) != 1:
        raise RuntimeError("Expected exactly one macOS package")
    with zipfile.ZipFile(archives[0]) as archive:
        app_executable = "warp-sni-patcher.app/Contents/MacOS/warp-sni-patcher"
        app_plist = "warp-sni-patcher.app/Contents/Info.plist"
        files = {entry.filename for entry in archive.infolist() if not entry.is_dir()}
        if files != {app_executable, app_plist}:
            raise RuntimeError("The macOS ZIP must contain only the app bundle")
        if archive.getinfo(app_executable).external_attr >> 16 & 0o777 != 0o755:
            raise RuntimeError("The bundled executable must have mode 0755")
        executable = archive.read(app_executable)
        plist = archive.read(app_plist)
        if plistlib.loads(plist).get("CFBundleExecutable") != "warp-sni-patcher":
            raise RuntimeError("The app bundle must name the packaged executable in Info.plist")
        PATCHER.parent.mkdir(parents=True, exist_ok=True)
        PATCHER.write_bytes(executable)
        (PATCHER.parent.parent / "Info.plist").write_bytes(plist)
    PATCHER.chmod(0o755)
    run("codesign", "--verify", "--strict", "--all-architectures", PATCHER)
    pkg_path = Path(".cache") / f"Cloudflare_WARP_{VERSION}.pkg"
    if pkg_path.is_file() and digest(pkg_path) == SHA256:
        package = pkg_path
    else:
        package, _ = download_package(Package("macos", VERSION, "pkg",
            f"https://downloads.cloudflareclient.com/v1/download/macos/version/{VERSION}"), Path(".cache"), force=True, retries=4)
    if digest(package) != SHA256:
        raise RuntimeError("Official WARP package checksum mismatch")
    run("sudo", "installer", "-pkg", package, "-target", "/", timeout=180, show=True)
    original = digest(DAEMON)
    backup = Path(str(DAEMON) + ".bak")
    try:
        if "TeamIdentifier=68WVV388M8" not in signature():
            raise RuntimeError("Unexpected original daemon signer")
        wait_ready()
        cli("registration", "new", timeout=90)
        cli("tunnel", "protocol", "set", "MASQUE")
        connected("Original")
        restart()
        connected("Original after restart")
        signing_guard("patch")
        cli("disconnect")
        cli("registration", "delete")
        run("sudo", PATCHER, "patch", timeout=120, show=True)
        if digest(backup) != original or digest(DAEMON) == original:
            raise RuntimeError("Patch or original backup is incorrect")
        signed = signature()
        if "Signature=adhoc" not in signed or "TeamIdentifier=not set" not in signed:
            raise RuntimeError("Expected an ad-hoc signature without Cloudflare's signing identity")
        wait_ready()
        cli("registration", "new", timeout=90)
        connected("Patched")
        restart()
        connected("Patched after restart")
        signing_guard("restore")
        cli("disconnect")
        cli("registration", "delete")
        run("sudo", PATCHER, "restore", timeout=120, show=True)
        if digest(DAEMON) != original or backup.exists():
            raise RuntimeError("Restore did not recover the exact original daemon")
        if "TeamIdentifier=68WVV388M8" not in signature():
            raise RuntimeError("Restore did not recover Cloudflare's signature")
        cli("registration", "new", timeout=90)
        connected("Restored")

        # Zero Trust endpoints: replace api.devices.cloudflare.com (and the federal
        # variant) in place and verify daemon health, then restore. The test
        # hostname does not serve an API; enrollment needs a real organization
        # and a working replacement endpoint.
        cli("disconnect")
        cli("registration", "delete")
        zt_host = "api.devices.example.com"
        before = DAEMON.read_bytes()
        expected = sum(before.count(host) for host in (
            b"api.devices.cloudflare.com.", b"api.devices.fed.cloudflare.com."))
        run("sudo", PATCHER, "patch", "--zt-api", zt_host, timeout=120, show=True)
        data = DAEMON.read_bytes()
        if expected == 0 or data.count((zt_host + ".").encode()) != expected:
            raise RuntimeError("Zero Trust endpoints were not patched into the daemon")
        if b"api.devices.cloudflare.com." in data or b"api.devices.fed.cloudflare.com." in data:
            raise RuntimeError("Zero Trust endpoints remained after patching")
        original_lengths = struct.pack("<QQQ", 25, 27, 31)
        patched_lengths = struct.pack("<QQQ", 25, len(zt_host) + 1, len(zt_host) + 1)
        if (data.count(patched_lengths) != before.count(original_lengths) or
                original_lengths in data):
            raise RuntimeError("Zero Trust endpoint lengths were not updated in every architecture")
        if "Signature=adhoc" not in signature():
            raise RuntimeError("Expected an ad-hoc signature after the Zero Trust patch")
        wait_ready()
        run("sudo", PATCHER, "restore", timeout=120, show=True)
        if digest(DAEMON) != original or backup.exists():
            raise RuntimeError("Restore did not recover the exact original daemon after the Zero Trust test")
        if "TeamIdentifier=68WVV388M8" not in signature():
            raise RuntimeError("Restore did not recover Cloudflare's signature after the Zero Trust test")
        wait_ready()
        cli("registration", "new", timeout=90)
        connected("Restored after Zero Trust patch")
        print("PASS: registration, MASQUE tunnel, ad-hoc signing, Zero Trust endpoints, and exact signed restore", flush=True)
    except Exception:
        registration_diagnostics()
        raise
    finally:
        cli("disconnect", check=False)
        cli("registration", "delete", check=False)
        if backup.exists():
            run("sudo", PATCHER, "restore", timeout=120, show=True, check=False)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr, flush=True)
        sys.exit(1)
