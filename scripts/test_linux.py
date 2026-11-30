#!/usr/bin/env python3
"""Check a current Linux WARP binary and open the patcher GUI under Xvfb."""

import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from download import Package, download_package


WARP_VERSION = "2026.9.3927.0"
WARP_SIZE = 77130210
WARP_SHA256 = "cdd14ca7f7ee9935cbfc08dd3d2ce41d6f1dd390a10a1dc0b9091c2614a0ba13"


def run(*args):
    return subprocess.check_output(list(map(str, args)), text=True, stderr=subprocess.STDOUT, timeout=15)


def verify_warp_binary(exe, directory):
    package, checksum = download_package(Package(
        "jammy-intel", WARP_VERSION, "deb",
        "https://pkg.cloudflareclient.com/pool/jammy/main/c/cloudflare-warp/"
        f"cloudflare-warp_{WARP_VERSION}_amd64.deb", WARP_SIZE), directory)
    if checksum != WARP_SHA256:
        raise RuntimeError("Official WARP package checksum mismatch")
    extracted = directory / "warp-package"
    extracted.mkdir()
    subprocess.run(["dpkg-deb", "--extract", str(package), str(extracted)], check=True)
    source = extracted / "bin/warp-svc"
    if not source.is_file():
        raise RuntimeError("The official WARP package has no Linux service binary")
    original = source.read_bytes()
    target = directory / "warp-svc"
    target.write_bytes(original)
    registration = b"api.cloudflareclient.com."
    endpoints = (b"api.devices.cloudflare.com.", b"api.devices.fed.cloudflare.com.")
    masque = (b"consumer-masque.cloudflareclient.com", b"consumer-masque-proxy.cloudflareclient.com",
              b"zt-masque.cloudflareclient.com", b"zt-masque-proxy.cloudflareclient.com")
    expected_registration = original.count(registration)
    expected = sum(original.count(host) for host in endpoints)
    expected_masque = sum(original.count(host) for host in masque)
    if not expected or not expected_registration or not expected_masque:
        raise RuntimeError("The official WARP binary is missing expected endpoint literals")
    backup = Path(str(target) + ".bak")
    result = subprocess.run([str(exe), "patch", "--target", str(target),
                             "--sni", "speed.cloudflare.com", "--reg-api", "reg.example.com",
                             "--zt-api", "zt.example.com"], capture_output=True, text=True, timeout=240)
    if result.returncode:
        raise RuntimeError("Could not patch the official WARP binary: " + result.stdout + result.stderr)
    patched = target.read_bytes()
    if (patched.count(b"zt.example.com.") != expected or
            patched.count(b"reg.example.com.") != expected_registration or
            patched.count(b"speed.cloudflare.com") != original.count(b"speed.cloudflare.com") + expected_masque or
            any(host in patched for host in endpoints) or
            registration in patched or any(host in patched for host in masque) or
            not backup.is_file() or backup.read_bytes() != original):
        raise RuntimeError("The Linux WARP endpoint patch or original backup is incorrect")
    subprocess.run([str(exe), "restore", "--target", str(target)], check=True, capture_output=True, timeout=240)
    if target.read_bytes() != original or backup.exists():
        raise RuntimeError("The Linux WARP restore did not recover the exact original binary")
    print(f"PASS: WARP {WARP_VERSION} Linux endpoint patch and exact restore", flush=True)


def main():
    with tempfile.TemporaryDirectory() as directory:
        exe = Path(directory) / "warp-sni-patcher"
        with tarfile.open(sys.argv[1]) as archive:
            if archive.getnames() != [exe.name] or not archive.getmember(exe.name).isfile():
                raise RuntimeError("The Linux package must contain one executable")
            archive.extractall(directory, filter="data")
        verify_warp_binary(exe, Path(directory))
        needed = re.findall(r"Shared library: \[(.*?)\]", run("readelf", "-d", exe))
        if any(name.startswith(("libfltk", "libpng", "libjpeg")) for name in needed):
            raise RuntimeError("FLTK must be bundled and the icon must not require image libraries")
        if "not found" in run("ldd", exe):
            raise RuntimeError("A required system library is missing")
        if "inspect|patch|restore" not in run(exe, "--help") or "FLTK project" not in run(exe, "--licenses"):
            raise RuntimeError("The packaged CLI or FLTK notice is missing")
        print("Shared system libraries: " + ", ".join(needed), flush=True)
        app = subprocess.Popen([str(exe), "--gui", "--target", str(Path(directory) / "uninstalled-warp")],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if app.poll() is not None:
                    raise RuntimeError("GUI exited before opening: " + app.communicate()[1])
                window = subprocess.run(["xdotool", "search", "--onlyvisible", "--class", "^warp-sni-patcher$"],
                                        capture_output=True, text=True, timeout=5)
                if window.returncode == 0:
                    # Escape closes the window before a separate key-up can reach it.
                    run("xdotool", "keydown", "--window", window.stdout.splitlines()[0], "Escape")
                    _, errors = app.communicate(timeout=10)
                    if app.returncode != 0:
                        raise RuntimeError("GUI did not close cleanly: " + errors)
                    print("PASS: bundled FLTK, packaged CLI, GUI startup and close", flush=True)
                    return
                time.sleep(0.1)
            raise RuntimeError("GUI window did not appear")
        finally:
            if app.poll() is None:
                os.killpg(app.pid, signal.SIGKILL)
                app.communicate()


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(error.output)
