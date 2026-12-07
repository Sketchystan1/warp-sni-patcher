# WARP SNI Patcher

Change Cloudflare WARP hostnames on Windows, macOS, and Linux.
The C# app includes a GUI, CLI, and license notices.

## Use

1. Install Cloudflare WARP and unpack the ZIP for your system.
2. Open the Windows EXE or move the Mac app to Applications. On Linux, run
   `chmod +x warp-sni-patcher`, then `sudo ./warp-sni-patcher`.
3. Choose the hostnames and click **Patch**. Use **Restore** to undo changes.

Allow the system administrator prompt. On macOS, run
`warp-cli registration delete` before Patch or Restore, then sign in again.
Keep `<target>.bak` and `<target>.bak.sha256` together. Patch again after WARP updates.

Windows needs Windows 10 1809+. macOS needs macOS 14+.
Linux needs GTK 4.12+, libgdk-pixbuf-2.0, and a Wayland/X11 desktop
(Ubuntu 24.04+). The apps include .NET. Mac AppKit and Linux GTK support are experimental.

```text
warp-sni-patcher inspect --target /path/to/warp-svc
warp-sni-patcher patch --target /path/to/warp-svc --sni speed.cloudflare.com
warp-sni-patcher restore --target /path/to/warp-svc
warp-sni-patcher --licenses
```

## Build

Install Python 3.12+ and the .NET 11 SDK. On Windows, also run
`dotnet workload install maui-windows`.

```powershell
.\build.bat --test                 # All three systems; Mac needs WSL setup below
.\build.bat --windows-only         # Windows only
.\build.bat --platform linux       # Linux; can also build from Windows
```

On Linux, use `python3 scripts/build.py --platform linux`.
On a Mac, install Xcode 27.2 and `dotnet workload install macos maui`, then run
`python3 scripts/build.py --platform macos`. Use `--mac-host` to build over SSH.

Builds save one ZIP per system in `build/`: a Windows EXE, Linux executable,
or universal Mac app. `--details` keeps CI files in `.cache/build/details/`.
Windows builds Linux with its .NET SDK; only the Mac cross-build needs WSL.

### Fresh WSL

A fresh WSL cannot build the Mac app yet. Use x64 Ubuntu 24.04 and install
Python 3.12+, build-essential, CMake, Git, patch, xz-utils, bzip2, cpio,
zlib1g-dev, and hfsprogs. Install Clang 23 and LLD 23.1.3+.
Build OSXCross with `BUILD_FLAVOR=llvm ENABLE_REPLACEMENT_LIPO=1` and a genuine
macOS 27.2+ SDK from Xcode. See the exact setup in the
[build workflow](.github/workflows/build.yml).

Set these to Linux paths in PowerShell before building:

```powershell
$env:OSXCROSS_ROOT = "/opt/osxcross"
$env:OSXCROSS_SDKROOT = "/opt/osxcross/SDK/MacOSX27.2.sdk"
.\build.bat --macos --jobs 2
```

The Mac builder downloads its .NET SDK, MAUI workloads, and packaging tools
to `~/.cache/warp-sni-patcher/macos`. OSXCross and the Apple SDK need manual setup.
To build Linux directly in WSL, also install the .NET 11 SDK.

## Test

```text
dotnet run --project tests -c Release
python -B -m unittest discover -s tests -p test_release.py
```
