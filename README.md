# WARP SNI Patcher

Change the host names used by Cloudflare WARP on Windows, macOS, and Linux.

## Use

1. Install Cloudflare WARP.
2. Download and unpack the release for your system from [Releases](https://github.com/Sketchystan1/warp-sni-patcher/releases/latest).
3. Run the patcher as administrator:
   - Windows: open `warp-sni-patcher.exe`.
   - macOS: open `warp-sni-patcher.app`.
   - Linux: run `sudo ./warp-sni-patcher --gui`.
4. Choose what to change, then click **Patch**.

Click **Restore** to undo the patch. Keep the `.bak` file; Restore needs it. Patch again after a WARP update.

On macOS, run `warp-cli registration delete` before Patch or Restore. Sign in again afterward.

Linux needs X11 or XWayland and system libraries compatible with Ubuntu 22.04.
