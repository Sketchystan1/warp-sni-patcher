# WARP SNI Patcher

Change Cloudflare WARP's SNI and API hostnames on Windows, Linux, and macOS.

## Use

1. Install Cloudflare WARP.
2. Download the package for your system from [Releases](https://github.com/Sketchystan1/warp-sni-patcher/releases/latest) and extract it.
3. Start the patcher:

   - **Windows:** open `warp-sni-patcher.exe` and allow administrator access.
   - **macOS:** open `warp-sni-patcher.app` and enter an administrator password when asked. The same app supports [Terminal commands](#macos).
   - **Linux:** open a terminal in the extracted folder and run `sudo ./warp-sni-patcher --gui`.

4. Each patch has its own checkbox and hostname field:

   | Checkbox | What it replaces | Default |
   |---|---|---|
   | MASQUE SNI | The tunnel's MASQUE TLS hostnames (`consumer-masque` / `zt-masque` ...) | `speed.cloudflare.com` |
   | Registration API | The consumer registration API `api.cloudflareclient.com` | `api.devices.cloudflare.com` |
   | Zero Trust API | The Zero Trust endpoints `api.devices.cloudflare.com` and `api.devices.fed.cloudflare.com` | empty (uses the registration hostname) |

   Uncheck a box to leave that part of the binary untouched. Click **Patch**.

Click **Restore** to undo the patch. Keep the `.bak` backup file; Restore needs it. WARP updates replace the binary and undo the patch — run Patch again after an update.

For command-line use, run `./warp-sni-patcher --help` (`--sni`, `--reg-api`, `--zt-api`). On macOS, use the [executable inside the app](#macos).

## Zero Trust

WARP 2026.6 and later use `api.devices.cloudflare.com` for Zero Trust device registration and settings. This is the expected endpoint, as documented in Cloudflare's [firewall requirements](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/).

Browser sign-in and device enrollment are separate steps. Enrollment uses an HTTPS connection outside the WARP tunnel, so a successful browser login does not prove that the daemon can reach the device API. If that connection is blocked, the app can still show **Rejected**. Changing the MASQUE SNI does not unblock this connection.

The default **Registration API** patch only replaces the consumer endpoint `api.cloudflareclient.com`; it leaves the Zero Trust endpoints untouched. Checking **Zero Trust API** with `api.devices.cloudflare.com` also leaves the normal device endpoint at the same hostname. To replace the Zero Trust endpoints, check **Zero Trust API** and supply a working alternative API hostname.

The replacement hostname must serve the appropriate Cloudflare API; changing the name alone does not make an arbitrary domain work. A proxy must preserve the API behavior, and some requests may require client certificates (mTLS), which a basic HTTP proxy cannot forward. Full Zero Trust enrollment with a replacement API is not covered by CI.

On Linux and macOS, when changing the Zero Trust endpoints, uncheck **Registration API** or use a registration hostname of at most 25 ASCII bytes. Longer registration hostnames can only reuse an existing endpoint that stays unchanged.

For the macOS [v1.2.0 login report](https://github.com/Sketchystan1/warp-sni-patcher/issues/1), API reachability and Keychain access both need checking. Patching replaces Cloudflare's signing identity, so an existing registration may become inaccessible; restoring can make the old login visible again. Remove the registration before Patch or Restore, as described below, and enroll again **after patching**, using another VPN or network if the device API is blocked. To keep the APIs as shipped, restore first and then select only **MASQUE SNI**, or run:

```
sudo ./warp-sni-patcher.app/Contents/MacOS/warp-sni-patcher patch --sni speed.cloudflare.com
```

Re-enrollment over a reachable network is a recovery step; continued API access is still needed for settings and registration renewal. The reported Zero Trust login failure has not been reproduced or verified as fixed by this project.

If the browser part of the login is what gets blocked, skip it: complete the team login in any browser that can reach it, view the final page's source, copy the `com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=...` refresh URL, then run:

```
warp-cli registration token "com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=<token>"
```

This bypasses the browser callback only; the daemon still needs access to the device API to finish enrollment. See Cloudflare's [manual deployment doc](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/manual-deployment/) for details; tokens expire quickly (a `401` may mean the token has expired).

## macOS

The macOS download contains one app for both graphical and command-line use. Double-click `warp-sni-patcher.app` to open the GUI, or run its executable directly from the extracted folder:

```sh
./warp-sni-patcher.app/Contents/MacOS/warp-sni-patcher --help
sudo ./warp-sni-patcher.app/Contents/MacOS/warp-sni-patcher patch --sni speed.cloudflare.com
```

The bundled executable supports `inspect`, `patch`, and `restore`. Use `sudo` to patch or restore installed WARP.

- Before Patch or Restore, run `warp-cli registration delete`. Afterward, run `warp-cli registration new`, or sign in again for Zero Trust. Keychain credentials belong to the signature that created them, and patching replaces Cloudflare's signature with an ad-hoc one.
- Use WARP's default tunnel mode; PacketTunnel is not supported (it requires Cloudflare's vendor certificate).
- SIP can stay on. The macOS integration test requires SIP to be enabled when checking patch, restore, and tunnel connectivity.
- The download is unsigned, so Gatekeeper may block it on first run. Allow it in **System Settings → Privacy & Security**, or clear the quarantine flag after extracting: `xattr -dr com.apple.quarantine warp-sni-patcher.app`.

**Linux:** Needs an X11/XWayland desktop and system libraries compatible with Ubuntu 22.04.
