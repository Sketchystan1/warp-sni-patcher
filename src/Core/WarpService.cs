using System.Runtime.InteropServices;

namespace WarpPatcher.Core;

/// <summary>Preserves the daemon and tunnel state around a validated file transaction.</summary>
public sealed class WarpService(Action<string>? log = null)
{
    private readonly Action<string> _log = log ?? (_ => { });
    private static readonly SemaphoreSlim OperationGate = new(1, 1);
    private const string MacService = "system/com.cloudflare.1dot1dot1dot1.macos.warp.daemon";
    private const string MacPlist = "/Library/LaunchDaemons/com.cloudflare.1dot1dot1dot1.macos.warp.daemon.plist";

    public static bool IsInstalledTarget(string target)
    {
        if (string.IsNullOrWhiteSpace(target)) return false;
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(CanonicalPath(target), CanonicalPath(Defaults.TargetPath), comparison);
    }

    public static bool IsElevated => OperatingSystem.IsWindows() ? WindowsWarpService.IsElevated() : GetEffectiveUserId() == 0;

    public async Task RunAsync(PatchOptions options, bool restore = false, CancellationToken cancellationToken = default)
    {
        await OperationGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var files = new PatchFileService(_log);
            // Binary validation and version matching happen before any network
            // or daemon change. A malformed file leaves the service untouched.
            var operation = await Task.Run(() => files.Prepare(options, restore), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsInstalledTarget(options.TargetPath))
            {
                await Task.Run(() => files.Apply(operation), cancellationToken).ConfigureAwait(false);
                _log("Done!");
                return;
            }
            if (!IsElevated) throw new UnauthorizedAccessException("Run WARP SNI Patcher as Administrator/root to change the installed WARP service.");
            var cli = FindWarpCli(operation.Target);
            if (ServicePlatform.IsMac) await CheckMacRegistrationAsync(cli, cancellationToken).ConfigureAwait(false);
            var running = await IsServiceRunningAsync(cancellationToken).ConfigureAwait(false);
            var connected = await IsTunnelConnectedAsync(cli, cancellationToken).ConfigureAwait(false);
            var serviceTouched = false;
            var disconnected = false;
            var applied = false;
            Exception? failure = null;
            try
            {
                if (connected && cli is not null)
                {
                    _log("Disconnecting...");
                    // Set the flag before the command: timeout/cancellation may
                    // occur after warp-cli has already disconnected the tunnel.
                    disconnected = true;
                    (await ProcessRunner.RunAsync(cli, ["disconnect"], cancellationToken).ConfigureAwait(false))
                        .EnsureSuccess("Could not disconnect WARP; target unchanged.");
                }
                if (running)
                {
                    serviceTouched = true;
                    _log("Stop service...");
                    await SetServiceRunningAsync(false, cli, cancellationToken).ConfigureAwait(false);
                }
                cancellationToken.ThrowIfCancellationRequested();
                // Once a transaction begins, let it finish. Cancellation still
                // restores service/tunnel intent through the recovery below.
                await Task.Run(() => files.Apply(operation)).ConfigureAwait(false);
                applied = true;
            }
            catch (Exception error) { failure = error; }

            if (running && serviceTouched)
            {
                try
                {
                    _log("Start service...");
                    await SetServiceRunningAsync(true, cli, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception startupError)
                {
                    // An ad-hoc macOS daemon may be rejected despite a valid
                    // signature. Restore the original before trying launchd again.
                    if (ServicePlatform.IsMac && applied && !restore)
                    {
                        _log("Startup failed; restoring backup...");
                        try
                        {
                            await SetServiceRunningAsync(false, cli, CancellationToken.None).ConfigureAwait(false);
                            await Task.Run(() => files.Restore(options.TargetPath)).ConfigureAwait(false);
                            await SetServiceRunningAsync(true, cli, CancellationToken.None).ConfigureAwait(false);
                            applied = false;
                        }
                        catch (Exception rollbackError) { _log("[!] Automatic restore failed: " + rollbackError.Message); }
                    }
                    failure = failure is null ? startupError : new AggregateException(failure, startupError);
                }
            }
            if (connected && disconnected && cli is not null)
            {
                try
                {
                    _log("Reconnecting...");
                    (await ProcessRunner.RunAsync(cli, ["connect"], CancellationToken.None).ConfigureAwait(false))
                        .EnsureSuccess("Could not reconnect WARP. Reconnect using the Cloudflare WARP app.");
                    if (ServicePlatform.IsMac)
                        await WaitUntilAsync(() => IsTunnelConnectedAsync(cli, CancellationToken.None), "WARP did not reconnect. Check the Cloudflare WARP app.", CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception reconnectError) { failure = failure is null ? reconnectError : new AggregateException(failure, reconnectError); }
            }
            if (failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
            _log("Done!");
        }
        finally { OperationGate.Release(); }
    }

    private static string CanonicalPath(string path)
    {
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full)!;
        var current = root;
        foreach (var part in full[root.Length..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
        {
            if (part.Length == 0) continue;
            current = Path.Combine(current, part);
            FileSystemInfo info = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
            if (info.LinkTarget is not null) current = info.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? current;
        }
        return Path.TrimEndingDirectorySeparator(current);
    }

    private static string? FindWarpCli(string target)
    {
        var name = OperatingSystem.IsWindows() ? "warp-cli.exe" : "warp-cli";
        var sibling = Path.Combine(Path.GetDirectoryName(target)!, name);
        if (File.Exists(sibling)) return sibling;
        if (ServicePlatform.IsMac)
        {
            foreach (var path in new[] { "/Applications/Cloudflare WARP.app/Contents/Resources/warp-cli", "/usr/local/bin/warp-cli", "/opt/homebrew/bin/warp-cli" })
                if (File.Exists(path)) return path;
        }
        else if (!OperatingSystem.IsWindows())
        {
            foreach (var path in new[] { "/usr/bin/warp-cli", "/usr/local/bin/warp-cli" })
                if (File.Exists(path)) return path;
        }
        return null;
    }

    private static async Task CheckMacRegistrationAsync(string? cli, CancellationToken token)
    {
        if (cli is null) throw new InvalidOperationException("warp-cli is required to check registration before changing the macOS daemon signature.");
        var result = await ProcessRunner.RunAsync(cli, ["registration", "show"], token).ConfigureAwait(false);
        if (result.Success) throw new InvalidOperationException("Remove WARP registration before Patch or Restore: warp-cli registration delete. Register again afterward (personal WARP: warp-cli registration new).");
        if (!new[] { "registration missing", "registration not found", "not registered", "no registration" }.Any(text => result.Output.Contains(text, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("Could not verify that WARP registration is absent. Start the WARP daemon and run warp-cli registration show before patching.");
    }

    private static async Task<bool> IsTunnelConnectedAsync(string? cli, CancellationToken token)
    {
        if (cli is null) return false;
        var result = await ProcessRunner.RunAsync(cli, ["status"], token).ConfigureAwait(false);
        return result.Success && result.Output.Contains("Connected", StringComparison.OrdinalIgnoreCase) &&
               !result.Output.Contains("Disconnected", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<bool> IsServiceRunningAsync(CancellationToken token)
    {
        if (OperatingSystem.IsWindows()) return WindowsWarpService.IsRunning();
        if (ServicePlatform.IsMac)
        {
            var loaded = await ProcessRunner.RunAsync("/bin/launchctl", ["print", MacService], token).ConfigureAwait(false);
            return loaded.Success || (await ProcessRunner.RunAsync("/usr/bin/pgrep", ["-x", "CloudflareWARP"], token).ConfigureAwait(false)).Success;
        }
        var systemctl = await ProcessRunner.RunAsync("/usr/bin/systemctl", ["is-active", "--quiet", "warp-svc"], token).ConfigureAwait(false);
        if (systemctl.Success) return true;
        return (await ProcessRunner.RunAsync("/usr/bin/pgrep", ["-x", "warp-svc"], token).ConfigureAwait(false)).Success;
    }

    private static async Task SetServiceRunningAsync(bool running, string? cli, CancellationToken token)
    {
        if (OperatingSystem.IsWindows())
        {
            await WindowsWarpService.SetRunningAsync(running, token).ConfigureAwait(false);
            return;
        }
        if (ServicePlatform.IsMac)
        {
            var loaded = (await ProcessRunner.RunAsync("/bin/launchctl", ["print", MacService], token).ConfigureAwait(false)).Success;
            if (!running)
            {
                if (loaded) (await ProcessRunner.RunAsync("/bin/launchctl", ["bootout", "system", MacPlist], token).ConfigureAwait(false)).EnsureSuccess("Could not unload the WARP daemon.");
                if ((await ProcessRunner.RunAsync("/usr/bin/pgrep", ["-x", "CloudflareWARP"], token).ConfigureAwait(false)).Success)
                    (await ProcessRunner.RunAsync("/usr/bin/pkill", ["-TERM", "-x", "CloudflareWARP"], token).ConfigureAwait(false)).EnsureSuccess("Could not stop the WARP daemon.");
                await WaitUntilAsync(async () => !(await ProcessRunner.RunAsync("/usr/bin/pgrep", ["-x", "CloudflareWARP"], token).ConfigureAwait(false)).Success,
                    "WARP daemon took too long to stop.", token).ConfigureAwait(false);
            }
            else
            {
                if (!loaded) (await ProcessRunner.RunAsync("/bin/launchctl", ["bootstrap", "system", MacPlist], token).ConfigureAwait(false)).EnsureSuccess("Could not load the WARP daemon.");
                (await ProcessRunner.RunAsync("/bin/launchctl", ["kickstart", MacService], token).ConfigureAwait(false)).EnsureSuccess("Could not start the WARP daemon.");
                var readyPolls = 0;
                await WaitUntilAsync(async () =>
                {
                    var ready = cli is not null && (await ProcessRunner.RunAsync(cli, ["status"], token).ConfigureAwait(false)).Success;
                    readyPolls = ready ? readyPolls + 1 : 0;
                    return readyPolls >= 4;
                }, "WARP daemon did not become ready.", token).ConfigureAwait(false);
            }
            return;
        }
        (await ProcessRunner.RunAsync("/usr/bin/systemctl", [running ? "start" : "stop", "warp-svc"], token).ConfigureAwait(false))
            .EnsureSuccess("Could not " + (running ? "start" : "stop") + " warp-svc. A systemd-managed WARP installation is required.");
        await WaitUntilAsync(async () => await IsServiceRunningAsync(token).ConfigureAwait(false) == running,
            "warp-svc took too long to " + (running ? "start." : "stop."), token).ConfigureAwait(false);
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> ready, string timeoutMessage, CancellationToken token)
    {
        var deadline = Environment.TickCount64 + 30000;
        while (!await ready().ConfigureAwait(false))
        {
            if (Environment.TickCount64 >= deadline) throw new TimeoutException(timeoutMessage);
            await Task.Delay(500, token).ConfigureAwait(false);
        }
    }

    [DllImport("libc", EntryPoint = "geteuid", ExactSpelling = true)]
    private static extern uint GetEffectiveUserId();
}

internal static class ServicePlatform
{
    internal static bool IsMac => OperatingSystem.IsMacOS();
}
