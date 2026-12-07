using System.ComponentModel;
using System.Diagnostics;
using AppKit;
using Foundation;
using Microsoft.Maui.Hosting;
using Microsoft.Maui.Platforms.MacOS.Platform;
using WarpPatcher.Core;

namespace WarpPatcher.Maui;

public static class Program
{
    public static void Main(string[] args)
    {
        args = args.Where(argument => !argument.StartsWith("-psn_", StringComparison.Ordinal)).ToArray();
        if (CliHost.TryRun(args)) return;
        if (ElevateInstalledTarget(args)) return;

        NSApplication.Init();
        NSApplication.SharedApplication.ActivationPolicy = NSApplicationActivationPolicy.Regular;
        using var applicationDelegate = new AppDelegate();
        NSApplication.SharedApplication.Delegate = applicationDelegate;
        // MainPage reads the patcher's options from Environment. AppKit does
        // not need to interpret --target or any hostname arguments.
        NSApplication.Main([]);
        App.CompletePendingOperation();
    }

    private static bool ElevateInstalledTarget(string[] args)
    {
        try
        {
            var target = Defaults.TargetPath;
            for (var index = 0; index + 1 < args.Length; index++)
                if (args[index] == "--target") { target = args[index + 1]; break; }

            if (!File.Exists(target) || !WarpService.IsInstalledTarget(target) || WarpService.IsElevated)
                return false;
            if (Environment.ProcessPath is not { } processPath) return false;
            var executable = new FileInfo(processPath);
            var path = executable.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? executable.FullName;
            var command = ShellQuote(path);
            foreach (var argument in args) command += " " + ShellQuote(argument);

            // Quote separately for the shell and AppleScript. Even paths and
            // arguments containing quotes or substitutions remain literal.
            var start = new ProcessStartInfo("/usr/bin/osascript") { UseShellExecute = false };
            start.ArgumentList.Add("-e");
            start.ArgumentList.Add("do shell script " + AppleScriptQuote(command) + " with administrator privileges");
            using var process = Process.Start(start);
            if (process is null) return false;
            process.WaitForExit();
            return process.ExitCode == 0;
        }
        catch (Exception error) when (error is Win32Exception or IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // A cancelled prompt leaves inspection and writable copies usable.
            // The core independently refuses unprivileged installed changes.
            return false;
        }
    }

    private static string ShellQuote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    private static string AppleScriptQuote(string value) => "\"" + value
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("\"", "\\\"", StringComparison.Ordinal)
        .Replace("\n", "\\n", StringComparison.Ordinal)
        .Replace("\r", "\\r", StringComparison.Ordinal) + "\"";
}

[Register("WarpPatcherAppDelegate")]
public sealed class AppDelegate : MacOSMauiApplication
{
    private readonly List<NSWindowDelegate> _windowDelegates = [];

    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();

    protected override void OnStarted()
    {
        base.OnStarted();
        foreach (var window in Windows)
        {
            if (window.Handler?.PlatformView is not NSWindow nativeWindow) continue;
            var guard = new OperationWindowDelegate(nativeWindow.Delegate);
            _windowDelegates.Add(guard);
            nativeWindow.Delegate = guard;
        }
    }

    public override NSApplicationTerminateReply ApplicationShouldTerminate(NSApplication sender)
        => App.ActiveOperation is { IsCompleted: false } ? NSApplicationTerminateReply.Cancel : NSApplicationTerminateReply.Now;

    public override bool ApplicationShouldTerminateAfterLastWindowClosed(NSApplication sender) => true;

    // The backend's delegate tracks window closure and releases its handlers.
    // Preserve those callbacks while blocking close during a file transaction.
    private sealed class OperationWindowDelegate(INSWindowDelegate? previous) : NSWindowDelegate
    {
        public override bool WindowShouldClose(NSObject sender)
            => App.ActiveOperation is not { IsCompleted: false } && (previous?.WindowShouldClose(sender) ?? true);

        public override void WillClose(NSNotification notification) => previous?.WillClose(notification);
    }
}
