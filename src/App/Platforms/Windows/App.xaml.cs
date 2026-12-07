using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Maui;
using Microsoft.Maui.Hosting;
using Microsoft.UI.Dispatching;
using WarpPatcher.Core;

namespace WarpPatcher.Maui.WinUI;

public partial class App : MauiWinUIApplication
{
    public App()
    {
        UnhandledException += (_, args) => StartupDiagnostics.Fail(args.Exception);
        StartupDiagnostics.Record("Creating WinUI application.");
        var target = MainPage.ReadArgument("--target") ?? Defaults.TargetPath;
        if (WarpService.IsInstalledTarget(target) && !WarpService.IsElevated)
        {
            try
            {
                var startInfo = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
                foreach (var argument in Environment.GetCommandLineArgs().Skip(1)) startInfo.ArgumentList.Add(argument);
                Process.Start(startInfo)?.Dispose();
                Environment.Exit(0);
            }
            catch (Win32Exception exception) when (exception.NativeErrorCode == 1223)
            {
                // Cancelling elevation leaves the application usable for inspection.
            }
        }
        InitializeComponent();
    }

    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();

    protected override void OnLaunched(Microsoft.UI.Xaml.LaunchActivatedEventArgs args)
    {
        try
        {
            StartupDiagnostics.Record("Creating desktop window.");
            base.OnLaunched(args);
            StartupDiagnostics.Record("Desktop window created.");
        }
        catch (Exception exception)
        {
            StartupDiagnostics.Fail(exception);
        }
    }
}

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // CLI commands do not need a WinUI dispatcher or graphical resources.
        if (CliHost.TryRun(args)) return Environment.ExitCode;

        StartupDiagnostics.Begin();
        AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
            StartupDiagnostics.Fail(eventArgs.ExceptionObject as Exception
                ?? new InvalidOperationException(eventArgs.ExceptionObject.ToString()));
        try
        {
            WinRT.ComWrappersSupport.InitializeComWrappers();
            Microsoft.UI.Xaml.Application.Start(parameter =>
            {
                try
                {
                    var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
                    SynchronizationContext.SetSynchronizationContext(context);
                    _ = new App();
                }
                catch (Exception exception)
                {
                    StartupDiagnostics.Fail(exception);
                }
            });
            return Environment.ExitCode;
        }
        catch (Exception exception)
        {
            StartupDiagnostics.Fail(exception);
            return 1;
        }
    }
}

internal static class StartupDiagnostics
{
    private static string? logPath;
    private static int reported;

    internal static void Begin()
    {
        try
        {
            var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WARP SNI Patcher", "Logs");
            Directory.CreateDirectory(directory);
            logPath = Path.Combine(directory, "startup.log");
            File.WriteAllText(logPath, $"{DateTimeOffset.UtcNow:O} WARP SNI Patcher {typeof(App).Assembly.GetName().Version}\n"
                + $"Executable: {Environment.ProcessPath}\nResources: {AppContext.BaseDirectory}\n");
        }
        catch (Exception)
        {
            // Diagnostics must not prevent an otherwise valid launch.
        }
        Record("Starting graphical application.");
    }

    internal static void Record(string message)
    {
        try
        {
            if (logPath is not null) File.AppendAllText(logPath, $"{DateTimeOffset.UtcNow:O} {message}\n");
        }
        catch (Exception) { }
    }

    internal static void Fail(Exception exception)
    {
        if (Interlocked.Exchange(ref reported, 1) != 0) return;
        Record("Startup failed: " + exception);
        try { Console.Error.WriteLine(exception); }
        catch (Exception) { }
        var details = logPath is not null && File.Exists(logPath)
            ? "\n\nDetails were saved to:\n" + logPath
            : "\n\n" + exception.Message;
        MessageBox(IntPtr.Zero, "WARP SNI Patcher could not open its window." + details,
            "WARP SNI Patcher — startup failed", 0x00000010 | 0x00002000 | 0x00010000);
        Environment.Exit(1);
    }

    [DllImport("user32.dll", EntryPoint = "MessageBoxW", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr window, string text, string caption, uint type);
}
