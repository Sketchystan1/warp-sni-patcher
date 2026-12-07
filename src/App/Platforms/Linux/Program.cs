using Microsoft.Maui.Hosting;
using Microsoft.Maui.Platforms.Linux.Gtk4.Platform;
using System.Runtime.Versioning;

[assembly: SupportedOSPlatform("linux")]

namespace WarpPatcher.Maui;

public sealed class Program : GtkMauiApplication
{
    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();

    public static void Main(string[] args)
    {
        if (CliHost.TryRun(args)) return;
        var application = new Program();
        // The patcher's command-line flags are read by MainPage, not GTK.
        application.Run([]);
        App.CompletePendingOperation();
    }
}
