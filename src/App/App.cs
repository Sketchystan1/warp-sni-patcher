using Microsoft.Maui;
using Microsoft.Maui.Controls;

namespace WarpPatcher.Maui;

public sealed class App : Application
{
    internal static Task? ActiveOperation { get; set; }

    internal static void CompletePendingOperation()
    {
        try { ActiveOperation?.GetAwaiter().GetResult(); }
        catch (Exception) { /* The operation's normal error handler reports failures. */ }
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var page = new MainPage();
        var window = new Window(page)
        {
            Title = "WARP SNI Patcher",
            Width = 520,
            Height = 412,
            MinimumWidth = 460,
            MinimumHeight = 400
        };
#if MACOS_APPKIT
        // The AppKit backend defaults to extending content behind the titlebar.
        // Keep the patcher's compact controls below the native window chrome.
        Microsoft.Maui.Platforms.MacOS.Platform.MacOSWindow.SetFullSizeContentView(window, false);
#endif
#if WINDOWS
        window.HandlerChanged += (_, _) =>
        {
            if (window.Handler?.PlatformView is Microsoft.UI.Xaml.Window nativeWindow)
            {
                nativeWindow.AppWindow.Closing += (_, args) =>
                {
                    if (page.IsOperationBusy) args.Cancel = true;
                };
            }
        };
#elif LINUX_GTK
        window.HandlerChanged += (_, _) =>
        {
            if (window.Handler?.PlatformView is Gtk.Window nativeWindow)
                nativeWindow.OnCloseRequest += (_, _) => page.IsOperationBusy;
        };
#endif
        return window;
    }
}
