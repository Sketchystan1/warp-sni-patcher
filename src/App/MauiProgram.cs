using Microsoft.Maui.Hosting;
#if LINUX_GTK
using Microsoft.Maui.Platforms.Linux.Gtk4.Hosting;
#elif MACOS_APPKIT
using Microsoft.Maui.Platforms.MacOS.Hosting;
using Microsoft.Maui.Platforms.MacOS.Essentials;
#else
using Microsoft.Maui.Controls.Hosting;
#endif

namespace WarpPatcher.Maui;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder();
#if LINUX_GTK
        builder.UseMauiAppLinuxGtk4<App>();
        // The preview GTK editor maps text alignment to widget alignment. Keep
        // the log filling the space arranged by the grid, even with one line.
        Microsoft.Maui.Platforms.Linux.Gtk4.Handlers.EditorHandler.Mapper.AppendToMapping(
            nameof(Microsoft.Maui.ITextAlignment.VerticalTextAlignment), (handler, editor) =>
            {
                if (editor.AutomationId != "operation-log") return;
                handler.PlatformView.SetValign(Gtk.Align.Fill);
                handler.PlatformView.SetVexpand(true);
            });
        Microsoft.Maui.Platforms.Linux.Gtk4.Handlers.EditorHandler.Mapper.ModifyMapping(
            nameof(Microsoft.Maui.IEditor.Text), (handler, editor, mapText) =>
            {
                if (editor.AutomationId != "operation-log")
                {
                    mapText?.Invoke(handler, editor);
                    return;
                }
                var buffer = handler.PlatformView.GetBuffer();
                buffer.GetStartIter(out var start);
                buffer.GetEndIter(out var end);
                var previous = buffer.GetText(start, end, false) ?? "";
                var current = editor.Text ?? "";
                if (current == previous) return;
                // GTK SetText emits an intermediate empty-buffer change. The
                // preview handler feeds that back into MAUI, reentering Text's
                // mapper. Appending avoids the destructive intermediate event.
                if (current.StartsWith(previous, StringComparison.Ordinal))
                    buffer.Insert(end, current[previous.Length..], -1);
                else
                    buffer.SetText(current, -1);
            });
#elif MACOS_APPKIT
        builder.UseMauiAppMacOS<App>().AddMacOSEssentials();
#else
        builder.UseMauiApp<App>();
#endif
#if WINDOWS
        // Match the original compact desktop controls instead of touch targets.
        Microsoft.Maui.Handlers.EntryHandler.Mapper.AppendToMapping("CompactDesktop", (handler, _) =>
        {
            handler.PlatformView.MinHeight = 26;
            handler.PlatformView.Padding = new Microsoft.UI.Xaml.Thickness(6, 1, 6, 1);
        });
        Microsoft.Maui.Handlers.ButtonHandler.Mapper.AppendToMapping("CompactDesktop", (handler, _) =>
        {
            handler.PlatformView.MinHeight = 24;
            handler.PlatformView.Padding = new Microsoft.UI.Xaml.Thickness(8, 0, 8, 0);
        });
        Microsoft.Maui.Handlers.CheckBoxHandler.Mapper.AppendToMapping("CompactDesktop", (handler, _) =>
        {
            handler.PlatformView.MinHeight = 20;
            handler.PlatformView.MinWidth = 20;
            handler.PlatformView.Padding = new Microsoft.UI.Xaml.Thickness(0);
        });
#endif
        return builder.Build();
    }
}
