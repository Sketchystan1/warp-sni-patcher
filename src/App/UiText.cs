using System.Globalization;

namespace WarpPatcher.Maui;

internal sealed class UiText
{
    internal bool Russian { get; set; } = DetectRussian();
    internal string Choose(string english, string russian) => Russian ? russian : english;
    internal string Hint => Choose(
        "Replaces blocked WARP hostnames to restore connection.\nPre-filled hosts are recommended. Just click Patch.",
        "Заменяет заблокированные имена хостов WARP для восстановления подключения.\nРекомендуется использовать уже заполненные значения. Просто нажмите «Пропатчить».");
    internal string Masque => Choose("Patch MASQUE SNI hostname", "Патчить имя хоста MASQUE SNI");
    internal string Registration => Choose("Patch registration API hostname", "Патчить имя хоста API регистрации");
    internal string ZeroTrust => Choose("Patch Zero Trust API hostname", "Патчить имя хоста API Zero Trust");
    internal string ZeroTrustHint => Choose("Empty field uses the registration API hostname.", "Пустое поле — имя хоста API регистрации.");
    internal string Patch => Choose("Patch", "Пропатчить");
    internal string Patched => Choose("Patched", "Пропатчено");
    internal string Restore => Choose("Restore", "Восстановить");
    internal string Patching => Choose("Patching...", "Применение...");
    internal string Restoring => Choose("Restoring...", "Восстановление...");
    internal string Log => Choose("Log", "Журнал");

    internal string TranslateLog(string message) => Russian ? message switch
    {
        "Stopping Cloudflare WARP service..." or "Stopping Cloudflare WARP daemon..." or "Stop service..." => "Остановка службы...",
        "Starting Cloudflare WARP service..." or "Starting Cloudflare WARP daemon..." or "Start service..." => "Запуск службы...",
        "Disconnecting Cloudflare WARP tunnel..." or "Disconnecting..." => "Отключение туннеля...",
        "Reconnecting Cloudflare WARP tunnel..." => "Повторное подключение туннеля...",
        "Backup..." => "Создание резервной копии...",
        "Patching..." => Patching,
        "Done!" => "Готово!",
        "Original file restored from backup." => "Исходный файл восстановлен из резервной копии.",
        _ => message
    } : message;

    private static bool DetectRussian()
    {
        var args = Environment.GetCommandLineArgs();
        foreach (var arg in args.Skip(1))
        {
            if (arg is "--ru" or "-ru" or "/ru" or "--lang=ru") return true;
            if (arg is "--en" or "-en" or "/en" or "--lang=en") return false;
        }
        foreach (var name in new[] { "WARP_PATCHER_LANG", "LC_ALL", "LC_MESSAGES", "LANG" })
        {
            if (Environment.GetEnvironmentVariable(name) is { Length: > 0 } value)
                return value.StartsWith("ru", StringComparison.OrdinalIgnoreCase);
        }
        return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ru";
    }
}
