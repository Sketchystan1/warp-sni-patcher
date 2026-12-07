using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using WarpPatcher.Core;
using WarpPatcher.Cli;

namespace WarpPatcher.Cli
{

public static class CliApplication
{
    public const string Usage = """
        WARP SNI Patcher

        Usage: warp-sni-patcher <inspect|patch|restore> [options]

          --target FILE      Service executable (default: installed WARP)
          --sni HOST         MASQUE hostname (default: speed.cloudflare.com)
          --reg-api HOST     API hostname (default: api.devices.cloudflare.com)
          --zt-api HOST      Zero Trust API hostname
          --help             Show this help
          --licenses         Print bundled copyright and license notices

        Run with no command to open the graphical app.

        Run an elevated terminal to patch/restore installed WARP.
        Keep <target>.bak and <target>.bak.sha256 until Restore is complete.
        Patching changes WARP's signature. Patch again after WARP updates.
        """;

    public static async Task<int> RunAsync(string[] arguments, TextWriter? output = null,
        TextWriter? error = null, CancellationToken cancellationToken = default)
    {
        output ??= Console.Out;
        error ??= Console.Error;
        if (arguments.Length == 0 || arguments[0] is "--help" or "-h")
        {
            await output.WriteLineAsync(Usage).ConfigureAwait(false);
            return 0;
        }
        if (arguments[0] == "--gui")
        {
            try
            {
                var executable = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "warp-sni-patcher.exe" : "warp-sni-patcher");
                if (!File.Exists(executable)) throw new FileNotFoundException("The graphical app was not found beside the CLI. Open the GUI package directly.", executable);
                var start = new ProcessStartInfo(executable) { UseShellExecute = true };
                foreach (var argument in arguments.Skip(1)) start.ArgumentList.Add(argument);
                using var process = Process.Start(start) ?? throw new IOException("Could not start the graphical app.");
                return 0;
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                await error.WriteLineAsync("[!] " + exception.Message).ConfigureAwait(false);
                return 1;
            }
        }
        var action = arguments[0];
        if (action is not ("inspect" or "patch" or "restore"))
        {
            await error.WriteLineAsync("Expected inspect, patch, or restore. See --help.").ConfigureAwait(false);
            return 2;
        }
        var options = new PatchOptions();
        for (var index = 1; index < arguments.Length; index++)
        {
            var option = arguments[index];
            if (option is "--help" or "-h")
            {
                await output.WriteLineAsync(Usage).ConfigureAwait(false);
                return 0;
            }
            if (option is not ("--target" or "--sni" or "--reg-api" or "--zt-api"))
            {
                await error.WriteLineAsync("Unknown option: " + option).ConfigureAwait(false);
                return 2;
            }
            if (++index >= arguments.Length || string.IsNullOrEmpty(arguments[index]) || arguments[index].StartsWith("--", StringComparison.Ordinal))
            {
                await error.WriteLineAsync("Missing value for " + option).ConfigureAwait(false);
                return 2;
            }
            var value = arguments[index];
            options = option switch
            {
                "--target" => options with { TargetPath = value },
                "--sni" => options with { MasqueHost = value },
                "--reg-api" => options with { RegistrationHost = value },
                _ => options with { ZeroTrustHost = value }
            };
        }
        var hasHostnames = options.MasqueHost is not null || options.RegistrationHost is not null || options.ZeroTrustHost is not null;
        if (action != "patch" && hasHostnames)
        {
            await error.WriteLineAsync("Hostname options apply only to patch.").ConfigureAwait(false);
            return 2;
        }
        if (action == "patch" && !hasHostnames)
            options = options with { MasqueHost = Defaults.MasqueHost, RegistrationHost = Defaults.RegistrationHost };
        try
        {
            if (action == "inspect") new PatchFileService(output.WriteLine).Inspect(options.TargetPath);
            else await new WarpService(output.WriteLine).RunAsync(options, action == "restore", cancellationToken).ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException)
        {
            await error.WriteLineAsync("[!] Operation cancelled; service state recovery completed.").ConfigureAwait(false);
            return 1;
        }
        catch (Exception exception)
        {
            await error.WriteLineAsync("[!] " + exception.Message).ConfigureAwait(false);
            return 1;
        }
    }
}
}

namespace WarpPatcher.Maui
{

/// <summary>The graphical application and command-line tools share one executable.</summary>
internal static class CliHost
{
    internal static bool TryRun(string[] arguments)
    {
        if (arguments.Length == 0 || arguments[0] is
            ("--gui" or "--target" or "--sni" or "--reg-api" or "--zt-api" or "--en" or "--ru"))
            return false;

        if (OperatingSystem.IsWindows()) AttachParentConsole();
        if (arguments[0] == "--licenses")
        {
            var assembly = Assembly.GetExecutingAssembly();
            foreach (var name in assembly.GetManifestResourceNames()
                         .Where(name => name.StartsWith("WarpPatcher.Licenses.", StringComparison.Ordinal))
                         .Order(StringComparer.Ordinal))
            {
                Console.WriteLine("=== " + name["WarpPatcher.Licenses.".Length..] + " ===");
                using var stream = assembly.GetManifestResourceStream(name)!;
                using var reader = new StreamReader(stream);
                Console.WriteLine(reader.ReadToEnd());
            }
            Environment.ExitCode = 0;
        }
        else
        {
            Environment.ExitCode = CliApplication.RunAsync(arguments).GetAwaiter().GetResult();
        }
        return true;
    }

    private static void AttachParentConsole()
    {
        // A GUI executable has no console when double-clicked. Attach only for
        // explicit CLI commands, preserving any redirected standard handles.
        var output = GetStdHandle(-11);
        if (output != IntPtr.Zero && output != new IntPtr(-1)) return;
        if (!AttachConsole(unchecked((uint)-1))) return;
        Console.SetOut(new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true });
        Console.SetError(new StreamWriter(Console.OpenStandardError()) { AutoFlush = true });
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint processId);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int standardHandle);
}
}
