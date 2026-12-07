using WarpPatcher.Cli;

internal static class CliTests
{
    internal static async Task RunAsync()
    {
        foreach (var arguments in new[]
        {
            new[] { "bad-subcommand" }, new[] { "patch", "--unknown" }, new[] { "patch", "--sni" },
            new[] { "patch", "--reg-api" }, new[] { "patch", "--zt-api", "" },
            new[] { "patch", "--zt-api", "--target", "copy.bin" },
            new[] { "restore", "--sni", "example.com" }, new[] { "inspect", "--zt-api", "example.com" }
        })
        {
            var result = await CliApplication.RunAsync(arguments, TextWriter.Null, TextWriter.Null);
            if (result != 2) throw new InvalidOperationException("CLI did not reject invalid arguments: " + string.Join(" ", arguments));
        }
        using var output = new StringWriter();
        var help = await CliApplication.RunAsync(["--help"], output, TextWriter.Null);
        if (help != 0 || !output.ToString().Contains("inspect|patch|restore", StringComparison.Ordinal))
            throw new InvalidOperationException("CLI help missing.");
        Console.WriteLine("CLI argument tests passed.");
    }
}
