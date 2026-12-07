using System.Diagnostics;
using System.Text;

namespace WarpPatcher.Core;

internal static class ProcessRunner
{
    internal sealed record Result(int ExitCode, string Output)
    {
        public bool Success => ExitCode == 0;
        public void EnsureSuccess(string message)
        {
            if (!Success) throw new InvalidOperationException(message + (string.IsNullOrWhiteSpace(Output) ? "" : "\n" + Output.Trim()));
        }
    }

    internal static Result Run(string executable, IReadOnlyList<string> arguments) =>
        RunAsync(executable, arguments, CancellationToken.None).GetAwaiter().GetResult();

    internal static async Task<Result> RunAsync(string executable, IReadOnlyList<string> arguments,
        CancellationToken token = default)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        start.Environment["LC_ALL"] = "C";
        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new IOException($"Could not start {Path.GetFileName(executable)}.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        // Drain both streams concurrently so a verbose service command cannot
        // deadlock the UI. Only retain a bounded diagnostic tail.
        var stdout = ReadBoundedAsync(process.StandardOutput, timeout.Token);
        var stderr = ReadBoundedAsync(process.StandardError, timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            return new(process.ExitCode, (await stdout.ConfigureAwait(false)) + (await stderr.ConfigureAwait(false)));
        }
        catch (OperationCanceledException)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
            try { await Task.WhenAll(stdout, stderr).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            if (token.IsCancellationRequested) throw;
            throw new TimeoutException($"{Path.GetFileName(executable)} did not respond within 30 seconds.");
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken token)
    {
        const int limit = 65536;
        var result = new StringBuilder();
        var buffer = new char[4096];
        int count;
        while ((count = await reader.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
        {
            result.Append(buffer, 0, count);
            if (result.Length > limit) result.Remove(0, result.Length - limit);
        }
        return result.ToString();
    }
}
