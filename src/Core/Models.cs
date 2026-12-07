namespace WarpPatcher.Core;

public static class Defaults
{
    public const string MasqueHost = "speed.cloudflare.com";
    public const string RegistrationHost = "api.devices.cloudflare.com";

    public static string TargetPath => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Cloudflare", "Cloudflare WARP", "warp-svc.exe")
        : OperatingSystem.IsMacOS()
            ? "/Applications/Cloudflare WARP.app/Contents/Resources/CloudflareWARP"
            : "/usr/bin/warp-svc";
}

public sealed record PatchOptions
{
    public string? MasqueHost { get; init; }
    public string? RegistrationHost { get; init; }
    public string? ZeroTrustHost { get; init; }
    public string TargetPath { get; init; } = Defaults.TargetPath;
}

public sealed class Inspection
{
    public string Format { get; init; } = "";
    public IReadOnlyList<string> Architectures { get; init; } = [];
    public int MasqueOccurrences { get; init; }
    public int RegistrationOccurrences { get; init; }
    public IReadOnlyList<string> Notes { get; init; } = [];
}

public sealed record PatchResult(byte[] Bytes, Inspection Inspection);
