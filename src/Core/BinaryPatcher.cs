using System.Buffers.Binary;
using WarpPatcher.Core.Formats;

namespace WarpPatcher.Core;

public static class BinaryPatcher
{
    public static void ValidateHostname(string hostname)
    {
        ArgumentNullException.ThrowIfNull(hostname);
        if (hostname.Length is < 1 or > 253)
            throw new ArgumentException("Hostname must contain 1 to 253 ASCII characters.", nameof(hostname));
        int end = hostname.Length - (hostname[^1] == '.' ? 1 : 0);
        if (end == 0)
            throw new ArgumentException("A hostname cannot contain only a dot.", nameof(hostname));
        int start = 0;
        while (start < end)
        {
            int stop = hostname.IndexOf('.', start);
            if (stop < 0 || stop > end) stop = end;
            if (stop == start || stop - start > 63 || hostname[start] == '-' || hostname[stop - 1] == '-')
                throw new ArgumentException("Invalid DNS hostname: " + hostname, nameof(hostname));
            for (int i = start; i < stop; i++)
            {
                char c = hostname[i];
                if (!(c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-'))
                    throw new ArgumentException("Use an ASCII DNS hostname without a scheme, port, or path.", nameof(hostname));
            }
            start = stop + 1;
            if (start == end)
                throw new ArgumentException("Invalid empty DNS label.", nameof(hostname));
        }
    }

    public static void ValidateOptions(PatchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.MasqueHost is null && options.RegistrationHost is null && options.ZeroTrustHost is null)
            throw new ArgumentException("Specify at least one hostname to patch.", nameof(options));
        if (options.MasqueHost is not null) ValidateHostname(options.MasqueHost);
        if (options.RegistrationHost is not null) ValidateHostname(options.RegistrationHost);
        if (options.ZeroTrustHost is not null) ValidateHostname(options.ZeroTrustHost);
    }

    public static Inspection Inspect(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (IsPe(bytes)) return PeFormat.Inspect(bytes);
        if (IsElf(bytes)) return ElfFormat.Inspect(bytes);
        if (IsMachO(bytes)) return MachOFormat.Inspect(bytes);
        throw new InvalidDataException("Unsupported executable format. Expected PE64, ELF64, or Mach-O.");
    }

    public static PatchResult Patch(byte[] bytes, PatchOptions options)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        ValidateOptions(options);
        if (IsPe(bytes)) return PeFormat.Patch(bytes, options);
        if (IsElf(bytes)) return ElfFormat.Patch(bytes, options);
        if (IsMachO(bytes)) return MachOFormat.Patch(bytes, options);
        throw new InvalidDataException("Unsupported executable format. Expected PE64, ELF64, or Mach-O.");
    }

    /// <summary>Checks for every original WARP hostname family before refreshing a backup.</summary>
    public static bool IsPristine(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (IsPe(bytes)) return PeFormat.IsPristine(bytes);
        if (IsElf(bytes)) return ElfFormat.IsPristine(bytes);
        if (IsMachO(bytes)) return MachOFormat.IsPristine(bytes);
        throw new InvalidDataException("Unsupported executable format.");
    }

    /// <summary>Checks whether the original hostnames needed by this selection are still present.</summary>
    public static bool CanPatch(byte[] bytes, PatchOptions options)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        ValidateOptions(options);
        if (IsPe(bytes)) return PeFormat.CanPatch(bytes, options);
        if (IsElf(bytes)) return ElfFormat.CanPatch(bytes, options);
        if (IsMachO(bytes)) return MachOFormat.CanPatch(bytes, options);
        throw new InvalidDataException("Unsupported executable format.");
    }

    private static bool IsPe(ReadOnlySpan<byte> bytes) => bytes.StartsWith("MZ"u8);
    private static bool IsElf(ReadOnlySpan<byte> bytes) => bytes.StartsWith("\x7f"u8) && bytes.Length >= 4
        && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F';
    private static bool IsMachO(ReadOnlySpan<byte> bytes) => bytes.Length >= 4 &&
        BinaryPrimitives.ReadUInt32BigEndian(bytes) is 0xcffaedfe or 0xfeedfacf or 0xcafebabe
            or 0xbebafeca or 0xcafebabf or 0xbfbafeca;
}
