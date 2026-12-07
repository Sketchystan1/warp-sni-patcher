using System.Buffers.Binary;
using System.Text;

namespace WarpPatcher.Core.Formats;

/// <summary>
/// Patches the same x64 Rust string representations as the original PE backend.
/// Work is performed on a copy and published only after every API length is verified.
/// </summary>
internal static class PeFormat
{
    private sealed record Host(string Text, bool ZeroTrust = false)
    {
        public byte[] Bytes { get; } = Encoding.ASCII.GetBytes(Text);
        public int Length => Bytes.Length;
    }

    private sealed record Section(int Offset, int Size, uint Rva, uint Flags)
    {
        public bool IsData => Size > 0 && (Flags & 0x20000000) == 0 && (Flags & 0x80000040) != 0;
        public bool IsCode => Size > 0 && (Flags & 0x20000000) != 0;
    }

    private sealed record View(byte[] Bytes, ulong ImageBase, Section[] Sections);
    private sealed record Occurrence(int Offset, ulong Address, Host Host, bool SlotConfirmed, int Capacity)
    {
        public int Length => Host.Length;
    }

    private static readonly Host[] MasqueHosts =
    [
        new("consumer-masque.cloudflareclient.com"),
        new("consumer-masque.cloudflareclient.com."),
        new("consumer-masque-proxy.cloudflareclient.com"),
        new("consumer-masque-proxy.cloudflareclient.com."),
        new("zt-masque.cloudflareclient.com"),
        new("zt-masque.cloudflareclient.com."),
        new("zt-masque-proxy.cloudflareclient.com"),
        new("zt-masque-proxy.cloudflareclient.com.")
    ];

    private static readonly Host[] RegistrationHosts =
    [
        new("api.cloudflareclient.com."), new("api.cloudflareclient.com"),
        new("api.devices.cloudflare.com.", true), new("api.devices.cloudflare.com", true),
        new("api.devices.fed.cloudflare.com.", true), new("api.devices.fed.cloudflare.com", true)
    ];

    public static Inspection Inspect(byte[] bytes)
    {
        View view = Parse(bytes);
        var masque = Collect(view, MasqueHosts, false);
        var registration = Collect(view, RegistrationHosts, true);
        return Describe(masque, registration);
    }

    public static bool IsPristine(byte[] bytes)
    {
        View view = Parse(bytes);
        var masque = Collect(view, MasqueHosts, false);
        var registration = Collect(view, RegistrationHosts, true);
        return masque.Count > 0 && HasConsumer(registration) && HasDevices(registration) && HasFederal(registration);
    }

    public static bool CanPatch(byte[] bytes, PatchOptions options)
    {
        View view = Parse(bytes);
        var masque = Collect(view, MasqueHosts, false);
        var registration = Collect(view, RegistrationHosts, true);
        return CanPatch(masque, registration, options);
    }

    private static bool CanPatch(List<Occurrence> masque, List<Occurrence> registration, PatchOptions options) =>
        (options.MasqueHost is null || masque.Count > 0) &&
        (options.RegistrationHost is null || HasConsumer(registration)) &&
        (options.ZeroTrustHost is null || HasDevices(registration) && HasFederal(registration));

    public static PatchResult Patch(byte[] bytes, PatchOptions options)
    {
        BinaryPatcher.ValidateOptions(options);
        if (options.MasqueHost is { Length: > 30 })
            throw new InvalidDataException("MASQUE hostname is too long (maximum 30 ASCII characters).");

        // A failed validation must never modify the caller's original or its backup.
        View view = Parse((byte[])bytes.Clone());
        var masque = Collect(view, MasqueHosts, false);
        var registration = Collect(view, RegistrationHosts, true);
        if (!CanPatch(masque, registration, options))
            throw new InvalidDataException("Could not find the requested original WARP hostnames. Restore the matching backup first.");

        string? registrationValue = options.RegistrationHost is null ? null
            : ChooseReplacement(options.RegistrationHost, registration.Where(o => !o.Host.ZeroTrust).Min(o => o.Capacity));
        string? zeroTrustValue = options.ZeroTrustHost is null ? null
            : ChooseReplacement(options.ZeroTrustHost, registration.Where(o => o.Host.ZeroTrust).Min(o => o.Capacity));
        int[] masqueLengths = new int[masque.Count];
        int[] registrationLengths = new int[registration.Count];
        string?[] registrationValues = new string?[registration.Count];

        if (options.MasqueHost is { } masqueValue)
        {
            for (int i = 0; i < masque.Count; i++)
            {
                masqueLengths[i] = masqueValue.Length;
                Overwrite(view.Bytes, masque[i], masqueValue);
            }
            PatchFatPointers(view, masque, masqueLengths);
            PatchCodeLengths(view, masque, masqueLengths);
        }

        for (int i = 0; i < registration.Count; i++)
        {
            Occurrence occurrence = registration[i];
            string? value = occurrence.Host.ZeroTrust ? zeroTrustValue : registrationValue;
            if (value is null) continue;
            // Keep already-equal Zero Trust endpoints as anchors for the parallel arrays.
            if (occurrence.Host.ZeroTrust && occurrence.Length == value.Length && occurrence.Host.Text == value)
                continue;
            registrationValues[i] = value;
            registrationLengths[i] = value.Length;
        }

        if (registrationValue is not null || zeroTrustValue is not null)
        {
            for (int i = 0; i < registration.Count; i++)
                if (registrationValues[i] is { } value) Overwrite(view.Bytes, registration[i], value);
            PatchFatPointers(view, registration, registrationLengths);
            bool[] verified = PatchParallelLengths(view, registration, registrationLengths);
            PatchCodeLengths(view, registration, registrationLengths);
            for (int i = 0; i < registration.Count; i++)
                if (registrationLengths[i] != 0 && registrationLengths[i] != registration[i].Length && !verified[i])
                    throw new InvalidDataException("Could not safely update API hostname lengths in this version of WARP.");
        }

        return new PatchResult(view.Bytes, Describe(masque, registration));
    }

    private static Inspection Describe(List<Occurrence> masque, List<Occurrence> registration) => new()
    {
        Format = "PE",
        Architectures = ["x86_64"],
        MasqueOccurrences = masque.Count,
        RegistrationOccurrences = registration.Count,
        Notes = masque.Count == 0 || registration.Count == 0
            ? ["Original hostnames are missing; this file may be patched or unsupported.",
                "WARP updates replace the service executable. Run Patch again after an update."]
            : ["Patching changes the executable's Authenticode signature.",
                "WARP updates replace the service executable. Run Patch again after an update."]
    };

    private static bool HasConsumer(List<Occurrence> occurrences) => occurrences.Any(o => !o.Host.ZeroTrust);
    private static bool HasDevices(List<Occurrence> occurrences) => occurrences.Any(o => o.Host.Text.StartsWith("api.devices.cloudflare.com", StringComparison.Ordinal));
    private static bool HasFederal(List<Occurrence> occurrences) => occurrences.Any(o => o.Host.Text.StartsWith("api.devices.fed.cloudflare.com", StringComparison.Ordinal));

    private static View Parse(byte[] bytes)
    {
        if (bytes.Length < 64 || !bytes.AsSpan(0, 2).SequenceEqual("MZ"u8))
            throw new InvalidDataException("The selected file is not a valid Windows executable.");
        int peOffset = ReadI32(bytes, 0x3c);
        if (peOffset < 0 || peOffset > bytes.Length - 264 || !bytes.AsSpan(peOffset, 4).SequenceEqual("PE\0\0"u8))
            throw new InvalidDataException("The executable file header is invalid.");
        if (ReadU16(bytes, peOffset + 4) != 0x8664 || ReadU16(bytes, peOffset + 24) != 0x20b)
            throw new InvalidDataException("Only 64-bit (x64) versions of Cloudflare WARP are supported.");
        int sectionCount = ReadU16(bytes, peOffset + 6);
        int optionalSize = ReadU16(bytes, peOffset + 20);
        if (optionalSize < 240 || optionalSize > bytes.Length - peOffset - 24)
            throw new InvalidDataException("The executable file header is invalid.");
        int sectionOffset = peOffset + 24 + optionalSize;
        if (sectionCount == 0 || sectionCount > (bytes.Length - sectionOffset) / 40)
            throw new InvalidDataException("The executable section table is invalid.");
        ulong imageBase = ReadU64(bytes, peOffset + 48);
        Section[] sections = new Section[sectionCount];
        for (int i = 0; i < sectionCount; i++)
        {
            int at = sectionOffset + i * 40;
            uint rawSize = ReadU32(bytes, at + 16);
            uint rawOffset = ReadU32(bytes, at + 20);
            uint rva = ReadU32(bytes, at + 12);
            if (rawOffset > (uint)bytes.Length || rawSize > (uint)bytes.Length - rawOffset ||
                (ulong)rva + rawSize > uint.MaxValue || imageBase > ulong.MaxValue - ((ulong)rva + rawSize))
                throw new InvalidDataException("The executable section is outside the file or address space.");
            sections[i] = new Section((int)rawOffset, (int)rawSize, rva, ReadU32(bytes, at + 36));
        }
        // Overlapping raw sections make byte ownership ambiguous; fail before changing data.
        Section[] nonempty = sections.Where(s => s.Size > 0).OrderBy(s => s.Offset).ToArray();
        for (int i = 1; i < nonempty.Length; i++)
            if (nonempty[i].Offset < nonempty[i - 1].Offset + nonempty[i - 1].Size)
                throw new InvalidDataException("Overlapping executable sections are not supported.");
        return new View(bytes, imageBase, sections);
    }

    private static List<Occurrence> Collect(View view, Host[] hosts, bool measureSlots)
    {
        List<Occurrence> found = [];
        foreach (Section section in view.Sections)
        {
            if (!section.IsData) continue;
            ReadOnlySpan<byte> data = view.Bytes.AsSpan(section.Offset, section.Size);
            int offset = 0;
            while (offset < data.Length)
            {
                int next = measureSlots ? data[offset..].IndexOf((byte)'a')
                    : data[offset..].IndexOfAny((byte)'c', (byte)'z');
                if (next < 0) break;
                offset += next;
                Host? best = null;
                foreach (Host host in hosts)
                    if ((best is null || host.Length > best.Length) && data[offset..].StartsWith(host.Bytes)) best = host;
                if (best is null)
                {
                    offset++;
                    continue;
                }
                var occurrence = new Occurrence(section.Offset + offset,
                    view.ImageBase + section.Rva + (uint)offset, best, false, best.Length);
                if (measureSlots && MeasureSlot(view, occurrence) is { } capacity)
                    occurrence = occurrence with { SlotConfirmed = true, Capacity = capacity };
                found.Add(occurrence);
                if (found.Count > 256)
                    throw new InvalidDataException("Too many WARP hostname occurrences; this executable layout is unsupported.");
                offset += best.Length;
            }
        }
        return found;
    }

    private static int? MeasureSlot(View view, Occurrence occurrence)
    {
        for (int q = (occurrence.Length + 7) / 8; q < 8; q++)
        {
            int at = occurrence.Offset + q * 8;
            if (at > view.Bytes.Length - 24) return null;
            if (ReadU64(view.Bytes, at) != ulong.MaxValue) continue;
            for (int i = occurrence.Length; i < q * 8; i++)
                if (view.Bytes[occurrence.Offset + i] != 0) return null;
            if (ReadU64(view.Bytes, at + 8) != occurrence.Address || ReadU64(view.Bytes, at + 16) != (ulong)occurrence.Length)
                return null;
            return q * 8;
        }
        return null;
    }

    private static string ChooseReplacement(string value, int capacity)
    {
        string dotted = value.EndsWith('.') ? value : value + ".";
        if (dotted.Length <= capacity) return dotted;
        if (value.Length <= capacity) return value;
        throw new InvalidDataException($"API hostname '{value}' is too long (maximum {capacity} ASCII characters).");
    }

    private static void Overwrite(byte[] bytes, Occurrence occurrence, string value)
    {
        if (value.Length > occurrence.Capacity) throw new InvalidDataException("Replacement hostname exceeds its verified storage capacity.");
        Encoding.ASCII.GetBytes(value, bytes.AsSpan(occurrence.Offset, value.Length));
        if (occurrence.SlotConfirmed)
            bytes.AsSpan(occurrence.Offset + value.Length, occurrence.Capacity - value.Length).Clear();
        // Packed string-table tails remain intact for linker tail-merged suffixes.
    }

    private static Dictionary<ulong, int> IndexByAddress(List<Occurrence> occurrences)
    {
        Dictionary<ulong, int> index = new(occurrences.Count);
        for (int i = 0; i < occurrences.Count; i++)
            if (!index.TryAdd(occurrences[i].Address, i))
                throw new InvalidDataException("Ambiguous executable hostname addresses.");
        return index;
    }

    private static void PatchFatPointers(View view, List<Occurrence> occurrences, int[] lengths)
    {
        Dictionary<ulong, int> index = IndexByAddress(occurrences);
        foreach (Section section in view.Sections)
        {
            if (!section.IsData) continue;
            for (int offset = section.Offset; offset <= section.Offset + section.Size - 16; offset++)
                if (index.TryGetValue(ReadU64(view.Bytes, offset), out int i) && lengths[i] != 0 &&
                    ReadU64(view.Bytes, offset + 8) == (ulong)occurrences[i].Length)
                    WriteU64(view.Bytes, offset + 8, (ulong)lengths[i]);
        }
    }

    private static bool[] PatchParallelLengths(View view, List<Occurrence> occurrences, int[] lengths)
    {
        Dictionary<ulong, int> index = IndexByAddress(occurrences);
        bool[] verified = new bool[occurrences.Count];
        foreach (Section section in view.Sections)
        {
            if (!section.IsData) continue;
            int end = section.Offset + section.Size;
            for (int offset = section.Offset; offset <= end - 8;)
            {
                if (!index.ContainsKey(ReadU64(view.Bytes, offset)))
                {
                    offset += 8;
                    continue;
                }
                int runStart = offset;
                while (runStart - 8 >= section.Offset && index.ContainsKey(ReadU64(view.Bytes, runStart - 8))) runStart -= 8;
                int runEnd = offset + 8;
                while (runEnd <= end - 8 && index.ContainsKey(ReadU64(view.Bytes, runEnd))) runEnd += 8;
                int count = (runEnd - runStart) / 8;
                int lengthBase = runStart - count * 8;
                bool allMatch = count >= 2 && lengthBase >= section.Offset;
                bool packed = false;
                if (allMatch)
                    for (int j = 0; j < count; j++)
                    {
                        int i = index[ReadU64(view.Bytes, runStart + j * 8)];
                        if (ReadU64(view.Bytes, lengthBase + j * 8) != (ulong)occurrences[i].Length)
                        {
                            allMatch = false;
                            break;
                        }
                    }
                if (!allMatch && count >= 2)
                {
                    int packedSize = (count + 7) & ~7;
                    lengthBase = runStart - packedSize;
                    allMatch = lengthBase >= section.Offset;
                    for (int j = 0; allMatch && j < count; j++)
                    {
                        int i = index[ReadU64(view.Bytes, runStart + j * 8)];
                        allMatch = occurrences[i].Length <= byte.MaxValue && lengths[i] <= byte.MaxValue &&
                            view.Bytes[lengthBase + j] == occurrences[i].Length;
                    }
                    for (int j = count; allMatch && j < packedSize; j++)
                        allMatch = view.Bytes[lengthBase + j] == 0;
                    packed = allMatch;
                }
                if (allMatch)
                    for (int j = 0; j < count; j++)
                    {
                        int i = index[ReadU64(view.Bytes, runStart + j * 8)];
                        verified[i] = true;
                        if (lengths[i] == 0) continue;
                        if (packed) view.Bytes[lengthBase + j] = (byte)lengths[i];
                        else WriteU64(view.Bytes, lengthBase + j * 8, (ulong)lengths[i]);
                    }
                offset = runEnd;
            }
        }
        return verified;
    }

    private static void PatchCodeLengths(View view, List<Occurrence> occurrences, int[] lengths)
    {
        Dictionary<ulong, int> index = IndexByAddress(occurrences);
        foreach (Section section in view.Sections)
        {
            if (!section.IsCode) continue;
            for (int offset = 0; offset <= section.Size - 7; offset++)
            {
                int at = section.Offset + offset;
                if (view.Bytes[at] is not (0x48 or 0x49 or 0x4c or 0x4d) || view.Bytes[at + 1] != 0x8d ||
                    view.Bytes[at + 2] is not (0x05 or 0x0d or 0x15 or 0x1d or 0x25 or 0x2d or 0x35 or 0x3d)) continue;
                ulong instructionEnd = view.ImageBase + section.Rva + (uint)offset + 7;
                ulong target = unchecked(instructionEnd + (ulong)(long)ReadI32(view.Bytes, at + 3));
                if (!index.TryGetValue(target, out int i) || lengths[i] == 0) continue;
                int start = Math.Max(0, offset - 16);
                int stop = Math.Min(section.Size, offset + 7 + 24);
                PatchLengthImmediates(view.Bytes, section.Offset + start, stop - start,
                    (uint)occurrences[i].Length, (uint)lengths[i]);
            }
        }
    }

    private static void PatchLengthImmediates(byte[] bytes, int start, int length, uint original, uint replacement)
    {
        for (int offset = 0; offset <= length - 5; offset++)
        {
            int at = start + offset;
            if (bytes[at] is >= 0xb8 and <= 0xbf)
            {
                if (ReadU32(bytes, at + 1) == original)
                {
                    WriteU32(bytes, at + 1, replacement);
                    offset += 4;
                }
                continue;
            }
            if (offset <= length - 6 && bytes[at] == 0x41 && bytes[at + 1] is >= 0xb8 and <= 0xbf &&
                ReadU32(bytes, at + 2) == original)
            {
                WriteU32(bytes, at + 2, replacement);
                offset += 5;
            }
        }
    }

    private static ushort ReadU16(byte[] bytes, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(offset, 2));
    private static uint ReadU32(byte[] bytes, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset, 4));
    private static int ReadI32(byte[] bytes, int offset) => BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(offset, 4));
    private static ulong ReadU64(byte[] bytes, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(offset, 8));
    private static void WriteU32(byte[] bytes, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
    private static void WriteU64(byte[] bytes, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset, 8), value);
}
