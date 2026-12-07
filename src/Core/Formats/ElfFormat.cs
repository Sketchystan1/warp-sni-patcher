using System.Text;

namespace WarpPatcher.Core.Formats;

// Recognizers describe complete, verified Rust compiler sequences. Unknown
// layouts fail closed; no Cloudflare version-specific addresses are embedded.
internal static class ElfFormat
{
    private static readonly string[] MasqueNames = ["consumer-masque.cloudflareclient.com", "consumer-masque-proxy.cloudflareclient.com", "zt-masque.cloudflareclient.com", "zt-masque-proxy.cloudflareclient.com"];
    private static readonly string[] RegistrationNames = ["api.cloudflareclient.com", "api.devices.cloudflare.com", "api.devices.fed.cloudflare.com"];
    private static InvalidDataException Error(string message) => new("ELF: " + message);
    private static void Need(bool condition, string message) { if (!condition) throw Error(message); }
    private static void Range(byte[] data, ulong offset, ulong size) => Need(offset <= (ulong)data.LongLength && size <= (ulong)data.LongLength - offset, "truncated or invalid file range");
    private static ulong Read(byte[] data, ulong offset, int size)
    {
        Range(data, offset, (ulong)size);
        ulong value = 0;
        for (var i = 0; i < size; ++i) value |= (ulong)data[offset + (ulong)i] << (8 * i);
        return value;
    }
    private static void Write(byte[] data, ulong offset, ulong value, int size)
    {
        Range(data, offset, (ulong)size);
        for (var i = 0; i < size; ++i) data[offset + (ulong)i] = (byte)(value >> (8 * i));
    }
    private sealed record Section(string Name, uint Type, ulong Flags, ulong Address, ulong Offset, ulong Size, ulong EntrySize, uint Link)
    {
        internal bool IsCode => Type == 1 && (Flags & 6) == 6;
        internal bool IsData => Type == 1 && (Flags & 2) != 0 && (Flags & 4) == 0;
    }
    private sealed record Function(ulong Address, ulong Size, string Name);
    private sealed record Relocation(ulong Address, ulong Target, ulong EntryOffset);
    private sealed record Lea(ulong Offset, ulong Address, ulong Target);
    private sealed record Load(ulong Address, ulong Offset, ulong FileSize, ulong MemorySize, ulong Flags);
    private sealed record Host(ulong Address, ulong Offset, string Text, int Kind);

    private sealed class Elf
    {
        internal byte[] Bytes { get; }
        internal List<Section> Sections { get; } = [];
        internal List<Function> Functions { get; } = [];
        internal Dictionary<ulong, Relocation> Relocations { get; } = [];
        internal List<ulong> UnsupportedAddends { get; } = [];
        internal List<Lea> Leas { get; } = [];
        internal ushort Machine { get; }
        internal Elf(byte[] input)
        {
            Bytes = input;
            Range(input, 0, 64);
            Need(Read(input, 0, 4) == 0x464c457f && input[4] == 2 && input[5] == 1 && input[6] == 1, "expected a little-endian 64-bit ELF file");
            var type = Read(input, 16, 2);
            Need((type == 2 || type == 3) && Read(input, 20, 4) == 1 && Read(input, 52, 2) == 64, "unsupported ELF header");
            Machine = (ushort)Read(input, 18, 2);
            var programTable = Read(input, 32, 8);
            var programEntry = Read(input, 54, 2);
            var programCount = Read(input, 56, 2);
            Need(programEntry == 56 && programCount != 0 && programCount != 0xffff, "missing or unsupported program-header table");
            Range(input, programTable, programEntry * programCount);
            List<Load> loads = [];
            for (ulong i = 0; i < programCount; ++i)
            {
                var p = programTable + programEntry * i;
                if (Read(input, p, 4) != 1) continue;
                var load = new Load(Read(input, p + 16, 8), Read(input, p + 8, 8), Read(input, p + 32, 8), Read(input, p + 40, 8), Read(input, p + 4, 4));
                var alignment = Read(input, p + 48, 8);
                Range(input, load.Offset, load.FileSize);
                Need(load.FileSize <= load.MemorySize && load.Address <= ulong.MaxValue - load.MemorySize &&
                    (alignment <= 1 || ((alignment & (alignment - 1)) == 0 && load.Address % alignment == load.Offset % alignment)), "invalid load segment");
                loads.Add(load);
            }
            Need(loads.Count != 0, "ELF has no loadable segments");
            var table = Read(input, 40, 8);
            var entry = Read(input, 58, 2);
            var count = Read(input, 60, 2);
            var namesIndex = Read(input, 62, 2);
            Need(entry == 64 && count != 0 && namesIndex < count, "missing or unsupported section table");
            Range(input, table, entry * count);
            var namesHeader = table + namesIndex * entry;
            var namesOffset = Read(input, namesHeader + 24, 8);
            var namesSize = Read(input, namesHeader + 32, 8);
            Range(input, namesOffset, namesSize);
            for (ulong i = 0; i < count; ++i)
            {
                var h = table + entry * i;
                var section = new Section(ReadString(namesOffset, namesSize, Read(input, h, 4)), (uint)Read(input, h + 4, 4), Read(input, h + 8, 8), Read(input, h + 16, 8), Read(input, h + 24, 8), Read(input, h + 32, 8), Read(input, h + 56, 8), (uint)Read(input, h + 40, 4));
                if (section.Type != 8) Range(input, section.Offset, section.Size);
                Need(section.Address <= ulong.MaxValue - section.Size, "overflowing section address");
                if ((section.Flags & 2) != 0)
                {
                    const ulong maximum = (ulong)long.MaxValue - 0x80000008;
                    Need(section.Address <= maximum && section.Size <= maximum - section.Address, "unsupported high virtual address");
                    if (section.Type != 8 && section.Size != 0)
                    {
                        var matches = 0;
                        foreach (var load in loads)
                        {
                            if (section.Address < load.Address) continue;
                            var delta = section.Address - load.Address;
                            if (delta <= load.FileSize && section.Size <= load.FileSize - delta && section.Offset == load.Offset + delta && (!section.IsCode || (load.Flags & 1) != 0)) ++matches;
                        }
                        Need(matches == 1, "section address/file mapping disagrees with load segments");
                    }
                }
                Sections.Add(section);
            }
        }
        private string ReadString(ulong offset, ulong size, ulong index)
        {
            Need(index < size, "invalid string-table index");
            var begin = offset + index;
            var end = begin;
            while (end < offset + size && Bytes[end] != 0) ++end;
            Need(end != offset + size, "unterminated string-table entry");
            return Encoding.UTF8.GetString(Bytes.AsSpan((int)begin, (int)(end - begin)));
        }
        internal Section SectionAt(ulong address, ulong size = 1)
        {
            Section? found = null;
            foreach (var section in Sections)
            {
                if (section.Type == 8 || (section.Flags & 2) == 0 || address < section.Address) continue;
                var delta = address - section.Address;
                if (delta <= section.Size && size <= section.Size - delta)
                {
                    Need(found is null, "overlapping allocated sections");
                    found = section;
                }
            }
            return found ?? throw Error("reference outside file-backed allocated sections");
        }
        internal ulong FileOffset(ulong address, ulong size = 1)
        {
            var section = SectionAt(address, size);
            return section.Offset + address - section.Address;
        }
        internal bool FunctionContains(ulong address, ulong size, string name) => Functions.Any(f => address >= f.Address && address - f.Address <= f.Size && size <= f.Size - (address - f.Address) && f.Name.Contains(name, StringComparison.Ordinal));
        internal void Analyze()
        {
            Need(Machine == 62, "patching currently supports Linux x86_64 only");
            foreach (var section in Sections)
            {
                if (section.Type == 2)
                {
                    Need(section.EntrySize == 24 && section.Size % 24 == 0 && section.Link < Sections.Count, "invalid symbol table");
                    var strings = Sections[(int)section.Link];
                    Need(strings.Type == 3, "invalid symbol string table");
                    for (var offset = section.Offset; offset < section.Offset + section.Size; offset += 24)
                    {
                        var info = Read(Bytes, offset + 4, 1);
                        var size = Read(Bytes, offset + 16, 8);
                        if ((info & 15) != 2 || size == 0) continue;
                        var index = Read(Bytes, offset + 6, 2);
                        if (index == 0 || index >= (ulong)Sections.Count || !Sections[(int)index].IsCode) continue;
                        var address = Read(Bytes, offset + 8, 8);
                        FileOffset(address, size);
                        Functions.Add(new(address, size, ReadString(strings.Offset, strings.Size, Read(Bytes, offset, 4))));
                    }
                }
                else if (section.Type == 4)
                {
                    Need(section.EntrySize == 24 && section.Size % 24 == 0, "invalid RELA relocation table");
                    for (var offset = section.Offset; offset < section.Offset + section.Size; offset += 24)
                    {
                        var info = Read(Bytes, offset + 8, 8);
                        if (info != 8) { UnsupportedAddends.Add(Read(Bytes, offset + 16, 8)); continue; }
                        var address = Read(Bytes, offset, 8);
                        FileOffset(address, 8);
                        Need(Relocations.TryAdd(address, new(address, Read(Bytes, offset + 16, 8), offset)), "duplicate relocation destinations");
                    }
                }
                else if (section.Type == 9 || section.Type == 19) Need(section.Size == 0, "REL and packed RELR relocations are not supported");
            }
            Need(Functions.Count != 0, "function symbols are required to verify compiler patterns; stripped binaries are unsupported");
            foreach (var section in Sections)
            {
                if (!section.IsCode || section.Size < 7) continue;
                for (var offset = section.Offset; offset <= section.Offset + section.Size - 7; ++offset)
                {
                    if ((Bytes[offset] & 0xf8) != 0x48 || Bytes[offset + 1] != 0x8d || (Bytes[offset + 2] & 0xc7) != 5) continue;
                    var address = section.Address + offset - section.Offset;
                    var displacement = (int)(uint)Read(Bytes, offset + 3, 4);
                    var target = (long)(address + 7) + displacement;
                    if (target >= 0) Leas.Add(new(offset, address, (ulong)target));
                }
            }
        }
    }
    private static List<Host> Hosts(Elf elf, string[] names)
    {
        List<Host> result = [];
        foreach (var section in elf.Sections)
        {
            if (!section.IsData) continue;
            for (var kind = 0; kind < names.Length; ++kind)
            {
                var needle = Encoding.ASCII.GetBytes(names[kind]);
                var position = section.Offset;
                var end = section.Offset + section.Size;
                while (position < end)
                {
                    var index = elf.Bytes.AsSpan((int)position, (int)(end - position)).IndexOf(needle);
                    if (index < 0) break;
                    var offset = position + (ulong)index;
                    var text = names[kind];
                    if (offset + (ulong)needle.Length != end && elf.Bytes[offset + (ulong)needle.Length] == '.') text += '.';
                    result.Add(new(section.Address + offset - section.Offset, offset, text, kind));
                    position = offset + (ulong)text.Length;
                }
            }
        }
        return result;
    }
    private static Inspection Describe(Elf elf, bool patched = false) => new()
    {
        Format = "ELF64",
        Architectures = [elf.Machine switch { 62 => "x86_64", 183 => "arm64", _ => "ELF machine " + elf.Machine }],
        MasqueOccurrences = Hosts(elf, MasqueNames).Count,
        RegistrationOccurrences = Hosts(elf, RegistrationNames).Count(h => h.Kind == 0),
        Notes = patched ? ["Patching supports verified Linux x86_64 compiler patterns; inspection alone does not establish compatibility.", "Compiler layouts verified in Linux amd64 WARP 2026.8.2100.0, 2026.8.2110.0, and 2026.9.3927.0; no tunnel connectivity test was performed."] : ["Patching supports verified Linux x86_64 compiler patterns; inspection alone does not establish compatibility."]
    };
    private static Host[] UniqueHosts(List<Host> found, int count, string family)
    {
        var result = new Host[count];
        var counts = new int[count];
        foreach (var host in found)
        {
            Need(host.Kind < count, "invalid hostname family");
            result[host.Kind] = host;
            ++counts[host.Kind];
        }
        Need(counts.All(c => c == 1), "expected one original " + family + " literal per variant; binary is patched or unsupported");
        return result;
    }
    private static bool Matches(byte[] bytes, ulong offset, int[] pattern)
    {
        if (offset > (ulong)bytes.LongLength || (ulong)pattern.Length > (ulong)bytes.LongLength - offset) return false;
        for (var i = 0; i < pattern.Length; ++i) if (pattern[i] >= 0 && bytes[offset + (ulong)i] != pattern[i]) return false;
        return true;
    }
    private static List<Lea> References(Elf elf, ulong address) => elf.Leas.Where(l => l.Target == address).ToList();
    private static void Overwrite(byte[] output, Host host, string replacement)
    {
        Need(replacement.Length <= host.Text.Length, "replacement exceeds packed literal capacity");
        Encoding.ASCII.GetBytes(replacement).CopyTo(output, (int)host.Offset);
        // Tail-merged suffixes remain intact; verified slice lengths bound reads.
    }
    private static void RejectExtraReferences(Elf elf, IEnumerable<Host> literalSource, int overwritten)
    {
        var literals = literalSource.ToArray();
        foreach (var host in literals)
        {
            var end = host.Address + (ulong)Math.Min(overwritten, host.Text.Length);
            Need(!elf.Leas.Any(l => l.Target > host.Address && l.Target < end), "a code reference shares an overwritten hostname prefix");
            Need(!elf.Relocations.Values.Any(r => r.Target > host.Address && r.Target < end), "a relocated pointer shares an overwritten hostname prefix");
            Need(!elf.UnsupportedAddends.Any(a => a >= host.Address && a < end), "unsupported relocation references a hostname literal");
        }
        foreach (var section in elf.Sections)
        {
            if (!section.IsData || section.Size < 8) continue;
            var value = Read(elf.Bytes, section.Offset, 8);
            for (ulong delta = 0; delta <= section.Size - 8; ++delta)
            {
                foreach (var host in literals)
                    if (value >= host.Address && value < host.Address + (ulong)Math.Min(overwritten, host.Text.Length))
                        Need(elf.Relocations.TryGetValue(section.Address + delta, out var relocation) && relocation.Target == value, "untracked absolute pointer into a hostname literal");
                if (delta < section.Size - 8) value = (value >> 8) | ((ulong)elf.Bytes[section.Offset + delta + 8] << 56);
            }
        }
    }
    private static void PatchMasque(Elf elf, byte[] output, string replacement)
    {
        var found = UniqueHosts(Hosts(elf, MasqueNames), 4, "MASQUE");
        Need(replacement.Length is > 0 and <= 30, "MASQUE hostname must contain 1 to 30 ASCII bytes");
        for (var i = 0; i < found.Length; ++i) Need(found[i].Text == MasqueNames[i], "dotted MASQUE compiler patterns have not been verified");
        var proxyRefs = References(elf, found[1].Address);
        Need(proxyRefs.Count == 1, "unsupported MASQUE references");
        var start = proxyRefs[0];
        int[] pattern = [0x48,0x8d,0x05,-1,-1,-1,-1,0x48,0x8d,0x0d,-1,-1,-1,-1,0x84,0xdb,0x48,0x0f,0x45,0xc8,0xb8,42,0,0,0,0xba,36,0,0,0,0x48,0x0f,0x44,0xc2,0x48,0x8d,0x35,-1,-1,-1,-1,0x48,0x8d,0x3d,-1,-1,-1,-1,0x48,0x0f,0x45,0xfe,0xbe,30,0,0,0,0x48,0x0f,0x45,0xf2,0x41,0x80,0xbe,0x8c,0,0,0,0,0x48,0x0f,0x44,0xf9,0x48,0x0f,0x44,0xf0,0x49,0xc7,0x07,0xff,0xff,0xff,0xff,0x49,0xc7,0x47,0x30,0xff,0xff,0xff,0xff,0x49,0x89,0x7f,0x38,0x49,0x89,0x77,0x40];
        Need(Matches(elf.Bytes, start.Offset, pattern) && elf.FunctionContains(start.Address, (ulong)pattern.Length, "resolve_edge_tls_config"), "unrecognized MASQUE pointer/length selection instructions");
        ulong[] offsets = [7, 0, 41, 34];
        for (var i = 0; i < found.Length; ++i)
        {
            var refs = References(elf, found[i].Address);
            Need(refs.Count == 1 && refs[0].Offset == start.Offset + offsets[i], "unexpected additional MASQUE code reference");
            Need(!elf.Relocations.Values.Any(r => r.Target >= found[i].Address && r.Target < found[i].Address + (ulong)found[i].Text.Length), "unexpected MASQUE data reference");
        }
        RejectExtraReferences(elf, found, replacement.Length);
        foreach (var host in found) Overwrite(output, host, replacement);
        foreach (ulong offset in new ulong[] { 21, 26, 53 }) Write(output, start.Offset + offset, (ulong)replacement.Length, 4);
    }
    private static void RepointLea(byte[] output, Lea lea, ulong target)
    {
        Need(target <= long.MaxValue && lea.Address <= long.MaxValue - 7, "RIP-relative address overflow");
        var displacement = (long)target - (long)(lea.Address + 7);
        Need(displacement >= int.MinValue && displacement <= int.MaxValue, "new hostname lies outside RIP-relative addressing range");
        Write(output, lea.Offset + 3, unchecked((ulong)displacement), 4);
    }
    private static HashSet<(ulong Offset, int Width)> PairedLengths(Elf elf, ulong pointerArray, Host[] found)
    {
        HashSet<(ulong Offset, int Width)> result = [];
        Dictionary<ulong, HashSet<ulong>> consumed = [];
        var refs = References(elf, pointerArray);
        Need(refs.Count != 0, "registration pointer array has no verified code references");
        int[] pattern = [0x48,0x8d,0x05,-1,-1,-1,-1,0x48,0x8b,0x1c,0xc8,0x48,0x8d,0x05,-1,-1,-1,-1,0x4c,0x8b,0x3c,0xc8];
        int[] packedPointerFirst = [0x48,0x8d,0x05,-1,-1,-1,-1,0x48,0x8b,0x1c,0xc8,0x48,0x8d,0x05,-1,-1,-1,-1,0x44,0x0f,0xb6,0x3c,0x01];
        int[] packedLengthsFirst = [0x48,0x8d,0x05,-1,-1,-1,-1,0x0f,0xb6,0x1c,0x01,0x48,0x8d,0x05,-1,-1,-1,-1,0x4c,0x8b,0x3c,0xc8];
        bool VerifyArray(Lea lea, int width)
        {
            ulong count = width == 8 ? 24UL : 3UL;
            if (!elf.SectionAt(lea.Target, count).IsData) return false;
            var offset = elf.FileOffset(lea.Target, count);
            for (var i = 0; i < found.Length; ++i) if (Read(elf.Bytes, offset + (ulong)(i * width), width) != (ulong)found[i].Text.Length) return false;
            result.Add((offset, width));
            if (!consumed.TryGetValue(lea.Target, out var offsets)) consumed.Add(lea.Target, offsets = []);
            offsets.Add(lea.Offset);
            return true;
        }
        foreach (var reference in refs)
        {
            var verified = false;
            foreach (ulong delta in new ulong[] { 0, 11 })
            {
                if (reference.Offset < delta || reference.Address < delta) continue;
                var offset = reference.Offset - delta;
                var address = reference.Address - delta;
                var otherOffset = offset + (delta == 0 ? 11UL : 0);
                var other = elf.Leas.FirstOrDefault(l => l.Offset == otherOffset);
                if (Matches(elf.Bytes, offset, pattern) && elf.FunctionContains(address, (ulong)pattern.Length, "warp_api_client") && other is not null && VerifyArray(other, 8)) { verified = true; break; }
                if (other is null || other.Target == pointerArray) continue;
                if ((Matches(elf.Bytes, offset, packedPointerFirst) && elf.FunctionContains(address, (ulong)packedPointerFirst.Length, "warp_api_client") || Matches(elf.Bytes, offset, packedLengthsFirst) && elf.FunctionContains(address, (ulong)packedLengthsFirst.Length, "warp_api_client")) && VerifyArray(other, 1)) { verified = true; break; }
            }
            Need(verified, "unrecognized registration array indexing instructions");
        }
        foreach (var item in consumed)
        {
            Need(References(elf, item.Key).All(r => item.Value.Contains(r.Offset)), "registration length array has an additional unverified code reference");
            Need(!elf.Relocations.Values.Any(r => r.Target == item.Key), "registration length array has an unverified data reference");
        }
        return result;
    }
    private static bool IsPointerArray(Elf elf, ulong address, Host[] found)
    {
        for (var i = 0; i < found.Length; ++i) if (!elf.Relocations.TryGetValue(address + (ulong)i * 8, out var reference) || reference.Target != found[i].Address) return false;
        return true;
    }
    private static HashSet<ulong> ApiCodeLengths(Elf elf, Host host)
    {
        var refs = References(elf, host.Address);
        Need(refs.Count is > 0 and <= 2, "unexpected number of direct API hostname references");
        HashSet<ulong> offsets = [];
        var length = host.Text.Length;
        foreach (var reference in refs)
        {
            int[] before = [0x41,0xbc,length,0,0,0,0x48,0x8d,0x1d,-1,-1,-1,-1];
            int[] after = [0x48,0x8d,0x2d,-1,-1,-1,-1,0x41,0xbc,length,0,0,0];
            int[] packed = [0x4c,0x8d,0x2d,-1,-1,-1,-1,0x41,0xbc,length,0,0,0];
            if (reference.Offset >= 6 && reference.Address >= 6 && Matches(elf.Bytes, reference.Offset - 6, before) && elf.FunctionContains(reference.Address - 6, (ulong)before.Length, "ApiEndpointConfig")) offsets.Add(reference.Offset - 4);
            else if (Matches(elf.Bytes, reference.Offset, after) && elf.FunctionContains(reference.Address, (ulong)after.Length, "get_client_inner")) offsets.Add(reference.Offset + 9);
            else if (Matches(elf.Bytes, reference.Offset, packed) && elf.FunctionContains(reference.Address, (ulong)packed.Length, "fetch_api_ips")) offsets.Add(reference.Offset + 9);
            else throw Error("unrecognized API hostname/length instructions");
        }
        Need(offsets.Count == refs.Count, "ambiguous API hostname length instructions");
        return offsets;
    }
    private static void PatchRegistration(Elf elf, byte[] output, string requested, string? ztDotted)
    {
        var found = UniqueHosts(Hosts(elf, RegistrationNames), 3, "registration");
        var consumer = found[0];
        Need(requested.Length != 0, "registration hostname is empty");
        var replacement = requested.EndsWith('.') ? requested : requested + '.';
        var target = consumer.Address;
        var reuse = false;
        foreach (var host in found)
            if (host.Text == replacement && (ztDotted is null || ReferenceEquals(host, consumer) || ztDotted == host.Text)) { target = host.Address; reuse = target != consumer.Address; break; }
        if (!reuse && replacement.Length > consumer.Text.Length) replacement = requested;
        Need(reuse || replacement.Length <= consumer.Text.Length, "registration literal is packed; use at most " + consumer.Text.Length + " bytes or an existing api.devices.cloudflare.com / api.devices.fed.cloudflare.com literal");
        var refs = References(elf, consumer.Address);
        var immediates = ApiCodeLengths(elf, consumer);
        var relocations = elf.Relocations.Values.Where(r => r.Target == consumer.Address).ToList();
        Need(relocations.Count == 2, "expected two relocated registration hostname references");
        HashSet<ulong> lengthOffsets = [];
        HashSet<(ulong Offset, int Width)> lengthArrays = [];
        var fatPointers = 0;
        var pointerArrays = 0;
        foreach (var relocation in relocations)
        {
            var offset = elf.FileOffset(relocation.Address, 16);
            Need(elf.SectionAt(relocation.Address, 16).IsData, "registration relocation is not in a data section");
            if (Read(elf.Bytes, offset + 8, 8) == (ulong)consumer.Text.Length && offset >= 8 && Read(elf.Bytes, offset - 8, 8) == ulong.MaxValue) { lengthOffsets.Add(offset + 8); ++fatPointers; continue; }
            Need(IsPointerArray(elf, relocation.Address, found), "unrecognized registration data reference");
            lengthArrays.UnionWith(PairedLengths(elf, relocation.Address, found));
            ++pointerArrays;
        }
        Need(fatPointers == 1 && pointerArrays == 1 && lengthOffsets.Count == 1 && lengthArrays.Count == 1, "unverified registration slice or separate length array");
        RejectExtraReferences(elf, [consumer], replacement.Length);
        if (!reuse) Overwrite(output, consumer, replacement);
        foreach (var offset in immediates) Write(output, offset, (ulong)replacement.Length, 4);
        foreach (var offset in lengthOffsets) Write(output, offset, (ulong)replacement.Length, 8);
        foreach (var array in lengthArrays) for (var i = 0; i < found.Length; ++i) Write(output, array.Offset + (ulong)(array.Width * i), (ulong)replacement.Length, array.Width);
        if (reuse)
        {
            foreach (var reference in refs) RepointLea(output, reference, target);
            foreach (var reference in relocations) Write(output, reference.EntryOffset + 16, target, 8);
        }
    }
    private static void PatchZeroTrust(Elf elf, byte[] output, string requested)
    {
        var found = UniqueHosts(Hosts(elf, RegistrationNames), 3, "registration");
        var replacement = requested.EndsWith('.') ? requested : requested + '.';
        ulong pointerArray = 0;
        foreach (var item in elf.Relocations)
        {
            if (!IsPointerArray(elf, item.Key, found)) continue;
            Need(pointerArray == 0, "ambiguous Zero Trust pointer array");
            pointerArray = item.Key;
        }
        Need(pointerArray != 0, "Zero Trust pointer array has no verified relocations");
        var lengthArrays = PairedLengths(elf, pointerArray, found);
        for (var k = 1; k < found.Length; ++k)
        {
            var host = found[k];
            if (replacement == host.Text) continue;
            var value = replacement;
            if (value.Length > host.Text.Length && !requested.EndsWith('.') && requested.Length <= host.Text.Length) value = requested;
            Need(value.Length <= host.Text.Length, "Zero Trust hostname exceeds the packed devices/federal literal; use at most " + host.Text.Length + " bytes");
            var immediates = ApiCodeLengths(elf, host);
            ulong fatLength = 0;
            var pointers = 0;
            foreach (var item in elf.Relocations)
            {
                if (item.Value.Target != host.Address) continue;
                ++pointers;
                if (item.Key == pointerArray + (ulong)k * 8) continue;
                var offset = elf.FileOffset(item.Key, 16);
                Need(fatLength == 0 && elf.SectionAt(item.Key, 16).IsData && offset >= 8 && Read(elf.Bytes, offset - 8, 8) == ulong.MaxValue && Read(elf.Bytes, offset + 8, 8) == (ulong)host.Text.Length, "unexpected additional Zero Trust endpoint data reference");
                fatLength = offset + 8;
            }
            Need(fatLength != 0 && pointers == 2, "unverified Zero Trust endpoint data references");
            RejectExtraReferences(elf, [host], value.Length);
            Overwrite(output, host, value);
            foreach (var offset in immediates) Write(output, offset, (ulong)value.Length, 4);
            Write(output, fatLength, (ulong)value.Length, 8);
            foreach (var array in lengthArrays) Write(output, array.Offset + (ulong)(array.Width * k), (ulong)value.Length, array.Width);
        }
    }
    internal static Inspection Inspect(byte[] data) => Describe(new Elf(data));
    internal static PatchResult Patch(byte[] data, PatchOptions options)
    {
        BinaryPatcher.ValidateOptions(options);
        var elf = new Elf(data);
        elf.Analyze();
        var ztDotted = options.ZeroTrustHost is null ? null : options.ZeroTrustHost.EndsWith('.') ? options.ZeroTrustHost : options.ZeroTrustHost + '.';
        var output = (byte[])data.Clone();
        if (options.MasqueHost is not null) PatchMasque(elf, output, options.MasqueHost);
        if (options.RegistrationHost is not null) PatchRegistration(elf, output, options.RegistrationHost, ztDotted);
        if (options.ZeroTrustHost is not null) PatchZeroTrust(elf, output, options.ZeroTrustHost);
        return new(output, Describe(elf, true));
    }
    internal static bool IsPristine(byte[] data)
    {
        try
        {
            var elf = new Elf(data);
            UniqueHosts(Hosts(elf, MasqueNames), 4, "MASQUE");
            UniqueHosts(Hosts(elf, RegistrationNames), 3, "registration");
            return true;
        }
        catch (InvalidDataException) { return false; }
    }
    internal static bool CanPatch(byte[] data, PatchOptions options)
    {
        try { Patch(data, options); return true; }
        catch (Exception e) when (e is InvalidDataException or InvalidOperationException or ArgumentException) { return false; }
    }
}
