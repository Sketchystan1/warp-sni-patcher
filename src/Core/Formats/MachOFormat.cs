using System.Text;
using Iced.Intel;

namespace WarpPatcher.Core.Formats;

// All slices and compiler sequences are validated before output is returned.
// Iced replaces the original native Capstone dependency on Intel platforms.
internal static class MachOFormat
{
    private static readonly string[] Names = ["consumer-masque.cloudflareclient.com", "consumer-masque-proxy.cloudflareclient.com", "zt-masque.cloudflareclient.com", "zt-masque-proxy.cloudflareclient.com", "api.cloudflareclient.com.", "api.devices.cloudflare.com.", "api.devices.fed.cloudflare.com."];
    private static InvalidDataException Error(string message) => new("Mach-O: " + message);
    private static void Need(bool ok, string message) { if (!ok) throw Error(message); }
    private static ulong Read(byte[] bytes, ulong offset, int size, bool bigEndian = false)
    {
        Need(size <= 8 && offset <= (ulong)bytes.LongLength && (ulong)size <= (ulong)bytes.LongLength - offset, "truncated structure");
        ulong value = 0;
        for (var i = 0; i < size; ++i) value |= (ulong)bytes[offset + (ulong)i] << (8 * (bigEndian ? size - i - 1 : i));
        return value;
    }
    private static void Write(byte[] bytes, ulong offset, ulong value, int size)
    {
        Need(offset <= (ulong)bytes.LongLength && (ulong)size <= (ulong)bytes.LongLength - offset, "write outside binary");
        for (var i = 0; i < size; ++i) bytes[offset + (ulong)i] = (byte)(value >> (8 * i));
    }
    private static string FixedName(byte[] bytes, ulong offset)
    {
        Need(offset <= (ulong)bytes.LongLength && 16 <= (ulong)bytes.LongLength - offset, "truncated section name");
        var length = 0;
        while (length < 16 && bytes[offset + (ulong)length] != 0) ++length;
        return Encoding.ASCII.GetString(bytes, (int)offset, length);
    }
    private sealed record Section(ulong Address, ulong Size, ulong Offset, uint Flags, string Name)
    {
        internal bool IsCode => (Flags & 0x80000400) != 0;
    }
    private sealed record Segment(ulong Address, ulong VmSize, ulong Offset, ulong Size);
    private sealed class Slice
    {
        internal ulong Offset, Size, Base;
        internal bool Arm;
        internal List<Section> Sections { get; } = [];
        internal List<Segment> Segments { get; } = [];
        internal Dictionary<uint, (ulong Offset, ulong Size)> Commands { get; } = [];
        internal List<ulong> Functions { get; } = [];
        internal Section? SectionAt(ulong offset) => Sections.FirstOrDefault(s => s.Offset <= offset && offset - s.Offset < s.Size);
        internal ulong File(ulong address)
        {
            foreach (var section in Sections) if (section.Address <= address && address - section.Address < section.Size) return section.Offset + address - section.Address;
            throw Error("address is not file-backed");
        }
        internal ulong Address(ulong offset)
        {
            var section = SectionAt(offset) ?? throw Error("offset is not in a section");
            return section.Address + offset - section.Offset;
        }
        internal string Architecture => Arm ? "arm64" : "x86_64";
    }
    private static (ulong Offset, ulong Size) Payload(byte[] bytes, Slice slice, uint command)
    {
        Need(slice.Commands.TryGetValue(command, out var info), "required load command is missing");
        Need(info.Size >= 16, "truncated link-edit command");
        var offset = Read(bytes, info.Offset + 8, 4);
        var size = Read(bytes, info.Offset + 12, 4);
        Need(offset <= slice.Size && size <= slice.Size - offset, "link-edit data outside slice");
        return (slice.Offset + offset, size);
    }
    private static Slice Thin(byte[] bytes, ulong offset, ulong size)
    {
        Need(offset <= (ulong)bytes.LongLength && size <= (ulong)bytes.LongLength - offset && size >= 32, "invalid slice bounds");
        Need(Read(bytes, offset, 4) == 0xfeedfacf, "expected little-endian 64-bit Mach-O");
        var cpu = Read(bytes, offset + 4, 4);
        var subtype = Read(bytes, offset + 8, 4);
        Need(cpu == 0x1000007 || cpu == 0x100000c && (subtype & 0xffffff) == 0, "only x86_64 and arm64 are supported");
        Need(Read(bytes, offset + 12, 4) == 2, "expected an executable");
        var count = Read(bytes, offset + 16, 4);
        var commandSize = Read(bytes, offset + 20, 4);
        Need(commandSize <= size - 32 && count <= commandSize / 8, "invalid load-command size");
        var slice = new Slice { Offset = offset, Size = size, Arm = cpu == 0x100000c };
        var p = offset + 32;
        var end = p + commandSize;
        var bases = 0;
        for (ulong i = 0; i < count; ++i)
        {
            Need(p <= end && end - p >= 8, "truncated load command");
            var command = Read(bytes, p, 4);
            var n = Read(bytes, p + 4, 4);
            Need(n >= 8 && n % 8 == 0 && n <= end - p, "invalid load command");
            if (command == 0x19)
            {
                Need(n >= 72, "truncated segment");
                var va = Read(bytes, p + 24, 8);
                var vs = Read(bytes, p + 32, 8);
                var fileOffset = Read(bytes, p + 40, 8);
                var fileSize = Read(bytes, p + 48, 8);
                var sections = Read(bytes, p + 64, 4);
                Need(fileOffset <= size && fileSize <= size - fileOffset && sections <= (n - 72) / 80, "invalid segment bounds");
                Need(va <= ulong.MaxValue - vs, "segment address overflow");
                Need(va + vs <= (ulong)long.MaxValue - 0x100000000, "unsupported high virtual address");
                slice.Segments.Add(new(va, vs, offset + fileOffset, fileSize));
                if (fileOffset == 0 && fileSize != 0) { slice.Base = va; ++bases; }
                for (ulong j = 0; j < sections; ++j)
                {
                    var q = p + 72 + 80 * j;
                    var sa = Read(bytes, q + 32, 8);
                    var ss = Read(bytes, q + 40, 8);
                    var so = Read(bytes, q + 48, 4);
                    var flags = (uint)Read(bytes, q + 64, 4);
                    var type = flags & 0xff;
                    if (type is 1 or 0xc or 0x12) continue;
                    Need(so >= fileOffset && so - fileOffset <= fileSize && ss <= fileSize - (so - fileOffset), "section outside segment");
                    Need(sa >= va && sa - va <= vs && ss <= vs - (sa - va), "invalid section address");
                    Need(sa - va == so - fileOffset, "section address disagrees with segment file mapping");
                    slice.Sections.Add(new(sa, ss, offset + so, flags, FixedName(bytes, q)));
                }
            }
            else Need(slice.Commands.TryAdd((uint)command, (p, n)) || command is 0xc or 0x80000018 or 0x8000001c, "duplicate load command");
            if (command is 0x21 or 0x2c) Need(n >= 20 && Read(bytes, p + 16, 4) == 0, "encrypted binaries are unsupported");
            p += n;
        }
        Need(p == end && bases == 1, "inconsistent Mach-O image layout");
        var ordered = slice.Sections.OrderBy(s => s.Offset).ToList();
        for (var i = 1; i < ordered.Count; ++i) Need(ordered[i - 1].Size <= ordered[i].Offset - ordered[i - 1].Offset, "overlapping sections");
        ordered = slice.Sections.OrderBy(s => s.Address).ToList();
        for (var i = 1; i < ordered.Count; ++i) Need(ordered[i - 1].Size <= ordered[i].Address - ordered[i - 1].Address, "overlapping section addresses");
        Need(slice.Sections.Any(s => s.IsCode), "missing executable section");
        var functionPayload = Payload(bytes, slice, 0x26);
        var fp = functionPayload.Offset;
        var fe = fp + functionPayload.Size;
        var address = slice.Base;
        var terminated = false;
        while (fp < fe)
        {
            ulong delta = 0;
            var shift = 0;
            byte value;
            do
            {
                Need(fp < fe && shift < 64, "invalid function-start ULEB128");
                value = bytes[fp++];
                Need(shift != 63 || (value & 0x7e) == 0, "function-start overflow");
                delta |= (ulong)(value & 127) << shift;
                shift += 7;
            } while ((value & 128) != 0);
            if (delta == 0) { terminated = true; break; }
            Need(delta <= ulong.MaxValue - address, "function-start address overflow");
            address += delta;
            var location = slice.File(address);
            Need(slice.SectionAt(location) is { IsCode: true }, "function start outside code");
            slice.Functions.Add(address);
        }
        Need(terminated && slice.Functions.Count != 0, "missing terminated function starts");
        return slice;
    }
    private static List<Slice> Slices(byte[] bytes)
    {
        Need(bytes.Length >= 4, "file too small");
        if (Read(bytes, 0, 4) == 0xfeedfacf) return [Thin(bytes, 0, (ulong)bytes.LongLength)];
        var magic = Read(bytes, 0, 4, true);
        var wide = magic is 0xcafebabf or 0xbfbafeca;
        var bigEndian = magic is 0xcafebabe or 0xcafebabf;
        Need(bigEndian || magic is 0xbebafeca or 0xbfbafeca, "not a supported universal Mach-O");
        var n = Read(bytes, 4, 4, bigEndian);
        ulong stride = wide ? 32UL : 20UL;
        Need(n != 0 && n <= 16 && 8 + n * stride <= (ulong)bytes.LongLength, "invalid universal header");
        List<Slice> result = [];
        HashSet<bool> architectures = [];
        for (ulong i = 0; i < n; ++i)
        {
            var p = 8 + i * stride;
            var cpu = Read(bytes, p, 4, bigEndian);
            var subtype = Read(bytes, p + 4, 4, bigEndian);
            var offset = Read(bytes, p + 8, wide ? 8 : 4, bigEndian);
            var size = Read(bytes, p + (wide ? 16UL : 12UL), wide ? 8 : 4, bigEndian);
            var alignment = Read(bytes, p + (wide ? 24UL : 16UL), 4, bigEndian);
            Need(alignment <= 30 && offset % (1UL << (int)alignment) == 0 && offset >= 8 + n * stride, "invalid slice alignment");
            var slice = Thin(bytes, offset, size);
            Need(Read(bytes, offset + 4, 4) == cpu && Read(bytes, offset + 8, 4) == subtype, "architecture header mismatch");
            foreach (var other in result) Need(offset + size <= other.Offset || other.Offset + other.Size <= offset, "overlapping slices");
            Need(architectures.Add(slice.Arm), "duplicate architecture");
            result.Add(slice);
        }
        return result;
    }
    private sealed record Host(ulong Offset, ulong Address, string Text);
    private static List<Host> Hosts(byte[] bytes, Slice slice)
    {
        List<Host> result = [];
        foreach (var name in Names)
        {
            List<ulong> found = [];
            var needle = Encoding.ASCII.GetBytes(name);
            foreach (var section in slice.Sections)
            {
                if (section.IsCode) continue;
                var position = section.Offset;
                var end = position + section.Size;
                while (position < end)
                {
                    var index = bytes.AsSpan((int)position, (int)(end - position)).IndexOf(needle);
                    if (index < 0) break;
                    var p = position + (ulong)index;
                    if (name.EndsWith('.') || p + (ulong)name.Length == end || bytes[p + (ulong)name.Length] != '.') found.Add(p);
                    position = p + (ulong)name.Length;
                }
            }
            Need(found.Count == 1, "expected exactly one pristine literal for " + name + " in " + slice.Architecture);
            result.Add(new(found[0], slice.Address(found[0]), name));
        }
        return result;
    }
    private static Dictionary<ulong, ulong> Fixups(byte[] bytes, Slice slice)
    {
        var payload = Payload(bytes, slice, 0x80000034);
        var start = payload.Offset;
        var end = start + payload.Size;
        Need(payload.Size >= 28 && Read(bytes, start, 4) == 0, "unsupported chained-fixups header");
        var delta = Read(bytes, start + 4, 4);
        Need(delta <= payload.Size && payload.Size - delta >= 4, "bad fixup starts");
        var si = start + delta;
        var n = Read(bytes, si, 4);
        Need(n == (ulong)slice.Segments.Count && n <= (end - si - 4) / 4, "bad fixup segment count");
        Dictionary<ulong, ulong> result = [];
        for (ulong i = 0; i < n; ++i)
        {
            var relative = Read(bytes, si + 4 + 4 * i, 4);
            if (relative == 0) continue;
            Need(relative <= end - si && end - si - relative >= 22, "bad fixup segment offset");
            var p = si + relative;
            var size = Read(bytes, p, 4);
            var pageSize = Read(bytes, p + 4, 2);
            var format = Read(bytes, p + 6, 2);
            var segmentOffset = Read(bytes, p + 8, 8);
            var pageCount = Read(bytes, p + 20, 2);
            Need(size >= 22 && size <= end - p && pageCount <= (size - 22) / 2, "bad fixup segment size");
            Need(format == 6 && pageSize is 4096 or 16384, "only DYLD_CHAINED_PTR_64_OFFSET is supported");
            var segment = slice.Segments[(int)i];
            Need(segment.Address >= slice.Base && segmentOffset == segment.Address - slice.Base, "fixup segment address mismatch");
            Need(pageCount <= (segment.Size + pageSize - 1) / pageSize, "fixup pages outside segment");
            for (ulong j = 0; j < pageCount; ++j)
            {
                var pageStart = Read(bytes, p + 22 + 2 * j, 2);
                if (pageStart == 0xffff) continue;
                Need((pageStart & 0x8000) == 0 && pageStart < pageSize, "multi-start fixup pages are unsupported");
                var position = segment.Offset + j * pageSize + pageStart;
                var pageEnd = Math.Min(segment.Offset + segment.Size, segment.Offset + (j + 1) * pageSize);
                for (;;)
                {
                    Need(position <= pageEnd && pageEnd - position >= 8 && position % 4 == 0, "fixup chain outside page");
                    var value = Read(bytes, position, 8);
                    if ((value >> 63) == 0)
                    {
                        Need(((value >> 36) & 0x7fff) == 0, "unsupported high/reserved bits in chained pointer");
                        Need(result.TryAdd(position, slice.Base + (value & 0xfffffffff)), "cyclic/duplicate fixup");
                    }
                    var next = (value >> 51) & 0xfff;
                    if (next == 0) break;
                    Need(4 * next <= pageEnd - position, "fixup chain overflow");
                    position += 4 * next;
                }
            }
        }
        return result;
    }
    private static bool Boundary(byte[] bytes, Slice slice, ulong offset)
    {
        var va = slice.Address(offset);
        var index = slice.Functions.BinarySearch(va);
        if (index < 0) index = ~index - 1;
        if (index < 0) return false;
        var address = slice.Functions[index];
        var start = slice.File(address);
        var section = slice.SectionAt(start);
        Need(section is { IsCode: true }, "invalid function start");
        if (!ReferenceEquals(slice.SectionAt(offset), section) || va - address > 4 * 1024 * 1024) return false;
        if (slice.Arm) return (offset - start) % 4 == 0;
        var reader = new ByteArrayCodeReader(bytes, (int)start, (int)(section!.Offset + section.Size - start));
        var decoder = Iced.Intel.Decoder.Create(64, reader);
        decoder.IP = address;
        while (decoder.IP < va)
        {
            decoder.Decode(out var instruction);
            if (instruction.IsInvalid || instruction.Length == 0) return false;
        }
        return decoder.IP == va;
    }
    private sealed record Reference(ulong Offset, ulong Target, uint Span);
    private static long SignExtend(ulong value, int bits) => (value & (1UL << (bits - 1))) != 0 ? (long)value - (1L << bits) : (long)value;
    private static List<Reference> References(byte[] bytes, Slice slice, HashSet<ulong> targets)
    {
        List<Reference> result = [];
        foreach (var section in slice.Sections)
        {
            if (!section.IsCode) continue;
            var end = section.Offset + section.Size;
            for (var p = section.Offset; p + (slice.Arm ? 4UL : 7UL) <= end; p += slice.Arm ? 4UL : 1UL)
            {
                ulong target = 0;
                uint span = 0;
                if (slice.Arm)
                {
                    var a = Read(bytes, p, 4);
                    if ((a & 0x9f000000) == 0x10000000)
                    {
                        target = unchecked((ulong)((long)slice.Address(p) + SignExtend(((a >> 29) & 3) | (((a >> 5) & 0x7ffff) << 2), 21)));
                        span = 4;
                    }
                    else if ((a & 0x9f000000) == 0x90000000)
                    {
                        for (var q = p + 4; q + 4 <= end && q <= p + 32; q += 4)
                        {
                            var c = Read(bytes, q, 4);
                            if ((c & 0xffc00000) != 0x91000000 || ((c >> 5) & 31) != (a & 31)) continue;
                            var delta = SignExtend(((a >> 29) & 3) | (((a >> 5) & 0x7ffff) << 2), 21) * 4096;
                            var address = unchecked((ulong)((long)((section.Address + p - section.Offset) & ~4095UL) + delta)) + ((c >> 10) & 4095);
                            if (targets.Contains(address)) { target = address; span = (uint)(q - p + 4); break; }
                            if ((c & 31) == (a & 31)) break;
                        }
                    }
                }
                else if ((bytes[p] & 0xf8) == 0x48 && bytes[p + 1] == 0x8d && (bytes[p + 2] & 0xc7) == 5)
                {
                    target = unchecked((ulong)((long)(section.Address + p - section.Offset + 7) + SignExtend(Read(bytes, p + 3, 4), 32)));
                    span = 7;
                }
                if (span != 0 && targets.Contains(target) && Boundary(bytes, slice, p))
                {
                    Need(!slice.Arm || span == 8, "unsupported ARM address-loading sequence");
                    result.Add(new(p, target, span));
                }
            }
        }
        return result;
    }
    private static bool Match(byte[] bytes, ulong offset, string pattern)
    {
        var tokens = pattern.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (offset > (ulong)bytes.LongLength || (ulong)tokens.Length > (ulong)bytes.LongLength - offset) return false;
        for (var i = 0; i < tokens.Length; ++i) if (tokens[i] != "??" && bytes[offset + (ulong)i] != Convert.ToByte(tokens[i], 16)) return false;
        return true;
    }
    private static bool Words(byte[] bytes, ulong offset, params (uint Value, uint Mask)[] items)
    {
        if (offset > (ulong)bytes.LongLength || (ulong)items.Length > ((ulong)bytes.LongLength - offset) / 4) return false;
        for (var i = 0; i < items.Length; ++i) if ((Read(bytes, offset + (ulong)i * 4, 4) & items[i].Mask) != items[i].Value) return false;
        return true;
    }
    private static (uint, uint) Exact(uint value) => (value, uint.MaxValue);
    private static (uint, uint) Adrp(uint register) => (0x90000000 | register, 0x9f00001f);
    private static (uint, uint) Add(uint register) => (0x91000000 | (register << 5) | register, 0xffc003ff);
    private static void LengthArm(byte[] bytes, ulong offset, int length)
    {
        var old = Read(bytes, offset, 4);
        Need((old & 0xffe00000) == 0x52800000 && length < 65536, "unsupported ARM length immediate");
        Write(bytes, offset, (old & ~0x1fffe0UL) | ((ulong)length << 5), 4);
    }
    private static void Retarget(byte[] output, byte[] original, Slice slice, ulong offset, ulong target)
    {
        if (slice.Arm)
        {
            var a = Read(original, offset, 4);
            var c = Read(original, offset + 4, 4);
            var pages = ((long)(target & ~4095UL) - (long)(slice.Address(offset) & ~4095UL)) / 4096;
            Need(pages >= -(1 << 20) && pages < 1 << 20, "new ARM address out of range");
            var immediate = unchecked((ulong)pages) & 0x1fffff;
            Write(output, offset, (a & 0x9f00001f) | ((immediate & 3) << 29) | ((immediate >> 2) << 5), 4);
            Write(output, offset + 4, (c & ~0x3ffc00UL) | ((target & 4095) << 10), 4);
        }
        else
        {
            var displacement = (long)target - (long)(slice.Address(offset) + 7);
            Need(displacement >= int.MinValue && displacement <= int.MaxValue, "new x86 address out of range");
            Write(output, offset + 3, unchecked((ulong)displacement), 4);
        }
    }
    private sealed class Layout
    {
        internal List<Host> Hosts = [];
        internal Dictionary<ulong, ulong> Pointers = [];
        internal List<Reference> References = [];
        internal ulong Selector, Fat, PointerArray, LengthArray;
        internal List<ulong> RegistrationReferences = [], RegistrationLengths = [];
    }
    private static bool CodeSpan(Slice slice, ulong offset, ulong size)
    {
        var section = slice.SectionAt(offset);
        return section is { IsCode: true } && size <= section.Offset + section.Size - offset;
    }
    private static List<ulong> ApiCodeLengths(byte[] bytes, Slice slice, List<ulong> refs, int length)
    {
        Need(refs.Count == 2, "unexpected direct API reference count");
        List<ulong> lengths = [];
        HashSet<int> styles = [];
        foreach (var r in refs)
        {
            if (!slice.Arm)
            {
                if (r >= 6 && CodeSpan(slice, r - 6, 15) && Match(bytes, r - 6, "41 bc ?? ?? ?? ?? 4c 8d 2d ?? ?? ?? ?? eb ??") && Read(bytes, r - 4, 4) == (ulong)length && Boundary(bytes, slice, r - 6)) { lengths.Add(r - 4); styles.Add(1); }
                else if (CodeSpan(slice, r, 18) && Match(bytes, r, "48 8d 1d ?? ?? ?? ?? 41 bf ?? ?? ?? ?? e9 ?? ?? ?? ??") && Read(bytes, r + 9, 4) == (ulong)length) { lengths.Add(r + 9); styles.Add(2); }
                else throw Error("unrecognized x86 API string/length load");
            }
            else
            {
                if (CodeSpan(slice, r, 16) && Words(bytes, r, Adrp(26), Add(26), Exact(0x52800019 | ((uint)length << 5)), (0x14000000, 0xfc000000))) { lengths.Add(r + 8); styles.Add(1); }
                else if (CodeSpan(slice, r, 24) && Words(bytes, r, Adrp(20), Add(20), Exact(0x92800016), Exact(0x52800039), Exact(0x52800015 | ((uint)length << 5)), (0x14000000, 0xfc000000))) { lengths.Add(r + 16); styles.Add(2); }
                else throw Error("unrecognized ARM API string/length load");
            }
        }
        Need(styles.Count == 2, "duplicate API compiler patterns");
        return lengths;
    }
    private static Layout BuildLayout(byte[] bytes, Slice slice)
    {
        var layout = new Layout { Hosts = Hosts(bytes, slice), Pointers = Fixups(bytes, slice) };
        bool Protected(ulong address) => layout.Hosts.Take(5).Any(h => h.Address <= address && address - h.Address < (ulong)h.Text.Length);
        foreach (var pointer in layout.Pointers) if (Protected(pointer.Value)) Need(layout.Hosts.Take(5).Any(h => h.Address == pointer.Value), "a chained pointer shares an overwritten hostname prefix");
        foreach (var section in slice.Sections)
        {
            if (section.IsCode || section.Size < 8) continue;
            var value = Read(bytes, section.Offset, 8);
            for (ulong delta = 0; delta <= section.Size - 8; ++delta)
            {
                Need(!Protected(value), "untracked absolute pointer into a hostname literal");
                if (delta < section.Size - 8) value = (value >> 8) | ((ulong)bytes[section.Offset + delta + 8] << 56);
            }
        }
        List<ulong> consumer = [];
        foreach (var pointer in layout.Pointers)
        {
            for (var i = 0; i < 4; ++i) Need(pointer.Value != layout.Hosts[i].Address, "unexpected MASQUE data pointer");
            if (pointer.Value == layout.Hosts[4].Address) consumer.Add(pointer.Key);
        }
        Need(consumer.Count == 2, "expected API fat pointer and parallel pointer array");
        foreach (var p in consumer)
        {
            var section = slice.SectionAt(p);
            Need(section is { IsCode: false }, "API pointer outside data");
            if (p + 16 <= section!.Offset + section.Size && Read(bytes, p + 8, 8) == 25 && !layout.Pointers.ContainsKey(p + 8))
            {
                Need(layout.Fat == 0 && p >= section.Offset + 8 && Read(bytes, p - 8, 8) == ulong.MaxValue, "invalid API fat-pointer record");
                layout.Fat = p;
            }
            else
            {
                Need(layout.PointerArray == 0 && p + 24 <= section.Offset + section.Size, "ambiguous API pointer array");
                for (var j = 0; j < 3; ++j) Need(layout.Pointers.TryGetValue(p + (ulong)j * 8, out var address) && address == layout.Hosts[j + 4].Address, "unverified API pointer-array entries");
                layout.PointerArray = p;
            }
        }
        Need(layout.Fat != 0 && layout.PointerArray != 0, "API data references could not be verified");
        var lens = new byte[24];
        Write(lens, 0, 25, 8); Write(lens, 8, 27, 8); Write(lens, 16, 31, 8);
        foreach (var section in slice.Sections)
        {
            if (section.IsCode) continue;
            var position = section.Offset;
            var end = position + section.Size;
            while (position < end)
            {
                var index = bytes.AsSpan((int)position, (int)(end - position)).IndexOf(lens);
                if (index < 0) break;
                Need(layout.LengthArray == 0, "ambiguous API length array");
                layout.LengthArray = position + (ulong)index;
                position = layout.LengthArray + (ulong)lens.Length;
            }
        }
        Need(layout.LengthArray != 0, "API length array not found");
        HashSet<ulong> targets = [];
        foreach (var host in layout.Hosts) for (ulong delta = 0; delta < (ulong)host.Text.Length; ++delta) targets.Add(host.Address + delta);
        var pointerVa = slice.Address(layout.PointerArray);
        var lengthVa = slice.Address(layout.LengthArray);
        targets.Add(pointerVa); targets.Add(lengthVa);
        layout.References = References(bytes, slice, targets);
        foreach (var reference in layout.References) if (Protected(reference.Target)) Need(layout.Hosts.Take(5).Any(h => h.Address == reference.Target), "a code reference shares an overwritten hostname prefix");
        List<ulong> RefsTo(ulong target) => layout.References.Where(r => r.Target == target).Select(r => r.Offset).ToList();
        bool RefAt(ulong offset, ulong target) => layout.References.Any(r => r.Offset == offset && r.Target == target);
        for (var i = 0; i < 4; ++i) Need(RefsTo(layout.Hosts[i].Address).Count == 1, "unexpected MASQUE reference count");
        layout.Selector = RefsTo(layout.Hosts[slice.Arm ? 0 : 1].Address)[0];
        var selector = layout.Selector;
        Need(CodeSpan(slice, selector, slice.Arm ? 92UL : 100UL), "MASQUE selector leaves its code section");
        if (!slice.Arm)
        {
            Need(Match(bytes, selector, "48 8d 05 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? 84 db 48 0f 45 c8 b8 2a 00 00 00 ba 24 00 00 00 48 0f 44 c2 48 8d 35 ?? ?? ?? ?? 48 8d 3d ?? ?? ?? ?? 48 0f 45 fe be 1e 00 00 00 48 0f 45 f2 41 80 be 8c 00 00 00 00 48 0f 44 f9 48 0f 44 f0 49 c7 07 ff ff ff ff 49 c7 47 30 ff ff ff ff 49 89 7f 38 49 89 77 40"), "unrecognized x86 MASQUE selector");
            Need(RefAt(selector + 7, layout.Hosts[0].Address) && RefAt(selector + 34, layout.Hosts[3].Address) && RefAt(selector + 41, layout.Hosts[2].Address), "x86 selector points at unexpected strings");
        }
        else
        {
            Need(Words(bytes, selector, Adrp(9), Add(9), Adrp(10), Add(10), Exact(0x7100027f), Exact(0x9a891149), Exact(0x5280048a), Exact(0x5280054b), Adrp(12), Add(12), Adrp(13), Add(13), Exact(0x9a8a116b), Exact(0x9a8c11ac), Exact(0x528003cd), Exact(0x9a8d114a), Exact(0x7100011f), Exact(0x9a891188), Exact(0x92800009), Exact(0xf90002a9), Exact(0x9a8b114a), Exact(0xa90322a9), Exact(0xf90022aa)), "unrecognized ARM MASQUE selector");
            Need(RefAt(selector + 8, layout.Hosts[1].Address) && RefAt(selector + 32, layout.Hosts[2].Address) && RefAt(selector + 40, layout.Hosts[3].Address), "ARM selector points at unexpected strings");
        }
        var pointerRefs = RefsTo(pointerVa);
        var lengthRefs = RefsTo(lengthVa);
        Need(pointerRefs.Count == 2 && lengthRefs.Count == 2, "unexpected parallel-array reference count");
        HashSet<ulong> consumedLengths = [];
        foreach (var r in pointerRefs)
        {
            if (!slice.Arm)
            {
                ulong start = 0, other = 0;
                if (RefAt(r + 11, lengthVa)) { start = r; other = r + 11; }
                else if (r >= 11 && RefAt(r - 11, lengthVa)) { start = r - 11; other = r - 11; }
                Need(start != 0 && CodeSpan(slice, start, 22) && Match(bytes, start, "48 8d 05 ?? ?? ?? ?? 48 8b 1c c8 48 8d 05 ?? ?? ?? ?? 4c 8b 3c c8"), "unverified x86 parallel-array indexing");
                consumedLengths.Add(other);
            }
            else
            {
                ulong other = 0;
                if (RefAt(r + 12, lengthVa))
                {
                    Need(CodeSpan(slice, r, 24) && Words(bytes, r, Adrp(9), Add(9), Exact(0xf8687933), Adrp(9), Add(9), Exact(0xf8687934)), "unverified ARM parallel-array indexing");
                    other = r + 12;
                }
                else if (r >= 12 && RefAt(r - 12, lengthVa))
                {
                    Need(CodeSpan(slice, r - 12, 24) && Words(bytes, r - 12, Adrp(10), Add(10), Exact(0xf8697953), Adrp(10), Add(10), Exact(0xf8697955)), "unverified ARM parallel-array indexing");
                    other = r - 12;
                }
                Need(other != 0, "unpaired ARM length-array reference");
                consumedLengths.Add(other);
            }
        }
        Need(consumedLengths.Count == 2, "unpaired API length-array references");
        layout.RegistrationReferences = RefsTo(layout.Hosts[4].Address);
        layout.RegistrationLengths = ApiCodeLengths(bytes, slice, layout.RegistrationReferences, layout.Hosts[4].Text.Length);
        return layout;
    }
    private static Inspection Summary(List<Slice> slices) => new()
    {
        Format = "Mach-O",
        Architectures = slices.Select(s => s.Architecture).ToArray(),
        MasqueOccurrences = 4 * slices.Count,
        RegistrationOccurrences = slices.Count,
        Notes = ["Verified chained pointers and x86_64/arm64 compiler layouts from WARP 2026.8.2110.0 and 2026.8.2115.0.", "On macOS the patched daemon receives an ad-hoc signature, replacing Cloudflare's signing identity. Use the in-daemon tunnel; PacketTunnel's vendor certificate requirement is incompatible.", "Registration replacements over 25 bytes must match an existing devices/federal endpoint that the Zero Trust patch leaves unchanged."]
    };
    internal static Inspection Inspect(byte[] data)
    {
        var slices = Slices(data);
        foreach (var slice in slices) BuildLayout(data, slice);
        return Summary(slices);
    }
    internal static PatchResult Patch(byte[] data, PatchOptions options)
    {
        BinaryPatcher.ValidateOptions(options);
        if (options.MasqueHost is not null) Need(options.MasqueHost.Length <= 30, "MASQUE hostname must fit the shortest 30-byte literal");
        var ztDotted = options.ZeroTrustHost is null ? "" : options.ZeroTrustHost.EndsWith('.') ? options.ZeroTrustHost : options.ZeroTrustHost + '.';
        var slices = Slices(data);
        var plans = slices.Select(s => BuildLayout(data, s)).ToList();
        var output = (byte[])data.Clone();
        for (var i = 0; i < slices.Count; ++i)
        {
            var slice = slices[i];
            var layout = plans[i];
            if (options.MasqueHost is not null)
            {
                for (var h = 0; h < 4; ++h) Encoding.ASCII.GetBytes(options.MasqueHost).CopyTo(output, (int)layout.Hosts[h].Offset);
                if (slice.Arm) foreach (ulong relative in new ulong[] { 24, 28, 56 }) LengthArm(output, layout.Selector + relative, options.MasqueHost.Length);
                else foreach (ulong relative in new ulong[] { 21, 26, 53 }) Write(output, layout.Selector + relative, (ulong)options.MasqueHost.Length, 4);
            }
            if (options.RegistrationHost is not null)
            {
                var replacement = options.RegistrationHost.EndsWith('.') ? options.RegistrationHost : options.RegistrationHost + '.';
                var target = layout.Hosts[4].Address;
                var reuse = false;
                for (var h = 4; h < 7; ++h)
                    if (replacement == layout.Hosts[h].Text && (h == 4 || ztDotted.Length == 0 || ztDotted == layout.Hosts[h].Text)) { target = layout.Hosts[h].Address; reuse = true; break; }
                if (!reuse && replacement.Length > 25 && !options.RegistrationHost.EndsWith('.') && options.RegistrationHost.Length <= 25) replacement = options.RegistrationHost;
                Need(reuse || replacement.Length <= 25, ztDotted.Length == 0 ? "registration hostname exceeds the packed 25-byte slot and is not an existing endpoint" : "registration hostname exceeds the packed 25-byte slot while the Zero Trust endpoints are being replaced");
                if (!reuse) Encoding.ASCII.GetBytes(replacement).CopyTo(output, (int)layout.Hosts[4].Offset);
                Write(output, layout.Fat + 8, (ulong)replacement.Length, 8);
                Write(output, layout.LengthArray, (ulong)replacement.Length, 8);
                foreach (var offset in layout.RegistrationLengths) { if (slice.Arm) LengthArm(output, offset, replacement.Length); else Write(output, offset, (ulong)replacement.Length, 4); }
                if (target != layout.Hosts[4].Address)
                {
                    var relative = target - slice.Base;
                    Need(relative <= 0xfffffffff, "new chained target out of range");
                    foreach (var offset in new[] { layout.Fat, layout.PointerArray }) Write(output, offset, (Read(data, offset, 8) & ~0xfffffffffUL) | relative, 8);
                    foreach (var offset in layout.RegistrationReferences) Retarget(output, data, slice, offset, target);
                }
            }
            if (options.ZeroTrustHost is not null)
                for (var h = 5; h < 7; ++h)
                {
                    var host = layout.Hosts[h];
                    if (ztDotted == host.Text) continue;
                    var value = ztDotted;
                    if (value.Length > host.Text.Length && !options.ZeroTrustHost.EndsWith('.') && options.ZeroTrustHost.Length <= host.Text.Length) value = options.ZeroTrustHost;
                    Need(value.Length <= host.Text.Length, "Zero Trust hostname exceeds the packed devices/federal literal");
                    List<ulong> refs = [];
                    foreach (var reference in layout.References)
                    {
                        if (reference.Target == host.Address) refs.Add(reference.Offset);
                        else Need(!(host.Address < reference.Target && reference.Target - host.Address < (ulong)value.Length), "a code reference shares an overwritten Zero Trust endpoint prefix");
                    }
                    var lengths = ApiCodeLengths(data, slice, refs, host.Text.Length);
                    ulong fat = 0;
                    var pointers = 0;
                    foreach (var pointer in layout.Pointers)
                    {
                        if (pointer.Value != host.Address) continue;
                        ++pointers;
                        if (pointer.Key == layout.PointerArray + 8 * (ulong)(h - 4)) continue;
                        var section = slice.SectionAt(pointer.Key);
                        Need(fat == 0 && section is { IsCode: false } && pointer.Key >= section.Offset + 8 && pointer.Key + 16 <= section.Offset + section.Size && Read(data, pointer.Key - 8, 8) == ulong.MaxValue && Read(data, pointer.Key + 8, 8) == (ulong)host.Text.Length && !layout.Pointers.ContainsKey(pointer.Key + 8), "unverified Zero Trust fat-pointer record");
                        fat = pointer.Key;
                    }
                    Need(fat != 0 && pointers == 2, "unexpected Zero Trust endpoint data reference count");
                    foreach (var pointer in layout.Pointers)
                        if (host.Address <= pointer.Value && pointer.Value - host.Address < (ulong)value.Length)
                            Need(pointer.Value == host.Address && (pointer.Key == fat || pointer.Key == layout.PointerArray + 8 * (ulong)(h - 4)), "unexpected additional Zero Trust endpoint data reference");
                    foreach (var section in slice.Sections)
                    {
                        if (section.IsCode || section.Size < 8) continue;
                        var v = Read(data, section.Offset, 8);
                        for (ulong delta = 0; delta <= section.Size - 8; ++delta)
                        {
                            Need(!(host.Address <= v && v - host.Address < (ulong)value.Length), "untracked absolute pointer into a Zero Trust endpoint literal");
                            if (delta < section.Size - 8) v = (v >> 8) | ((ulong)data[section.Offset + delta + 8] << 56);
                        }
                    }
                    Encoding.ASCII.GetBytes(value).CopyTo(output, (int)host.Offset);
                    Write(output, layout.LengthArray + 8 * (ulong)(h - 4), (ulong)value.Length, 8);
                    Write(output, fat + 8, (ulong)value.Length, 8);
                    foreach (var offset in lengths) { if (slice.Arm) LengthArm(output, offset, value.Length); else Write(output, offset, (ulong)value.Length, 4); }
                }
        }
        return new(output, Summary(slices));
    }
    internal static bool IsPristine(byte[] data)
    {
        try { Inspect(data); return true; }
        catch (InvalidDataException) { return false; }
    }
    internal static bool CanPatch(byte[] data, PatchOptions options)
    {
        try { Patch(data, options); return true; }
        catch (Exception e) when (e is InvalidDataException or InvalidOperationException or ArgumentException) { return false; }
    }
}
