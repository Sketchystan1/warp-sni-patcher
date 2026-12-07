using System.Buffers.Binary;
using System.Text;
using WarpPatcher.Core;

public static class ElfTests
{
    private static int assertions;
    public static void Run()
    {
        foreach (var compact in new[] { false, true })
            for (var selected = 1; selected < 8; ++selected)
            {
                var input = Fixture(compact);
                var original = (byte[])input.Clone();
                var expected = (byte[])input.Clone();
                var options = new PatchOptions
                {
                    MasqueHost = (selected & 1) != 0 ? Defaults.MasqueHost : null,
                    RegistrationHost = (selected & 2) != 0 ? "reg.example.com" : null,
                    ZeroTrustHost = (selected & 4) != 0 ? "zt.example.com" : null
                };
                if ((selected & 1) != 0)
                {
                    foreach (var offset in new[] { 0x500, 0x540, 0x580, 0x5b0 }) Put(expected, offset, Defaults.MasqueHost);
                    foreach (var relative in new[] { 21, 26, 53 }) U32(expected, 0x300 + relative, (uint)Defaults.MasqueHost.Length);
                }
                if ((selected & 2) != 0)
                {
                    Put(expected, 0x400, "reg.example.com.");
                    U64(expected, 0x650, 16);
                    U32(expected, 0x222, 16); U32(expected, 0x239, 16);
                    for (var i = 0; i < 3; ++i) { if (compact) expected[0x4c0 + i] = 16; else U64(expected, 0x4c0 + 8 * i, 16); }
                }
                if ((selected & 4) != 0)
                    for (var i = 1; i < 3; ++i)
                    {
                        var value = "zt.example.com.";
                        Put(expected, 0x400 + i * 0x40, value);
                        U64(expected, 0x650 + 24 * i, (ulong)value.Length);
                        U32(expected, 0x222 + 0x30 * i, (uint)value.Length);
                        U32(expected, 0x239 + 0x30 * i, (uint)value.Length);
                        if (compact) expected[0x4c0 + i] = (byte)value.Length; else U64(expected, 0x4c0 + 8 * i, (ulong)value.Length);
                    }
                var patched = BinaryPatcher.Patch(input, options);
                Check(patched.Bytes.AsSpan().SequenceEqual(expected), $"ELF selection {selected} compact={compact} did not match the expected bytes.");
                Check(input.AsSpan().SequenceEqual(original), "ELF patch mutated the input buffer.");
                Check(BinaryPatcher.IsPristine(input), "Pristine ELF fixture was not recognized.");
                Check(!BinaryPatcher.IsPristine(patched.Bytes), "Patched ELF fixture was considered pristine.");
            }
        var zeroTrust = new PatchOptions { ZeroTrustHost = "zt.example.com" };
        var extra = Fixture(false);
        U64(extra, 0x620, 0x400440);
        U64(extra, 0x890, 0x400620); U64(extra, 0x898, 8); U64(extra, 0x8a0, 0x400440);
        U64(extra, 0xc00 + 64 * 4 + 32, 7 * 24);
        Reject(extra, zeroTrust, "Additional relocated ELF pointer was accepted.");
        var raw = Fixture(false);
        U64(raw, 0x620, 0x400441);
        Reject(raw, zeroTrust, "Untracked absolute ELF pointer was accepted.");
        var stripped = Fixture(false);
        U32(stripped, 0xc00 + 64 * 5 + 4, 0);
        Reject(stripped, zeroTrust, "Stripped ELF was accepted.");
        var arm = Fixture(false);
        U16(arm, 18, 183);
        Check(BinaryPatcher.Inspect(arm).Architectures.Single() == "arm64", "ELF arm64 inspection failed.");
        Reject(arm, zeroTrust, "Unsupported ELF architecture was accepted for patching.");
        var badMapping = Fixture(false);
        U64(badMapping, 0xc00 + 64 * 2 + 16, 0x400401);
        Reject(badMapping, zeroTrust, "Inconsistent ELF section mapping was accepted.");
        var badSequence = Fixture(true);
        badSequence[0x212] ^= 1;
        Reject(badSequence, zeroTrust, "Modified compact ELF compiler sequence was accepted.");
        var overflow = Fixture(false);
        U64(overflow, 32, ulong.MaxValue - 1);
        Reject(overflow, zeroTrust, "Overflowing ELF program table was accepted.");
        Console.WriteLine($"ELF checks: {assertions} passed.");
    }
    private static void Check(bool ok, string message) { ++assertions; if (!ok) throw new InvalidOperationException(message); }
    private static void Reject(byte[] bytes, PatchOptions options, string message)
    {
        var original = (byte[])bytes.Clone();
        try { BinaryPatcher.Patch(bytes, options); }
        catch (Exception e) when (e is InvalidDataException or ArgumentException or InvalidOperationException)
        {
            Check(bytes.AsSpan().SequenceEqual(original), "Failed ELF patch mutated its input.");
            ++assertions;
            return;
        }
        throw new InvalidOperationException(message);
    }
    private static byte[] Fixture(bool compact)
    {
        var bytes = new byte[0x1000];
        new byte[] { 0x7f, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1 }.CopyTo(bytes, 0);
        U16(bytes, 16, 3); U16(bytes, 18, 62); U32(bytes, 20, 1);
        U64(bytes, 24, 0x400200); U64(bytes, 32, 64); U64(bytes, 40, 0xc00);
        U16(bytes, 52, 64); U16(bytes, 54, 56); U16(bytes, 56, 1); U16(bytes, 58, 64); U16(bytes, 60, 8); U16(bytes, 62, 7);
        U32(bytes, 64, 1); U32(bytes, 68, 7); U64(bytes, 80, 0x400000); U64(bytes, 88, 0x400000); U64(bytes, 96, (ulong)bytes.Length); U64(bytes, 104, (ulong)bytes.Length); U64(bytes, 112, 0x1000);
        var names = "\0.text\0.rodata\0.data\0.rela.dyn\0.symtab\0.strtab\0.shstrtab\0";
        Put(bytes, 0xa00, names);
        var symbols = "\0warp_api_client ApiEndpointConfig get_client_inner resolve_edge_tls_config\0";
        Put(bytes, 0x980, symbols);
        (string Name, uint Type, ulong Flags, int Offset, int Size, uint Link, ulong Entry)[] sections =
        [
            ("",0,0,0,0,0,0), (".text",1,6,0x200,0x180,0,0), (".rodata",1,2,0x400,0x200,0,0), (".data",1,3,0x600,0x100,0,0),
            (".rela.dyn",4,0,0x800,6*24,0,24), (".symtab",2,0,0x900,24,6,24), (".strtab",3,0,0x980,symbols.Length,0,0), (".shstrtab",3,0,0xa00,names.Length,0,0)
        ];
        for (var i = 0; i < sections.Length; ++i)
        {
            var item = sections[i];
            var h = 0xc00 + 64 * i;
            U32(bytes, h, (uint)names.IndexOf(item.Name + '\0', StringComparison.Ordinal)); U32(bytes, h + 4, item.Type); U64(bytes, h + 8, item.Flags);
            U64(bytes, h + 16, item.Flags == 0 ? 0 : 0x400000UL + (ulong)item.Offset); U64(bytes, h + 24, (ulong)item.Offset); U64(bytes, h + 32, (ulong)item.Size);
            U32(bytes, h + 40, item.Link); U64(bytes, h + 48, 8); U64(bytes, h + 56, item.Entry);
        }
        U32(bytes, 0x900, 1); bytes[0x904] = 2; U16(bytes, 0x906, 1); U64(bytes, 0x908, 0x400200); U64(bytes, 0x910, 0x180);
        Lea(bytes, 0x200, 0x600, 0x05); PutHex(bytes, 0x207, "48 8b 1c c8"); Lea(bytes, 0x20b, 0x4c0, 0x05);
        PutHex(bytes, 0x212, compact ? "44 0f b6 3c 01" : "4c 8b 3c c8");
        if (compact) { Lea(bytes, 0x2b0, 0x4c0, 0x05); PutHex(bytes, 0x2b7, "0f b6 1c 01"); Lea(bytes, 0x2bb, 0x600, 0x05); PutHex(bytes, 0x2c2, "4c 8b 3c c8"); }
        var hosts = new[] { "api.cloudflareclient.com.", "api.devices.cloudflare.com.", "api.devices.fed.cloudflare.com." };
        for (var i = 0; i < hosts.Length; ++i)
        {
            var offset = 0x400 + 0x40 * i;
            Put(bytes, offset, hosts[i]);
            if (compact) bytes[0x4c0 + i] = (byte)hosts[i].Length; else U64(bytes, 0x4c0 + 8 * i, (ulong)hosts[i].Length);
            U64(bytes, 0x600 + i * 8, 0x400000UL + (ulong)offset);
            U64(bytes, 0x800 + 24 * i, 0x400600UL + (ulong)i * 8); U64(bytes, 0x808 + 24 * i, 8); U64(bytes, 0x810 + 24 * i, 0x400000UL + (ulong)offset);
            var fat = 0x640 + 24 * i;
            U64(bytes, fat, ulong.MaxValue); U64(bytes, fat + 8, 0x400000UL + (ulong)offset); U64(bytes, fat + 16, (ulong)hosts[i].Length);
            U64(bytes, 0x800 + 24 * (i + 3), 0x400000UL + (ulong)fat + 8); U64(bytes, 0x808 + 24 * (i + 3), 8); U64(bytes, 0x810 + 24 * (i + 3), 0x400000UL + (ulong)offset);
            var before = 0x220 + 0x30 * i;
            PutHex(bytes, before, "41 bc"); U32(bytes, before + 2, (uint)hosts[i].Length); Lea(bytes, before + 6, offset, 0x1d);
            var after = 0x230 + 0x30 * i;
            Lea(bytes, after, offset, 0x2d); PutHex(bytes, after + 7, "41 bc"); U32(bytes, after + 9, (uint)hosts[i].Length);
        }
        Put(bytes, 0x500, "consumer-masque.cloudflareclient.com"); Put(bytes, 0x540, "consumer-masque-proxy.cloudflareclient.com"); Put(bytes, 0x580, "zt-masque.cloudflareclient.com"); Put(bytes, 0x5b0, "zt-masque-proxy.cloudflareclient.com");
        PutHex(bytes, 0x300, "48 8d 05 00 00 00 00 48 8d 0d 00 00 00 00 84 db 48 0f 45 c8 b8 2a 00 00 00 ba 24 00 00 00 48 0f 44 c2 48 8d 35 00 00 00 00 48 8d 3d 00 00 00 00 48 0f 45 fe be 1e 00 00 00 48 0f 45 f2 41 80 be 8c 00 00 00 00 48 0f 44 f9 48 0f 44 f0 49 c7 07 ff ff ff ff 49 c7 47 30 ff ff ff ff 49 89 7f 38 49 89 77 40");
        Lea(bytes, 0x300, 0x540, 0x05); Lea(bytes, 0x307, 0x500, 0x0d); Lea(bytes, 0x322, 0x5b0, 0x35); Lea(bytes, 0x329, 0x580, 0x3d);
        return bytes;
    }
    private static void Lea(byte[] bytes, int offset, int target, byte modrm) { bytes[offset] = 0x48; bytes[offset + 1] = 0x8d; bytes[offset + 2] = modrm; U32(bytes, offset + 3, unchecked((uint)(target - offset - 7))); }
    private static void PutHex(byte[] bytes, int offset, string hex) => Convert.FromHexString(hex.Replace(" ", "")).CopyTo(bytes, offset);
    private static void Put(byte[] bytes, int offset, string text) => Encoding.ASCII.GetBytes(text).CopyTo(bytes, offset);
    private static void U16(byte[] bytes, int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset), value);
    private static void U32(byte[] bytes, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
    private static void U64(byte[] bytes, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);
}
