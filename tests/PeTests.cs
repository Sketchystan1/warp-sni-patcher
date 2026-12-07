using System.Buffers.Binary;
using System.Text;
using WarpPatcher.Core;

public static class PeTests
{
    private static int assertions;

    public static void Run()
    {
        TestHostnames();
        TestIndependentSelections(false);
        TestIndependentSelections(true);
        TestUnsafeArrays();
        TestUnchangedInputOnFailure();
        TestEqualZeroTrustAnchor();
        TestCapacity();
        TestMalformedHeaders();
        TestCodeLengthReferences();
        Console.WriteLine($"PE/hostname checks: {assertions} passed.");
    }

    private static void Check(bool condition, string message)
    {
        assertions++;
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Throws(Action action, string message)
    {
        try { action(); }
        catch (Exception e) when (e is ArgumentException or InvalidDataException or InvalidOperationException)
        {
            assertions++;
            return;
        }
        throw new InvalidOperationException(message);
    }

    private static void TestHostnames()
    {
        foreach (string host in new[] { "speed.cloudflare.com", "speed.cloudflare.com.", "localhost", "sub-domain.example.org" })
            BinaryPatcher.ValidateHostname(host);
        foreach (string host in new[] { "", ".", "..", "-bad.com", "bad-.com", "bad..domain.com", "bad.com..", "https://example.com", "bücher.de", new string('a', 64) + ".com", new string('a', 254) })
            Throws(() => BinaryPatcher.ValidateHostname(host), "Invalid hostname was accepted: " + host);
        Throws(() => BinaryPatcher.ValidateOptions(new PatchOptions()), "Empty patch options were accepted.");
    }

    private static void TestIndependentSelections(bool compact)
    {
        for (int selected = 1; selected < 8; selected++)
        {
            byte[] original = Fixture(compact);
            byte[] expected = (byte[])original.Clone();
            var options = new PatchOptions
            {
                MasqueHost = (selected & 1) != 0 ? Defaults.MasqueHost : null,
                RegistrationHost = (selected & 2) != 0 ? "reg.example.com" : null,
                ZeroTrustHost = (selected & 4) != 0 ? "zt.example.com" : null
            };
            if ((selected & 1) != 0)
            {
                Put(expected, 0x200, Defaults.MasqueHost);
                U64(expected, 0x508, (ulong)Defaults.MasqueHost.Length);
            }
            for (int i = 0; i < 3; i++)
            {
                if ((selected & (i == 0 ? 2 : 4)) == 0) continue;
                int at = 0x300 + i * 0x80;
                string value = i == 0 ? "reg.example.com." : "zt.example.com.";
                expected.AsSpan(at, 32).Clear();
                Put(expected, at, value);
                U64(expected, at + 48, (ulong)value.Length);
                if (compact) expected[0x590 + i] = (byte)value.Length;
                else U64(expected, 0x580 + i * 8, (ulong)value.Length);
            }
            Inspection inspected = BinaryPatcher.Inspect(original);
            Check(inspected.Format == "PE" && inspected.Architectures.SequenceEqual(["x86_64"]), "Incorrect PE inspection.");
            Check(inspected.MasqueOccurrences == 1 && inspected.RegistrationOccurrences == 3, "Incorrect original hostname counts.");
            Check(BinaryPatcher.IsPristine(original), "Fixture is not recognized as pristine.");
            Check(BinaryPatcher.CanPatch(original, options), "Fixture cannot patch the requested originals.");
            byte[] before = (byte[])original.Clone();
            byte[] actual = BinaryPatcher.Patch(original, options).Bytes;
            Check(actual.AsSpan().SequenceEqual(expected), $"Byte-exact selection mismatch: compact={compact}, selected={selected}.");
            Check(original.AsSpan().SequenceEqual(before), "In-memory patch modified the original buffer.");
            Check(actual.Length == original.Length, "PE patch changed image size.");
            Check(!BinaryPatcher.IsPristine(actual), "Modified fixture was recognized as pristine.");
        }
    }

    private static void TestUnsafeArrays()
    {
        byte[] corrupt = Fixture(true);
        corrupt[0x591]--;
        Throws(() => BinaryPatcher.Patch(corrupt, new PatchOptions { RegistrationHost = "registration.example", ZeroTrustHost = "zt.example.com" }), "Corrupt packed API lengths were accepted.");
        byte[] corruptPadding = Fixture(true);
        corruptPadding[0x597] = 1;
        Throws(() => BinaryPatcher.Patch(corruptPadding, new PatchOptions { RegistrationHost = "reg.example.com" }), "Nonzero packed-array padding was accepted.");
        byte[] missingFederal = Fixture();
        missingFederal.AsSpan(0x580, 48).Clear();
        U64(missingFederal, 0x580, 25);
        U64(missingFederal, 0x588, 27);
        U64(missingFederal, 0x590, Address(0x300));
        U64(missingFederal, 0x598, Address(0x380));
        Throws(() => BinaryPatcher.Patch(missingFederal, new PatchOptions { ZeroTrustHost = "zt.example.com" }), "Unverified federal length was accepted.");
    }

    private static void TestUnchangedInputOnFailure()
    {
        byte[] bytes = Fixture(true);
        bytes[0x591]--;
        byte[] before = (byte[])bytes.Clone();
        Throws(() => BinaryPatcher.Patch(bytes, new PatchOptions { MasqueHost = Defaults.MasqueHost, ZeroTrustHost = "zt.example.com" }), "Unsafe patch unexpectedly succeeded.");
        Check(bytes.AsSpan().SequenceEqual(before), "Failed PE patch mutated source bytes.");
    }

    private static void TestEqualZeroTrustAnchor()
    {
        foreach (string host in new[] { "api.devices.cloudflare.com", "api.devices.fed.cloudflare.com" })
        {
            byte[] patched = BinaryPatcher.Patch(Fixture(), new PatchOptions { ZeroTrustHost = host }).Bytes;
            string value = host + ".";
            foreach (int offset in new[] { 0x380, 0x400 })
                Check(patched.AsSpan(offset, value.Length).SequenceEqual(Encoding.ASCII.GetBytes(value)), "Equal Zero Trust anchor was mishandled.");
            Check(Read64(patched, 0x588) == (ulong)value.Length && Read64(patched, 0x590) == (ulong)value.Length, "Zero Trust array length is stale.");
        }
    }

    private static void TestCapacity()
    {
        string fillsSlot = new string('a', 28) + ".com";
        byte[] patched = BinaryPatcher.Patch(Fixture(), new PatchOptions { RegistrationHost = fillsSlot }).Bytes;
        Check(patched.AsSpan(0x300, 32).SequenceEqual(Encoding.ASCII.GetBytes(fillsSlot)), "Full-slot replacement incorrectly appended a dot.");
        Check(Read64(patched, 0x580) == 32, "Full-slot replacement has incorrect length.");
        Throws(() => BinaryPatcher.Patch(Fixture(), new PatchOptions { ZeroTrustHost = new string('a', 29) + ".com" }), "Oversized fixed-slot replacement was accepted.");
        Throws(() => BinaryPatcher.Patch(Fixture(), new PatchOptions { MasqueHost = new string('a', 31) }), "Oversized MASQUE replacement was accepted.");
    }

    private static void TestMalformedHeaders()
    {
        foreach (int length in new[] { 0, 1, 2, 63, 64, 127, 264 })
            Throws(() => BinaryPatcher.Inspect(Fixture().AsSpan(0, length).ToArray()), "Truncated PE header was accepted.");
        byte[] badSection = Fixture();
        U32(badSection, 0x188 + 16, uint.MaxValue);
        Throws(() => BinaryPatcher.Inspect(badSection), "Out-of-bounds PE section was accepted.");
        byte[] badOffset = Fixture();
        U32(badOffset, 0x3c, uint.MaxValue);
        Throws(() => BinaryPatcher.Inspect(badOffset), "Negative PE header offset was accepted.");
        byte[] arm64 = Fixture();
        BinaryPrimitives.WriteUInt16LittleEndian(arm64.AsSpan(0x84), 0xaa64);
        Throws(() => BinaryPatcher.Inspect(arm64), "Unsupported PE machine was accepted.");
    }

    private static void TestCodeLengthReferences()
    {
        byte[] bytes = Fixture();
        Array.Resize(ref bytes, 0xc00);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x86), 2);
        int section = 0x188 + 40;
        Put(bytes, section, ".text");
        U32(bytes, section + 8, 0x200);
        U32(bytes, section + 12, 0x2000);
        U32(bytes, section + 16, 0x200);
        U32(bytes, section + 20, 0xa00);
        U32(bytes, section + 36, 0x60000020);
        // lea rcx,[rip+disp32]; mov edx,30; ret
        bytes[0xa00] = 0x48;
        bytes[0xa01] = 0x8d;
        bytes[0xa02] = 0x0d;
        U32(bytes, 0xa03, unchecked((uint)(Address(0x200) - 0x140002007)));
        bytes[0xa07] = 0xba;
        U32(bytes, 0xa08, 30);
        bytes[0xa0c] = 0xc3;
        byte[] patched = BinaryPatcher.Patch(bytes, new PatchOptions { MasqueHost = Defaults.MasqueHost }).Bytes;
        Check(BinaryPrimitives.ReadUInt32LittleEndian(patched.AsSpan(0xa08)) == Defaults.MasqueHost.Length, "RIP-relative MASQUE length was not updated.");
        Check(bytes[0xa08] == 30, "Code patch mutated the input.");
    }

    private static byte[] Fixture(bool compact = false)
    {
        byte[] bytes = new byte[0xa00];
        Put(bytes, 0, "MZ");
        U32(bytes, 0x3c, 0x80);
        Put(bytes, 0x80, "PE\0\0");
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x84), 0x8664);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x86), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x94), 240);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x96), 0x22);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x98), 0x20b);
        U64(bytes, 0x98 + 24, 0x140000000);
        Put(bytes, 0x188, ".rdata");
        U32(bytes, 0x188 + 8, 0x800);
        U32(bytes, 0x188 + 12, 0x1000);
        U32(bytes, 0x188 + 16, 0x800);
        U32(bytes, 0x188 + 20, 0x200);
        U32(bytes, 0x188 + 36, 0x40000040);
        Put(bytes, 0x200, "zt-masque.cloudflareclient.com\0");
        U64(bytes, 0x500, Address(0x200));
        U64(bytes, 0x508, 30);
        string[] endpoints = ["api.cloudflareclient.com.", "api.devices.cloudflare.com.", "api.devices.fed.cloudflare.com."];
        for (int i = 0; i < endpoints.Length; i++)
        {
            int offset = 0x300 + i * 0x80;
            string value = endpoints[i];
            Put(bytes, offset, value);
            U64(bytes, offset + 32, ulong.MaxValue);
            U64(bytes, offset + 40, Address(offset));
            U64(bytes, offset + 48, (ulong)value.Length);
            if (compact) bytes[0x590 + i] = (byte)value.Length;
            else U64(bytes, 0x580 + i * 8, (ulong)value.Length);
            U64(bytes, 0x598 + i * 8, Address(offset));
        }
        return bytes;
    }

    private static ulong Address(int offset) => 0x140001000 + (ulong)offset - 0x200;
    private static void Put(byte[] bytes, int offset, string value) => Encoding.ASCII.GetBytes(value, bytes.AsSpan(offset, value.Length));
    private static void U32(byte[] bytes, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
    private static void U64(byte[] bytes, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset, 8), value);
    private static ulong Read64(byte[] bytes, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(offset, 8));
}
