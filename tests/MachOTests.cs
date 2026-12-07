using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using WarpPatcher.Core;

public static class MachOTests
{
    private static int assertions;
    public static void Run()
    {
        foreach (var bytes in new byte[][]
        {
            [0xcf,0xfa,0xed,0xfe],
            [0xca,0xfe,0xba,0xbe],
            [0xca,0xfe,0xba,0xbe,0xff,0xff,0xff,0xff],
            [0xca,0xfe,0xba,0xbf,0,0,0,0]
        }) Reject(bytes, "Malformed Mach-O header accepted.");
        var thin = new byte[32];
        BinaryPrimitives.WriteUInt32LittleEndian(thin, 0xfeedfacf);
        BinaryPrimitives.WriteUInt32LittleEndian(thin.AsSpan(4), 0x1000007);
        BinaryPrimitives.WriteUInt32LittleEndian(thin.AsSpan(12), 2);
        Reject(thin, "Mach-O without file-backed sections accepted.");
        StructuralChecks();
        var fixturePath = Environment.GetEnvironmentVariable("WARP_TEST_MACHO_BINARY");
        if (!string.IsNullOrEmpty(fixturePath)) VerifyOfficialFixture(fixturePath);
        Console.WriteLine($"Mach-O checks: {assertions} passed.");
    }
    private static void StructuralChecks()
    {
        var fixture = StructuralFixture();
        RejectContaining(fixture, "pristine literal");
        var changed = (byte[])fixture.Clone();
        U32(changed, 36, 7);
        RejectContaining(changed, "invalid load command");
        changed = (byte[])fixture.Clone();
        U64(changed, 32 + 72 + 32, 0x100000101);
        RejectContaining(changed, "section address disagrees");
        changed = (byte[])fixture.Clone();
        U64(changed, 32 + 24, ulong.MaxValue - 8);
        RejectContaining(changed, "segment address overflow");
        changed = (byte[])fixture.Clone();
        U32(changed, 184 + 12, 2);
        RejectContaining(changed, "missing terminated function starts");
        changed = (byte[])fixture.Clone();
        U32(changed, 184 + 12, 11);
        changed.AsSpan(0x180, 11).Fill(0x80);
        RejectContaining(changed, "function-start ULEB128");
        var fat = new byte[48 + fixture.Length * 2];
        BinaryPrimitives.WriteUInt32BigEndian(fat, 0xcafebabe);
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(4), 2);
        for (var i = 0; i < 2; ++i)
        {
            var offset = 48 + fixture.Length * i;
            BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(8 + 20 * i), 0x1000007);
            BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(16 + 20 * i), (uint)offset);
            BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(20 + 20 * i), (uint)fixture.Length);
            fixture.CopyTo(fat, offset);
        }
        RejectContaining(fat, "duplicate architecture");
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(8), 0x100000c);
        RejectContaining(fat, "architecture header mismatch");
        BinaryPrimitives.WriteUInt32BigEndian(fat.AsSpan(24), 31);
        RejectContaining(fat, "invalid slice alignment");
    }
    private static byte[] StructuralFixture()
    {
        var bytes = new byte[0x200];
        U32(bytes, 0, 0xfeedfacf); U32(bytes, 4, 0x1000007); U32(bytes, 12, 2); U32(bytes, 16, 2); U32(bytes, 20, 168);
        U32(bytes, 32, 0x19); U32(bytes, 36, 152); U64(bytes, 56, 0x100000000); U64(bytes, 64, 0x200); U64(bytes, 80, 0x200); U32(bytes, 96, 1);
        Encoding.ASCII.GetBytes("__text").CopyTo(bytes, 104);
        U64(bytes, 136, 0x100000100); U64(bytes, 144, 16); U32(bytes, 152, 0x100); U32(bytes, 168, 0x80000400);
        U32(bytes, 184, 0x26); U32(bytes, 188, 16); U32(bytes, 192, 0x180); U32(bytes, 196, 3);
        bytes.AsSpan(0x100, 16).Fill(0x90);
        bytes[0x180] = 0x80; bytes[0x181] = 2;
        return bytes;
    }
    private static void U32(byte[] bytes, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
    private static void U64(byte[] bytes, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);
    private static void RejectContaining(byte[] bytes, string expected)
    {
        try { BinaryPatcher.Inspect(bytes); }
        catch (InvalidDataException error)
        {
            Check(error.Message.Contains(expected, StringComparison.Ordinal), $"Expected Mach-O rejection '{expected}', got '{error.Message}'.");
            return;
        }
        throw new InvalidOperationException("Malformed Mach-O was accepted: " + expected);
    }
    private static void VerifyOfficialFixture(string path)
    {
        var original = File.ReadAllBytes(path);
        var originalHash = SHA256.HashData(original);
        var inspection = BinaryPatcher.Inspect(original);
        Check(inspection.Format == "Mach-O" && inspection.Architectures.Contains("x86_64") && inspection.Architectures.Contains("arm64"), "Official universal Mach-O architectures were not verified.");
        var options = new[]
        {
            new PatchOptions { MasqueHost = Defaults.MasqueHost, RegistrationHost = "reg.example.com", ZeroTrustHost = "zt.example.com" },
            new PatchOptions { ZeroTrustHost = "zt.example.com" },
            new PatchOptions { RegistrationHost = Defaults.RegistrationHost, ZeroTrustHost = Defaults.RegistrationHost }
        };
        foreach (var option in options)
        {
            var patched = BinaryPatcher.Patch(original, option).Bytes;
            Check(patched.Length == original.Length, "Mach-O patch resized the binary.");
            Check(Count(patched, "api.devices.fed.cloudflare.com.") == 0, "Federal endpoint was not patched in every slice.");
            Check(Count(patched, option.ZeroTrustHost + '.') == 4, "Zero Trust endpoint replacement count was incorrect.");
            Check(SHA256.HashData(original).AsSpan().SequenceEqual(originalHash), "Mach-O patch mutated the input.");
        }
        var conflict = new PatchOptions { RegistrationHost = Defaults.RegistrationHost, ZeroTrustHost = "zt.example.com" };
        RejectPatch(original, conflict, "Conflicting Mach-O packed slot reuse was accepted.");
        var changed = (byte[])original.Clone();
        var target = Encoding.ASCII.GetBytes("consumer-masque-proxy.cloudflareclient.com");
        var index = changed.AsSpan().IndexOf(target);
        Check(index >= 0, "Official Mach-O fixture lacks expected literal.");
        changed[index] ^= 1;
        RejectPatch(changed, options[0], "Partially modified universal Mach-O was accepted.");
    }
    private static int Count(byte[] bytes, string text)
    {
        var needle = Encoding.ASCII.GetBytes(text);
        var span = bytes.AsSpan();
        var count = 0;
        int index;
        while ((index = span.IndexOf(needle)) >= 0) { ++count; span = span[(index + needle.Length)..]; }
        return count;
    }
    private static void Check(bool ok, string message) { ++assertions; if (!ok) throw new InvalidOperationException(message); }
    private static void Reject(byte[] bytes, string message)
    {
        try { BinaryPatcher.Inspect(bytes); }
        catch (InvalidDataException) { ++assertions; return; }
        throw new InvalidOperationException(message);
    }
    private static void RejectPatch(byte[] bytes, PatchOptions options, string message)
    {
        var hash = SHA256.HashData(bytes);
        try { BinaryPatcher.Patch(bytes, options); }
        catch (Exception e) when (e is InvalidDataException or ArgumentException)
        {
            Check(SHA256.HashData(bytes).AsSpan().SequenceEqual(hash), "Rejected Mach-O patch mutated the input.");
            ++assertions;
            return;
        }
        throw new InvalidOperationException(message);
    }
}
