using System.Buffers.Binary;
using System.Text;
using System.Security.Cryptography;
using WarpPatcher.Core;

internal static class FileTransactionTests
{
    internal static void Run()
    {
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "speed.cloudflare.com" });
            Equal(original, File.ReadAllBytes(path + ".bak"), "raw original backup");
            Assert(File.Exists(path + ".bak.sha256"), "backup provenance missing");
            var first = File.ReadAllBytes(path);
            files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "reg.example.com" });
            Assert(File.ReadAllBytes(path).AsSpan(0x200, 20).SequenceEqual("speed.cloudflare.com"u8), "independent patch lost MASQUE change");
            files.Patch(new PatchOptions { TargetPath = path, ZeroTrustHost = "api.devices.cloudflare.com" });
            AssertSelections(path, "speed.cloudflare.com", "reg.example.com.", "api.devices.cloudflare.com.");
            files.Patch(new PatchOptions { TargetPath = path, ZeroTrustHost = "zt.example.com" });
            AssertSelections(path, "speed.cloudflare.com", "reg.example.com.", "zt.example.com.");
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "edge.example.com" });
            AssertSelections(path, "edge.example.com", "reg.example.com.", "zt.example.com.");
            files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "api.example.com" });
            AssertSelections(path, "edge.example.com", "api.example.com.", "zt.example.com.");
            Equal(original, File.ReadAllBytes(path + ".bak"), "repatch overwrote original backup");
            files.Restore(path);
            Equal(original, File.ReadAllBytes(path), "byte-exact restore");
            Assert(!File.Exists(path + ".bak") && !File.Exists(path + ".bak.sha256"), "restore did not consume backup metadata");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "edge.example.com" });
            var earlier = File.ReadAllBytes(path);
            files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "newer.example.com" });
            // Simulate a crash after metadata was saved but before a replacement,
            // or returning to another previously recorded build of this original.
            File.WriteAllBytes(path, earlier);
            files.Patch(new PatchOptions { TargetPath = path, ZeroTrustHost = "zt.example.com" });
            var current = File.ReadAllBytes(path);
            AssertSelections(path, "edge.example.com", "api.cloudflareclient.com.", "zt.example.com.");
            Assert(current.AsSpan().IndexOf("newer.example.com."u8) < 0, "an older target hash incorrectly received the newest selection");
            Equal(original, File.ReadAllBytes(path + ".bak"), "replaying recorded history replaced original backup");
            files.Restore(path);
            Equal(original, File.ReadAllBytes(path), "recorded history did not restore exactly");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "edge.example.com" });
            WriteLegacyState(path, original, File.ReadAllBytes(path));
            // A direct legacy patch preserves the existing MASQUE bytes even
            // though its full previous selection is not available as metadata.
            files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "reg.example.com" });
            var before = File.ReadAllBytes(path);
            Assert(before.AsSpan(0x200, "edge.example.com".Length).SequenceEqual("edge.example.com"u8), "legacy direct patch lost an unrelated selection");
            Throws(() => files.Patch(new PatchOptions { TargetPath = path, ZeroTrustHost = "zt.example.com" }), "legacy fallback with unknown previous selections");
            Equal(before, File.ReadAllBytes(path), "legacy fallback silently reverted a previous selection");
            Equal(original, File.ReadAllBytes(path + ".bak"), "legacy fallback replaced original backup");
            files.Restore(path);
            Equal(original, File.ReadAllBytes(path), "legacy migration restore failed");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "edge.example.com" });
            WriteLegacyState(path, original, File.ReadAllBytes(path));
            files.Restore(path);
            Equal(original, File.ReadAllBytes(path), "version 1 backup restore compatibility failed");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "edge.example.com" });
            var before = File.ReadAllBytes(path);
            var metadata = File.ReadAllText(path + ".bak.sha256").Replace("edge.example.com", "https://invalid.example.com", StringComparison.Ordinal);
            File.WriteAllText(path + ".bak.sha256", metadata);
            Throws(() => files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "reg.example.com" }), "invalid hostname in saved selection");
            Equal(before, File.ReadAllBytes(path), "invalid saved hostname selection modified target");
            Equal(original, File.ReadAllBytes(path + ".bak"), "invalid saved hostname selection modified original backup");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = Defaults.MasqueHost });
            var changed = File.ReadAllBytes(path);
            changed[^1] ^= 1; // Simulate a same-size upgrade or external change.
            File.WriteAllBytes(path, changed);
            Throws(() => files.Restore(path), "same-size changed target restore");
            Throws(() => files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "example.com" }), "same-size changed target repatch");
            Equal(changed, File.ReadAllBytes(path), "stale backup replaced changed target");
            Equal(original, File.ReadAllBytes(path + ".bak"), "stale backup removed");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = Defaults.MasqueHost });
            var update = (byte[])original.Clone();
            update[^1] = 1;
            File.WriteAllBytes(path, update);
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = Defaults.MasqueHost });
            Equal(update, File.ReadAllBytes(path + ".bak"), "fresh same-size upgrade failed to refresh backup");
            files.Restore(path);
            Equal(update, File.ReadAllBytes(path), "fresh update restore downgraded target");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            foreach (var host in new[] { "https://example.com", "bad..host", "-bad.com", "has space" })
                Throws(() => files.Patch(new PatchOptions { TargetPath = path, MasqueHost = host }), "invalid hostname");
            Throws(() => files.Patch(new PatchOptions { TargetPath = path, ZeroTrustHost = new string('a', 29) + ".com" }), "oversized hostname");
            Equal(original, File.ReadAllBytes(path), "failed patch mutated target");
            Assert(!File.Exists(path + ".bak"), "failed validation wrote backup");
            File.WriteAllText(path + ".tmp", "owned by another writer");
            Throws(() => files.Patch(new PatchOptions { TargetPath = path, MasqueHost = Defaults.MasqueHost }), "existing transaction file");
            Assert(File.ReadAllText(path + ".tmp") == "owned by another writer", "foreign transaction file was removed");
            Equal(original, File.ReadAllBytes(path), "transaction conflict mutated target");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            File.WriteAllBytes(path + ".bak", original);
            File.Delete(path);
            files.Restore(path);
            Equal(original, File.ReadAllBytes(path), "missing target restore");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = Defaults.MasqueHost });
            var backup = File.ReadAllBytes(path + ".bak");
            backup[^1] ^= 1;
            File.WriteAllBytes(path + ".bak", backup);
            var before = File.ReadAllBytes(path);
            Throws(() => files.Restore(path), "tampered backup");
            Equal(before, File.ReadAllBytes(path), "tampered backup restore changed target");
        });
        WithTarget((path, original) =>
        {
            var files = new PatchFileService();
            File.WriteAllBytes(path + ".bak", original);
            var changed = (byte[])original.Clone();
            changed[^1] ^= 1;
            changed[0x200] = (byte)'x'; // Unrecognized same-size legacy target.
            File.WriteAllBytes(path, changed);
            Throws(() => files.Restore(path), "unverified legacy backup");
            Equal(changed, File.ReadAllBytes(path), "unverified legacy target downgraded");
        });
        Assert(!WarpService.IsInstalledTarget(Path.Combine(Path.GetTempPath(), "copied-warp-svc")), "fixture identified as installed service");
        foreach (var variable in new[] { "WARP_TEST_ELF_BINARY", "WARP_TEST_MACHO_BINARY" })
        {
            var fixture = Environment.GetEnvironmentVariable(variable);
            if (!string.IsNullOrWhiteSpace(fixture)) TestOfficialSequence(fixture);
        }
        Console.WriteLine("File transaction tests passed.");
    }

    private static void TestOfficialSequence(string fixture)
    {
        var directory = Path.Combine(Path.GetTempPath(), "warp-maui-sequence-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, "copied-warp-service.fixture");
            var original = File.ReadAllBytes(fixture);
            File.WriteAllBytes(path, original);
            var files = new PatchFileService();
            files.Patch(new PatchOptions { TargetPath = path, MasqueHost = "edge.example.com" });
            files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "reg.example.com" });
            files.Patch(new PatchOptions { TargetPath = path, ZeroTrustHost = "zt.example.com" });
            var complete = new PatchOptions { MasqueHost = "edge.example.com", RegistrationHost = "reg.example.com", ZeroTrustHost = "zt.example.com" };
            var expected = BinaryPatcher.Patch(original, complete).Bytes;
            AssertEquivalent(expected, File.ReadAllBytes(path));
            files.Patch(new PatchOptions { TargetPath = path, RegistrationHost = "api.example.com" });
            expected = BinaryPatcher.Patch(original, complete with { RegistrationHost = "api.example.com" }).Bytes;
            AssertEquivalent(expected, File.ReadAllBytes(path));
            Equal(original, File.ReadAllBytes(path + ".bak"), "official sequential patch replaced original backup");
            files.Restore(path);
            Equal(original, File.ReadAllBytes(path), "official sequential patch did not restore exactly");
            Console.WriteLine("Official sequential patch/restore passed: " + Path.GetFileName(fixture));
        }
        finally { Directory.Delete(directory, recursive: true); }
        static void AssertEquivalent(byte[] expected, byte[] actual)
        {
            // macOS adds the ad-hoc signature after the in-memory patch plan.
            if (!OperatingSystem.IsMacOS()) Equal(expected, actual, "sequential patch lost an earlier selected hostname");
            else
                foreach (var hostname in new[] { "edge.example.com", "reg.example.com.", "api.example.com.", "zt.example.com." })
                    Assert(Count(expected, hostname) == Count(actual, hostname), "signed sequential patch lost a selected hostname");
        }
        static int Count(byte[] bytes, string value)
        {
            var needle = Encoding.ASCII.GetBytes(value);
            var remaining = bytes.AsSpan();
            var count = 0;
            int index;
            while ((index = remaining.IndexOf(needle)) >= 0) { ++count; remaining = remaining[(index + needle.Length)..]; }
            return count;
        }
    }

    private static void AssertSelections(string path, string masque, string registration, string zeroTrust)
    {
        var current = File.ReadAllBytes(path);
        Assert(current.AsSpan(0x200, masque.Length).SequenceEqual(Encoding.ASCII.GetBytes(masque)), "independent patch lost the MASQUE selection");
        Assert(current.AsSpan(0x300, registration.Length).SequenceEqual(Encoding.ASCII.GetBytes(registration)), "independent patch lost the registration selection");
        foreach (var offset in new[] { 0x380, 0x400 })
            Assert(current.AsSpan(offset, zeroTrust.Length).SequenceEqual(Encoding.ASCII.GetBytes(zeroTrust)), "independent patch lost the Zero Trust selection");
    }

    private static void WriteLegacyState(string path, byte[] original, byte[] current) =>
        File.WriteAllText(path + ".bak.sha256", "WARP SNI Patcher backup v1\n" +
            Convert.ToHexString(SHA256.HashData(original)) + "\n" + Convert.ToHexString(SHA256.HashData(current)) + "\n");

    private static void WithTarget(Action<string, byte[]> test)
    {
        var directory = Path.Combine(Path.GetTempPath(), "warp-maui-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var target = Path.Combine(directory, "warp-svc.fixture");
            var original = CreatePeFixture();
            File.WriteAllBytes(target, original);
            test(target, original);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    internal static byte[] CreatePeFixture()
    {
        var bytes = new byte[0xa00];
        "MZ"u8.CopyTo(bytes);
        U32(0x3c, 0x80);
        "PE\0\0"u8.CopyTo(bytes.AsSpan(0x80));
        U16(0x84, 0x8664); U16(0x86, 1); U16(0x94, 240); U16(0x96, 0x22);
        U16(0x98, 0x20b); U64(0xb0, 0x140000000);
        ".rdata"u8.CopyTo(bytes.AsSpan(0x188));
        U32(0x190, 0x800); U32(0x194, 0x1000); U32(0x198, 0x800); U32(0x19c, 0x200); U32(0x1ac, 0x40000040);
        "zt-masque.cloudflareclient.com\0"u8.CopyTo(bytes.AsSpan(0x200));
        U64(0x500, Va(0x200)); U64(0x508, 30);
        var endpoints = new[] { (0x300, "api.cloudflareclient.com."), (0x380, "api.devices.cloudflare.com."), (0x400, "api.devices.fed.cloudflare.com.") };
        for (var index = 0; index < endpoints.Length; index++)
        {
            var (offset, hostname) = endpoints[index];
            Encoding.ASCII.GetBytes(hostname).CopyTo(bytes.AsSpan(offset));
            U64(offset + 32, ulong.MaxValue); U64(offset + 40, Va(offset)); U64(offset + 48, (ulong)hostname.Length);
            U64(0x580 + 8 * index, (ulong)hostname.Length); U64(0x598 + 8 * index, Va(offset));
        }
        return bytes;
        static ulong Va(int offset) => 0x140001000UL + (ulong)offset - 0x200;
        void U16(int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset), value);
        void U32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset), value);
        void U64(int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(bytes.AsSpan(offset), value);
    }

    private static void Assert(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }
    private static void Equal(byte[] expected, byte[] actual, string message) => Assert(expected.AsSpan().SequenceEqual(actual), message);
    private static void Throws(Action action, string message)
    {
        try { action(); }
        catch (Exception exception) when (exception is ArgumentException or IOException or InvalidDataException or InvalidOperationException) { return; }
        throw new InvalidOperationException("Expected failure: " + message);
    }
}
