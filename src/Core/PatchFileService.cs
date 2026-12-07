using System.Security.Cryptography;
using System.Text;

namespace WarpPatcher.Core;

/// <summary>Validates an entire patch before creating a backup or replacing an executable.</summary>
public sealed class PatchFileService(Action<string>? log = null)
{
    private readonly Action<string> _log = log ?? (_ => { });
    private const string BackupSuffix = ".bak";
    private const string StateSuffix = ".sha256";
    private const string LegacyStateHeader = "WARP SNI Patcher backup v1";
    private const string StateHeader = "WARP SNI Patcher backup v2";

    public static string BackupPath(string target) => target + BackupSuffix;

    public Inspection Inspect(string target)
    {
        var inspection = BinaryPatcher.Inspect(ReadRegularFile(FullTarget(target)));
        _log($"Format: {inspection.Format}");
        _log($"Architectures: {string.Join(", ", inspection.Architectures)}");
        _log($"MASQUE occurrences: {inspection.MasqueOccurrences}");
        _log($"Registration occurrences: {inspection.RegistrationOccurrences}");
        foreach (var note in inspection.Notes) _log($"Note: {note}");
        _log("Note: WARP updates replace the service executable. Run Patch again after an update.");
        return inspection;
    }

    public void Patch(PatchOptions options) => Apply(Prepare(options, restore: false));

    public void Restore(string target) => Apply(Prepare(new PatchOptions { TargetPath = target }, restore: true));

    internal FileOperation Prepare(PatchOptions options, bool restore)
    {
        if (!restore) BinaryPatcher.ValidateOptions(options);
        var target = FullTarget(options.TargetPath);
        var backupPath = BackupPath(target);
        RejectLink(target);
        RejectLink(backupPath);
        RejectLink(backupPath + StateSuffix);
        var current = File.Exists(target) ? ReadRegularFile(target) : null;
        if (Directory.Exists(target)) throw new IOException("The target is a directory, not an executable.");
        var backup = File.Exists(backupPath) ? ReadRegularFile(backupPath) : null;
        var state = File.Exists(backupPath + StateSuffix) ? ReadState(backupPath + StateSuffix) : null;

        if (restore)
        {
            if (backup is null) throw new FileNotFoundException("No backup file found. There is nothing to restore.", backupPath);
            BinaryPatcher.Inspect(backup);
            if (state is not null && !StringComparer.Ordinal.Equals(state.OriginalHash, Hash(backup)))
                throw new InvalidOperationException("The backup does not match its saved SHA-256 hash. Restore was cancelled.");
            if (current is not null && !current.AsSpan().SequenceEqual(backup))
            {
                var restoreHash = Hash(current);
                if (state is null || !state.Targets.Any(entry => StringComparer.Ordinal.Equals(entry.Hash, restoreHash)))
                    throw new InvalidOperationException("The target is from a different WARP version, or this legacy backup cannot be verified. Restore was cancelled; the backup was kept.");
            }
            return new(target, current, backup, backup, true, false, state, null, null);
        }

        if (current is null) throw new FileNotFoundException("Cloudflare WARP service executable not found.", target);
        var currentHash = Hash(current);
        var recordedTarget = backup is not null && state is not null &&
            StringComparer.Ordinal.Equals(state.OriginalHash, Hash(backup)) &&
            state.Targets.Any(entry => StringComparer.Ordinal.Equals(entry.Hash, currentHash));
        // Patched Mach-O bytes intentionally no longer satisfy pristine layout
        // validation. Their hash matches the recorded build; the original
        // backup is fully inspected before it is used for a new selection.
        var pristine = !recordedTarget && BinaryPatcher.IsPristine(current);
        bool refreshBackup;
        PatchIntent? currentIntent;
        if (pristine && !recordedTarget)
        {
            // This also handles an updated WARP binary. A fresh executable is
            // its own original; an older backup must never be used to downgrade it.
            backup = current;
            refreshBackup = true;
            state = null;
            currentIntent = PatchIntent.Empty;
        }
        else
        {
            if (backup is null)
                throw new InvalidOperationException("Original hostnames are missing and no backup exists. Restore a fresh WARP installation before patching.");
            BinaryPatcher.Inspect(backup);
            currentIntent = current.AsSpan().SequenceEqual(backup)
                ? PatchIntent.Empty
                : recordedTarget ? state!.Targets.Last(entry => StringComparer.Ordinal.Equals(entry.Hash, currentHash)).Intent : null;
            if (!recordedTarget && !current.AsSpan().SequenceEqual(backup))
            {
                // A legacy backup is acceptable only when this exact requested
                // patch recreates the current bytes. File size alone is not identity.
                if (state is not null || !BinaryPatcher.CanPatch(backup, options) ||
                    !BinaryPatcher.Patch(backup, options).Bytes.AsSpan().SequenceEqual(current))
                    throw new InvalidOperationException("The backup cannot be matched to this WARP version. Target and backup were left unchanged.");
                // A legacy file that exactly equals this patch of the original
                // has a fully recoverable selection, even without old metadata.
                currentIntent = PatchIntent.From(options);
            }
            refreshBackup = false;
        }
        PatchResult result;
        PatchIntent? resultIntent;
        if (currentIntent is not null)
        {
            // Replay the complete effective selection from the original. A
            // null field means preserve that family's preceding selection,
            // including when a shared compiler table needs a pristine anchor.
            resultIntent = currentIntent.Merge(options);
            result = BinaryPatcher.Patch(backup, resultIntent.ToOptions(target));
        }
        else
        {
            // Version 1 metadata proves binary identity, but does not describe
            // earlier selections. Patching its current bytes can preserve them;
            // rebuilding only the latest selection from backup cannot.
            resultIntent = null;
            try { result = BinaryPatcher.Patch(current, options); }
            catch (InvalidDataException error)
            {
                throw new InvalidOperationException("This older backup has no saved hostname selections. Restore it, then apply all desired hostnames together; the current file was left unchanged.", error);
            }
        }
        return new(target, current, backup, result.Bytes, false, refreshBackup, state, currentIntent, resultIntent);
    }

    internal void Apply(FileOperation operation)
    {
        var target = operation.Target;
        var backupPath = BackupPath(target);
        var statePath = backupPath + StateSuffix;
        // A fixed, exclusive temporary name makes concurrent writers fail
        // without deleting another process's files.
        var temporary = target + ".tmp";
        var ownsTemporary = false;
        try
        {
            EnsureUnchanged(target, operation.ExpectedTarget);
            var source = operation.Restore ? backupPath : target;
            File.Copy(source, temporary, overwrite: false);
            ownsTemporary = true;
            WriteExisting(temporary, operation.NewBytes);
            if (!operation.Restore && ServicePlatform.IsMac && IsMachO(operation.NewBytes))
            {
                ProcessRunner.Run("/usr/bin/codesign", ["--force", "--sign", "-", "--options", "0", "--preserve-metadata=identifier", "--timestamp=none", temporary]).EnsureSuccess("macOS code signing failed; target unchanged.");
                ProcessRunner.Run("/usr/bin/codesign", ["--verify", "--strict", "--all-architectures", temporary]).EnsureSuccess("macOS signature verification failed; target unchanged.");
            }
            if (!operation.Restore)
            {
                if (operation.RefreshBackup)
                {
                    _log("Backup...");
                    AtomicWrite(backupPath, operation.BackupBytes, target);
                }
                else if (!ReadRegularFile(backupPath).AsSpan().SequenceEqual(operation.BackupBytes))
                    throw new IOException("The backup changed during the operation. Target unchanged.");

                var targets = operation.PreviousState?.Targets.ToList() ?? [];
                void Record(string hash, PatchIntent? intent)
                {
                    // Repeated bytes may have an already known selection. Do
                    // not discard it when migrating an unknown legacy entry.
                    intent ??= targets.LastOrDefault(entry => StringComparer.Ordinal.Equals(entry.Hash, hash))?.Intent;
                    targets.RemoveAll(entry => StringComparer.Ordinal.Equals(entry.Hash, hash));
                    targets.Add(new(hash, intent));
                }
                if (operation.ExpectedTarget is not null) Record(Hash(operation.ExpectedTarget), operation.ExpectedIntent);
                // codesign can change Mach-O bytes; bind the complete selection
                // to the actual signed temporary, not its unsigned patch plan.
                Record(Hash(ReadRegularFile(temporary)), operation.ResultIntent);
                var newState = new BackupState(Hash(operation.BackupBytes), targets.TakeLast(32).ToArray());
                // Persist both before and after associations before committing.
                // A crash before replacement still retains the old selection.
                AtomicWrite(statePath, SerializeState(newState));
            }
            EnsureUnchanged(target, operation.ExpectedTarget);
            Commit(temporary, target);
            ownsTemporary = false;
            if (operation.Restore)
            {
                File.Delete(backupPath);
                File.Delete(statePath);
                _log("Original file restored from backup.");
            }
            else _log("Patching...");
        }
        finally
        {
            if (ownsTemporary) File.Delete(temporary);
        }
    }

    private static string FullTarget(string target)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(target);
        return Path.GetFullPath(target);
    }

    private static void RejectLink(string path)
    {
        var info = new FileInfo(path);
        if (info.LinkTarget is not null || (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0))
            throw new IOException($"Refusing a symbolic link or reparse point: {path}");
    }

    private static byte[] ReadRegularFile(string path)
    {
        RejectLink(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length > int.MaxValue) throw new IOException("The executable is too large to process safely.");
        var data = new byte[(int)file.Length];
        file.ReadExactly(data);
        return data;
    }

    private static BackupState ReadState(string path)
    {
        // Preserve trailing tabs: four fields distinguish known empty original
        // selections from a legacy entry whose previous selection is unknown.
        var lines = Encoding.ASCII.GetString(ReadRegularFile(path)).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => line.TrimEnd('\r')).ToArray();
        var legacy = lines.Length != 0 && lines[0] == LegacyStateHeader;
        if (lines.Length < 3 || (!legacy && lines[0] != StateHeader) || !IsHash(lines[1]))
            throw new InvalidDataException("Invalid backup SHA-256 metadata; target unchanged.");
        var targets = new List<TargetState>();
        foreach (var line in lines.Skip(2))
        {
            var fields = line.Split('\t');
            if (!IsHash(fields[0]) || (fields.Length != 1 && (legacy || fields.Length != 4)))
                throw new InvalidDataException("Invalid backup SHA-256 metadata; target unchanged.");
            PatchIntent? intent = null;
            if (fields.Length == 4)
            {
                static string? Host(string value)
                {
                    if (value.Length == 0) return null;
                    try { BinaryPatcher.ValidateHostname(value); }
                    catch (ArgumentException error) { throw new InvalidDataException("Invalid hostname selection in backup metadata; target unchanged.", error); }
                    return value;
                }
                intent = new(Host(fields[1]), Host(fields[2]), Host(fields[3]));
            }
            var hash = fields[0].ToUpperInvariant();
            if (targets.Any(entry => StringComparer.Ordinal.Equals(entry.Hash, hash)))
                throw new InvalidDataException("Duplicate target hash in backup metadata; target unchanged.");
            targets.Add(new(hash, intent));
        }
        return new(lines[1].ToUpperInvariant(), targets);
    }

    private static bool IsHash(string value) => value.Length == 64 && value.All(char.IsAsciiHexDigit);

    private static byte[] SerializeState(BackupState state)
    {
        var text = new StringBuilder(StateHeader).Append('\n').Append(state.OriginalHash).Append('\n');
        foreach (var entry in state.Targets)
        {
            text.Append(entry.Hash);
            if (entry.Intent is not null)
                text.Append('\t').Append(entry.Intent.MasqueHost).Append('\t').Append(entry.Intent.RegistrationHost).Append('\t').Append(entry.Intent.ZeroTrustHost);
            text.Append('\n');
        }
        return Encoding.ASCII.GetBytes(text.ToString());
    }

    private static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes));

    private static void EnsureUnchanged(string target, byte[]? expected)
    {
        RejectLink(target);
        if (expected is null)
        {
            if (File.Exists(target) || Directory.Exists(target)) throw new IOException("The target appeared during the operation. Nothing was replaced.");
        }
        else if (!ReadRegularFile(target).AsSpan().SequenceEqual(expected))
            throw new IOException("The target changed during the operation. Nothing was replaced.");
    }

    private static void WriteExisting(string path, byte[] data)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
        file.SetLength(data.Length);
        file.Write(data);
        file.Flush(flushToDisk: true);
    }

    private static void AtomicWrite(string path, byte[] bytes, string? copyMetadataFrom = null)
    {
        RejectLink(path);
        var temporary = path + ".tmp";
        var owned = false;
        try
        {
            if (copyMetadataFrom is not null)
            {
                File.Copy(copyMetadataFrom, temporary, overwrite: false);
                owned = true;
                WriteExisting(temporary, bytes);
            }
            else
            {
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    owned = true;
                    file.Write(bytes);
                    file.Flush(flushToDisk: true);
                }
            }
            Commit(temporary, path);
            owned = false;
        }
        finally { if (owned) File.Delete(temporary); }
    }

    private static void Commit(string temporary, string target)
    {
        RejectLink(target);
        if (OperatingSystem.IsWindows() && File.Exists(target))
            File.Replace(temporary, target, destinationBackupFileName: null, ignoreMetadataErrors: false);
        else File.Move(temporary, target, overwrite: true);
    }

    private static bool IsMachO(ReadOnlySpan<byte> bytes) => bytes.Length >= 4 &&
        (bytes[..4].SequenceEqual(new byte[] { 0xcf, 0xfa, 0xed, 0xfe }) ||
         bytes[..4].SequenceEqual(new byte[] { 0xfe, 0xed, 0xfa, 0xcf }) ||
         bytes[..4].SequenceEqual(new byte[] { 0xca, 0xfe, 0xba, 0xbe }) ||
         bytes[..4].SequenceEqual(new byte[] { 0xbe, 0xba, 0xfe, 0xca }) ||
         bytes[..4].SequenceEqual(new byte[] { 0xca, 0xfe, 0xba, 0xbf }) ||
         bytes[..4].SequenceEqual(new byte[] { 0xbf, 0xba, 0xfe, 0xca }));

    internal sealed record PatchIntent(string? MasqueHost, string? RegistrationHost, string? ZeroTrustHost)
    {
        internal static readonly PatchIntent Empty = new(null, null, null);
        internal static PatchIntent From(PatchOptions options) => new(options.MasqueHost, options.RegistrationHost, options.ZeroTrustHost);
        internal PatchIntent Merge(PatchOptions options) => new(options.MasqueHost ?? MasqueHost, options.RegistrationHost ?? RegistrationHost, options.ZeroTrustHost ?? ZeroTrustHost);
        internal PatchOptions ToOptions(string target) => new() { TargetPath = target, MasqueHost = MasqueHost, RegistrationHost = RegistrationHost, ZeroTrustHost = ZeroTrustHost };
    }

    internal sealed record TargetState(string Hash, PatchIntent? Intent);
    internal sealed record BackupState(string OriginalHash, IReadOnlyList<TargetState> Targets);
    internal sealed record FileOperation(string Target, byte[]? ExpectedTarget, byte[] BackupBytes,
        byte[] NewBytes, bool Restore, bool RefreshBackup, BackupState? PreviousState,
        PatchIntent? ExpectedIntent, PatchIntent? ResultIntent);
}
