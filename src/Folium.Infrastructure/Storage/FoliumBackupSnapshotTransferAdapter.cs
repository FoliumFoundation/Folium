// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Infrastructure.Onboarding;
using Innvt.Framework.Contracts.Crypto;
using Microsoft.Data.Sqlite;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Core.Onboarding;
#else
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.Infrastructure.Storage;

/// <summary>
/// Folium's live encrypted SQLCipher snapshot adapter for Framework Wave 38
/// <c>InnvtBackupDestinationMigrationCoordinator</c> (LocalSource) and
/// <c>InnvtContractBackupDestinationMigrationCoordinator</c> (OpenSource).
/// Exports consistent encrypted SQLCipher snapshots normalized to <c>journal_mode=DELETE</c>
/// with zero <c>-wal</c>/<c>-shm</c> sidecars, verifies read-only <c>PRAGMA integrity_check</c>
/// and key-fingerprint continuity, and performs fail-closed atomic verified restores.
/// </summary>
public sealed class FoliumBackupSnapshotTransferAdapter
#if !INNVT_FRAMEWORK_OPENSOURCE
    : IBackupSnapshotTransferAdapter
#else
    : IInnvtContractBackupSnapshotTransferAdapter
#endif
{
    public const string VaultFileName = "folium-vault.db";
    public const string KdfSidecarFileName = "folium-vault.db.kdf.json";
    public const string KeyFingerprintFileName = "folium-backup-key.v1.json";
    public const string KeyFingerprintSchema = "folium.backup-key-fingerprint.v1";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
    };

    private sealed record BackupKeyFingerprintRecord(
        string Schema,
        string AppId,
        int DatabaseSchemaVersion,
        string KeyFingerprintSha256,
        bool EncryptedAtRest);

    private sealed record VaultKdfRecord(
        string Schema,
        string Algorithm,
        int Version,
        int MemoryKiB,
        int Iterations,
        int Parallelism,
        string SaltBase64);

    private readonly string _vaultPassphrase;
    private readonly IPqcCryptoProvider _crypto;

    public FoliumBackupSnapshotTransferAdapter(
        string vaultPassphrase,
        IPqcCryptoProvider? crypto = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vaultPassphrase);
        _vaultPassphrase = vaultPassphrase;
        _crypto = crypto ?? new BouncyCastlePqcCryptoProvider(preferNativeNet10: true);
    }

    /// <summary>
    /// Computes a stable non-secret SHA-256 key fingerprint for the workspace vault key without
    /// ever persisting raw key bytes or passphrases.
    /// </summary>
    public static string ComputeKeyFingerprintSha256(string vaultPassphrase)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vaultPassphrase);
        var input = Encoding.UTF8.GetBytes($"folium-vault-key-fingerprint-v1:{vaultPassphrase}");
        try
        {
            return Convert.ToHexStringLower(SHA256.HashData(input));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    public string KeyFingerprintSha256 => ComputeKeyFingerprintSha256(_vaultPassphrase);

    public Task<long> EstimateBackupSizeBytesAsync(string liveVaultDirectory, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(liveVaultDirectory);

        var dir = Path.GetFullPath(liveVaultDirectory);
        long total = 0;
        foreach (var fileName in new[] { VaultFileName, $"{VaultFileName}-wal", KdfSidecarFileName })
        {
            var path = Path.Combine(dir, fileName);
            if (File.Exists(path))
            {
                total += new FileInfo(path).Length;
            }
        }

        // Minimum baseline estimate covers a newly initialized encrypted SQLCipher vault + metadata.
        return Task.FromResult(Math.Max(total, 16_384L));
    }

    public async Task ExportConsistentBackupSnapshotAsync(
        string liveVaultDirectory,
        string stagingDirectory,
        #if !INNVT_FRAMEWORK_OPENSOURCE
        InnvtBackupMigrationRequest request,
        #else
        InnvtContractBackupMigrationRequest request,
        #endif
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(liveVaultDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingDirectory);
        ArgumentNullException.ThrowIfNull(request);

        FoliumSqlCipherRuntime.EnsureInitialized();

        var liveDir = Path.GetFullPath(liveVaultDirectory);
        var stageDir = Path.GetFullPath(stagingDirectory);
        Directory.CreateDirectory(liveDir);
        Directory.CreateDirectory(stageDir);

        var liveDbPath = Path.Combine(liveDir, VaultFileName);
        var liveKdfPath = Path.Combine(liveDir, KdfSidecarFileName);

        // Ensure an initialized encrypted SQLCipher vault exists before taking an online snapshot.
        if (!File.Exists(liveDbPath) || !File.Exists(liveKdfPath))
        {
            var bootstrapStore = new FoliumVaultStore(liveDbPath, _vaultPassphrase, _crypto, request.AppVersion);
            await bootstrapStore.InitializeAsync(cancellationToken).ConfigureAwait(false);
        }

        var hexKey = DeriveSqlCipherHexKey(liveKdfPath);
        var stagedDbPath = Path.Combine(stageDir, VaultFileName);
        var stagedKdfPath = Path.Combine(stageDir, KdfSidecarFileName);
        var stagedKeyInfoPath = Path.Combine(stageDir, KeyFingerprintFileName);

        var srcBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = liveDbPath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
        };
        var dstBuilder = new SqliteConnectionStringBuilder
        {
            DataSource = stagedDbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        };

        await using (var srcConn = new SqliteConnection(srcBuilder.ToString()))
        await using (var dstConn = new SqliteConnection(dstBuilder.ToString()))
        {
            await srcConn.OpenAsync(cancellationToken).ConfigureAwait(false);
            ApplyHexKey(srcConn, hexKey);

            // Checkpoint active WAL pages cleanly so the online backup captures the latest committed state.
            await using (var ckpt = srcConn.CreateCommand())
            {
                ckpt.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
                await ckpt.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            await dstConn.OpenAsync(cancellationToken).ConfigureAwait(false);
            ApplyHexKey(dstConn, hexKey);
            await using (var preMode = dstConn.CreateCommand())
            {
                preMode.CommandText = "PRAGMA journal_mode = DELETE;";
                await preMode.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            }

            srcConn.BackupDatabase(dstConn);

            // Force DELETE journal mode on staged copy so zero -wal/-shm sidecars are left in staging.
            await using (var postMode = dstConn.CreateCommand())
            {
                postMode.CommandText = "PRAGMA journal_mode = DELETE;";
                await postMode.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            }

            await dstConn.CloseAsync().ConfigureAwait(false);
            await srcConn.CloseAsync().ConfigureAwait(false);
        }

        // Remove any transient SQLite sidecars if created during backup initialization.
        DeleteIfExists($"{stagedDbPath}-wal");
        DeleteIfExists($"{stagedDbPath}-shm");
        DeleteIfExists($"{stagedDbPath}-journal");

        // Copy KDF sidecar and write key-fingerprint metadata atomically with 0600 permissions.
        var kdfBytes = await File.ReadAllBytesAsync(liveKdfPath, cancellationToken).ConfigureAwait(false);
        WriteBytesAtomically0600(stagedKdfPath, kdfBytes);

        var keyInfo = new BackupKeyFingerprintRecord(
            Schema: KeyFingerprintSchema,
            AppId: request.AppId,
            DatabaseSchemaVersion: request.DatabaseSchemaVersion,
            KeyFingerprintSha256: request.KeyFingerprintSha256,
            EncryptedAtRest: true);
        WriteBytesAtomically0600(stagedKeyInfoPath, JsonSerializer.SerializeToUtf8Bytes(keyInfo, JsonOptions));

        if (!OperatingSystem.IsWindows() && File.Exists(stagedDbPath))
        {
            File.SetUnixFileMode(stagedDbPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    public async Task<bool> VerifyEncryptedBackupFileAsync(
        string backupFilePath,
        string expectedKeyFingerprintSha256,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(backupFilePath) || !File.Exists(backupFilePath))
        {
            return false;
        }

        var fullPath = Path.GetFullPath(backupFilePath);
        var fileName = Path.GetFileName(fullPath);
        var dir = Path.GetDirectoryName(fullPath)!;

        // Never allow stale WAL/SHM sidecars in a verified backup snapshot.
        if (fileName.EndsWith("-wal", StringComparison.OrdinalIgnoreCase)
            || fileName.EndsWith("-shm", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.Equals(fileName, KeyFingerprintFileName, StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var raw = await File.ReadAllBytesAsync(fullPath, cancellationToken).ConfigureAwait(false);
                var rec = JsonSerializer.Deserialize<BackupKeyFingerprintRecord>(raw, JsonOptions);
                return rec is not null
                    && string.Equals(rec.Schema, KeyFingerprintSchema, StringComparison.Ordinal)
                    && rec.EncryptedAtRest
                    && string.Equals(rec.KeyFingerprintSha256, expectedKeyFingerprintSha256.Trim(), StringComparison.OrdinalIgnoreCase);
            }
            catch (JsonException)
            {
                return false;
            }
        }

        if (string.Equals(fileName, KdfSidecarFileName, StringComparison.OrdinalIgnoreCase))
        {
            return TryLoadKdf(fullPath, out _);
        }

        if (string.Equals(fileName, VaultFileName, StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists($"{fullPath}-wal") || File.Exists($"{fullPath}-shm"))
            {
                return false;
            }

            if (!string.Equals(KeyFingerprintSha256, expectedKeyFingerprintSha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            var siblingKdf = Path.Combine(dir, KdfSidecarFileName);
            if (!File.Exists(siblingKdf) || !TryLoadKdf(siblingKdf, out _))
            {
                return false;
            }

            var siblingKeyInfo = Path.Combine(dir, KeyFingerprintFileName);
            if (File.Exists(siblingKeyInfo))
            {
                try
                {
                    var rec = JsonSerializer.Deserialize<BackupKeyFingerprintRecord>(
                        await File.ReadAllBytesAsync(siblingKeyInfo, cancellationToken).ConfigureAwait(false),
                        JsonOptions);
                    if (rec is null || !string.Equals(rec.KeyFingerprintSha256, expectedKeyFingerprintSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }
                catch (JsonException)
                {
                    return false;
                }
            }

            return await VerifySqlCipherReadOnlyIntegrityAsync(fullPath, siblingKdf, cancellationToken).ConfigureAwait(false);
        }

        // Other optional portable backup artifacts (e.g. CNSA 2.0 .folium-backup.json) must be non-empty readable files.
        return new FileInfo(fullPath).Length > 0;
    }

    public async Task RestoreVerifiedBackupAsync(
        string sourceDirectory,
        string liveVaultDirectory,
        #if !INNVT_FRAMEWORK_OPENSOURCE
        InnvtBackupArchiveManifest manifest,
        #else
        InnvtContractBackupArchiveManifest manifest,
        #endif
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(liveVaultDirectory);
        ArgumentNullException.ThrowIfNull(manifest);

        var srcDir = Path.GetFullPath(sourceDirectory);
        var liveDir = Path.GetFullPath(liveVaultDirectory);
        var srcDb = Path.Combine(srcDir, VaultFileName);
        var srcKdf = Path.Combine(srcDir, KdfSidecarFileName);

        if (!File.Exists(srcDb) || !File.Exists(srcKdf))
        {
            throw new InvalidDataException("Verified backup directory is missing encrypted vault files.");
        }

        // Fail-closed verification BEFORE touching live vault directory.
        var intact = await VerifyEncryptedBackupFileAsync(srcDb, manifest.KeyFingerprintSha256, cancellationToken)
            .ConfigureAwait(false);
        if (!intact)
        {
            throw new InvalidDataException("Source backup failed read-only SQLCipher integrity or key-fingerprint verification.");
        }

        Directory.CreateDirectory(liveDir);
        SqliteConnection.ClearAllPools();

        var liveDb = Path.Combine(liveDir, VaultFileName);
        var liveKdf = Path.Combine(liveDir, KdfSidecarFileName);

        DeleteIfExists($"{liveDb}-wal");
        DeleteIfExists($"{liveDb}-shm");
        DeleteIfExists($"{liveDb}-journal");

        var dbBytes = await File.ReadAllBytesAsync(srcDb, cancellationToken).ConfigureAwait(false);
        var kdfBytes = await File.ReadAllBytesAsync(srcKdf, cancellationToken).ConfigureAwait(false);
        WriteBytesAtomically0600(liveDb, dbBytes);
        WriteBytesAtomically0600(liveKdf, kdfBytes);

        // Post-restore read-only verification on live vault.
        var liveIntact = await VerifySqlCipherReadOnlyIntegrityAsync(liveDb, liveKdf, cancellationToken).ConfigureAwait(false);
        if (!liveIntact)
        {
            throw new InvalidDataException("Restored live vault failed post-restore integrity verification.");
        }
    }

    private async Task<bool> VerifySqlCipherReadOnlyIntegrityAsync(
        string dbPath,
        string kdfPath,
        CancellationToken cancellationToken)
    {
        FoliumSqlCipherRuntime.EnsureInitialized();
        try
        {
            var hexKey = DeriveSqlCipherHexKey(kdfPath);
            var builder = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false,
            };

            await using var conn = new SqliteConnection(builder.ToString());
            await conn.OpenAsync(cancellationToken).ConfigureAwait(false);
            ApplyHexKey(conn, hexKey);

            await using (var jm = conn.CreateCommand())
            {
                jm.CommandText = "PRAGMA journal_mode;";
                var mode = Convert.ToString(await jm.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false)) ?? string.Empty;
                if (string.Equals(mode, "wal", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            await using (var ic = conn.CreateCommand())
            {
                ic.CommandText = "PRAGMA integrity_check;";
                var verdict = Convert.ToString(await ic.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false));
                return string.Equals(verdict, "ok", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch (SqliteException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private string DeriveSqlCipherHexKey(string kdfPath)
    {
        if (!TryLoadKdf(kdfPath, out var kdf) || kdf is null)
        {
            throw new InvalidDataException("Vault KDF metadata is missing or invalid.");
        }

        var salt = Convert.FromBase64String(kdf.SaltBase64);
        var passphraseBytes = Encoding.UTF8.GetBytes($"{FoliumVaultStore.KdfDomainPrefix}{_vaultPassphrase}");
        byte[] derived = [];
        try
        {
            derived = _crypto.DeriveKeyArgon2id(
                passphraseBytes,
                salt,
                memoryKiB: kdf.MemoryKiB,
                iterations: kdf.Iterations,
                parallelism: kdf.Parallelism,
                outputLength: FoliumVaultStore.SqlCipherKeyBytes);
            return Convert.ToHexString(derived);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passphraseBytes);
            if (derived.Length > 0)
            {
                CryptographicOperations.ZeroMemory(derived);
            }
        }
    }

    private static bool TryLoadKdf(string kdfPath, out VaultKdfRecord? kdf)
    {
        kdf = null;
        try
        {
            var raw = File.ReadAllText(kdfPath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<VaultKdfRecord>(raw, JsonOptions);
            if (parsed is null
                || !string.Equals(parsed.Schema, FoliumVaultStore.KdfSchema, StringComparison.Ordinal)
                || !string.Equals(parsed.Algorithm, FoliumVaultStore.KdfAlgorithm, StringComparison.Ordinal)
                || parsed.MemoryKiB < 16_384
                || parsed.Iterations < 1
                || parsed.Parallelism < 1
                || string.IsNullOrWhiteSpace(parsed.SaltBase64))
            {
                return false;
            }

            var salt = Convert.FromBase64String(parsed.SaltBase64);
            if (salt.Length < FoliumVaultStore.Argon2idSaltBytes)
            {
                return false;
            }

            kdf = parsed;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static void ApplyHexKey(SqliteConnection conn, string hexKey)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA key = \"x'{hexKey}'\"; PRAGMA cipher_memory_security = ON;";
        cmd.ExecuteNonQuery();
    }

    private static void WriteBytesAtomically0600(string targetPath, byte[] bytes)
    {
        var dir = Path.GetDirectoryName(targetPath)!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $".{Path.GetFileName(targetPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllBytes(tmp, bytes);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(tmp, targetPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
            {
                File.Delete(tmp);
            }
        }
    }

    private static void DeleteIfExists(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
}
