// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Core.Contracts;
using Folium.Core.Domain;
using Folium.Infrastructure.Onboarding;
using Innvt.Framework.Contracts.Crypto;
using Microsoft.Data.Sqlite;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Core.Recovery;
#else
using Innvt.Framework.Contracts.Storage;
#endif

namespace Folium.Infrastructure.Storage;

/// <summary>Platform-neutral Wave 35 migration outcome mapped 1:1 across LocalSource and OpenSource.</summary>
public enum FoliumVaultMigrationOutcome
{
    UpToDate = 0,
    Migrated = 1,
    RestoredPreMigrationSnapshotAfterFailure = 2,
    IntegrityCheckFailedBeforeMigration = 3,
    ChecksumMismatch = 4,
    DowngradeDetected = 5,
    Failed = 6,
}

/// <summary>Structured Wave 35 report emitted by <see cref="FoliumVaultStore"/> migrations and re-keying.</summary>
public sealed record FoliumVaultMigrationResult(
    FoliumVaultMigrationOutcome Outcome,
    int InitialSchemaVersion,
    int FinalSchemaVersion,
    IReadOnlyList<int> AppliedVersions,
    string? PreMigrationSnapshotPath,
    string? PreMigrationSnapshotSha384,
    bool IntegrityCheckPassed,
    bool RestoredFromSnapshot,
    string? DiagnosticMessage = null)
{
    public bool IsHealthy => Outcome is FoliumVaultMigrationOutcome.UpToDate or FoliumVaultMigrationOutcome.Migrated;
}

/// <summary>Exception carrying a structured Wave 35 <see cref="FoliumVaultMigrationResult"/> for calm startup recovery.</summary>
public sealed class FoliumVaultMigrationException : InvalidOperationException
{
    public FoliumVaultMigrationException(FoliumVaultMigrationResult result)
        : base(result.DiagnosticMessage ?? $"Folium vault migration stopped with outcome {result.Outcome}.")
    {
        Result = result;
    }

    public FoliumVaultMigrationResult Result { get; }
}

/// <summary>
/// Local-first AES-256 SQLCipher encrypted Proof &amp; Global ID Vault persisting W3C VC 2.0
/// credentials, selective-disclosure logs, Enterprise batch audit receipts, Unicode/Indic FTS5
/// search index, and sovereign user disclosure policies.
/// Keys are derived with memory-hard OWASP Argon2id (64 MiB, t=3, p=1) via <see cref="IPqcCryptoProvider"/>
/// using a per-vault CSPRNG 128-bit salt stored in a <c>0600</c> sidecar (<c>.kdf.json</c>).
/// Schema upgrades and re-keying are protected by Framework Wave 35 zero-loss automatic migrations
/// (<c>PRAGMA wal_checkpoint(TRUNCATE)</c>, pre/post <c>PRAGMA integrity_check(1)</c>, SHA-384
/// <c>.pre-v*.bak</c> rolling snapshots retaining last 3, automatic rollback/restore on failure,
/// downgrade protection, and <c>StateChange</c> SQLCipher <c>PRAGMA key</c> re-application across close/reopen).
/// </summary>
public sealed class FoliumVaultStore : IFoliumVaultStore
{
    public const string KdfSchema = "folium.vault-kdf.v1";
    public const string KdfAlgorithm = "argon2id";
    public const string KdfDomainPrefix = "folium-proof-vault-v2:";
    public const int Argon2idMemoryKiB = 65536;
    public const int Argon2idIterations = 3;
    public const int Argon2idParallelism = 1;
    public const int Argon2idSaltBytes = 16;
    public const int SqlCipherKeyBytes = 32;
    public const int CurrentSchemaVersion = 2;
    public const int DefaultRetainedSnapshots = 3;

    private const string SchemaV1Sql = """
        CREATE TABLE IF NOT EXISTS global_identities (
            identity_id TEXT PRIMARY KEY NOT NULL,
            did_uri TEXT NOT NULL,
            display_name TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS proof_credentials (
            credential_id TEXT PRIMARY KEY NOT NULL,
            title TEXT NOT NULL,
            issuer_name TEXT NOT NULL,
            proof_tier INTEGER NOT NULL,
            verification_status INTEGER NOT NULL,
            trust_ring INTEGER NOT NULL,
            badge_label TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS proof_credentials_fts USING fts5(
            credential_id UNINDEXED,
            title,
            issuer_name,
            body_text
        );

        CREATE TABLE IF NOT EXISTS presentation_logs (
            presentation_id TEXT PRIMARY KEY NOT NULL,
            audience_did TEXT NOT NULL,
            issued_at_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS enterprise_audit_receipts (
            receipt_id TEXT PRIMARY KEY NOT NULL,
            verifier_org_did TEXT NOT NULL,
            audited_at_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_settings (
            setting_key TEXT PRIMARY KEY NOT NULL,
            payload_json TEXT NOT NULL
        );
        """;

    private const string SchemaV2Sql = """
        CREATE TABLE IF NOT EXISTS vault_recovery_checkpoints (
            checkpoint_id TEXT PRIMARY KEY NOT NULL,
            kind TEXT NOT NULL,
            app_version TEXT NOT NULL,
            recorded_at_utc TEXT NOT NULL,
            metadata_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_proof_credentials_tier_updated
            ON proof_credentials (proof_tier ASC, updated_at_utc DESC);

        CREATE INDEX IF NOT EXISTS idx_presentation_logs_issued
            ON presentation_logs (issued_at_utc DESC);
        """;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly string _databasePath;
    private readonly string _kdfMetadataPath;
    private readonly string _snapshotDirectory;
    private readonly string _currentAppVersion;
    private string _passphrase;
    private readonly IPqcCryptoProvider _crypto;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private string? _derivedHexKey;
    private bool _schemaReady;
    private FoliumVaultMigrationResult? _lastMigrationResult;

    public FoliumVaultStore(
        string databasePath,
        string passphrase,
        IPqcCryptoProvider? crypto = null,
        string currentAppVersion = FoliumOnboardingContent.CurrentAppVersion,
        string? snapshotDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);

        _databasePath = Path.GetFullPath(databasePath);
        _kdfMetadataPath = $"{_databasePath}.kdf.json";
        _snapshotDirectory = string.IsNullOrWhiteSpace(snapshotDirectory)
            ? Path.Combine(Path.GetDirectoryName(_databasePath)!, "migration-snapshots")
            : Path.GetFullPath(snapshotDirectory);
        _currentAppVersion = string.IsNullOrWhiteSpace(currentAppVersion)
            ? FoliumOnboardingContent.CurrentAppVersion
            : currentAppVersion.Trim();
        _passphrase = passphrase;
        _crypto = crypto ?? new BouncyCastlePqcCryptoProvider(preferNativeNet10: true);
    }

    public string DatabasePath => _databasePath;

    public string KdfMetadataPath => _kdfMetadataPath;

    public string SnapshotDirectory => _snapshotDirectory;

    public FoliumVaultMigrationResult? LastMigrationResult => _lastMigrationResult;

    public string KdfAlgorithmSummary =>
        $"Argon2id ({Argon2idMemoryKiB / 1024} MiB, t={Argon2idIterations}, p={Argon2idParallelism}, 128-bit CSPRNG salt)";

    private sealed record VaultKdfMetadata(
        string Schema,
        string Algorithm,
        int Version,
        int MemoryKiB,
        int Iterations,
        int Parallelism,
        string SaltBase64);

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static IReadOnlyList<IInnvtDatabaseMigration> CreateCanonicalMigrations() =>
    [
        new InnvtSqlMigration(
            targetVersion: 1,
            name: "001_initial_folium_vault",
            description: "Creates global identities, proof credentials, FTS5 index, presentations, enterprise audit receipts, and settings tables.",
            sqlScript: SchemaV1Sql),
        new InnvtSqlMigration(
            targetVersion: 2,
            name: "002_recovery_checkpoints_and_indexes",
            description: "Adds Wave 35 recovery checkpoint ledger table and tier/recency indexes with zero data loss.",
            sqlScript: SchemaV2Sql),
    ];
#else
    public static IReadOnlyList<IInnvtContractDatabaseMigration> CreateCanonicalMigrations() =>
    [
        new InnvtContractSqlMigration(
            targetVersion: 1,
            name: "001_initial_folium_vault",
            description: "Creates global identities, proof credentials, FTS5 index, presentations, enterprise audit receipts, and settings tables.",
            sqlScript: SchemaV1Sql),
        new InnvtContractSqlMigration(
            targetVersion: 2,
            name: "002_recovery_checkpoints_and_indexes",
            description: "Adds Wave 35 recovery checkpoint ledger table and tier/recency indexes with zero data loss.",
            sqlScript: SchemaV2Sql),
    ];
#endif

    private string EnsureDerivedHexKey()
    {
        if (_derivedHexKey is not null)
            return _derivedHexKey;

        var dir = Path.GetDirectoryName(_databasePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        VaultKdfMetadata kdf;
        if (File.Exists(_kdfMetadataPath))
        {
            var rawJson = File.ReadAllText(_kdfMetadataPath, Encoding.UTF8);
            kdf = JsonSerializer.Deserialize<VaultKdfMetadata>(rawJson, JsonOptions)
                ?? throw new InvalidDataException("Vault KDF metadata file is malformed.");
            if (!string.Equals(kdf.Schema, KdfSchema, StringComparison.Ordinal) ||
                !string.Equals(kdf.Algorithm, KdfAlgorithm, StringComparison.Ordinal) ||
                kdf.MemoryKiB < 19456 ||
                kdf.Iterations < 2 ||
                kdf.Parallelism < 1)
            {
                throw new InvalidDataException("Unsupported or weakened vault KDF metadata parameters.");
            }
        }
        else
        {
            var freshSalt = RandomNumberGenerator.GetBytes(Argon2idSaltBytes);
            kdf = new VaultKdfMetadata(
                Schema: KdfSchema,
                Algorithm: KdfAlgorithm,
                Version: 19,
                MemoryKiB: Argon2idMemoryKiB,
                Iterations: Argon2idIterations,
                Parallelism: Argon2idParallelism,
                SaltBase64: Convert.ToBase64String(freshSalt));
            WriteKdfMetadataAtomically(kdf);
        }

        var saltBytes = Convert.FromBase64String(kdf.SaltBase64);
        if (saltBytes.Length < Argon2idSaltBytes)
            throw new InvalidDataException("Vault KDF salt length is below 128-bit minimum.");

        var derivedBytes = DeriveSqlCipherKeyBytes(_passphrase, saltBytes, kdf.MemoryKiB, kdf.Iterations, kdf.Parallelism);
        try
        {
            _derivedHexKey = Convert.ToHexString(derivedBytes);
            return _derivedHexKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derivedBytes);
        }
    }

    private byte[] DeriveSqlCipherKeyBytes(
        string passphrase,
        byte[] saltBytes,
        int memoryKiB,
        int iterations,
        int parallelism)
    {
        var domainPassphraseBytes = Encoding.UTF8.GetBytes($"{KdfDomainPrefix}{passphrase}");
        try
        {
            return _crypto.DeriveKeyArgon2id(
                domainPassphraseBytes,
                saltBytes,
                memoryKiB,
                iterations,
                parallelism,
                SqlCipherKeyBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domainPassphraseBytes);
        }
    }

    private void WriteKdfMetadataAtomically(VaultKdfMetadata metadata)
    {
        var dir = Path.GetDirectoryName(_kdfMetadataPath)!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $".{Path.GetFileName(_kdfMetadataPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tmp, JsonSerializer.Serialize(metadata, JsonOptions), Encoding.UTF8);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(tmp, _kdfMetadataPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
                File.Delete(tmp);
        }
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var report = await InitializeWithMigrationReportAsync(ct).ConfigureAwait(false);
        if (!report.IsHealthy)
        {
            throw new FoliumVaultMigrationException(report);
        }
    }

    /// <summary>
    /// Runs Wave 35 zero-loss automatic forward migrations with WAL checkpointing, pre/post
    /// <c>PRAGMA integrity_check(1)</c>, SHA-384 rolling snapshots (last 3), automatic rollback
    /// restore on failure, downgrade detection, and SQLCipher <c>PRAGMA key</c> re-application
    /// via <c>StateChange</c> across snapshot close/reopen.
    /// </summary>
    public async Task<FoliumVaultMigrationResult> InitializeWithMigrationReportAsync(CancellationToken ct = default)
    {
        return await RunMigrationsCoreAsync(customMigrations: null, ct).ConfigureAwait(false);
    }

#if !INNVT_FRAMEWORK_OPENSOURCE
    /// <summary>Runs custom ordered migrations through the Wave 35 protected runner (used for upgrade &amp; rollback verification).</summary>
    public Task<FoliumVaultMigrationResult> RunProtectedMigrationsAsync(
        IEnumerable<IInnvtDatabaseMigration> migrations,
        CancellationToken ct = default) =>
        RunMigrationsCoreAsync(migrations, ct);
#else
    /// <summary>Runs custom ordered migrations through the Wave 35 Apache-2.0 contract runner.</summary>
    public Task<FoliumVaultMigrationResult> RunProtectedMigrationsAsync(
        IEnumerable<IInnvtContractDatabaseMigration> migrations,
        CancellationToken ct = default) =>
        RunMigrationsCoreAsync(migrations, ct);
#endif

    /// <summary>
    /// Rotates the SQLCipher vault passphrase with Wave 35 snapshot &amp; rollback protection via
    /// <c>InnvtDatabaseRekeyCoordinator</c> / <c>InnvtContractDatabaseRekeyCoordinator</c>.
    /// Existing credentials and FTS5 index remain 100% intact across rotation.
    /// </summary>
    public async Task<FoliumVaultMigrationResult> RekeyPassphraseAsync(
        string newPassphrase,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(newPassphrase);
        await EnsureReadyAsync(ct).ConfigureAwait(false);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            FoliumSqlCipherRuntime.EnsureInitialized();
            var currentHexKey = EnsureDerivedHexKey();

            var newSalt = RandomNumberGenerator.GetBytes(Argon2idSaltBytes);
            var newKdf = new VaultKdfMetadata(
                Schema: KdfSchema,
                Algorithm: KdfAlgorithm,
                Version: 19,
                MemoryKiB: Argon2idMemoryKiB,
                Iterations: Argon2idIterations,
                Parallelism: Argon2idParallelism,
                SaltBase64: Convert.ToBase64String(newSalt));
            var newKeyBytes = DeriveSqlCipherKeyBytes(newPassphrase, newSalt, newKdf.MemoryKiB, newKdf.Iterations, newKdf.Parallelism);
            var newHexKey = Convert.ToHexString(newKeyBytes);

            var activeKeyForConnection = currentHexKey;
            await using var conn = CreateKeyedConnection(() => activeKeyForConnection);
            await conn.OpenAsync(ct).ConfigureAwait(false);

            try
            {
#if !INNVT_FRAMEWORK_OPENSOURCE
                var options = CreateMigrationOptions();
                var rekeySql = InnvtDatabaseRekeyCoordinator.FormatSqlCipherHexRekeySql(newKeyBytes);
                var fwReport = await InnvtDatabaseRekeyCoordinator.RekeyWithSnapshotProtectionAsync(
                    conn,
                    options,
                    async (openConn, innerCt) =>
                    {
                        await using var cmd = openConn.CreateCommand();
                        cmd.CommandText = rekeySql;
                        await cmd.ExecuteNonQueryAsync(innerCt).ConfigureAwait(false);
                        activeKeyForConnection = newHexKey;
                    },
                    ct).ConfigureAwait(false);
                var result = MapReport(fwReport);
#else
                var options = CreateMigrationOptions();
                var rekeySql = InnvtContractDatabaseRekeyCoordinator.FormatSqlCipherHexRekeySql(newKeyBytes);
                var contractReport = await InnvtContractDatabaseRekeyCoordinator.RekeyWithSnapshotProtectionAsync(
                    conn,
                    options,
                    async (openConn, innerCt) =>
                    {
                        await using var cmd = openConn.CreateCommand();
                        cmd.CommandText = rekeySql;
                        await cmd.ExecuteNonQueryAsync(innerCt).ConfigureAwait(false);
                        activeKeyForConnection = newHexKey;
                    },
                    ct).ConfigureAwait(false);
                var result = MapReport(contractReport);
#endif
                if (result.IsHealthy)
                {
                    WriteKdfMetadataAtomically(newKdf);
                    _passphrase = newPassphrase;
                    _derivedHexKey = newHexKey;
                }

                _lastMigrationResult = result;
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(newKeyBytes);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

#if !INNVT_FRAMEWORK_OPENSOURCE
    private async Task<FoliumVaultMigrationResult> RunMigrationsCoreAsync(
        IEnumerable<IInnvtDatabaseMigration>? customMigrations,
        CancellationToken ct)
#else
    private async Task<FoliumVaultMigrationResult> RunMigrationsCoreAsync(
        IEnumerable<IInnvtContractDatabaseMigration>? customMigrations,
        CancellationToken ct)
#endif
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            FoliumSqlCipherRuntime.EnsureInitialized();
            var dir = Path.GetDirectoryName(_databasePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var hexKey = EnsureDerivedHexKey();
            await using var conn = CreateKeyedConnection(() => hexKey);
            await conn.OpenAsync(ct).ConfigureAwait(false);

            // Verify decryption succeeded immediately (wrong passphrase throws SqliteException here)
            await using (var verifyCmd = conn.CreateCommand())
            {
                verifyCmd.CommandText = "SELECT count(*) FROM sqlite_master;";
                _ = await verifyCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            }

            var migrations = customMigrations ?? CreateCanonicalMigrations();
            var options = CreateMigrationOptions();

#if !INNVT_FRAMEWORK_OPENSOURCE
            var runner = new InnvtDatabaseMigrationRunner();
            var report = await runner.MigrateAsync(conn, options, migrations, ct).ConfigureAwait(false);
            var mapped = MapReport(report);
#else
            var runner = new InnvtContractDatabaseMigrationRunner();
            var report = await runner.MigrateAsync(conn, options, migrations, ct).ConfigureAwait(false);
            var mapped = MapReport(report);
#endif

            _lastMigrationResult = mapped;
            _schemaReady = mapped.IsHealthy;
            return mapped;
        }
        finally
        {
            _gate.Release();
        }
    }

#if !INNVT_FRAMEWORK_OPENSOURCE
    private InnvtDatabaseMigrationOptions CreateMigrationOptions() => new()
    {
        ApplicationId = FoliumOnboardingContent.ApplicationId,
        CurrentAppVersion = _currentAppVersion,
        DatabaseFilePath = _databasePath,
        SnapshotDirectory = _snapshotDirectory,
        MaxRetainedSnapshots = DefaultRetainedSnapshots,
        RequireIntegrityCheckBeforeAndAfter = true,
        DeleteTemporarySnapshotAfterVerifiedSuccess = true,
        LegacyBaselineVersionProbeAsync = ProbeLegacyBaselineVersionAsync,
    };

    private static FoliumVaultMigrationResult MapReport(InnvtDatabaseMigrationReport report) => new(
        Outcome: (FoliumVaultMigrationOutcome)(int)report.Outcome,
        InitialSchemaVersion: report.InitialSchemaVersion,
        FinalSchemaVersion: report.FinalSchemaVersion,
        AppliedVersions: report.AppliedVersions,
        PreMigrationSnapshotPath: report.PreMigrationSnapshotPath,
        PreMigrationSnapshotSha384: report.PreMigrationSnapshotSha384,
        IntegrityCheckPassed: report.IntegrityCheckPassed,
        RestoredFromSnapshot: report.RestoredFromSnapshot,
        DiagnosticMessage: report.DiagnosticMessage);
#else
    private InnvtContractDatabaseMigrationOptions CreateMigrationOptions() => new()
    {
        ApplicationId = FoliumOnboardingContent.ApplicationId,
        CurrentAppVersion = _currentAppVersion,
        DatabaseFilePath = _databasePath,
        SnapshotDirectory = _snapshotDirectory,
        MaxRetainedSnapshots = DefaultRetainedSnapshots,
        RequireIntegrityCheckBeforeAndAfter = true,
        DeleteTemporarySnapshotAfterVerifiedSuccess = true,
        LegacyBaselineVersionProbeAsync = ProbeLegacyBaselineVersionAsync,
    };

    private static FoliumVaultMigrationResult MapReport(InnvtContractDatabaseMigrationReport report) => new(
        Outcome: (FoliumVaultMigrationOutcome)(int)report.Outcome,
        InitialSchemaVersion: report.InitialSchemaVersion,
        FinalSchemaVersion: report.FinalSchemaVersion,
        AppliedVersions: report.AppliedVersions,
        PreMigrationSnapshotPath: report.PreMigrationSnapshotPath,
        PreMigrationSnapshotSha384: report.PreMigrationSnapshotSha384,
        IntegrityCheckPassed: report.IntegrityCheckPassed,
        RestoredFromSnapshot: report.RestoredFromSnapshot,
        DiagnosticMessage: report.DiagnosticMessage);
#endif

    private static async ValueTask<int> ProbeLegacyBaselineVersionAsync(
        System.Data.Common.DbConnection conn,
        CancellationToken ct)
    {
        await using (var verCmd = conn.CreateCommand())
        {
            verCmd.CommandText = "PRAGMA user_version;";
            var scalar = await verCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            var userVersion = scalar is null or DBNull ? 0 : Convert.ToInt32(scalar);
            if (userVersion > 0)
            {
                return userVersion;
            }
        }

        // Pre-Wave-35 Folium v0.1.0 vaults created global_identities with user_version == 0 -> treat as baseline v1!
        await using var tblCmd = conn.CreateCommand();
        tblCmd.CommandText = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'global_identities';";
        var count = Convert.ToInt32(await tblCmd.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0);
        return count > 0 ? 1 : 0;
    }

    /// <summary>
    /// Creates a <see cref="SqliteConnection"/> whose <see cref="SqliteConnection.StateChange"/>
    /// handler automatically re-applies SQLCipher <c>PRAGMA key</c> and <c>PRAGMA cipher_memory_security = ON</c>
    /// every time the connection transitions to <see cref="ConnectionState.Open"/> — preserving
    /// transparent SQLCipher decryption across Wave 35 snapshot close/reopen boundaries.
    /// </summary>
    private SqliteConnection CreateKeyedConnection(Func<string> getHexKey)
    {
        var csb = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        };
        var conn = new SqliteConnection(csb.ToString());
        conn.StateChange += (_, args) =>
        {
            if (args.CurrentState != ConnectionState.Open)
                return;

            var key = getHexKey();
            using var keyCmd = conn.CreateCommand();
            keyCmd.CommandText = $"PRAGMA key = \"x'{key}'\"; PRAGMA cipher_memory_security = ON;";
            keyCmd.ExecuteNonQuery();
        };
        return conn;
    }

    public async Task UpsertIdentityAsync(GlobalIdentityProfile profile, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        var json = JsonSerializer.Serialize(profile, JsonOptions);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO global_identities (identity_id, did_uri, display_name, updated_at_utc, payload_json)
                VALUES ($id, $did, $name, $ts, $json)
                ON CONFLICT(identity_id) DO UPDATE SET
                    did_uri = excluded.did_uri,
                    display_name = excluded.display_name,
                    updated_at_utc = excluded.updated_at_utc,
                    payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$id", profile.IdentityId);
            cmd.Parameters.AddWithValue("$did", profile.DidUri);
            cmd.Parameters.AddWithValue("$name", profile.DisplayName);
            cmd.Parameters.AddWithValue("$ts", DateTimeOffset.UtcNow.ToString("O"));
            cmd.Parameters.AddWithValue("$json", json);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<GlobalIdentityProfile?> LoadPrimaryIdentityAsync(CancellationToken ct = default)
    {
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM global_identities ORDER BY updated_at_utc DESC LIMIT 1;";
            var json = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
            return json is null ? null : JsonSerializer.Deserialize<GlobalIdentityProfile>(json, JsonOptions);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task UpsertCredentialAsync(
        VerifiableCredentialEnvelope credential,
        VerificationStatus status,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        await EnsureReadyAsync(ct).ConfigureAwait(false);

        var json = JsonSerializer.Serialize(credential, JsonOptions);
        var trustRing = status is VerificationStatus.VerifiedIssuer or VerificationStatus.VerifiedPeer
            ? FoliumTrustRing.VerifiedProof
            : FoliumTrustRing.UntrustedDraftOrNote;
        var badge = status switch
        {
            VerificationStatus.VerifiedIssuer => "VERIFIED ISSUER · [T]",
            VerificationStatus.VerifiedPeer => "PEER CO-SIGNED",
            VerificationStatus.SelfDeclaredUnverified => "SELF-DECLARED · UNVERIFIED",
            VerificationStatus.RevokedByIssuer => "REVOKED BY ISSUER",
            _ => "SIGNATURE INVALID",
        };
        var ftsBody = $"{credential.Summary} {credential.IssuerDid} {string.Join(' ', credential.Claims.Where(c => !c.IsSensitiveByDefault).Select(c => c.Value))}";
        var nowIso = DateTimeOffset.UtcNow.ToString("O");

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO proof_credentials (credential_id, title, issuer_name, proof_tier, verification_status, trust_ring, badge_label, updated_at_utc, payload_json)
                    VALUES ($id, $title, $issuer, $tier, $status, $ring, $badge, $ts, $json)
                    ON CONFLICT(credential_id) DO UPDATE SET
                        title = excluded.title,
                        issuer_name = excluded.issuer_name,
                        proof_tier = excluded.proof_tier,
                        verification_status = excluded.verification_status,
                        trust_ring = excluded.trust_ring,
                        badge_label = excluded.badge_label,
                        updated_at_utc = excluded.updated_at_utc,
                        payload_json = excluded.payload_json;
                    """;
                cmd.Parameters.AddWithValue("$id", credential.CredentialId);
                cmd.Parameters.AddWithValue("$title", credential.Title);
                cmd.Parameters.AddWithValue("$issuer", credential.IssuerName);
                cmd.Parameters.AddWithValue("$tier", (int)credential.ProofTier);
                cmd.Parameters.AddWithValue("$status", (int)status);
                cmd.Parameters.AddWithValue("$ring", (int)trustRing);
                cmd.Parameters.AddWithValue("$badge", badge);
                cmd.Parameters.AddWithValue("$ts", nowIso);
                cmd.Parameters.AddWithValue("$json", json);
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await using (var del = conn.CreateCommand())
            {
                del.Transaction = tx;
                del.CommandText = "DELETE FROM proof_credentials_fts WHERE credential_id = $id;";
                del.Parameters.AddWithValue("$id", credential.CredentialId);
                await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await using (var ins = conn.CreateCommand())
            {
                ins.Transaction = tx;
                ins.CommandText = "INSERT INTO proof_credentials_fts (credential_id, title, issuer_name, body_text) VALUES ($id, $title, $issuer, $body);";
                ins.Parameters.AddWithValue("$id", credential.CredentialId);
                ins.Parameters.AddWithValue("$title", credential.Title);
                ins.Parameters.AddWithValue("$issuer", credential.IssuerName);
                ins.Parameters.AddWithValue("$body", ftsBody);
                await ins.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<VerifiableCredentialEnvelope?> GetCredentialAsync(string credentialId, CancellationToken ct = default)
    {
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM proof_credentials WHERE credential_id = $id;";
            cmd.Parameters.AddWithValue("$id", credentialId);
            var json = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
            return json is null ? null : JsonSerializer.Deserialize<VerifiableCredentialEnvelope>(json, JsonOptions);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<ImmutableArray<PortfolioVaultSummary>> SearchCredentialsAsync(
        string query,
        int limit = 25,
        CancellationToken ct = default)
    {
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();

            if (string.IsNullOrWhiteSpace(query))
            {
                cmd.CommandText = """
                    SELECT credential_id, title, issuer_name, badge_label, proof_tier, verification_status, trust_ring, updated_at_utc
                    FROM proof_credentials
                    ORDER BY proof_tier ASC, updated_at_utc DESC
                    LIMIT $limit;
                    """;
                cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit, 1, 100));
            }
            else
            {
                var terms = query
                    .Split([' ', '\t', '\r', '\n', '"', '\''], StringSplitOptions.RemoveEmptyEntries)
                    .Select(t => $"\"{t.Replace("\"", string.Empty, StringComparison.Ordinal)}\"*");
                var matchExpr = string.Join(" OR ", terms);
                cmd.CommandText = """
                    SELECT c.credential_id, c.title, c.issuer_name, c.badge_label, c.proof_tier, c.verification_status, c.trust_ring, c.updated_at_utc
                    FROM proof_credentials_fts f
                    JOIN proof_credentials c ON c.credential_id = f.credential_id
                    WHERE proof_credentials_fts MATCH $q
                    ORDER BY bm25(proof_credentials_fts)
                    LIMIT $limit;
                    """;
                cmd.Parameters.AddWithValue("$q", matchExpr);
                cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit, 1, 100));
            }

            var results = ImmutableArray.CreateBuilder<PortfolioVaultSummary>();
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                results.Add(new PortfolioVaultSummary(
                    CredentialId: reader.GetString(0),
                    Title: reader.GetString(1),
                    IssuerName: reader.GetString(2),
                    BadgeLabel: reader.GetString(3),
                    ProofTier: (ProofTier)reader.GetInt32(4),
                    Status: (VerificationStatus)reader.GetInt32(5),
                    TrustRing: (FoliumTrustRing)reader.GetInt32(6),
                    UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(7))));
            }
            return results.ToImmutable();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SavePresentationLogAsync(SelectiveDisclosurePresentation presentation, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        var json = JsonSerializer.Serialize(presentation, JsonOptions);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO presentation_logs (presentation_id, audience_did, issued_at_utc, payload_json)
                VALUES ($id, $aud, $ts, $json)
                ON CONFLICT(presentation_id) DO UPDATE SET payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$id", presentation.PresentationId);
            cmd.Parameters.AddWithValue("$aud", presentation.AudienceDid);
            cmd.Parameters.AddWithValue("$ts", presentation.IssuedAtUtc.ToString("O"));
            cmd.Parameters.AddWithValue("$json", json);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveEnterpriseAuditReceiptAsync(EnterpriseBatchAuditReceipt receipt, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        var json = JsonSerializer.Serialize(receipt, JsonOptions);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO enterprise_audit_receipts (receipt_id, verifier_org_did, audited_at_utc, payload_json)
                VALUES ($id, $org, $ts, $json)
                ON CONFLICT(receipt_id) DO UPDATE SET payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$id", receipt.ReceiptId);
            cmd.Parameters.AddWithValue("$org", receipt.VerifierOrgDid);
            cmd.Parameters.AddWithValue("$ts", receipt.AuditedAtUtc.ToString("O"));
            cmd.Parameters.AddWithValue("$json", json);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveDisclosurePolicyAsync(SelectiveDisclosurePolicy policy, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        var json = JsonSerializer.Serialize(policy, JsonOptions);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO vault_settings (setting_key, payload_json)
                VALUES ('disclosure_policy', $json)
                ON CONFLICT(setting_key) DO UPDATE SET payload_json = excluded.payload_json;
                """;
            cmd.Parameters.AddWithValue("$json", json);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<SelectiveDisclosurePolicy?> LoadDisclosurePolicyAsync(CancellationToken ct = default)
    {
        await EnsureReadyAsync(ct).ConfigureAwait(false);
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT payload_json FROM vault_settings WHERE setting_key = 'disclosure_policy';";
            var json = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
            return json is null ? null : JsonSerializer.Deserialize<SelectiveDisclosurePolicy>(json, JsonOptions);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task EnsureReadyAsync(CancellationToken ct)
    {
        if (!_schemaReady)
            await InitializeAsync(ct).ConfigureAwait(false);
    }

    private async Task<SqliteConnection> OpenEncryptedConnectionAsync(CancellationToken ct)
    {
        var hexKey = EnsureDerivedHexKey();
        var conn = CreateKeyedConnection(() => hexKey);
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using (var checkCmd = conn.CreateCommand())
        {
            checkCmd.CommandText = "SELECT count(*) FROM sqlite_master;";
            _ = await checkCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        }

        return conn;
    }
}
