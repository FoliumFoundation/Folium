// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Core.Contracts;
using Folium.Core.Domain;
using Innvt.Framework.Contracts.Crypto;
using Microsoft.Data.Sqlite;

namespace Folium.Infrastructure.Storage;

/// <summary>
/// Local-first AES-256 SQLCipher encrypted Proof &amp; Global ID Vault persisting W3C VC 2.0
/// credentials, selective-disclosure logs, Enterprise batch audit receipts, Unicode/Indic FTS5
/// search index, and sovereign user disclosure policies.
/// Keys are derived with memory-hard OWASP Argon2id (64 MiB, t=3, p=1) via <see cref="IPqcCryptoProvider"/>
/// using a per-vault CSPRNG 128-bit salt stored in a <c>0600</c> sidecar (<c>.kdf.json</c>).
/// </summary>
public sealed class FoliumVaultStore : IFoliumVaultStore
{
    public const string KdfSchema = "folium.vault-kdf.v1";
    public const string KdfAlgorithm = "argon2id";
    public const int Argon2idMemoryKiB = 65536;
    public const int Argon2idIterations = 3;
    public const int Argon2idParallelism = 1;
    public const int Argon2idSaltBytes = 16;
    public const int SqlCipherKeyBytes = 32;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly string _databasePath;
    private readonly string _kdfMetadataPath;
    private readonly string _passphrase;
    private readonly IPqcCryptoProvider _crypto;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private string? _derivedHexKey;
    private bool _schemaReady;

    public FoliumVaultStore(string databasePath, string passphrase, IPqcCryptoProvider? crypto = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);

        _databasePath = Path.GetFullPath(databasePath);
        _kdfMetadataPath = $"{_databasePath}.kdf.json";
        _passphrase = passphrase;
        _crypto = crypto ?? new BouncyCastlePqcCryptoProvider(preferNativeNet10: true);
    }

    public string DatabasePath => _databasePath;

    public string KdfMetadataPath => _kdfMetadataPath;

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

        var domainPassphraseBytes = Encoding.UTF8.GetBytes($"folium-proof-vault-v2:{_passphrase}");
        byte[]? derivedKey = null;
        try
        {
            derivedKey = _crypto.DeriveKeyArgon2id(
                domainPassphraseBytes,
                saltBytes,
                kdf.MemoryKiB,
                kdf.Iterations,
                kdf.Parallelism,
                SqlCipherKeyBytes);
            _derivedHexKey = Convert.ToHexString(derivedKey);
            return _derivedHexKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(domainPassphraseBytes);
            if (derivedKey is not null)
                CryptographicOperations.ZeroMemory(derivedKey);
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
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            FoliumSqlCipherRuntime.EnsureInitialized();
            var dir = Path.GetDirectoryName(_databasePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            await using var conn = await OpenEncryptedConnectionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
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
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            _schemaReady = true;
        }
        finally
        {
            _gate.Release();
        }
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
        var csb = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        };
        var conn = new SqliteConnection(csb.ToString());
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var hexKey = EnsureDerivedHexKey();
        await using (var keyCmd = conn.CreateCommand())
        {
            keyCmd.CommandText = $"PRAGMA key = \"x'{hexKey}'\"; PRAGMA cipher_memory_security = ON;";
            await keyCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var checkCmd = conn.CreateCommand())
        {
            checkCmd.CommandText = "SELECT count(*) FROM sqlite_master;";
            _ = await checkCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        }

        return conn;
    }
}
