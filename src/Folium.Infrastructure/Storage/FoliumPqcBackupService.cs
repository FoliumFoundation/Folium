// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Core.Domain;
using Innvt.Framework.Contracts.Crypto;

namespace Folium.Infrastructure.Storage;

/// <summary>
/// Portable snapshot of Folium sovereign Global ID metadata, verifiable credentials,
/// and disclosure preferences serialized inside a CNSA 2.0 <c>INNVTKE1</c> encrypted backup envelope.
/// </summary>
public sealed record FoliumVaultBackupPayload(
    string Schema,
    string AppVersion,
    string HolderDid,
    string HolderDisplayName,
    ImmutableArray<VerifiableCredentialEnvelope> Credentials,
    SelectiveDisclosurePolicy DisclosurePolicy,
    string BackupDestinationSummary,
    string ExportedAtUtc);

/// <summary>
/// Portable NSA CNSA 2.0 encrypted Global ID &amp; Genuine Portfolio backup envelope produced by
/// <see cref="FoliumPqcBackupService"/> using <c>INNVTKE1</c> (<c>ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM</c>)
/// and detached FIPS 204 <c>ML-DSA-87</c> authenticity signatures (context <c>folium-backup-v1</c>).
/// </summary>
public sealed record FoliumPqcBackupArchive(
    string Schema,
    string EnvelopeFormat,
    string CipherSuite,
    string SignatureContext,
    string AppVersion,
    string HolderDid,
    int CredentialCount,
    string BackupProviderLabel,
    string CreatedAtUtc,
    string CiphertextSha512Hex,
    string EnvelopeBase64,
    string SignatureBase64);

/// <summary>Result returned after writing an encrypted CNSA 2.0 backup archive and portable manifest to disk.</summary>
public sealed record FoliumBackupWriteReceipt(
    string ArchiveFilePath,
    string ManifestFilePath,
    string CiphertextSha512Hex,
    long ArchiveBytes,
    string ProviderDisplayName,
    DateTimeOffset CreatedAtUtc);

/// <summary>
/// Local-first NSA CNSA 2.0 post-quantum encrypted backup engine for Folium.
/// Seals portfolio vaults using <c>INNVTKE1</c> (<c>ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM</c>),
/// signs the canonical AAD+envelope transcript with FIPS 204 <c>ML-DSA-87</c> (<c>folium-backup-v1</c>),
/// verifies SHA-512 + <c>ML-DSA-87</c> fail-closed BEFORE decapsulation/decryption, and zeroes
/// plaintext buffers immediately via <see cref="CryptographicOperations.ZeroMemory"/>.
/// </summary>
public sealed class FoliumPqcBackupService
{
    public const string PayloadSchema = "folium.vault-backup-payload.v1";
    public const string ArchiveSchema = "folium.pqc-vault-backup.v1";
    public const string EnvelopeFormat = "INNVTKE1";
    public const string CipherSuite = "ML-KEM-1024+HKDF-SHA-512+AES-256-GCM+ML-DSA-87";
    public const string SignatureContext = "folium-backup-v1";
    public const string ArchiveFileExtension = ".folium-backup.json";

    private static readonly byte[] EnvelopeMagicBytes = "INNVTKE1"u8.ToArray();
    private static readonly byte[] SignatureContextBytes = "folium-backup-v1"u8.ToArray();
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private readonly IPqcCryptoProvider _crypto;

    public FoliumPqcBackupService(IPqcCryptoProvider? crypto = null)
    {
        _crypto = crypto ?? new BouncyCastlePqcCryptoProvider(preferNativeNet10: true);
    }

    public IPqcCryptoProvider CryptoProvider => _crypto;

    public FoliumPqcBackupArchive CreateEncryptedBackup(
        FoliumVaultBackupPayload payload,
        ReadOnlySpan<byte> recipientMlKem1024PublicKey,
        ReadOnlySpan<byte> signerMlDsa87PrivateKey,
        string backupProviderLabel,
        DateTimeOffset? createdAtUtc = null)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentException.ThrowIfNullOrWhiteSpace(backupProviderLabel);

        var timestamp = (createdAtUtc ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("O");
        var credentialCount = payload.Credentials.IsDefault ? 0 : payload.Credentials.Length;
        var aad = BuildAssociatedData(
            ArchiveSchema,
            SignatureContext,
            payload.AppVersion,
            payload.HolderDid,
            credentialCount,
            backupProviderLabel.Trim(),
            timestamp);

        var plaintextBytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        byte[] envelope;
        try
        {
            envelope = _crypto.SealHybridEnvelope(recipientMlKem1024PublicKey, plaintextBytes, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }

        var sha512 = _crypto.HashSha512(envelope);
        var sha512Hex = Convert.ToHexStringLower(sha512);
        var transcript = BuildSigningTranscript(aad, envelope);
        var signature = _crypto.Sign(
            InnvtPqcSignatureAlgorithm.MlDsa87,
            signerMlDsa87PrivateKey,
            transcript,
            SignatureContextBytes);

        return new FoliumPqcBackupArchive(
            Schema: ArchiveSchema,
            EnvelopeFormat: EnvelopeFormat,
            CipherSuite: CipherSuite,
            SignatureContext: SignatureContext,
            AppVersion: payload.AppVersion,
            HolderDid: payload.HolderDid,
            CredentialCount: credentialCount,
            BackupProviderLabel: backupProviderLabel.Trim(),
            CreatedAtUtc: timestamp,
            CiphertextSha512Hex: sha512Hex,
            EnvelopeBase64: Convert.ToBase64String(envelope),
            SignatureBase64: Convert.ToBase64String(signature));
    }

    public bool TryOpenAndVerifyBackup(
        FoliumPqcBackupArchive archive,
        ReadOnlySpan<byte> recipientMlKem1024PrivateKey,
        ReadOnlySpan<byte> signerMlDsa87PublicKey,
        out FoliumVaultBackupPayload? payload,
        out string failureReason)
    {
        ArgumentNullException.ThrowIfNull(archive);
        payload = null;

        if (!string.Equals(archive.Schema, ArchiveSchema, StringComparison.Ordinal))
        {
            failureReason = "unsupported_schema";
            return false;
        }

        if (!string.Equals(archive.EnvelopeFormat, EnvelopeFormat, StringComparison.Ordinal))
        {
            failureReason = "unsupported_envelope_format";
            return false;
        }

        if (!string.Equals(archive.SignatureContext, SignatureContext, StringComparison.Ordinal))
        {
            failureReason = "signature_context_mismatch";
            return false;
        }

        byte[] envelope;
        byte[] signature;
        byte[] declaredSha512;
        try
        {
            envelope = Convert.FromBase64String(archive.EnvelopeBase64);
            signature = Convert.FromBase64String(archive.SignatureBase64);
            declaredSha512 = Convert.FromHexString(archive.CiphertextSha512Hex);
        }
        catch (FormatException)
        {
            failureReason = "malformed_encoding";
            return false;
        }

        if (envelope.Length < InnvtPqcConstants.HybridEnvelopeHeaderBytes ||
            !envelope.AsSpan(0, EnvelopeMagicBytes.Length).SequenceEqual(EnvelopeMagicBytes))
        {
            failureReason = "invalid_envelope_magic";
            return false;
        }

        var actualSha512 = _crypto.HashSha512(envelope);
        if (declaredSha512.Length != actualSha512.Length ||
            !CryptographicOperations.FixedTimeEquals(actualSha512, declaredSha512))
        {
            failureReason = "ciphertext_sha512_mismatch";
            return false;
        }

        var aad = BuildAssociatedData(
            archive.Schema,
            archive.SignatureContext,
            archive.AppVersion,
            archive.HolderDid,
            archive.CredentialCount,
            archive.BackupProviderLabel,
            archive.CreatedAtUtc);
        var transcript = BuildSigningTranscript(aad, envelope);

        // Fail-closed FIPS 204 ML-DSA-87 authenticity check BEFORE ML-KEM-1024 decapsulation or AES-256-GCM decryption.
        if (!_crypto.Verify(
                InnvtPqcSignatureAlgorithm.MlDsa87,
                signerMlDsa87PublicKey,
                transcript,
                signature,
                SignatureContextBytes))
        {
            failureReason = "mldsa87_signature_invalid";
            return false;
        }

        if (!_crypto.TryOpenHybridEnvelope(recipientMlKem1024PrivateKey, envelope, aad, out var plaintextBytes))
        {
            failureReason = "innvtke1_envelope_open_failed";
            return false;
        }

        try
        {
            payload = JsonSerializer.Deserialize<FoliumVaultBackupPayload>(plaintextBytes, JsonOptions);
            if (payload is null || !string.Equals(payload.Schema, PayloadSchema, StringComparison.Ordinal))
            {
                payload = null;
                failureReason = "invalid_payload_schema";
                return false;
            }

            failureReason = string.Empty;
            return true;
        }
        catch (JsonException)
        {
            payload = null;
            failureReason = "malformed_payload_json";
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }

    public FoliumBackupWriteReceipt WriteEncryptedBackupAtomically(
        string destinationDirectory,
        FoliumPqcBackupArchive archive,
        string manifestJson,
        string providerDisplayName,
        string manifestFileName = "innvt-backup.manifest.v1.json")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);
        ArgumentNullException.ThrowIfNull(archive);
        ArgumentException.ThrowIfNullOrWhiteSpace(manifestJson);
        ArgumentException.ThrowIfNullOrWhiteSpace(providerDisplayName);

        var dir = Path.GetFullPath(destinationDirectory);
        Directory.CreateDirectory(dir);

        var createdUtc = DateTimeOffset.Parse(archive.CreatedAtUtc).ToUniversalTime();
        var stamp = createdUtc.ToString("yyyyMMdd-HHmmss");
        var archiveFileName = $"folium-vault-{archive.AppVersion}-{stamp}{ArchiveFileExtension}";
        var archivePath = Path.Combine(dir, archiveFileName);
        var manifestPath = Path.Combine(dir, manifestFileName);

        var archiveJson = SerializeArchive(archive);
        WriteFileAtomically0600(archivePath, archiveJson);
        WriteFileAtomically0600(manifestPath, manifestJson);

        var length = new FileInfo(archivePath).Length;
        return new FoliumBackupWriteReceipt(
            ArchiveFilePath: archivePath,
            ManifestFilePath: manifestPath,
            CiphertextSha512Hex: archive.CiphertextSha512Hex,
            ArchiveBytes: length,
            ProviderDisplayName: providerDisplayName,
            CreatedAtUtc: createdUtc);
    }

    public static string SerializeArchive(FoliumPqcBackupArchive archive)
    {
        ArgumentNullException.ThrowIfNull(archive);
        return JsonSerializer.Serialize(archive, JsonOptions);
    }

    public static FoliumPqcBackupArchive DeserializeArchive(string json)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(json);
        return JsonSerializer.Deserialize<FoliumPqcBackupArchive>(json, JsonOptions)
            ?? throw new InvalidDataException("Deserialized Folium PQC backup archive was null.");
    }

    private static void WriteFileAtomically0600(string targetPath, string utf8Content)
    {
        var dir = Path.GetDirectoryName(targetPath)!;
        var tmp = Path.Combine(dir, $".{Path.GetFileName(targetPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tmp, utf8Content, Encoding.UTF8);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(tmp, targetPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp))
                File.Delete(tmp);
        }
    }

    private static byte[] BuildAssociatedData(
        string schema,
        string signatureContext,
        string appVersion,
        string holderDid,
        int credentialCount,
        string backupProviderLabel,
        string createdAtUtc)
    {
        var fields = new[]
        {
            schema,
            signatureContext,
            appVersion,
            holderDid,
            $"credentials={credentialCount}",
            backupProviderLabel,
            createdAtUtc,
        };

        var totalBytes = 0;
        var encodedFields = new byte[fields.Length][];
        for (var i = 0; i < fields.Length; i++)
        {
            encodedFields[i] = Encoding.UTF8.GetBytes(fields[i] ?? string.Empty);
            totalBytes += sizeof(int) + encodedFields[i].Length;
        }

        var buffer = new byte[totalBytes];
        var offset = 0;
        foreach (var field in encodedFields)
        {
            BinaryPrimitives.WriteInt32BigEndian(buffer.AsSpan(offset, sizeof(int)), field.Length);
            offset += sizeof(int);
            field.CopyTo(buffer, offset);
            offset += field.Length;
        }

        return buffer;
    }

    private static byte[] BuildSigningTranscript(byte[] aad, byte[] envelope)
    {
        var transcript = new byte[sizeof(int) + aad.Length + sizeof(int) + envelope.Length];
        var offset = 0;
        BinaryPrimitives.WriteInt32BigEndian(transcript.AsSpan(offset, sizeof(int)), aad.Length);
        offset += sizeof(int);
        aad.CopyTo(transcript, offset);
        offset += aad.Length;
        BinaryPrimitives.WriteInt32BigEndian(transcript.AsSpan(offset, sizeof(int)), envelope.Length);
        offset += sizeof(int);
        envelope.CopyTo(transcript, offset);
        return transcript;
    }
}
