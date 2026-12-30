// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Core.Crypto;
using Folium.Core.Domain;
using Innvt.Framework.Contracts.Crypto;

namespace Folium.Core.Services;

/// <summary>
/// India DPDP Act 2023 public display visibility tier aligned verbatim with
/// <c>Godha Connect v1</c> (<c>godha-connect-v1.openapi.yaml</c>).
/// </summary>
public enum GodhaPublicDisplayNameMode
{
    InitialsOnly = 0,
    FirstNameOnly = 1,
    FullNameWithGuardianConsent = 2,
    FullNameAdult = 3,
}

/// <summary>
/// Individual examiner cryptographic co-signature entry in a Dual-Key Composite
/// <c>Ed25519 + ML-DSA-87</c> Shotokan Belt W3C VC 2.0 proof set.
/// </summary>
public sealed record GodhaExaminerProof(
    string Role,
    string OfficerDisplayName,
    string VerificationMethod,
    string PublicKeyDidKey,
    string SignatureBase64,
    string? PqcCryptosuite = null,
    string? CompositeContext = null,
    string? MlDsa87PublicKeyBase64 = null,
    string? CompositeSignatureBase64 = null,
    string? MlDsa87SignatureBase64 = null);

/// <summary>
/// Offline-pinned <c>did:web</c> key document allowing 100% offline verification of
/// <c>Godha Connect v1</c> issuer credentials (classical Ed25519 + FIPS 204 ML-DSA-87)
/// and W3C Bitstring Status Lists with zero network calls.
/// </summary>
public sealed record GodhaDidWebKeyDocument(
    string DidWeb,
    ImmutableDictionary<string, byte[]> VerificationMethodPublicKeys,
    byte[]? StatusListPublicKey = null,
    ImmutableDictionary<string, byte[]>? VerificationMethodMlDsa87PublicKeys = null,
    byte[]? StatusListMlDsa87PublicKey = null);

/// <summary>
/// Canonical <c>Godha Connect v1</c> Dual-Key Composite <c>Ed25519 + ML-DSA-87</c> Shotokan Karate Belt
/// W3C Verifiable Credential 2.0 aligned with <c>shotokan-karate-kyu-dan-v1.schema.json</c> and
/// Flagship External Partner #1 (<c>puliyanmakkal-shotokan</c>).
/// </summary>
public sealed record GodhaShotokanBeltCredential(
    string CredentialId,
    string CertificateCode,
    string TenantSlug,
    ImmutableArray<string> Context,
    ImmutableArray<string> Types,
    string IssuerDidWeb,
    string IssuerName,
    string HolderDid,
    string HolderDisplayName,
    GodhaPublicDisplayNameMode DisplayNameMode,
    bool IsMinor,
    bool HasRevocableGuardianConsent,
    string RankOrAwardTitle,
    string? BranchName,
    string DisciplinePackId,
    string SyllabusPackSha256,
    string LedgerRootSha256,
    string MemKernelTrustRingLabel,
    DateTimeOffset RatifiedAtUtc,
    DateTimeOffset? ValidUntilUtc,
    string? BitstringStatusListId,
    int? BitstringStatusListIndex,
    string Cryptosuite,
    ImmutableDictionary<string, string> AdditionalPublicMetadata,
    ImmutableArray<GodhaExaminerProof> ExaminerProofs,
    string? PqcCryptosuite = null,
    string? CompositeContext = null);

/// <summary>
/// Deterministic offline verification verdict for a <c>Godha Connect v1</c> Dual-Key Composite
/// <c>Ed25519 + ML-DSA-87</c> Shotokan Belt credential.
/// </summary>
public sealed record GodhaShotokanVerificationResult(
    string CertificateCode,
    VerificationStatus Status,
    ProofTier EffectiveTier,
    FoliumTrustRing MemKernelRing,
    bool IssuerDidWebValid,
    bool DisciplinePackValid,
    bool DualKeyExaminersVerified,
    int DistinctVerifiedExaminerCount,
    bool RevocationCleared,
    bool MinorPrivacyCompliant,
    bool ZeroForbiddenPii,
    string SafeDisplayName,
    DateTimeOffset? RevocationSnapshotUtc,
    ImmutableArray<string> FailureReasons,
    ImmutableArray<VerificationStepResult> Steps,
    bool CompositePqcVerified = false)
{
    public bool IsCryptographicallyValid =>
        Status == VerificationStatus.VerifiedIssuer &&
        EffectiveTier == ProofTier.VerifiedIssuer &&
        MemKernelRing == FoliumTrustRing.VerifiedProof &&
        IssuerDidWebValid &&
        DisciplinePackValid &&
        DualKeyExaminersVerified &&
        CompositePqcVerified &&
        DistinctVerifiedExaminerCount >= 2 &&
        RevocationCleared &&
        MinorPrivacyCompliant &&
        ZeroForbiddenPii &&
        FailureReasons.IsEmpty;
}

/// <summary>
/// 100% offline verification helper for <c>Godha Connect v1</c> Dual-Key Composite
/// <c>Ed25519 + ML-DSA-87</c> Shotokan Belt W3C VC 2.0 credentials
/// (<c>shotokan-karate-kyu-dan-v1</c> + <c>did:web</c> + <c>eddsa-jcs-2022</c> +
/// FIPS 204 <c>mldsa87-jcs-2026</c> [<c>"godha-folium-vc-v2"</c>] + W3C Bitstring Status List v1.0
/// revocation + India DPDP Act 2023 minor <c>&lt;18</c> <c>InitialsOnly</c> privacy enforcement).
/// </summary>
public static class GodhaConnectShotokanVerifier
{
    public const string CanonicalDisciplinePackId = "shotokan-karate-kyu-dan-v1";
    public const string CanonicalCredentialType = "GodhaMartialArtsRankCredential";
    public const string CanonicalTrustRingRatifiedTool = "ratified_tool";
    public const string CanonicalCompositeCryptosuite = "eddsa-jcs-2022+mldsa87-jcs-2026";
    public const string CanonicalPqcCryptosuite = "mldsa87-jcs-2026";
    public const string CanonicalCompositeContext = "godha-folium-vc-v2";

    public static ReadOnlySpan<byte> CanonicalCompositeContextBytes => "godha-folium-vc-v2"u8;

    public static readonly ImmutableHashSet<string> AllowedExaminerRoles =
        ImmutableHashSet.Create(
            StringComparer.Ordinal,
            "ChiefInstructor",
            "GradingExaminer",
            "BranchSensei",
            "AssociationTechnicalDirector",
            "RefereeChair");

    public static readonly ImmutableHashSet<string> ForbiddenPublicPiiKeys =
        SelectiveDisclosurePolicy.CanonicalSensitiveFields.Union(
        [
            "phone",
            "email",
            "mobile",
            "address",
            "streetAddress",
            "dateOfBirth",
            "dob",
            "aadhaar",
            "medicalNotes",
            "coachingNotes",
            "assistantNotes",
            "guardianPhone",
            "guardianEmail",
        ]);

    /// <summary>
    /// Formats a holder name into strict <c>InitialsOnly</c> notation (e.g. <c>"Arjun Krishnan"</c> -&gt; <c>"A. K."</c>),
    /// matching <c>@godha/connect-sdk</c> (<c>folium-verify.ts</c>).
    /// </summary>
    public static string FormatInitialsOnly(string? fullName)
    {
        if (string.IsNullOrWhiteSpace(fullName))
            return "A. N.";

        var parts = fullName.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return "A. N.";

        var sb = new StringBuilder(parts.Length * 3);
        for (var i = 0; i < parts.Length; i++)
        {
            if (i > 0)
                sb.Append(' ');
            sb.Append(char.ToUpperInvariant(parts[i][0]));
            sb.Append('.');
        }
        return sb.ToString();
    }

    /// <summary>
    /// Returns <see langword="true"/> only when <paramref name="displayName"/> strictly adheres to
    /// space-separated uppercase initial tokens (<c>^([A-Z]\.\s*)+$</c>, e.g. <c>"A. K."</c>).
    /// </summary>
    public static bool IsInitialsOnlyFormatted(string? displayName)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            return false;

        var parts = displayName.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return false;

        foreach (var part in parts)
        {
            if (part.Length != 2 || !char.IsAsciiLetterUpper(part[0]) || part[1] != '.')
                return false;
        }
        return true;
    }

    public static bool IsValidDidWeb(string? didWeb)
    {
        if (string.IsNullOrWhiteSpace(didWeb) || !didWeb.StartsWith("did:web:", StringComparison.Ordinal))
            return false;

        var remainder = didWeb["did:web:".Length..];
        if (remainder.Length < 3 || !remainder.Contains('.', StringComparison.Ordinal))
            return false;

        foreach (var ch in remainder)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or ':' or '%'))
                return false;
        }
        return true;
    }

    public static bool IsValidShotokanDisciplinePackId(string? packId)
    {
        if (string.IsNullOrWhiteSpace(packId) ||
            !packId.StartsWith("shotokan-karate-kyu-dan-v", StringComparison.Ordinal))
        {
            return false;
        }

        var suffix = packId["shotokan-karate-kyu-dan-v".Length..];
        if (suffix.Length == 0 || !char.IsAsciiDigit(suffix[0]))
            return false;

        foreach (var ch in suffix)
        {
            if (!(char.IsAsciiLetterLower(ch) || char.IsAsciiDigit(ch) || ch is '.' or '-'))
                return false;
        }
        return true;
    }

    public static bool IsLowerHex64(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 64)
            return false;

        foreach (var ch in value)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
                return false;
        }
        return true;
    }

    /// <summary>
    /// Mints and dual-key co-signs a CNSA 2.0 Composite <c>Ed25519 + ML-DSA-87</c> (<c>eddsa-jcs-2022+mldsa87-jcs-2026</c>)
    /// Shotokan Karate Belt W3C VC 2.0 credential using <c>&gt;= 2</c> distinct composite examiner keys
    /// anchored to <paramref name="issuerDidWeb"/> with domain context <c>"godha-folium-vc-v2"</c>.
    /// </summary>
    public static GodhaShotokanBeltCredential MintDualKeyCompositeShotokanBeltCredential(
        string credentialId,
        string certificateCode,
        string tenantSlug,
        string issuerDidWeb,
        string issuerName,
        string holderDid,
        string holderFullName,
        bool isMinor,
        bool hasRevocableGuardianConsent,
        GodhaPublicDisplayNameMode requestedDisplayMode,
        string rankOrAwardTitle,
        string? branchName,
        string syllabusPackSha256,
        string ledgerRootSha256,
        IReadOnlyList<(string Role, string OfficerDisplayName, string KeyFragment, Ed25519Pure.CompositePqcKeyPair Keys)> examinerSigners,
        string disciplinePackId = CanonicalDisciplinePackId,
        DateTimeOffset? ratifiedAtUtc = null,
        DateTimeOffset? validUntilUtc = null,
        string? bitstringStatusListId = null,
        int? bitstringStatusListIndex = null,
        IReadOnlyDictionary<string, string>? additionalPublicMetadata = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(credentialId);
        ArgumentException.ThrowIfNullOrWhiteSpace(certificateCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantSlug);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerDidWeb);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerName);
        ArgumentException.ThrowIfNullOrWhiteSpace(holderDid);
        ArgumentException.ThrowIfNullOrWhiteSpace(holderFullName);
        ArgumentException.ThrowIfNullOrWhiteSpace(rankOrAwardTitle);
        ArgumentNullException.ThrowIfNull(examinerSigners);

        var effectiveMode = isMinor && !hasRevocableGuardianConsent
            ? GodhaPublicDisplayNameMode.InitialsOnly
            : requestedDisplayMode;

        var formattedDisplayName = effectiveMode == GodhaPublicDisplayNameMode.InitialsOnly
            ? FormatInitialsOnly(holderFullName)
            : holderFullName.Trim();

        var ratified = ratifiedAtUtc ?? DateTimeOffset.UtcNow;
        var metadata = additionalPublicMetadata is null
            ? ImmutableDictionary<string, string>.Empty
            : additionalPublicMetadata.ToImmutableDictionary(StringComparer.Ordinal);

        var draft = new GodhaShotokanBeltCredential(
            CredentialId: credentialId,
            CertificateCode: certificateCode,
            TenantSlug: tenantSlug,
            Context: ImmutableArray.Create(FoliumCredentialEngine.W3cVcV2Context),
            Types: ImmutableArray.Create("VerifiableCredential", CanonicalCredentialType),
            IssuerDidWeb: issuerDidWeb,
            IssuerName: issuerName,
            HolderDid: holderDid,
            HolderDisplayName: formattedDisplayName,
            DisplayNameMode: effectiveMode,
            IsMinor: isMinor,
            HasRevocableGuardianConsent: hasRevocableGuardianConsent,
            RankOrAwardTitle: rankOrAwardTitle,
            BranchName: branchName,
            DisciplinePackId: disciplinePackId,
            SyllabusPackSha256: syllabusPackSha256,
            LedgerRootSha256: ledgerRootSha256,
            MemKernelTrustRingLabel: CanonicalTrustRingRatifiedTool,
            RatifiedAtUtc: ratified,
            ValidUntilUtc: validUntilUtc,
            BitstringStatusListId: bitstringStatusListId,
            BitstringStatusListIndex: bitstringStatusListIndex,
            Cryptosuite: CanonicalCompositeCryptosuite,
            AdditionalPublicMetadata: metadata,
            ExaminerProofs: ImmutableArray<GodhaExaminerProof>.Empty,
            PqcCryptosuite: CanonicalPqcCryptosuite,
            CompositeContext: CanonicalCompositeContext);

        var canonicalBytes = BuildCanonicalSigningBytes(draft);
        var proofs = ImmutableArray.CreateBuilder<GodhaExaminerProof>(examinerSigners.Count);
        foreach (var signer in examinerSigners)
        {
            var edSig = Ed25519Pure.Sign(canonicalBytes, signer.Keys.Ed25519Seed32);
            var compositeSig = Ed25519Pure.SignCompositeEd25519MlDsa87(
                canonicalBytes,
                signer.Keys.Ed25519Seed32,
                signer.Keys.MlDsa87Seed32,
                CanonicalCompositeContextBytes);
            var mlDsaSig = compositeSig.AsSpan(InnvtPqcConstants.Ed25519SignatureBytes);

            proofs.Add(new GodhaExaminerProof(
                Role: signer.Role,
                OfficerDisplayName: signer.OfficerDisplayName,
                VerificationMethod: $"{issuerDidWeb}#{signer.KeyFragment}",
                PublicKeyDidKey: signer.Keys.DidKey,
                SignatureBase64: Convert.ToBase64String(edSig),
                PqcCryptosuite: CanonicalPqcCryptosuite,
                CompositeContext: CanonicalCompositeContext,
                MlDsa87PublicKeyBase64: Convert.ToBase64String(signer.Keys.MlDsa87PublicKey2592),
                CompositeSignatureBase64: Convert.ToBase64String(compositeSig),
                MlDsa87SignatureBase64: Convert.ToBase64String(mlDsaSig)));
        }

        return draft with { ExaminerProofs = proofs.ToImmutable() };
    }

    /// <summary>
    /// Mints a legacy classical-only Ed25519 Shotokan credential without ML-DSA-87 proofs
    /// (retained strictly for negative downgrade/stripping tests — rejected fail-closed by
    /// <see cref="VerifyDualKeyShotokanBeltOffline"/> with <see cref="VerificationStatus.TamperedPqcSignatureInvalid"/>).
    /// </summary>
    public static GodhaShotokanBeltCredential MintDualKeyShotokanBeltCredential(
        string credentialId,
        string certificateCode,
        string tenantSlug,
        string issuerDidWeb,
        string issuerName,
        string holderDid,
        string holderFullName,
        bool isMinor,
        bool hasRevocableGuardianConsent,
        GodhaPublicDisplayNameMode requestedDisplayMode,
        string rankOrAwardTitle,
        string? branchName,
        string syllabusPackSha256,
        string ledgerRootSha256,
        IReadOnlyList<(string Role, string OfficerDisplayName, string KeyFragment, Ed25519Pure.Ed25519KeyPair Keys)> examinerSigners,
        string disciplinePackId = CanonicalDisciplinePackId,
        DateTimeOffset? ratifiedAtUtc = null,
        DateTimeOffset? validUntilUtc = null,
        string? bitstringStatusListId = null,
        int? bitstringStatusListIndex = null,
        IReadOnlyDictionary<string, string>? additionalPublicMetadata = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(credentialId);
        ArgumentException.ThrowIfNullOrWhiteSpace(certificateCode);
        ArgumentException.ThrowIfNullOrWhiteSpace(tenantSlug);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerDidWeb);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerName);
        ArgumentException.ThrowIfNullOrWhiteSpace(holderDid);
        ArgumentException.ThrowIfNullOrWhiteSpace(holderFullName);
        ArgumentException.ThrowIfNullOrWhiteSpace(rankOrAwardTitle);
        ArgumentNullException.ThrowIfNull(examinerSigners);

        var effectiveMode = isMinor && !hasRevocableGuardianConsent
            ? GodhaPublicDisplayNameMode.InitialsOnly
            : requestedDisplayMode;

        var formattedDisplayName = effectiveMode == GodhaPublicDisplayNameMode.InitialsOnly
            ? FormatInitialsOnly(holderFullName)
            : holderFullName.Trim();

        var ratified = ratifiedAtUtc ?? DateTimeOffset.UtcNow;
        var metadata = additionalPublicMetadata is null
            ? ImmutableDictionary<string, string>.Empty
            : additionalPublicMetadata.ToImmutableDictionary(StringComparer.Ordinal);

        var draft = new GodhaShotokanBeltCredential(
            CredentialId: credentialId,
            CertificateCode: certificateCode,
            TenantSlug: tenantSlug,
            Context: ImmutableArray.Create(FoliumCredentialEngine.W3cVcV2Context),
            Types: ImmutableArray.Create("VerifiableCredential", CanonicalCredentialType),
            IssuerDidWeb: issuerDidWeb,
            IssuerName: issuerName,
            HolderDid: holderDid,
            HolderDisplayName: formattedDisplayName,
            DisplayNameMode: effectiveMode,
            IsMinor: isMinor,
            HasRevocableGuardianConsent: hasRevocableGuardianConsent,
            RankOrAwardTitle: rankOrAwardTitle,
            BranchName: branchName,
            DisciplinePackId: disciplinePackId,
            SyllabusPackSha256: syllabusPackSha256,
            LedgerRootSha256: ledgerRootSha256,
            MemKernelTrustRingLabel: CanonicalTrustRingRatifiedTool,
            RatifiedAtUtc: ratified,
            ValidUntilUtc: validUntilUtc,
            BitstringStatusListId: bitstringStatusListId,
            BitstringStatusListIndex: bitstringStatusListIndex,
            Cryptosuite: FoliumCredentialEngine.CryptosuiteEdDsaJcs2022,
            AdditionalPublicMetadata: metadata,
            ExaminerProofs: ImmutableArray<GodhaExaminerProof>.Empty);

        var canonicalBytes = BuildCanonicalSigningBytes(draft);
        var proofs = ImmutableArray.CreateBuilder<GodhaExaminerProof>(examinerSigners.Count);
        foreach (var signer in examinerSigners)
        {
            var sig = Ed25519Pure.Sign(canonicalBytes, signer.Keys.Seed32);
            proofs.Add(new GodhaExaminerProof(
                Role: signer.Role,
                OfficerDisplayName: signer.OfficerDisplayName,
                VerificationMethod: $"{issuerDidWeb}#{signer.KeyFragment}",
                PublicKeyDidKey: signer.Keys.DidKey,
                SignatureBase64: Convert.ToBase64String(sig)));
        }

        return draft with { ExaminerProofs = proofs.ToImmutable() };
    }

    /// <summary>
    /// Creates an offline-verifiable W3C Bitstring Status List v1.0 signed under a <c>did:web</c> issuer key.
    /// </summary>
    public static BitstringStatusListV1 CreateSignedDidWebBitstringStatusList(
        string statusListId,
        string issuerDidWeb,
        Ed25519Pure.Ed25519KeyPair issuerStatusKeys,
        int bitLength = 16384,
        IEnumerable<int>? revokedIndices = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(statusListId);
        if (!IsValidDidWeb(issuerDidWeb))
            throw new ArgumentException("Issuer must be a valid did:web identifier.", nameof(issuerDidWeb));

        var byteLen = (bitLength + 7) / 8;
        var rawBits = new byte[byteLen];
        if (revokedIndices is not null)
        {
            foreach (var idx in revokedIndices)
            {
                if (idx >= 0 && idx < bitLength)
                    rawBits[idx / 8] |= (byte)(1 << (7 - (idx % 8)));
            }
        }

        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(rawBits, 0, rawBits.Length);

        var compressedB64 = Convert.ToBase64String(ms.ToArray());
        var captured = DateTimeOffset.UtcNow;
        var signBytes = Encoding.UTF8.GetBytes($"bitstring-v1|{statusListId}|{issuerDidWeb}|revocation|{captured:O}|{compressedB64}");
        var sigB64 = Convert.ToBase64String(Ed25519Pure.Sign(signBytes, issuerStatusKeys.Seed32));

        return new BitstringStatusListV1(
            StatusListId: statusListId,
            IssuerDid: issuerDidWeb,
            StatusPurpose: "revocation",
            CapturedAtUtc: captured,
            BitLength: bitLength,
            CompressedBitstringBase64: compressedB64,
            IssuerSignatureBase64: sigB64);
    }

    /// <summary>
    /// Sets revocation bit <paramref name="indexToRevoke"/> and re-signs the <c>did:web</c> W3C Bitstring Status List.
    /// </summary>
    public static BitstringStatusListV1 RevokeIndexInDidWebStatusList(
        BitstringStatusListV1 existing,
        Ed25519Pure.Ed25519KeyPair issuerStatusKeys,
        int indexToRevoke)
    {
        ArgumentNullException.ThrowIfNull(existing);
        var raw = DecompressBitstring(existing.CompressedBitstringBase64);
        if (indexToRevoke < 0 || indexToRevoke >= raw.Length * 8)
            throw new ArgumentOutOfRangeException(nameof(indexToRevoke));

        raw[indexToRevoke / 8] |= (byte)(1 << (7 - (indexToRevoke % 8)));
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);

        var compressedB64 = Convert.ToBase64String(ms.ToArray());
        var captured = DateTimeOffset.UtcNow;
        var signBytes = Encoding.UTF8.GetBytes($"bitstring-v1|{existing.StatusListId}|{existing.IssuerDid}|revocation|{captured:O}|{compressedB64}");
        var sigB64 = Convert.ToBase64String(Ed25519Pure.Sign(signBytes, issuerStatusKeys.Seed32));

        return existing with
        {
            CapturedAtUtc = captured,
            CompressedBitstringBase64 = compressedB64,
            IssuerSignatureBase64 = sigB64,
        };
    }

    /// <summary>
    /// Executes deterministic 8-step 100% offline verification of a <c>Godha Connect v1</c> Dual-Key Composite
    /// <c>Ed25519 + ML-DSA-87</c> Shotokan Belt W3C VC 2.0 credential:
    /// schema/pack contract, <c>did:web</c> anchor, constant-time dual-key Ed25519 co-signatures,
    /// mandatory CNSA 2.0 Composite <c>Ed25519 + ML-DSA-87</c> (<c>mldsa87-jcs-2026</c>, <c>"godha-folium-vc-v2"</c>)
    /// co-signatures, W3C Bitstring Status List v1.0 revocation check, India DPDP Act 2023 minor <c>&lt;18</c>
    /// <c>InitialsOnly</c> compliance, zero forbidden public PII, and MemKernel <c>U &gt; T &gt; A</c> assignment.
    /// </summary>
    public static GodhaShotokanVerificationResult VerifyDualKeyShotokanBeltOffline(
        GodhaShotokanBeltCredential credential,
        GodhaDidWebKeyDocument pinnedDidWebDocument,
        BitstringStatusListV1? cachedStatusList = null,
        DateTimeOffset? evaluationUtc = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(pinnedDidWebDocument);

        var now = evaluationUtc ?? DateTimeOffset.UtcNow;
        var failures = ImmutableArray.CreateBuilder<string>();
        var steps = ImmutableArray.CreateBuilder<VerificationStepResult>(8);

        // 1. W3C VC 2.0 + shotokan-karate-kyu-dan-v1 schema & ratified [T] trust ring
        var hasVc2Context = credential.Context.Contains(FoliumCredentialEngine.W3cVcV2Context, StringComparer.Ordinal);
        var hasTypes = credential.Types.Contains("VerifiableCredential", StringComparer.Ordinal) &&
                       credential.Types.Contains(CanonicalCredentialType, StringComparer.Ordinal);
        var packIdValid = IsValidShotokanDisciplinePackId(credential.DisciplinePackId);
        var hashesValid = IsLowerHex64(credential.SyllabusPackSha256) && IsLowerHex64(credential.LedgerRootSha256);
        var trustRingValid = string.Equals(credential.MemKernelTrustRingLabel, CanonicalTrustRingRatifiedTool, StringComparison.Ordinal) ||
                             string.Equals(credential.MemKernelTrustRingLabel, "tool", StringComparison.Ordinal);
        var suiteValid = string.Equals(credential.Cryptosuite, CanonicalCompositeCryptosuite, StringComparison.Ordinal) ||
                         string.Equals(credential.Cryptosuite, FoliumCredentialEngine.CryptosuiteEdDsaJcs2022, StringComparison.Ordinal);
        var disciplinePackValid = hasVc2Context && hasTypes && packIdValid && hashesValid && trustRingValid && suiteValid;
        if (!disciplinePackValid)
        {
            if (!hasVc2Context || !hasTypes) failures.Add("Missing W3C VC 2.0 @context or GodhaMartialArtsRankCredential type.");
            if (!packIdValid) failures.Add($"Invalid Shotokan disciplinePackId '{credential.DisciplinePackId}' (expected shotokan-karate-kyu-dan-v*).");
            if (!hashesValid) failures.Add("SyllabusPackSha256 and LedgerRootSha256 must both be 64-char lowercase hex SHA-256 digests.");
            if (!trustRingValid) failures.Add("Credential must carry ratified MemKernel [T] trust ring ('ratified_tool'); assistant [A] cannot mint belt proofs.");
            if (!suiteValid) failures.Add($"Unsupported cryptosuite '{credential.Cryptosuite}' (expected eddsa-jcs-2022+mldsa87-jcs-2026).");
        }
        steps.Add(new VerificationStepResult(
            1, "W3C VC 2.0 & shotokan-karate-kyu-dan-v1 Contract",
            disciplinePackValid ? "PASS · [T] PACK" : "SCHEMA INVALID",
            disciplinePackValid ? $"Pack {credential.DisciplinePackId} + syllabus/ledger SHA-256 + [T] ratified_tool verified." : "Schema, digest, or [T] trust-ring contract check failed.",
            disciplinePackValid));

        // 2. did:web Issuer Anchor
        var issuerDidWebValid = IsValidDidWeb(credential.IssuerDidWeb) &&
                                string.Equals(credential.IssuerDidWeb, pinnedDidWebDocument.DidWeb, StringComparison.Ordinal);
        if (!issuerDidWebValid)
            failures.Add($"Issuer did:web '{credential.IssuerDidWeb}' is invalid or does not match pinned key document '{pinnedDidWebDocument.DidWeb}'.");
        steps.Add(new VerificationStepResult(
            2, "did:web Issuer Key Document Anchor",
            issuerDidWebValid ? "PASS · DID:WEB" : "DID:WEB MISMATCH",
            issuerDidWebValid ? $"{credential.IssuerDidWeb} matched offline pinned key document." : "Issuer did:web anchor failed offline resolution.",
            issuerDidWebValid));

        // 3. Dual-Key Distinct Examiner Classical Constant-Time Ed25519 Co-Signatures
        var canonicalBytes = BuildCanonicalSigningBytes(credential);
        var verifiedRoles = new HashSet<string>(StringComparer.Ordinal);
        var verifiedPublicKeys = new HashSet<string>(StringComparer.Ordinal);
        var allExaminerProofsValid = credential.ExaminerProofs.Length >= 2;
        if (credential.ExaminerProofs.Length < 2)
            failures.Add($"Dual-key ratification requires >= 2 distinct examiner proofs (found {credential.ExaminerProofs.Length}).");

        foreach (var proof in credential.ExaminerProofs)
        {
            if (!AllowedExaminerRoles.Contains(proof.Role))
            {
                allExaminerProofsValid = false;
                failures.Add($"Unsupported examiner role '{proof.Role}'.");
                continue;
            }
            if (!proof.VerificationMethod.StartsWith($"{credential.IssuerDidWeb}#", StringComparison.Ordinal) ||
                !pinnedDidWebDocument.VerificationMethodPublicKeys.TryGetValue(proof.VerificationMethod, out var pinnedPubKey))
            {
                allExaminerProofsValid = false;
                failures.Add($"Examiner verificationMethod '{proof.VerificationMethod}' is not anchored in pinned did:web key document.");
                continue;
            }
            if (!string.IsNullOrWhiteSpace(proof.PublicKeyDidKey))
            {
                if (!Ed25519Pure.TryDecodeDidKey(proof.PublicKeyDidKey, out var declaredPubKey) ||
                    !declaredPubKey.AsSpan().SequenceEqual(pinnedPubKey))
                {
                    allExaminerProofsValid = false;
                    failures.Add($"Examiner proof '{proof.VerificationMethod}' public key mismatch against pinned did:web key.");
                    continue;
                }
            }

            bool sigOk;
            try
            {
                var sigBytes = Convert.FromBase64String(proof.SignatureBase64);
                sigOk = Ed25519Pure.Verify(canonicalBytes, sigBytes, pinnedPubKey);
            }
            catch (FormatException)
            {
                sigOk = false;
            }

            if (!sigOk)
            {
                allExaminerProofsValid = false;
                failures.Add($"Ed25519 signature invalid for examiner '{proof.Role}' ({proof.VerificationMethod}).");
                continue;
            }

            var keyHex = Convert.ToHexString(pinnedPubKey).ToLowerInvariant();
            if (!verifiedRoles.Add(proof.Role))
            {
                allExaminerProofsValid = false;
                failures.Add($"Duplicate examiner role '{proof.Role}' violates dual-key distinct-role ratification.");
            }
            if (!verifiedPublicKeys.Add(keyHex))
            {
                allExaminerProofsValid = false;
                failures.Add($"Reused Ed25519 signing key detected on '{proof.Role}'; dual-key ratification requires distinct cryptographic keys.");
            }
        }

        var dualKeyVerified = allExaminerProofsValid && verifiedRoles.Count >= 2 && verifiedPublicKeys.Count >= 2;
        steps.Add(new VerificationStepResult(
            3, "Dual-Key Examiner Ed25519 Co-Signatures",
            dualKeyVerified ? $"PASS · {verifiedPublicKeys.Count} ED25519" : "ED25519 FAILED",
            dualKeyVerified ? $"Verified {verifiedRoles.Count} distinct examiner roles ({string.Join(" + ", verifiedRoles.OrderBy(r => r, StringComparer.Ordinal))}) via constant-time Ed25519." : "Dual-key distinct-examiner Ed25519 signature verification failed.",
            dualKeyVerified));

        // 4. Dual-Key CNSA 2.0 Composite Ed25519 + ML-DSA-87 (mldsa87-jcs-2026, "godha-folium-vc-v2") Co-Signatures
        var verifiedPqcRoles = new HashSet<string>(StringComparer.Ordinal);
        var verifiedMlDsaKeys = new HashSet<string>(StringComparer.Ordinal);
        var allPqcProofsValid = credential.ExaminerProofs.Length >= 2;

        if (!string.Equals(credential.PqcCryptosuite, CanonicalPqcCryptosuite, StringComparison.Ordinal))
        {
            allPqcProofsValid = false;
            failures.Add($"Missing or unsupported CNSA 2.0 PqcCryptosuite '{credential.PqcCryptosuite ?? "<missing>"}' (required '{CanonicalPqcCryptosuite}').");
        }
        if (!string.Equals(credential.CompositeContext, CanonicalCompositeContext, StringComparison.Ordinal))
        {
            allPqcProofsValid = false;
            failures.Add($"Missing or mismatched CompositeContext '{credential.CompositeContext ?? "<missing>"}' (required '{CanonicalCompositeContext}').");
        }

        var pinnedMlDsaMap = pinnedDidWebDocument.VerificationMethodMlDsa87PublicKeys;
        if (pinnedMlDsaMap is null || pinnedMlDsaMap.IsEmpty)
        {
            allPqcProofsValid = false;
            failures.Add("Pinned did:web key document is missing VerificationMethodMlDsa87PublicKeys (2592 B FIPS 204 ML-DSA-87 keys).");
        }

        foreach (var proof in credential.ExaminerProofs)
        {
            if (!AllowedExaminerRoles.Contains(proof.Role))
            {
                allPqcProofsValid = false;
                continue;
            }
            if (!string.Equals(proof.PqcCryptosuite, CanonicalPqcCryptosuite, StringComparison.Ordinal))
            {
                allPqcProofsValid = false;
                failures.Add($"Examiner '{proof.Role}' missing PqcCryptosuite '{CanonicalPqcCryptosuite}' (stripped/downgraded PQC proof rejected).");
                continue;
            }
            if (!string.Equals(proof.CompositeContext, CanonicalCompositeContext, StringComparison.Ordinal))
            {
                allPqcProofsValid = false;
                failures.Add($"Examiner '{proof.Role}' missing CompositeContext '{CanonicalCompositeContext}'.");
                continue;
            }
            if (!pinnedDidWebDocument.VerificationMethodPublicKeys.TryGetValue(proof.VerificationMethod, out var pinnedEdPub) ||
                pinnedMlDsaMap is null ||
                !pinnedMlDsaMap.TryGetValue(proof.VerificationMethod, out var pinnedMlPub) ||
                pinnedMlPub.Length != InnvtPqcConstants.MlDsa87PublicKeyBytes)
            {
                allPqcProofsValid = false;
                failures.Add($"Examiner '{proof.VerificationMethod}' is missing a pinned 2592 B ML-DSA-87 public key in did:web document.");
                continue;
            }
            if (!string.IsNullOrWhiteSpace(proof.MlDsa87PublicKeyBase64))
            {
                try
                {
                    var declaredMlPub = Convert.FromBase64String(proof.MlDsa87PublicKeyBase64);
                    if (declaredMlPub.Length != InnvtPqcConstants.MlDsa87PublicKeyBytes ||
                        !declaredMlPub.AsSpan().SequenceEqual(pinnedMlPub))
                    {
                        allPqcProofsValid = false;
                        failures.Add($"Examiner '{proof.VerificationMethod}' ML-DSA-87 public key mismatch against pinned did:web document.");
                        continue;
                    }
                }
                catch (FormatException)
                {
                    allPqcProofsValid = false;
                    failures.Add($"Examiner '{proof.VerificationMethod}' MlDsa87PublicKeyBase64 is malformed.");
                    continue;
                }
            }
            if (string.IsNullOrWhiteSpace(proof.CompositeSignatureBase64))
            {
                allPqcProofsValid = false;
                failures.Add($"Examiner '{proof.Role}' missing CompositeSignatureBase64 (4691 B Ed25519+ML-DSA-87 signature required).");
                continue;
            }

            byte[] compositeSig;
            try
            {
                compositeSig = Convert.FromBase64String(proof.CompositeSignatureBase64);
            }
            catch (FormatException)
            {
                allPqcProofsValid = false;
                failures.Add($"Examiner '{proof.Role}' CompositeSignatureBase64 is malformed.");
                continue;
            }

            if (compositeSig.Length != InnvtPqcConstants.CompositeEd25519MlDsa87SignatureBytes)
            {
                allPqcProofsValid = false;
                failures.Add($"Examiner '{proof.Role}' composite signature length {compositeSig.Length} B != required {InnvtPqcConstants.CompositeEd25519MlDsa87SignatureBytes} B.");
                continue;
            }

            if (!string.IsNullOrWhiteSpace(proof.MlDsa87SignatureBase64))
            {
                try
                {
                    var mlDsaHalf = Convert.FromBase64String(proof.MlDsa87SignatureBase64);
                    if (mlDsaHalf.Length != InnvtPqcConstants.MlDsa87SignatureBytes ||
                        !mlDsaHalf.AsSpan().SequenceEqual(compositeSig.AsSpan(InnvtPqcConstants.Ed25519SignatureBytes)))
                    {
                        allPqcProofsValid = false;
                        failures.Add($"Examiner '{proof.Role}' MlDsa87SignatureBase64 does not match CompositeSignatureBase64[64..].");
                        continue;
                    }
                }
                catch (FormatException)
                {
                    allPqcProofsValid = false;
                    failures.Add($"Examiner '{proof.Role}' MlDsa87SignatureBase64 is malformed.");
                    continue;
                }
            }

            var compositeOk = Ed25519Pure.VerifyCompositeEd25519MlDsa87(
                canonicalBytes,
                compositeSig,
                pinnedEdPub,
                pinnedMlPub,
                CanonicalCompositeContextBytes);
            if (!compositeOk)
            {
                allPqcProofsValid = false;
                failures.Add($"Composite Ed25519+ML-DSA-87 (mldsa87-jcs-2026) signature invalid for examiner '{proof.Role}' ({proof.VerificationMethod}).");
                continue;
            }

            var mlKeyDigest = Convert.ToHexString(SHA256.HashData(pinnedMlPub)).ToLowerInvariant();
            if (!verifiedPqcRoles.Add(proof.Role))
            {
                allPqcProofsValid = false;
                failures.Add($"Duplicate PQC examiner role '{proof.Role}'.");
            }
            if (!verifiedMlDsaKeys.Add(mlKeyDigest))
            {
                allPqcProofsValid = false;
                failures.Add($"Reused ML-DSA-87 signing key detected on '{proof.Role}'; dual-key PQC ratification requires distinct ML-DSA-87 keys.");
            }
        }

        var compositePqcVerified = allPqcProofsValid && verifiedPqcRoles.Count >= 2 && verifiedMlDsaKeys.Count >= 2;
        steps.Add(new VerificationStepResult(
            4, "CNSA 2.0 Composite Ed25519 + ML-DSA-87 Co-Signatures",
            compositePqcVerified ? $"PASS · {verifiedMlDsaKeys.Count} ML-DSA-87" : "PQC ML-DSA-87 FAILED",
            compositePqcVerified ? $"Verified {verifiedMlDsaKeys.Count} distinct FIPS 204 ML-DSA-87 + Ed25519 composite proofs under context '{CanonicalCompositeContext}'." : "Composite Ed25519+ML-DSA-87 (mldsa87-jcs-2026) proof missing, stripped, or tampered (fail-closed).",
            compositePqcVerified));

        // 5. W3C Bitstring Status List v1.0 Revocation Check (offline snapshot)
        var revocationCleared = true;
        var isRevoked = false;
        DateTimeOffset? revSnapshot = cachedStatusList?.CapturedAtUtc;
        if (cachedStatusList is not null &&
            credential.BitstringStatusListIndex is { } bitIdx &&
            string.Equals(cachedStatusList.StatusListId, credential.BitstringStatusListId, StringComparison.Ordinal))
        {
            if (VerifyBitstringStatusListOffline(cachedStatusList, pinnedDidWebDocument))
            {
                isRevoked = IsBitSetInCompressedBitstring(cachedStatusList.CompressedBitstringBase64, bitIdx);
                revocationCleared = !isRevoked;
                if (isRevoked)
                    failures.Add($"Certificate '{credential.CertificateCode}' bit #{bitIdx} is REVOKED in W3C Bitstring Status List '{cachedStatusList.StatusListId}'.");
            }
            else
            {
                revocationCleared = false;
                isRevoked = true;
                failures.Add("W3C Bitstring Status List signature verification failed (fail-closed).");
            }
        }
        steps.Add(new VerificationStepResult(
            5, "W3C Bitstring Status List Revocation",
            isRevoked ? "REVOKED BY ISSUER" : (revSnapshot is not null ? "ACTIVE · OFFLINE" : "SNAPSHOT N/A"),
            isRevoked ? $"Bit #{credential.BitstringStatusListIndex} marked REVOKED." : (revSnapshot is not null ? $"Bit #{credential.BitstringStatusListIndex} = 0 (Active) under signed {cachedStatusList!.IssuerDid} list." : "Offline dual-key proofs valid; supply cached Bitstring snapshot for revocation check."),
            revocationCleared));

        // 6. India DPDP Act 2023 Minor (<18) InitialsOnly Verification
        var minorPrivacyCompliant = true;
        var safeDisplayName = credential.HolderDisplayName;
        if (credential.IsMinor)
        {
            if (!credential.HasRevocableGuardianConsent)
            {
                if (credential.DisplayNameMode != GodhaPublicDisplayNameMode.InitialsOnly ||
                    !IsInitialsOnlyFormatted(credential.HolderDisplayName))
                {
                    minorPrivacyCompliant = false;
                    safeDisplayName = FormatInitialsOnly(credential.HolderDisplayName);
                    failures.Add("Minor (<18) credential without revocable [U] Guardian Consent MUST enforce DisplayNameMode=InitialsOnly with initials-only HolderDisplayName.");
                }
            }
            else
            {
                if (credential.DisplayNameMode == GodhaPublicDisplayNameMode.FullNameAdult)
                {
                    minorPrivacyCompliant = false;
                    safeDisplayName = FormatInitialsOnly(credential.HolderDisplayName);
                    failures.Add("Minor (<18) credential cannot declare DisplayNameMode=FullNameAdult.");
                }
                else if (credential.DisplayNameMode == GodhaPublicDisplayNameMode.InitialsOnly &&
                         !IsInitialsOnlyFormatted(credential.HolderDisplayName))
                {
                    minorPrivacyCompliant = false;
                    safeDisplayName = FormatInitialsOnly(credential.HolderDisplayName);
                    failures.Add("DisplayNameMode=InitialsOnly requires strict initials-only formatting (e.g. 'A. K.').");
                }
            }
        }
        else if (credential.DisplayNameMode == GodhaPublicDisplayNameMode.InitialsOnly &&
                 !IsInitialsOnlyFormatted(credential.HolderDisplayName))
        {
            minorPrivacyCompliant = false;
            safeDisplayName = FormatInitialsOnly(credential.HolderDisplayName);
            failures.Add("DisplayNameMode=InitialsOnly requires strict initials-only formatting.");
        }
        steps.Add(new VerificationStepResult(
            6, "DPDP Act 2023 Minor (<18) InitialsOnly Check",
            minorPrivacyCompliant ? (credential.IsMinor ? $"PASS · {credential.DisplayNameMode}" : "PASS · ADULT") : "PRIVACY VIOLATION",
            minorPrivacyCompliant ? $"Public display '{safeDisplayName}' complies with DPDP Act 2023 minor privacy policy." : $"Minor (<18) display violation detected; fail-closed redacted to '{safeDisplayName}'.",
            minorPrivacyCompliant));

        // 7. Zero Forbidden Public PII / [A] Coaching Notes Check
        var piiViolations = credential.AdditionalPublicMetadata.Keys
            .Where(k => ForbiddenPublicPiiKeys.Contains(k))
            .OrderBy(k => k, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var zeroForbiddenPii = piiViolations.Length == 0;
        if (!zeroForbiddenPii)
            failures.Add($"Forbidden PII or [A] coaching fields detected in public VC metadata: {string.Join(", ", piiViolations)}.");
        steps.Add(new VerificationStepResult(
            7, "Zero Public PII & [A] Coaching-Note Guard",
            zeroForbiddenPii ? "PASS · ZERO PII" : "PII LEAK BLOCKED",
            zeroForbiddenPii ? "Zero phone/email/address/DOB/Aadhaar/medical/coachingNotes fields present." : $"Blocked forbidden keys: {string.Join(", ", piiViolations)}.",
            zeroForbiddenPii));

        // 8. Expiration & MemKernel U > T > A Trust Ring
        var isExpired = credential.ValidUntilUtc is { } exp && now > exp;
        if (isExpired)
            failures.Add($"Credential expired at {credential.ValidUntilUtc:O}.");

        VerificationStatus finalStatus;
        if (!issuerDidWebValid || !disciplinePackValid || !dualKeyVerified || !minorPrivacyCompliant || !zeroForbiddenPii)
            finalStatus = VerificationStatus.TamperedSignatureInvalid;
        else if (!compositePqcVerified)
            finalStatus = VerificationStatus.TamperedPqcSignatureInvalid;
        else if (isRevoked)
            finalStatus = VerificationStatus.RevokedByIssuer;
        else if (isExpired)
            finalStatus = VerificationStatus.ExpiredOrStaleStatus;
        else
            finalStatus = VerificationStatus.VerifiedIssuer;

        var memRing = finalStatus == VerificationStatus.VerifiedIssuer
            ? FoliumTrustRing.VerifiedProof
            : FoliumTrustRing.UntrustedDraftOrNote;
        var effectiveTier = finalStatus == VerificationStatus.VerifiedIssuer
            ? ProofTier.VerifiedIssuer
            : ProofTier.SelfDeclaredDraft;

        steps.Add(new VerificationStepResult(
            8, "MemKernel U > T > A Trust Ring Assignment",
            memRing == FoliumTrustRing.VerifiedProof ? "LOCKED IN [T]" : "QUARANTINED [A]",
            memRing == FoliumTrustRing.VerifiedProof ? "Ratified Composite Ed25519+ML-DSA-87 Shotokan belt proof admitted into immutable [T] ring." : "Failed/revoked/PQC-invalid credential quarantined out of [T].",
            memRing == FoliumTrustRing.VerifiedProof));

        return new GodhaShotokanVerificationResult(
            CertificateCode: credential.CertificateCode,
            Status: finalStatus,
            EffectiveTier: effectiveTier,
            MemKernelRing: memRing,
            IssuerDidWebValid: issuerDidWebValid,
            DisciplinePackValid: disciplinePackValid,
            DualKeyExaminersVerified: dualKeyVerified,
            DistinctVerifiedExaminerCount: Math.Min(verifiedPublicKeys.Count, verifiedMlDsaKeys.Count),
            RevocationCleared: revocationCleared,
            MinorPrivacyCompliant: minorPrivacyCompliant,
            ZeroForbiddenPii: zeroForbiddenPii,
            SafeDisplayName: safeDisplayName,
            RevocationSnapshotUtc: revSnapshot,
            FailureReasons: failures.ToImmutable(),
            Steps: steps.ToImmutable(),
            CompositePqcVerified: compositePqcVerified);
    }

    private static bool VerifyBitstringStatusListOffline(BitstringStatusListV1 list, GodhaDidWebKeyDocument pinnedDidWebDocument)
    {
        byte[]? pubKey = null;
        if (string.Equals(list.IssuerDid, pinnedDidWebDocument.DidWeb, StringComparison.Ordinal))
            pubKey = pinnedDidWebDocument.StatusListPublicKey;
        else if (Ed25519Pure.TryDecodeDidKey(list.IssuerDid, out var decoded))
            pubKey = decoded;

        if (pubKey is null || pubKey.Length != InnvtPqcConstants.Ed25519PublicKeyBytes)
            return false;

        try
        {
            var signBytes = Encoding.UTF8.GetBytes($"bitstring-v1|{list.StatusListId}|{list.IssuerDid}|{list.StatusPurpose}|{list.CapturedAtUtc:O}|{list.CompressedBitstringBase64}");
            var sig = Convert.FromBase64String(list.IssuerSignatureBase64);
            return Ed25519Pure.Verify(signBytes, sig, pubKey);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static byte[] BuildCanonicalSigningBytes(GodhaShotokanBeltCredential c)
    {
        var orderedMeta = c.AdditionalPublicMetadata
            .OrderBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => $"{kv.Key}={kv.Value}")
            .ToArray();

        var payload = new
        {
            v = "godha-connect-v1-shotokan-vc-2.0-jcs",
            id = c.CredentialId,
            certificateCode = c.CertificateCode,
            tenantSlug = c.TenantSlug,
            issuerDidWeb = c.IssuerDidWeb,
            holderDid = c.HolderDid,
            holderDisplayName = c.HolderDisplayName,
            displayNameMode = c.DisplayNameMode.ToString(),
            isMinor = c.IsMinor,
            hasRevocableGuardianConsent = c.HasRevocableGuardianConsent,
            rankOrAwardTitle = c.RankOrAwardTitle,
            branchName = c.BranchName ?? string.Empty,
            disciplinePackId = c.DisciplinePackId,
            syllabusPackSha256 = c.SyllabusPackSha256,
            ledgerRootSha256 = c.LedgerRootSha256,
            memKernelTrustRing = c.MemKernelTrustRingLabel,
            ratifiedAtUtc = c.RatifiedAtUtc.ToUniversalTime().ToString("O"),
            validUntilUtc = c.ValidUntilUtc?.ToUniversalTime().ToString("O") ?? string.Empty,
            bitstringStatusListId = c.BitstringStatusListId ?? string.Empty,
            bitstringStatusListIndex = c.BitstringStatusListIndex ?? -1,
            metadata = orderedMeta,
        };
        return JsonSerializer.SerializeToUtf8Bytes(payload);
    }

    private static byte[] DecompressBitstring(string compressedBase64)
    {
        var bytes = Convert.FromBase64String(compressedBase64);
        using var input = new MemoryStream(bytes);
        using var gz = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        gz.CopyTo(output);
        return output.ToArray();
    }

    private static bool IsBitSetInCompressedBitstring(string compressedBase64, int bitIndex)
    {
        var raw = DecompressBitstring(compressedBase64);
        if (bitIndex < 0 || bitIndex >= raw.Length * 8)
            return false;
        return (raw[bitIndex / 8] & (1 << (7 - (bitIndex % 8)))) != 0;
    }
}
