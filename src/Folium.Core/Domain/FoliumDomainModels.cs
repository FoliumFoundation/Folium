// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;

namespace Folium.Core.Domain;

/// <summary>
/// Three non-overlapping provenance tiers enforced by Folium's Cryptographic Proof Honesty Law.
/// Self-declared drafts NEVER receive cryptographic issuer verification badges.
/// </summary>
public enum ProofTier
{
    VerifiedIssuer = 0,
    PeerCoSigned = 1,
    SelfDeclaredDraft = 2,
}

/// <summary>
/// Deterministic cryptographic verification outcome across all offline and online-refreshed checks.
/// </summary>
public enum VerificationStatus
{
    VerifiedIssuer = 0,
    VerifiedPeer = 1,
    SelfDeclaredUnverified = 2,
    ExpiredOrStaleStatus = 3,
    RevokedByIssuer = 4,
    TamperedSignatureInvalid = 5,
    ArtifactHashMismatch = 6,
    TamperedPqcSignatureInvalid = 7,
}

/// <summary>
/// Product-level trust-ring mirror mapped 1:1 onto Innvt Framework MemKernel (<c>U &gt; T &gt; A</c>).
/// </summary>
public enum FoliumTrustRing
{
    UserPolicy = 0,
    VerifiedProof = 1,
    UntrustedDraftOrNote = 2,
}

public enum FoliumWorkspaceMode
{
    IndividualSocial = 0,
    EnterpriseOrganization = 1,
}

public enum FoliumLanguageTrack
{
    Global = 0,
    Indic = 1,
}

public enum ProofSourceBridge
{
    W3cVerifiableCredential2 = 0,
    OpenBadges3 = 1,
    DigiLockerLocalBridge = 2,
    GodhaChampionshipBridge = 3,
    GitOrArtifactAnchor = 4,
    LocalAvaOcrDraft = 5,
}

public sealed record FoliumLanguageDescriptor(
    string Code,
    string EnglishName,
    string NativeName,
    string Script,
    bool IsRtl,
    string Track);

public sealed record GlobalIdentityProfile(
    string IdentityId,
    string DisplayName,
    string DidUri,
    string PublicKeyMultibase,
    FoliumWorkspaceMode Mode,
    bool HardwareCustodyActive,
    bool RecoveryBackupVerified,
    DateTimeOffset CreatedAtUtc);

/// <summary>
/// Sovereign User Policy (<c>[U]</c>) governing minimal selective disclosure.
/// Sensitive identity fields are excluded by default unless explicitly opted in per share.
/// </summary>
public sealed record SelectiveDisclosurePolicy(
    ImmutableHashSet<string> DefaultExcludedFields,
    int DefaultExpiryHours = 168,
    bool RequireExplicitAudience = true,
    bool AirGappedOfflineOnly = true)
{
    public static readonly ImmutableHashSet<string> CanonicalSensitiveFields =
        ImmutableHashSet.Create(
            StringComparer.OrdinalIgnoreCase,
            "aadhaar",
            "aadhaarNumber",
            "pan",
            "panNumber",
            "governmentId",
            "governmentIdNumber",
            "passportNumber",
            "dob",
            "dateOfBirth",
            "homeAddress",
            "residentialAddress",
            "phone",
            "phoneNumber",
            "personalEmail",
            "rollNumber",
            "rawTranscriptGrades",
            "exactMarks",
            "salary",
            "compensation");

    public static SelectiveDisclosurePolicy CreateMinimalDefault() =>
        new(CanonicalSensitiveFields, DefaultExpiryHours: 168, RequireExplicitAudience: true, AirGappedOfflineOnly: true);
}

public sealed record CredentialClaimEntry(
    string Key,
    string DisplayLabel,
    string Value,
    bool IsSensitiveByDefault,
    string SaltedDigestSha256Hex,
    string SaltHex);

/// <summary>
/// Canonical W3C Verifiable Credentials 2.0 / OpenBadges 3.0 proof envelope anchored with Ed25519
/// (<c>eddsa-jcs-2022</c>) and optional SHA-256 artifact digest.
/// </summary>
public sealed record VerifiableCredentialEnvelope(
    string CredentialId,
    ImmutableArray<string> Context,
    ImmutableArray<string> Types,
    string IssuerDid,
    string IssuerName,
    string HolderDid,
    string Title,
    string Summary,
    ProofTier ProofTier,
    ProofSourceBridge SourceBridge,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset? ValidUntilUtc,
    ImmutableArray<CredentialClaimEntry> Claims,
    string? ArtifactName,
    string? ArtifactSha256Hex,
    string? StatusListId,
    int? StatusListIndex,
    string? PeerRelationship,
    string Cryptosuite,
    string VerificationMethod,
    string ProofValueBase64,
    string CanonicalPayloadSha256Hex);

public sealed record VerificationStepResult(
    int StepNumber,
    string StepTitle,
    string BadgeText,
    string DetailText,
    bool Passed);

public sealed record ProofVerificationChainResult(
    string CredentialId,
    VerificationStatus Status,
    ProofTier EffectiveTier,
    FoliumTrustRing MemKernelRing,
    bool Ed25519SignatureValid,
    bool IssuerDidValid,
    bool ArtifactHashValid,
    bool RevocationCleared,
    DateTimeOffset? RevocationSnapshotUtc,
    long ElapsedMicroseconds,
    ImmutableArray<VerificationStepResult> Steps,
    string? FailureReason = null)
{
    public bool IsCryptographicallyVerifiedIssuer =>
        Status == VerificationStatus.VerifiedIssuer &&
        EffectiveTier == ProofTier.VerifiedIssuer &&
        Ed25519SignatureValid &&
        IssuerDidValid &&
        ArtifactHashValid &&
        RevocationCleared;
}

/// <summary>
/// Privacy-preserving W3C Bitstring Status List v1.0 signed by the issuing organization.
/// Verifiers check candidate credentials locally offline without phoning home to the issuer.
/// </summary>
public sealed record BitstringStatusListV1(
    string StatusListId,
    string IssuerDid,
    string StatusPurpose,
    DateTimeOffset CapturedAtUtc,
    int BitLength,
    string CompressedBitstringBase64,
    string IssuerSignatureBase64);

public sealed record DisclosedCredentialView(
    string CredentialId,
    string Title,
    string IssuerName,
    string IssuerDid,
    ProofTier ProofTier,
    DateTimeOffset IssuedAtUtc,
    ImmutableDictionary<string, string> DisclosedClaims,
    ImmutableArray<string> DisclosedSaltedDigests,
    string? ArtifactSha256Hex,
    string IssuerProofValueBase64);

public sealed record SelectiveDisclosurePresentation(
    string PresentationId,
    string HolderDid,
    string AudienceDid,
    string Nonce,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ValidUntilUtc,
    ImmutableArray<DisclosedCredentialView> DisclosedCredentials,
    ImmutableArray<string> ExcludedSensitiveFields,
    string HolderSignatureBase64,
    string OfflineQrPayload);

public sealed record TrustedPeerConnection(
    string PeerId,
    string DisplayName,
    string PeerDid,
    string RoleTitle,
    string SharedProvenanceReason,
    ProofTier ConnectionTier,
    DateTimeOffset HandshakeAtUtc);

public sealed record EnterpriseCandidateAuditRow(
    string CandidateId,
    string CandidateName,
    string CandidateDid,
    int VerifiedIssuerCountT,
    int PeerCoSignedCount,
    int SelfDeclaredCountA,
    int FailedOrTamperedCount,
    string SummaryStatusBadge,
    string DetailNote,
    bool HasCriticalFailure,
    ImmutableArray<ProofVerificationChainResult> CredentialResults)
{
    public bool IsCleanPass => !HasCriticalFailure && SelfDeclaredCountA == 0;
    public bool IsMixedWithDrafts => !HasCriticalFailure && SelfDeclaredCountA > 0;
}

public sealed record EnterpriseBatchAuditReceipt(
    string ReceiptId,
    string VerifierOrgName,
    string VerifierOrgDid,
    DateTimeOffset AuditedAtUtc,
    long TotalElapsedMilliseconds,
    int TotalCandidates,
    int CleanVerifiedPassCount,
    int MixedWithDraftsCount,
    int QuarantinedTamperedOrRevokedCount,
    bool ZeroRawGovtIdsStored,
    string ReceiptSha256Hex,
    ImmutableArray<EnterpriseCandidateAuditRow> Candidates);

public sealed record LocalizedCredentialOverlay(
    string CredentialId,
    string LanguageCode,
    string BoundCanonicalPayloadSha256Hex,
    string LocalizedTitle,
    string LocalizedSummary,
    bool IsRtl);

public sealed record ProofHonestyAuditResult(
    bool Passed,
    ImmutableArray<string> Violations);

public sealed record PortfolioVaultSummary(
    string CredentialId,
    string Title,
    string IssuerName,
    string BadgeLabel,
    ProofTier ProofTier,
    VerificationStatus Status,
    FoliumTrustRing TrustRing,
    DateTimeOffset UpdatedAtUtc);
