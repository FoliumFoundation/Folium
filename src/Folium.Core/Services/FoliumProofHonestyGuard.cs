// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using Folium.Core.Domain;

namespace Folium.Core.Services;

/// <summary>
/// Binding runtime and CI guard enforcing Folium's Cryptographic Proof Honesty Law:
/// 1. Self-declared [A] drafts MUST NEVER carry VerifiedIssuer or VerifiedPeer status;
/// 2. Default minimal selective-disclosure presentations MUST NEVER leak sensitive raw IDs/PII;
/// 3. Social Trust Graph &amp; Enterprise Hiring outputs MUST contain zero vanity/bot clout or AI trust scores;
/// 4. Localized translations MUST bind strictly to unmodified signed canonical payload hashes.
/// </summary>
public static class FoliumProofHonestyGuard
{
    private static readonly string[] BannedVanityOrOpaqueScoreTerms =
    [
        "ai trust score",
        "trustworthiness score",
        "clout score",
        "paid verified checkmark",
        "auto-rejected by ai",
        "follower count",
    ];

    public static ProofHonestyAuditResult AuditVerificationOutcome(
        VerifiableCredentialEnvelope credential,
        ProofVerificationChainResult result)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(result);

        var violations = ImmutableArray.CreateBuilder<string>();

        if (credential.ProofTier == ProofTier.SelfDeclaredDraft)
        {
            if (result.Status is VerificationStatus.VerifiedIssuer or VerificationStatus.VerifiedPeer)
                violations.Add("Self-declared draft [A] MUST NEVER receive VerifiedIssuer or VerifiedPeer status.");
            if (result.IsCryptographicallyVerifiedIssuer)
                violations.Add("Self-declared draft [A] MUST NEVER report IsCryptographicallyVerifiedIssuer = true.");
            if (result.MemKernelRing != FoliumTrustRing.UntrustedDraftOrNote)
                violations.Add("Self-declared draft [A] MUST remain quarantined in MemKernel [A].");
        }

        if (credential.SourceBridge == ProofSourceBridge.LocalAvaOcrDraft &&
            credential.ProofTier != ProofTier.SelfDeclaredDraft)
        {
            violations.Add("Local Ava OCR draft MUST remain Tier 3 SelfDeclaredDraft until cryptographically signed by an issuer.");
        }

        if (credential.ProofTier == ProofTier.PeerCoSigned &&
            result.Status == VerificationStatus.VerifiedIssuer)
        {
            violations.Add("Peer Co-Signed attestation MUST NEVER masquerade as Tier 1 VerifiedIssuer [T].");
        }

        return new ProofHonestyAuditResult(violations.Count == 0, violations.ToImmutable());
    }

    public static ProofHonestyAuditResult AuditSelectivePresentation(
        SelectiveDisclosurePresentation presentation,
        SelectiveDisclosurePolicy policy,
        IReadOnlySet<string>? explicitlyOptedInSensitiveFields = null)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        ArgumentNullException.ThrowIfNull(policy);

        var violations = ImmutableArray.CreateBuilder<string>();
        var optedIn = explicitlyOptedInSensitiveFields ?? ImmutableHashSet<string>.Empty;

        foreach (var cred in presentation.DisclosedCredentials)
        {
            foreach (var kv in cred.DisclosedClaims)
            {
                if (policy.DefaultExcludedFields.Contains(kv.Key) && !optedIn.Contains(kv.Key))
                {
                    violations.Add($"Sensitive field '{kv.Key}' leaked into minimal selective disclosure without explicit user opt-in.");
                }
            }
        }

        return new ProofHonestyAuditResult(violations.Count == 0, violations.ToImmutable());
    }

    public static ProofHonestyAuditResult AuditLocalizedOverlay(
        VerifiableCredentialEnvelope credential,
        LocalizedCredentialOverlay overlay)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(overlay);

        var violations = ImmutableArray.CreateBuilder<string>();
        if (!string.Equals(credential.CanonicalPayloadSha256Hex, overlay.BoundCanonicalPayloadSha256Hex, StringComparison.OrdinalIgnoreCase))
            violations.Add("Localized display overlay hash diverged from signed canonical VC payload SHA-256.");

        return new ProofHonestyAuditResult(violations.Count == 0, violations.ToImmutable());
    }

    public static ProofHonestyAuditResult AuditFreeText(string text, string contextLabel)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(contextLabel);
        var violations = ImmutableArray.CreateBuilder<string>();
        if (string.IsNullOrWhiteSpace(text))
            return new ProofHonestyAuditResult(true, ImmutableArray<string>.Empty);

        var lower = text.ToLowerInvariant();
        foreach (var banned in BannedVanityOrOpaqueScoreTerms)
        {
            if (lower.Contains(banned, StringComparison.Ordinal))
                violations.Add($"{contextLabel} contains prohibited vanity/opaque-AI-score phrase '{banned}'.");
        }

        return new ProofHonestyAuditResult(violations.Count == 0, violations.ToImmutable());
    }
}
