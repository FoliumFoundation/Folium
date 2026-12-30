// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Onboarding;
#else
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.Infrastructure.Onboarding;

/// <summary>
/// Calm, visual-first Wave 33 onboarding copy, expandable Terms &amp; Cryptographic Self-Custody Privacy
/// text, and version-gated "What's New" release highlights for Folium.
/// Supports both private Framework <c>LocalSource</c> and public Apache-2.0 <c>OpenSource</c> modes.
/// </summary>
public static class FoliumOnboardingContent
{
    public const string AppDisplayName = "Folium";
    public const string ApplicationId = "com.folium.app";
    public const string CurrentAppVersion = "0.1.0";
    public const string CurrentTermsVersion = "2026-12-30.v1";

    public const string WelcomeHeadline = "Your Global ID & Genuine Portfolio";
    public const string WelcomeSubtitle =
        "Built on verified proof, not claims — sovereign, offline-first, and ready in seconds.";

    public const string TermsSummary =
        "Your keys and proofs stay encrypted on your device. Expand to read Terms & Self-Custody Privacy.";

    public const string FullAgreementText =
        "Folium Terms of Service & Cryptographic Self-Custody Privacy Promise (2026-12-30.v1)\n\n" +
        "1. Self-Custody Global ID: Your Ed25519 and FIPS 204 ML-DSA-87 signing keys are generated and sealed exclusively on devices you control using memory-hard Argon2id (64 MiB) + SQLCipher AES-256. Folium never uploads private keys to any server.\n" +
        "2. Proof Honesty & Minimal Selective Disclosure: Verified issuer credentials [T] stay strictly separated from peer attestations and self-declared drafts [A]. Sensitive identity fields (Aadhaar, PAN, roll numbers, raw transcripts) remain locked off by default [U] unless you explicitly opt in.\n" +
        "3. Post-Quantum Encrypted Backups: Choosing This Device, iCloud Drive, Google Drive, OneDrive, or a Custom Folder writes NSA CNSA 2.0 INNVTKE1 (ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM) envelopes authenticated with ML-DSA-87 before leaving the vault. Optional future Innvt One Cloud Sync (paid subscription) will be delivered strictly through Innvt Framework.\n" +
        "4. Zero Tracking & Open Transparency: Folium operates offline-first with zero ad tracking or telemetry. Client source is Apache-2.0 open source under FoliumFoundation.";

    public const string TechnicalReleaseNotesV010 =
        "• Cryptography: Constant-time RFC 8032 Ed25519 + NIST FIPS 204 ML-DSA-87 Composite W3C VC 2.0 (4,691 B, context godha-folium-vc-v2) & NIST FIPS 203 ML-KEM-1024 INNVTKE1 encrypted backups (context folium-backup-v1, SHA-512).\n" +
        "• Vault Storage: SQLCipher 4.19.0 AES-256 upgraded to memory-hard OWASP Argon2id KDF (64 MiB, t=3, p=1, 128-bit CSPRNG salt, 0600 sidecar).\n" +
        "• Local Intelligence: Ava Core + MemKernel U > T > A trust-ring enforcement with 22 Indian Scheduled Languages + English (live RTL Urdu, Kashmiri, Sindhi).";

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static IReadOnlyList<InnvtOnboardingStoryItem> StoryItems { get; } = Array.AsReadOnly(new[]
    {
        new InnvtOnboardingStoryItem(
            "shield",
            "Portable Global ID",
            "Self-sovereign did:key sealed locally with Argon2id + SQLCipher AES-256."),
        new InnvtOnboardingStoryItem(
            "check-circle",
            "Verified Genuine Portfolio",
            "Composite Ed25519 + ML-DSA-87 credentials stay cleanly separated from drafts."),
        new InnvtOnboardingStoryItem(
            "connected-nodes",
            "Social & Enterprise Trust",
            "Share minimal QR proofs offline — zero raw-PII egress or tracking."),
    });

    public static InnvtWhatsNewRelease CurrentRelease { get; } = new(
        appVersion: CurrentAppVersion,
        headline: "Sovereign Proof Honesty & Post-Quantum Ready",
        highlights:
        [
            new InnvtWhatsNewHighlight(
                "shield",
                "Post-Quantum Composite Proofs",
                "Verify dual-key Ed25519 + ML-DSA-87 W3C VC 2.0 credentials 100% offline."),
            new InnvtWhatsNewHighlight(
                "storage",
                "Encrypted Backup Choice",
                "Seal CNSA 2.0 encrypted vault backups to This Device, iCloud, Google Drive, OneDrive, or any folder."),
            new InnvtWhatsNewHighlight(
                "sparkles",
                "Argon2id Custody & 22 Languages",
                "Memory-hard Argon2id vault protection with live RTL Urdu, Kashmiri & Sindhi support."),
        ],
        technicalReleaseNotes: TechnicalReleaseNotesV010);
#else
    public static IReadOnlyList<InnvtContractStoryItem> StoryItems { get; } = Array.AsReadOnly(new[]
    {
        new InnvtContractStoryItem(
            "Portable Global ID",
            "Self-sovereign did:key sealed locally with Argon2id + SQLCipher AES-256.",
            "shield"),
        new InnvtContractStoryItem(
            "Verified Genuine Portfolio",
            "Composite Ed25519 + ML-DSA-87 credentials stay cleanly separated from drafts.",
            "check-circle"),
        new InnvtContractStoryItem(
            "Social & Enterprise Trust",
            "Share minimal QR proofs offline — zero raw-PII egress or tracking.",
            "connected-nodes"),
    });

    public static InnvtContractWhatsNewRelease CurrentRelease { get; } = new(
        Version: CurrentAppVersion,
        Headline: "Sovereign Proof Honesty & Post-Quantum Ready",
        Highlights:
        [
            new InnvtContractWhatsNewHighlight(
                "Post-Quantum Composite Proofs",
                "Verify dual-key Ed25519 + ML-DSA-87 W3C VC 2.0 credentials 100% offline.",
                "shield"),
            new InnvtContractWhatsNewHighlight(
                "Encrypted Backup Choice",
                "Seal CNSA 2.0 encrypted vault backups to This Device, iCloud, Google Drive, OneDrive, or any folder.",
                "storage"),
            new InnvtContractWhatsNewHighlight(
                "Argon2id Custody & 22 Languages",
                "Memory-hard Argon2id vault protection with live RTL Urdu, Kashmiri & Sindhi support.",
                "sparkles"),
        ],
        TechnicalNotes: TechnicalReleaseNotesV010);
#endif
}
