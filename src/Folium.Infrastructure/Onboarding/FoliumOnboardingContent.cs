// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Onboarding;
#else
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.Infrastructure.Onboarding;

/// <summary>
/// Calm, visual-first Wave 33/37 onboarding copy, Google-style scannable Terms &amp; Privacy highlights,
/// full legal document text, and version-gated "What's New" release highlights for Folium.
/// Supports both private Framework <c>LocalSource</c> and public Apache-2.0 <c>OpenSource</c> modes.
/// </summary>
public static class FoliumOnboardingContent
{
    public const string AppDisplayName = "Folium";
    public const string ApplicationId = "com.folium.app";
    public const string CurrentAppVersion = "0.1.0";
    public const string CurrentTermsVersion = "2026-12-30.v1";
    public const string FullTermsUrl = "https://folium.innvt.in/terms";

    public const string WelcomeHeadline = "Your Global ID & Genuine Portfolio";
    public const string WelcomeSubtitle =
        "Built on verified proof, not claims — sovereign, local-first, and ready in seconds.";

    public const string TermsSummary =
        "Local-first and encrypted on your device by default. Review Terms & Privacy.";

    public const string FullAgreementText =
        "Folium Terms of Service, User Agreement & Privacy Promise (2026-12-30.v1)\n" +
        "Official legal reference: https://folium.innvt.in/terms\n\n" +
        "1. Self-Custody Global ID: Your Ed25519 and NIST FIPS 204 ML-DSA-87 signing keys are generated and sealed locally on devices you control using memory-hard Argon2id (64 MiB) + SQLCipher AES-256. Private signing keys never leave your device unencrypted.\n" +
        "2. Proof Honesty & Selective Disclosure: Verified issuer credentials (W3C VC 2.0 / OpenBadges 3.0) stay strictly separated from peer attestations and self-declared drafts. Sensitive identity fields (Aadhaar, PAN, roll numbers, raw transcripts) remain locked off by default unless you explicitly choose to disclose them.\n" +
        "3. Post-Quantum Encrypted Backups: Choosing This Device, Apple iCloud Drive, Google Drive, Microsoft OneDrive, or a Custom Folder writes NSA CNSA 2.0 INNVTKE1 (ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM) archives authenticated with ML-DSA-87 before leaving your device. Your own backup choice remains free forever.\n" +
        "4. Optional Cloud Sync & Open Transparency: Folium operates local-first with zero ad tracking, profiling, or hidden telemetry. Optional future Innvt One encrypted cloud sync and server features activate only when you explicitly choose them (delivered strictly through Innvt Framework). Client source is Apache-2.0 open source under FoliumFoundation.";

    public const string TechnicalReleaseNotesV010 =
        "• Cryptography: Constant-time RFC 8032 Ed25519 + NIST FIPS 204 ML-DSA-87 Composite W3C VC 2.0 (4,691 B, context godha-folium-vc-v2) & NIST FIPS 203 ML-KEM-1024 INNVTKE1 encrypted backups (context folium-backup-v1, SHA-512).\n" +
        "• Vault Storage: SQLCipher 4.19.0 AES-256 upgraded to memory-hard OWASP Argon2id KDF (64 MiB, t=3, p=1, 128-bit CSPRNG salt, 0600 sidecar) with automatic zero-loss migrations.\n" +
        "• Local Intelligence: Ava Core + MemKernel U > T > A trust-ring enforcement with 22 Indian Scheduled Languages + English (live RTL Urdu, Kashmiri, Sindhi).";

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static IReadOnlyList<InnvtOnboardingStoryItem> StoryItems { get; } = Array.AsReadOnly(new[]
    {
        new InnvtOnboardingStoryItem(
            "shield",
            "Portable Global ID",
            "Self-sovereign W3C did:key sealed on your device with Argon2id + SQLCipher AES-256."),
        new InnvtOnboardingStoryItem(
            "check-circle",
            "Verified Genuine Portfolio",
            "W3C VC 2.0 & NIST FIPS 204 ML-DSA-87 proofs stay cleanly separated from drafts."),
        new InnvtOnboardingStoryItem(
            "connected-nodes",
            "Selective Proof Sharing",
            "Share minimal QR credentials anywhere — sensitive identity fields stay locked by default."),
    });

    public static IReadOnlyList<InnvtTermsHighlight> TermsHighlights { get; } = Array.AsReadOnly(new[]
    {
        new InnvtTermsHighlight(
            "lock-filled",
            "Encrypted keys on your device",
            "Ed25519 and FIPS 204 ML-DSA-87 signing keys stay sealed locally with Argon2id + SQLCipher AES-256."),
        new InnvtTermsHighlight(
            "verified-user-filled",
            "Proof honesty & minimal disclosure",
            "Verified issuer credentials stay strictly separated from drafts; sensitive ID fields stay off by default."),
        new InnvtTermsHighlight(
            "save",
            "Your backups, your destination",
            "Seal CNSA 2.0 encrypted backups to this device, iCloud Drive, Google Drive, OneDrive, or any folder."),
        new InnvtTermsHighlight(
            "devices",
            "Optional future Innvt One sync",
            "Local-first with zero ads or tracking by default; optional Innvt One sync activates only when you choose it."),
    });

    public static InnvtWhatsNewRelease CurrentRelease { get; } = new(
        appVersion: CurrentAppVersion,
        headline: "Sovereign Proof Honesty & Post-Quantum Ready",
        highlights:
        [
            new InnvtWhatsNewHighlight(
                "shield",
                "Post-Quantum Composite Proofs",
                "Verify dual-key Ed25519 + ML-DSA-87 W3C VC 2.0 credentials locally, even without an internet connection."),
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
            "Self-sovereign W3C did:key sealed on your device with Argon2id + SQLCipher AES-256.",
            "shield"),
        new InnvtContractStoryItem(
            "Verified Genuine Portfolio",
            "W3C VC 2.0 & NIST FIPS 204 ML-DSA-87 proofs stay cleanly separated from drafts.",
            "check-circle"),
        new InnvtContractStoryItem(
            "Selective Proof Sharing",
            "Share minimal QR credentials anywhere — sensitive identity fields stay locked by default.",
            "connected-nodes"),
    });

    public static IReadOnlyList<InnvtContractTermsHighlight> TermsHighlights { get; } = Array.AsReadOnly(new[]
    {
        new InnvtContractTermsHighlight(
            "lock-filled",
            "Encrypted keys on your device",
            "Ed25519 and FIPS 204 ML-DSA-87 signing keys stay sealed locally with Argon2id + SQLCipher AES-256."),
        new InnvtContractTermsHighlight(
            "verified-user-filled",
            "Proof honesty & minimal disclosure",
            "Verified issuer credentials stay strictly separated from drafts; sensitive ID fields stay off by default."),
        new InnvtContractTermsHighlight(
            "save",
            "Your backups, your destination",
            "Seal CNSA 2.0 encrypted backups to this device, iCloud Drive, Google Drive, OneDrive, or any folder."),
        new InnvtContractTermsHighlight(
            "devices",
            "Optional future Innvt One sync",
            "Local-first with zero ads or tracking by default; optional Innvt One sync activates only when you choose it."),
    });

    public static InnvtContractTermsSummaryOptions TermsSummaryOptions { get; } = new(
        SummaryText: TermsSummary,
        FullTermsBody: FullAgreementText,
        FullTermsUrl: FullTermsUrl,
        Highlights: TermsHighlights);

    public static InnvtContractWhatsNewRelease CurrentRelease { get; } = new(
        Version: CurrentAppVersion,
        Headline: "Sovereign Proof Honesty & Post-Quantum Ready",
        Highlights:
        [
            new InnvtContractWhatsNewHighlight(
                "Post-Quantum Composite Proofs",
                "Verify dual-key Ed25519 + ML-DSA-87 W3C VC 2.0 credentials locally, even without an internet connection.",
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
