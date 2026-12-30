// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Folium.Core.Crypto;
using Folium.Core.Domain;

namespace Folium.Core.Services;

/// <summary>
/// Deterministic cryptographically signed sample portfolio, Godha championship proofs,
/// peer co-signed artifacts, self-declared [A] draft, and Enterprise batch audit fixtures.
/// Every Tier 1 [T] and Tier 2 Peer credential carries real verifiable Ed25519 signatures.
/// </summary>
public sealed class FoliumSampleWorkspaceFixture
{
    public required GlobalIdentityProfile HolderProfile { get; init; }
    public required Ed25519Pure.Ed25519KeyPair HolderKeys { get; init; }
    public required Ed25519Pure.Ed25519KeyPair UniversityIssuerKeys { get; init; }
    public required Ed25519Pure.Ed25519KeyPair GodhaFederationKeys { get; init; }
    public required Ed25519Pure.Ed25519KeyPair PeerAdvisorKeys { get; init; }
    public required Ed25519Pure.Ed25519KeyPair EnterpriseOrgKeys { get; init; }
    public required BitstringStatusListV1 UniversityStatusList { get; init; }
    public required BitstringStatusListV1 GodhaStatusList { get; init; }
    public required byte[] DegreePdfBytes { get; init; }
    public required ImmutableArray<VerifiableCredentialEnvelope> HolderCredentials { get; init; }
    public required ImmutableArray<TrustedPeerConnection> TrustedPeers { get; init; }
    public required EnterpriseBatchAuditReceipt SampleEnterpriseAudit { get; init; }
    public required string RecoveryPhrasePreview { get; init; }

    public static FoliumSampleWorkspaceFixture CreateDeterministic(FoliumCredentialEngine engine)
    {
        ArgumentNullException.ThrowIfNull(engine);

        static byte[] Seed(string label) => Ed25519Pure.DeriveTestOrDemoFixtureSeed32("folium-sample-workspace", label);

        var holderKeys = Ed25519Pure.FromSeed(Seed("ananya-krishnan"));
        var iitmKeys = Ed25519Pure.FromSeed(Seed("iitm-registrar"));
        var godhaKeys = Ed25519Pure.FromSeed(Seed("godha-kerala-rifle"));
        var drMenonKeys = Ed25519Pure.FromSeed(Seed("dr-raghav-menon"));
        var zenithKeys = Ed25519Pure.FromSeed(Seed("zenith-systems-india"));
        var vikramKeys = Ed25519Pure.FromSeed(Seed("vikram-deshmukh"));
        var meenakshiKeys = Ed25519Pure.FromSeed(Seed("meenakshi-sundaram"));

        var uniStatusList = engine.CreateSignedBitstringStatusList("urn:folium:status:iitm:2026", iitmKeys, revokedIndices: [77, 102]);
        var godhaStatusList = engine.CreateSignedBitstringStatusList("urn:folium:status:godha:2026", godhaKeys);

        var degreePdfBytes = Encoding.UTF8.GetBytes("%PDF-1.7 IITM Verified Degree Certificate · Ananya Krishnan · B.Tech CSE 2026");

        // 1. Tier 1 [T]: IIT Madras B.Tech CSE Degree via W3C VC 2.0 + DigiLocker Local Privacy Bridge
        var degreeVc = engine.MintSignedCredential(
            credentialId: "vc-iitm-btech-2026",
            issuerName: "IIT Madras · Office of the Registrar",
            issuerKeys: iitmKeys,
            holderDid: holderKeys.DidKey,
            title: "B.Tech in Computer Science & Engineering · First Class with Distinction",
            summary: "Issued May 2026 · W3C VC 2.0 + DigiLocker Local Bridge · Roll No. & Marks hidden by default [U].",
            proofTier: ProofTier.VerifiedIssuer,
            sourceBridge: ProofSourceBridge.DigiLockerLocalBridge,
            claims: new Dictionary<string, (string, string, bool)>
            {
                ["degree"] = ("Degree Award", "Bachelor of Technology (Hons.) · Computer Science", false),
                ["graduationYear"] = ("Graduation Year", "2026 · First Class with Distinction", false),
                ["cgpaPredicate"] = ("Academic Threshold", "CGPA >= 8.5 (Verified Predicate)", false),
                ["rollNumber"] = ("University Roll No.", "CS22B048", true),
                ["aadhaarNumber"] = ("Aadhaar Reference", "XXXX-XXXX-4921 (Stripped by [U])", true),
                ["rawTranscriptGrades"] = ("Full Semester Transcript", "Sem 1–8 Granular Grade Sheet", true),
            },
            issuedAtUtc: new DateTimeOffset(2026, 5, 24, 9, 0, 0, TimeSpan.Zero),
            artifactName: "IITM_Degree_Certificate_2026_Signed.pdf",
            artifactBytes: degreePdfBytes,
            statusListId: uniStatusList.StatusListId,
            statusListIndex: 14209);

        // 2. Tier 1 [T]: Godha Championship Podium Proof
        var godhaVc = engine.ImportGodhaChampionshipProof(
            credentialId: "vc-godha-rifle-2026",
            federationName: "Kerala State Rifle Association (Godha)",
            federationKeys: godhaKeys,
            athleteHolderDid: holderKeys.DidKey,
            eventTitle: "10m Air Rifle Junior State Championship",
            placementAndScore: "1st Place · Score 628.4",
            matchDateIso: "2026-11-14",
            statusListId: godhaStatusList.StatusListId,
            statusListIndex: 312);

        // 3. Tier 2 Peer Co-Signed: Distributed Consensus Capstone Artifact
        var peerVc = engine.MintSignedCredential(
            credentialId: "vc-peer-raft-capstone-2026",
            issuerName: "Dr. Raghav Menon (Thesis Advisor)",
            issuerKeys: drMenonKeys,
            holderDid: holderKeys.DidKey,
            title: "Lock-Free Raft Consensus Storage Engine · Open-Source Capstone Artifact",
            summary: "Co-signed by Thesis Advisor DID · Git commit SHA-256 verified · Distinct from institutional [T].",
            proofTier: ProofTier.PeerCoSigned,
            sourceBridge: ProofSourceBridge.GitOrArtifactAnchor,
            claims: new Dictionary<string, (string, string, bool)>
            {
                ["artifact"] = ("Open-Source Artifact", "Lock-Free Raft Storage Engine (Commit 7f3d9a1)", false),
                ["relationship"] = ("Peer Relationship", "Thesis Advisor · Co-Signed Attestation", false),
                ["year"] = ("Completion Year", "2026", false),
            },
            issuedAtUtc: new DateTimeOffset(2026, 8, 18, 12, 0, 0, TimeSpan.Zero),
            artifactName: "raft-engine-commit-7f3d9a1.tar",
            artifactBytes: Encoding.UTF8.GetBytes("git-tree-sha256:7f3d9a1-lock-free-raft-consensus-rust"),
            peerRelationship: "Thesis Advisor");

        // 4. Tier 3 [A]: Self-Declared Local OCR Draft (STRICTLY UNVERIFIED!)
        var draftVc = engine.CreateSelfDeclaredDraft(
            credentialId: "draft-ocr-embedded-rust-2026",
            holderDid: holderKeys.DidKey,
            title: "Embedded Rust Firmware Workshop Certificate (Scanned via Ava Core OCR)",
            summary: "Imported offline into MemKernel [A] — dashed boundary, zero verification seal until issuer signs.",
            sourceBridge: ProofSourceBridge.LocalAvaOcrDraft,
            claims: new Dictionary<string, (string, string, bool)>
            {
                ["workshop"] = ("Extracted Title (Unverified)", "Embedded Rust & Real-Time Firmware Intensive", false),
                ["ocrEngine"] = ("Local OCR Model", "Ava Core PaddleOCR-VL / Patram1.5 (Offline)", false),
            });

        // Enterprise Batch Candidates (including 1 clean, 1 mixed with [A] draft, and 1 intentionally tampered 1-byte bundle!)
        var vikramVc = engine.MintSignedCredential(
            credentialId: "vc-vikram-nit-2025",
            issuerName: "NIT Surathkal Registrar",
            issuerKeys: iitmKeys,
            holderDid: vikramKeys.DidKey,
            title: "B.Tech Electronics & Systems · Backend Architecture",
            summary: "Signed W3C VC 2.0 degree verified offline.",
            proofTier: ProofTier.VerifiedIssuer,
            sourceBridge: ProofSourceBridge.W3cVerifiableCredential2,
            claims: new Dictionary<string, (string, string, bool)> { ["degree"] = ("Degree", "B.Tech", false) },
            statusListId: uniStatusList.StatusListId,
            statusListIndex: 412);

        var meenakshiVc = engine.MintSignedCredential(
            credentialId: "vc-meenakshi-nsdc-2025",
            issuerName: "NSDC Precision Manufacturing Council",
            issuerKeys: zenithKeys,
            holderDid: meenakshiKeys.DidKey,
            title: "NSDC Level-6 Industrial CNC & Firmware Certification",
            summary: "Bilingual Tamil/English signed skill credential.",
            proofTier: ProofTier.VerifiedIssuer,
            sourceBridge: ProofSourceBridge.OpenBadges3,
            claims: new Dictionary<string, (string, string, bool)> { ["certification"] = ("Skill Tier", "NSDC Level-6", false) });
        var meenakshiDraft = engine.CreateSelfDeclaredDraft(
            credentialId: "draft-meenakshi-workshop",
            holderDid: meenakshiKeys.DidKey,
            title: "PLC Safety Workshop (Unverified Self-Declared Draft)",
            summary: "Awaiting institute co-signature.");

        // Tampered candidate bundle #419: altered Title after signing!
        var tamperedVc = vikramVc with
        {
            CredentialId = "vc-tampered-419",
            Title = "B.Tech Electronics & Systems · TAMPERED HONORS CLAIM",
        };

        var statusLookup = new Dictionary<string, BitstringStatusListV1>
        {
            [uniStatusList.StatusListId] = uniStatusList,
            [godhaStatusList.StatusListId] = godhaStatusList,
        };

        var enterpriseAudit = engine.VerifyCandidateBatchOffline(
            verifierOrgName: "Zenith Systems India",
            verifierOrgDid: zenithKeys.DidKey,
            candidateBundles:
            [
                ("cand-01", "Ananya Krishnan · Systems Engineer", holderKeys.DidKey, [degreeVc, godhaVc, peerVc]),
                ("cand-02", "Vikram Deshmukh · Backend Architect", vikramKeys.DidKey, [vikramVc]),
                ("cand-03", "Meenakshi Sundaram · Firmware Lead", meenakshiKeys.DidKey, [meenakshiVc, meenakshiDraft]),
                ("cand-419", "Candidate Bundle #419 (Quarantined)", "did:key:z6MkTamperedCandidate419", [tamperedVc]),
            ],
            cachedStatusLists: statusLookup);

        var profile = new GlobalIdentityProfile(
            IdentityId: "id-ananya-primary",
            DisplayName: "Ananya Krishnan",
            DidUri: holderKeys.DidKey,
            PublicKeyMultibase: holderKeys.DidKey["did:key:".Length..],
            Mode: FoliumWorkspaceMode.IndividualSocial,
            HardwareCustodyActive: true,
            RecoveryBackupVerified: true,
            CreatedAtUtc: new DateTimeOffset(2026, 12, 28, 4, 0, 0, TimeSpan.Zero));

        var peers = ImmutableArray.Create(
            new TrustedPeerConnection("peer-1", "Dr. Raghav Menon", drMenonKeys.DidKey, "Thesis Advisor · Systems Lab", "Co-signed Raft Consensus Storage Engine (SHA-256 matched)", ProofTier.PeerCoSigned, DateTimeOffset.UtcNow.AddDays(-24)),
            new TrustedPeerConnection("peer-2", "IIT Madras Registrar", iitmKeys.DidKey, "Institutional W3C VC 2.0 Issuer", "Issued B.Tech CSE Degree VC 2.0 · Bitstring ACTIVE", ProofTier.VerifiedIssuer, DateTimeOffset.UtcNow.AddMonths(-5)),
            new TrustedPeerConnection("peer-3", "Kerala State Rifle Association", godhaKeys.DidKey, "Godha Championship Issuer", "Issued 1st Place 10m Air Rifle State Scorecard (628.4)", ProofTier.VerifiedIssuer, DateTimeOffset.UtcNow.AddDays(-18)),
            new TrustedPeerConnection("peer-4", "Karthik Venkatesh", vikramKeys.DidKey, "Principal Systems Architect", "Co-authored 2 verified open-source Rust crates · QR Handshake", ProofTier.PeerCoSigned, DateTimeOffset.UtcNow.AddDays(-9)));

        return new FoliumSampleWorkspaceFixture
        {
            HolderProfile = profile,
            HolderKeys = holderKeys,
            UniversityIssuerKeys = iitmKeys,
            GodhaFederationKeys = godhaKeys,
            PeerAdvisorKeys = drMenonKeys,
            EnterpriseOrgKeys = zenithKeys,
            UniversityStatusList = uniStatusList,
            GodhaStatusList = godhaStatusList,
            DegreePdfBytes = degreePdfBytes,
            HolderCredentials = ImmutableArray.Create(degreeVc, godhaVc, peerVc, draftVc),
            TrustedPeers = peers,
            SampleEnterpriseAudit = enterpriseAudit,
            RecoveryPhrasePreview = Ed25519Pure.EncodeRecoveryKitPhrase(holderKeys.Seed32),
        };
    }
}
