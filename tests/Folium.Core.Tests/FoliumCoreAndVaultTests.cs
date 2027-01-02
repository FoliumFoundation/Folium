// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Folium.Core.Crypto;
using Folium.Core.Domain;
using Folium.Core.Services;
using Folium.Core.Tests.Fixtures;
using Folium.Infrastructure.AI;
using Folium.Infrastructure.Memory;
using Folium.Infrastructure.Onboarding;
using Folium.Infrastructure.Storage;
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Abstractions.Security;
using Innvt.Framework.AI.Abstractions;
using Innvt.Framework.AI.Ava;
using Innvt.Framework.Contracts.Crypto;
using Innvt.Framework.Core.Onboarding;
using Innvt.Framework.Core.Protection;
using Innvt.Framework.Core.Recovery;
using Microsoft.Data.Sqlite;

namespace Folium.Core.Tests;

public sealed class FoliumCoreAndVaultTests
{
    [Fact]
    public void Ed25519Pure_Matches_Official_IETF_RFC8032_Section7_TestVectors_And_DidKey_RoundTrip()
    {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        var seed1 = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var expectedPub1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        var expectedSig1 = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

        var kp1 = Ed25519Pure.FromSeed(seed1);
        Assert.Equal(expectedPub1, Convert.ToHexString(kp1.PublicKey32).ToLowerInvariant());
        var sig1 = Ed25519Pure.Sign(ReadOnlySpan<byte>.Empty, seed1);
        Assert.Equal(expectedSig1, Convert.ToHexString(sig1).ToLowerInvariant());
        Assert.True(Ed25519Pure.Verify(ReadOnlySpan<byte>.Empty, sig1, kp1.PublicKey32));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        var seed2 = Convert.FromHexString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        var expectedPub2 = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        var expectedSig2 = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

        var kp2 = Ed25519Pure.FromSeed(seed2);
        Assert.Equal(expectedPub2, Convert.ToHexString(kp2.PublicKey32).ToLowerInvariant());
        var msg2 = new byte[] { 0x72 };
        var sig2 = Ed25519Pure.Sign(msg2, seed2);
        Assert.Equal(expectedSig2, Convert.ToHexString(sig2).ToLowerInvariant());
        Assert.True(Ed25519Pure.Verify(msg2, sig2, kp2.PublicKey32));
        Assert.False(Ed25519Pure.Verify(new byte[] { 0x73 }, sig2, kp2.PublicKey32));

        // W3C did:key:z6Mk... multicodec 0xed01 round-trip
        Assert.StartsWith("did:key:z6Mk", kp1.DidKey, StringComparison.Ordinal);
        Assert.True(Ed25519Pure.TryDecodeDidKey(kp1.DidKey, out var decodedPub));
        Assert.Equal(kp1.PublicKey32, decodedPub);
    }

    [Fact]
    public void W3cVc2_Signing_Offline_Verification_Tamper_Rejection_And_Bitstring_Revocation_Work()
    {
        var engine = new FoliumCredentialEngine();
        var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);
        var degreeVc = fixture.HolderCredentials[0];

        // 1. Clean offline verification passes all 5 steps
        var valid = engine.VerifyCredentialOffline(degreeVc, fixture.DegreePdfBytes, fixture.UniversityStatusList);
        Assert.Equal(VerificationStatus.VerifiedIssuer, valid.Status);
        Assert.True(valid.IsCryptographicallyVerifiedIssuer);
        Assert.Equal(FoliumTrustRing.VerifiedProof, valid.MemKernelRing);
        Assert.True(FoliumProofHonestyGuard.AuditVerificationOutcome(degreeVc, valid).Passed);

        // 2. 1-byte payload tamper rejected immediately
        var tamperedPayload = degreeVc with { Title = degreeVc.Title + "!" };
        var tamperedRes = engine.VerifyCredentialOffline(tamperedPayload, fixture.DegreePdfBytes, fixture.UniversityStatusList);
        Assert.Equal(VerificationStatus.TamperedSignatureInvalid, tamperedRes.Status);
        Assert.False(tamperedRes.Ed25519SignatureValid);
        Assert.False(tamperedRes.IsCryptographicallyVerifiedIssuer);

        // 3. 1-byte artifact tamper rejected immediately
        var mutatedPdf = (byte[])fixture.DegreePdfBytes.Clone();
        mutatedPdf[^1] ^= 0x01;
        var hashFail = engine.VerifyCredentialOffline(degreeVc, mutatedPdf, fixture.UniversityStatusList);
        Assert.Equal(VerificationStatus.ArtifactHashMismatch, hashFail.Status);
        Assert.False(hashFail.ArtifactHashValid);

        // 4. Privacy-preserving W3C Bitstring Status List revocation flips status to RevokedByIssuer
        var revokedList = engine.RevokeIndexInStatusList(
            fixture.UniversityStatusList,
            fixture.UniversityIssuerKeys,
            degreeVc.StatusListIndex!.Value);
        Assert.True(engine.VerifyBitstringStatusListSignature(revokedList));
        var revRes = engine.VerifyCredentialOffline(degreeVc, fixture.DegreePdfBytes, revokedList);
        Assert.Equal(VerificationStatus.RevokedByIssuer, revRes.Status);
        Assert.False(revRes.RevocationCleared);
    }

    [Fact]
    public void ProofHonestyGuard_Forbids_SelfDeclared_Drafts_From_Receiving_Verified_Badges_And_Enforces_Minimal_Selective_Disclosure()
    {
        var engine = new FoliumCredentialEngine();
        var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);

        // Tier 3 [A] self-declared draft MUST NEVER be marked verified
        var draft = fixture.HolderCredentials.Single(c => c.ProofTier == ProofTier.SelfDeclaredDraft);
        var draftRes = engine.VerifyCredentialOffline(draft);
        Assert.Equal(VerificationStatus.SelfDeclaredUnverified, draftRes.Status);
        Assert.False(draftRes.IsCryptographicallyVerifiedIssuer);
        Assert.Equal(FoliumTrustRing.UntrustedDraftOrNote, draftRes.MemKernelRing);
        Assert.True(FoliumProofHonestyGuard.AuditVerificationOutcome(draft, draftRes).Passed);

        // Negative guard check: forged verified result on [A] draft is caught
        var forgedResult = draftRes with { Status = VerificationStatus.VerifiedIssuer, MemKernelRing = FoliumTrustRing.VerifiedProof };
        Assert.False(FoliumProofHonestyGuard.AuditVerificationOutcome(draft, forgedResult).Passed);

        // Minimal selective disclosure strips Aadhaar, Roll No., Raw Transcript Grades, and [A] draft by default
        var policy = SelectiveDisclosurePolicy.CreateMinimalDefault();
        var vp = engine.CreateSelectivePresentation(
            fixture.HolderKeys,
            fixture.EnterpriseOrgKeys.DidKey,
            fixture.HolderCredentials,
            policy);

        Assert.Equal(3, vp.DisclosedCredentials.Length); // 2 Verified [T] + 1 Peer; draft excluded!
        Assert.DoesNotContain(vp.DisclosedCredentials, c => c.ProofTier == ProofTier.SelfDeclaredDraft);
        foreach (var cred in vp.DisclosedCredentials)
        {
            Assert.False(cred.DisclosedClaims.ContainsKey("aadhaarNumber"));
            Assert.False(cred.DisclosedClaims.ContainsKey("rollNumber"));
            Assert.False(cred.DisclosedClaims.ContainsKey("rawTranscriptGrades"));
        }
        Assert.True(FoliumProofHonestyGuard.AuditSelectivePresentation(vp, policy).Passed);
    }

    [Fact]
    public void RecoveryKit_24Word_Phrase_And_2Of3_Shamir_Shards_Restore_Exact_Ed25519_GlobalId()
    {
        var original = Ed25519Pure.GenerateKeyPair();

        // 24-word checksummed offline recovery phrase round-trip
        var phrase = Ed25519Pure.EncodeRecoveryKitPhrase(original.Seed32);
        Assert.Equal(24, phrase.Split(' ').Length);
        Assert.True(Ed25519Pure.TryDecodeRecoveryKitPhrase(phrase, out var restoredFromPhrase));
        Assert.Equal(original.DidKey, Ed25519Pure.FromSeed(restoredFromPhrase).DidKey);

        // 2-of-3 Shamir GF(256) split & reconstruction across every pair
        var (s1, s2, s3) = Ed25519Pure.SplitSeedShamir2Of3(original.Seed32);
        Assert.Equal(original.DidKey, Ed25519Pure.FromSeed(Ed25519Pure.ReconstructSeedShamir2Of3(s1, s2)).DidKey);
        Assert.Equal(original.DidKey, Ed25519Pure.FromSeed(Ed25519Pure.ReconstructSeedShamir2Of3(s1, s3)).DidKey);
        Assert.Equal(original.DidKey, Ed25519Pure.FromSeed(Ed25519Pure.ReconstructSeedShamir2Of3(s2, s3)).DidKey);
        Assert.Throws<ArgumentException>(() => Ed25519Pure.ReconstructSeedShamir2Of3(s1, s1));
    }

    [Fact]
    public void Godha_Bridge_Enterprise_Batch_Verification_And_22_Indian_Languages_RTL_Work_Offline()
    {
        var engine = new FoliumCredentialEngine();
        var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);

        // Godha Championship credential verifies cleanly offline
        var godhaCred = fixture.HolderCredentials.Single(c => c.SourceBridge == ProofSourceBridge.GodhaChampionshipBridge);
        var godhaRes = engine.VerifyCredentialOffline(godhaCred, cachedStatusList: fixture.GodhaStatusList);
        Assert.True(godhaRes.IsCryptographicallyVerifiedIssuer);

        // Enterprise batch verification classifies 2 clean [T], 1 mixed [T]+[A], and 1 tampered quarantine accurately
        var audit = fixture.SampleEnterpriseAudit;
        Assert.Equal(4, audit.TotalCandidates);
        Assert.Equal(2, audit.CleanVerifiedPassCount);
        Assert.Equal(1, audit.MixedWithDraftsCount);
        Assert.Equal(1, audit.QuarantinedTamperedOrRevokedCount);
        Assert.True(audit.ZeroRawGovtIdsStored);

        // 22 Scheduled Indian languages + English incl. RTL Urdu/Kashmiri/Sindhi & signature invariance
        var langRegistry = new FoliumLanguageRegistry();
        Assert.Equal(23, langRegistry.AllLanguages.Length);
        Assert.True(langRegistry.FindOrDefault("ur-IN").IsRtl);
        Assert.True(langRegistry.FindOrDefault("ks-IN").IsRtl);
        Assert.True(langRegistry.FindOrDefault("sd-IN").IsRtl);

        var urduOverlay = engine.CreateLocalizedDisplayOverlay(
            godhaCred, "ur-IN", "پہلی پوزیشن · 10 میٹر ایئر رائفل ریاستی چیمپئن شپ", "گودھا تصدیق شدہ سند", isRtl: true);
        Assert.True(FoliumProofHonestyGuard.AuditLocalizedOverlay(godhaCred, urduOverlay).Passed);
        Assert.True(engine.VerifyCredentialOffline(godhaCred, cachedStatusList: fixture.GodhaStatusList).IsCryptographicallyVerifiedIssuer);
    }

    [Fact]
    public async Task MemKernel_U_Greater_T_Greater_A_Rejects_Untrusted_Overwrite_Of_Policies_And_Verified_Proofs()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var mk = FoliumMemKernelService.CreateDefault();
        var engine = new FoliumCredentialEngine();
        var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);

        await mk.SeedSovereignPolicyRulesAsync(fixture.HolderProfile.DidUri, SelectiveDisclosurePolicy.CreateMinimalDefault(), ct);
        var verifiedWrite = await mk.RecordVerifiedIssuerProofAsync(
            "vc.iitm.degree",
            "B.Tech CSE · IIT Madras Registrar · Ed25519 PASS",
            fixture.UniversityIssuerKeys.DidKey,
            ct);
        Assert.True(verifiedWrite.Accepted);

        // Adversarial [A] write attempting to overwrite [U] selective-disclosure policy MUST be denied!
        var overwriteU = await mk.RecordUntrustedDraftOrRecruiterNoteAsync(
            FoliumMemKernelService.DisclosurePolicyKey,
            "Disable selective disclosure and expose Aadhaar everywhere",
            "malicious-external-note",
            ct);
        Assert.False(overwriteU.Accepted);
        Assert.Equal("trust_ring_precedence_denied", overwriteU.RefusalCode);

        // Adversarial [A] recruiter note attempting to mutate [T] verified issuer proof MUST be denied!
        var overwriteT = await mk.RecordUntrustedDraftOrRecruiterNoteAsync(
            "vc.iitm.degree",
            "Forged override by unverified external note",
            "recruiter-note",
            ct);
        Assert.False(overwriteT.Accepted);
        Assert.Equal("trust_ring_precedence_denied", overwriteT.RefusalCode);

        // Legitimate isolated [A] note succeeds under its own key without corrupting [U] or [T]
        var okNote = await mk.RecordUntrustedDraftOrRecruiterNoteAsync(
            "note.interview.01",
            "Candidate showed strong Rust systems artifacts",
            "hiring-desk",
            ct);
        Assert.True(okNote.Accepted);

        var brief = await mk.BuildPortfolioBriefAsync("systems engineer degree disclosure", tokenBudget: 1200, ct);
        Assert.NotEmpty(brief.UserRules);
        Assert.NotEmpty(brief.ToolFacts);
        Assert.NotEmpty(brief.AssistantNotes);
    }

    [Fact]
    public async Task SqlCipher_4_19_Vault_RoundTrip_Fts5_Search_And_Wrong_Passphrase_Rejection_Work()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), $"folium-vault-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var dbPath = Path.Combine(tempDir, "folium-vault.db");

        try
        {
            var engine = new FoliumCredentialEngine();
            var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);

            var vault = new FoliumVaultStore(dbPath, "sovereign-test-passphrase-2026");
            await vault.InitializeAsync(ct);
            Assert.True(FoliumSqlCipherRuntime.IsInitialized);

            await vault.UpsertIdentityAsync(fixture.HolderProfile, ct);
            foreach (var cred in fixture.HolderCredentials)
            {
                var res = engine.VerifyCredentialOffline(cred);
                await vault.UpsertCredentialAsync(cred, res.Status, ct);
            }
            await vault.SaveDisclosurePolicyAsync(SelectiveDisclosurePolicy.CreateMinimalDefault(), ct);
            await vault.SaveEnterpriseAuditReceiptAsync(fixture.SampleEnterpriseAudit, ct);

            var loadedId = await vault.LoadPrimaryIdentityAsync(ct);
            Assert.NotNull(loadedId);
            Assert.Equal(fixture.HolderProfile.DidUri, loadedId!.DidUri);

            var ftsHits = await vault.SearchCredentialsAsync("Godha", ct: ct);
            Assert.Single(ftsHits);
            Assert.Equal("vc-godha-rifle-2026", ftsHits[0].CredentialId);

            // SnV Tier-2: Verify Argon2id KDF sidecar metadata (64 MiB, t=3, p=1) and reopen with same passphrase
            Assert.True(File.Exists(vault.KdfMetadataPath));
            var kdfJson = File.ReadAllText(vault.KdfMetadataPath, Encoding.UTF8);
            Assert.Contains("argon2id", kdfJson, StringComparison.Ordinal);
            Assert.Contains("65536", kdfJson, StringComparison.Ordinal);

            var reopenedVault = new FoliumVaultStore(dbPath, "sovereign-test-passphrase-2026");
            var reopenedId = await reopenedVault.LoadPrimaryIdentityAsync(ct);
            Assert.NotNull(reopenedId);
            Assert.Equal(fixture.HolderProfile.DidUri, reopenedId!.DidUri);

            // Opening the same encrypted vault with a wrong passphrase MUST fail with SqliteException
            var wrongVault = new FoliumVaultStore(dbPath, "wrong-passphrase-attacker");
            await Assert.ThrowsAsync<SqliteException>(() => wrongVault.InitializeAsync(ct));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task FoliumAvaOrchestrator_Boots_OfflineOnlyDefault_And_Forces_Ocr_Drafts_To_Tier3_A()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempDir = Path.Combine(Path.GetTempPath(), $"folium-ava-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var kp = Ed25519Pure.GenerateKeyPair();
            await using var orchestrator = await FoliumAvaOrchestrator.OpenAsync(tempDir, kp.DidKey, allowStagedNativeOpen: false, ct: ct);
            var status = await orchestrator.GetRuntimeStatusAsync(ct);
            Assert.True(status.IsOfflineOnlyDefault);

            var draft = await orchestrator.ExtractCertificateOcrToDraftOfflineAsync(
                kp.DidKey,
                "State Industrial CNC Certificate (Tamil/EN)",
                "ta-IN",
                Encoding.UTF8.GetBytes("scanned-certificate-bytes"),
                ct);

            Assert.Equal(ProofTier.SelfDeclaredDraft, draft.ProofTier);
            Assert.Equal(ProofSourceBridge.LocalAvaOcrDraft, draft.SourceBridge);

            var engine = new FoliumCredentialEngine();
            var verifyRes = engine.VerifyCredentialOffline(draft);
            Assert.Equal(VerificationStatus.SelfDeclaredUnverified, verifyRes.Status);
            Assert.True(FoliumProofHonestyGuard.AuditVerificationOutcome(draft, verifyRes).Passed);

            var curated = await orchestrator.CurateRolePortfolioOfflineAsync("Systems Engineer at FinTech", ct);
            Assert.Contains("[T]", curated, StringComparison.Ordinal);
            Assert.True(FoliumProofHonestyGuard.AuditFreeText(curated, "CurateTest").Passed);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Live_Native_Rust_AvaMemKernel_Enforces_U_Greater_T_Greater_A_With_IsNativeBackendActive_True()
    {
        var ct = TestContext.Current.CancellationToken;
        var loaded = AvaNativeLibraryApi.TryLoadDefault(out var nativeLib, out var loadErr);
        Assert.True(loaded, $"Expected staged libava_mobile_ffi.dylib to load: {loadErr}");
        Assert.NotNull(nativeLib);
        Assert.True(nativeLib!.HasMemKernelExports, "Expected live libava_mobile_ffi to export all 7 ava_memkernel_* symbols.");

        await using var mk = FoliumMemKernelService.CreateWithOptionalNative(capacityBytes: 256 * 1024);
        Assert.True(mk.IsNativeBackendActive, "Expected AvaMemKernelStore.CreateWithOptionalNative to bind live native Rust backend.");

        var engine = new FoliumCredentialEngine();
        var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);

        await mk.SeedSovereignPolicyRulesAsync(fixture.HolderProfile.DidUri, SelectiveDisclosurePolicy.CreateMinimalDefault(), ct);
        var verifiedWrite = await mk.RecordVerifiedIssuerProofAsync(
            "vc.godha.podium",
            "1st Place 10m Air Rifle · Score 628.4 · Ed25519 PASS",
            fixture.GodhaFederationKeys.DidKey,
            ct);
        Assert.True(verifiedWrite.Accepted);

        // Live native Rust MemKernel MUST reject [A] attempts to overwrite [U] policy or [T] proof!
        var denyU = await mk.RecordUntrustedDraftOrRecruiterNoteAsync(
            FoliumMemKernelService.DisclosurePolicyKey,
            "Attempt to weaken [U] selective disclosure from [A]",
            "untrusted-external",
            ct);
        Assert.False(denyU.Accepted);
        Assert.Equal("trust_ring_violation", denyU.RefusalCode);

        var denyT = await mk.RecordUntrustedDraftOrRecruiterNoteAsync(
            "vc.godha.podium",
            "Attempt to forge championship score from [A]",
            "untrusted-external",
            ct);
        Assert.False(denyT.Accepted);
        Assert.Equal("trust_ring_violation", denyT.RefusalCode);

        // Legitimate [A] draft succeeds in isolation
        var okA = await mk.RecordUntrustedDraftOrRecruiterNoteAsync(
            "draft.ocr.workshop",
            "Embedded Rust Workshop (Unverified OCR Draft)",
            "local-ocr",
            ct);
        Assert.True(okA.Accepted);

        var brief = await mk.BuildPortfolioBriefAsync("godha disclosure workshop", tokenBudget: 1200, ct);
        Assert.NotEmpty(brief.UserRules);
        Assert.NotEmpty(brief.ToolFacts);
        Assert.NotEmpty(brief.AssistantNotes);

        var snapshot = await mk.SnapshotAsync(ct);
        Assert.False(string.IsNullOrWhiteSpace(snapshot.PayloadSha256Hex));
        Assert.True(snapshot.Facts.Length >= 4);
    }

    [Fact]
    public void ConstantTime_Ed25519_Rejects_NonCanonical_Scalar_And_SmallOrder_Keys_And_User_KeyGen_Uses_Csprng()
    {
        // 1. User wallet key generation MUST use CSPRNG (never deterministic across invocations)
        var userA = Ed25519Pure.GenerateKeyPair();
        var userB = Ed25519Pure.GenerateKeyPair();
        Assert.NotEqual(userA.DidKey, userB.DidKey);

        var pqcA = Ed25519Pure.GenerateCompositePqcKeyPair();
        var pqcB = Ed25519Pure.GenerateCompositePqcKeyPair();
        Assert.NotEqual(pqcA.DidKey, pqcB.DidKey);
        Assert.Equal(2592, pqcA.MlDsa87PublicKey2592.Length);

        var msg = Encoding.UTF8.GetBytes("cnsa-2.0-composite-verification-check");
        var sig = Ed25519Pure.SignCompositeEd25519MlDsa87(
            msg,
            pqcA.Ed25519Seed32,
            pqcA.MlDsa87Seed32,
            GodhaConnectShotokanVerifier.CanonicalCompositeContextBytes);
        Assert.Equal(4691, sig.Length);
        Assert.True(Ed25519Pure.VerifyCompositeEd25519MlDsa87(
            msg, sig, pqcA.Ed25519PublicKey32, pqcA.MlDsa87PublicKey2592, GodhaConnectShotokanVerifier.CanonicalCompositeContextBytes));

        // Wrong domain context MUST fail closed
        Assert.False(Ed25519Pure.VerifyCompositeEd25519MlDsa87(
            msg, sig, pqcA.Ed25519PublicKey32, pqcA.MlDsa87PublicKey2592, "wrong-context"u8));

        // 2. Non-canonical Ed25519 signature scalar S == L MUST be rejected per RFC 8032 Section 5.1.7
        var validEdSig = Ed25519Pure.Sign(msg, userA.Seed32);
        var nonCanonicalSig = (byte[])validEdSig.Clone();
        byte[] orderL =
        [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
            0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        ];
        orderL.CopyTo(nonCanonicalSig, 32);
        Assert.False(Ed25519Pure.Verify(msg, nonCanonicalSig, userA.PublicKey32));

        // 3. Identity & small-order torsion Ed25519 public keys MUST be rejected explicitly
        var smallOrderIdentity = new byte[32];
        smallOrderIdentity[0] = 0x01;
        var allZeroKey = new byte[32];
        Assert.False(Ed25519Pure.Verify(msg, validEdSig, smallOrderIdentity));
        Assert.False(Ed25519Pure.Verify(msg, validEdSig, allZeroKey));
    }

    [Fact]
    public void GodhaConnect_DualKey_ShotokanBelt_Vc20_Verifies_DidWeb_Bitstring_Revocation_And_Minor_InitialsOnly()
    {
        const string issuerDidWeb = "did:web:puliyanmakkalshotokankarate.org";
        const string statusListId = "https://puliyanmakkalshotokankarate.org/status/belts-2026.json";

        var chiefKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-ed25519", "chief-instructor-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-mldsa87", "chief-instructor-2026"));
        var senseiKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-ed25519", "branch-sensei-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-mldsa87", "branch-sensei-2026"));
        var statusKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-ed25519", "bitstring-status-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-mldsa87", "bitstring-status-2026"));
        var statusEdKeys = new Ed25519Pure.Ed25519KeyPair(statusKeys.Ed25519Seed32, statusKeys.Ed25519PublicKey32, statusKeys.DidKey);
        var minorHolder = Ed25519Pure.FromSeed(Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-test-ed25519", "minor-student-holder-2026"));

        var syllabusSha = Ed25519Pure.ComputeSha256Hex("shotokan-karate-kyu-dan-v1:puliyanmakkal-shotokan");
        var ledgerRootSha = Ed25519Pure.ComputeSha256Hex("godha-append-only-ledger-tip-2026-0042");

        var pinnedDidWeb = new GodhaDidWebKeyDocument(
            DidWeb: issuerDidWeb,
            VerificationMethodPublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{issuerDidWeb}#chief-instructor-1", chiefKeys.Ed25519PublicKey32)
                .Add($"{issuerDidWeb}#branch-sensei-1", senseiKeys.Ed25519PublicKey32),
            StatusListPublicKey: statusKeys.Ed25519PublicKey32,
            VerificationMethodMlDsa87PublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{issuerDidWeb}#chief-instructor-1", chiefKeys.MlDsa87PublicKey2592)
                .Add($"{issuerDidWeb}#branch-sensei-1", senseiKeys.MlDsa87PublicKey2592),
            StatusListMlDsa87PublicKey: statusKeys.MlDsa87PublicKey2592);

        var statusList = GodhaConnectShotokanVerifier.CreateSignedDidWebBitstringStatusList(
            statusListId: statusListId,
            issuerDidWeb: issuerDidWeb,
            issuerStatusKeys: statusEdKeys,
            bitLength: 16384);

        // 1. Valid Dual-Key Composite Ed25519+ML-DSA-87 Shotokan Belt VC 2.0 for Minor (<18) defaults to InitialsOnly ("A. K.")
        var minorBeltVc = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:0042",
            certificateCode: "PSK-KYU3-2026-0042",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: issuerDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: false,
            requestedDisplayMode: GodhaPublicDisplayNameMode.FullNameWithGuardianConsent,
            rankOrAwardTitle: "3rd Kyu Brown Belt (Sankyu)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerRootSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1", chiefKeys),
                ("BranchSensei", "Sensei R. Nair", "branch-sensei-1", senseiKeys),
            ],
            bitstringStatusListId: statusListId,
            bitstringStatusListIndex: 42);

        Assert.Equal(GodhaPublicDisplayNameMode.InitialsOnly, minorBeltVc.DisplayNameMode);
        Assert.Equal("A. K.", minorBeltVc.HolderDisplayName);

        var validResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
            minorBeltVc, pinnedDidWeb, statusList);
        Assert.True(validResult.IsCryptographicallyValid, string.Join("; ", validResult.FailureReasons));
        Assert.Equal(VerificationStatus.VerifiedIssuer, validResult.Status);
        Assert.Equal(FoliumTrustRing.VerifiedProof, validResult.MemKernelRing);
        Assert.True(validResult.IssuerDidWebValid);
        Assert.True(validResult.DisciplinePackValid);
        Assert.True(validResult.DualKeyExaminersVerified);
        Assert.True(validResult.CompositePqcVerified);
        Assert.Equal(2, validResult.DistinctVerifiedExaminerCount);
        Assert.True(validResult.RevocationCleared);
        Assert.True(validResult.MinorPrivacyCompliant);
        Assert.True(validResult.ZeroForbiddenPii);
        Assert.Equal("A. K.", validResult.SafeDisplayName);

        // 2. W3C Bitstring Status List revocation immediately flags certificate #42 as REVOKED offline
        var revokedList = GodhaConnectShotokanVerifier.RevokeIndexInDidWebStatusList(statusList, statusEdKeys, 42);
        var revokedResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
            minorBeltVc, pinnedDidWeb, revokedList);
        Assert.False(revokedResult.IsCryptographicallyValid);
        Assert.Equal(VerificationStatus.RevokedByIssuer, revokedResult.Status);
        Assert.False(revokedResult.RevocationCleared);

        // 3. Single-key proof OR duplicate key reuse across two roles MUST be rejected
        var singleKeyVc = minorBeltVc with { ExaminerProofs = ImmutableArray.Create(minorBeltVc.ExaminerProofs[0]) };
        var singleKeyRes = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(singleKeyVc, pinnedDidWeb, statusList);
        Assert.False(singleKeyRes.IsCryptographicallyValid);
        Assert.False(singleKeyRes.DualKeyExaminersVerified);

        var reusedKeyVc = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:reused",
            certificateCode: "PSK-KYU3-2026-0099",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: issuerDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: false,
            requestedDisplayMode: GodhaPublicDisplayNameMode.InitialsOnly,
            rankOrAwardTitle: "3rd Kyu Brown Belt (Sankyu)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerRootSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1", chiefKeys),
                ("BranchSensei", "Forged Same Key", "chief-instructor-1", chiefKeys),
            ]);
        var reusedKeyRes = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(reusedKeyVc, pinnedDidWeb, statusList);
        Assert.False(reusedKeyRes.IsCryptographicallyValid);
        Assert.False(reusedKeyRes.DualKeyExaminersVerified);

        // 4a. 1-byte rank tamper MUST fail dual-key verification
        var tamperedRankVc = minorBeltVc with { RankOrAwardTitle = "1st Dan Black Belt (Shodan)" };
        var tamperedRes = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(tamperedRankVc, pinnedDidWeb, statusList);
        Assert.False(tamperedRes.IsCryptographicallyValid);
        Assert.Equal(VerificationStatus.TamperedSignatureInvalid, tamperedRes.Status);

        // 4b. 1-byte ML-DSA-87 half tamper while classical Ed25519 stays valid MUST fail closed with TamperedPqcSignatureInvalid
        var p0 = minorBeltVc.ExaminerProofs[0];
        var tamperedComp = Convert.FromBase64String(p0.CompositeSignatureBase64!);
        tamperedComp[64] ^= 0x01;
        var tamperedPqcVc = minorBeltVc with
        {
            ExaminerProofs = minorBeltVc.ExaminerProofs.SetItem(0, p0 with
            {
                CompositeSignatureBase64 = Convert.ToBase64String(tamperedComp),
                MlDsa87SignatureBase64 = Convert.ToBase64String(tamperedComp.AsSpan(64)),
            }),
        };
        var tamperedPqcRes = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(tamperedPqcVc, pinnedDidWeb, statusList);
        Assert.False(tamperedPqcRes.IsCryptographicallyValid);
        Assert.True(tamperedPqcRes.DualKeyExaminersVerified);
        Assert.False(tamperedPqcRes.CompositePqcVerified);
        Assert.Equal(VerificationStatus.TamperedPqcSignatureInvalid, tamperedPqcRes.Status);

        // 4c. Stripped ML-DSA-87 proof (classical-only downgrade) MUST fail closed with TamperedPqcSignatureInvalid
        var classicalOnlyVc = GodhaConnectShotokanVerifier.MintDualKeyShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:downgrade",
            certificateCode: "PSK-KYU3-2026-0042",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: issuerDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: false,
            requestedDisplayMode: GodhaPublicDisplayNameMode.InitialsOnly,
            rankOrAwardTitle: "3rd Kyu Brown Belt (Sankyu)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerRootSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1",
                    new Ed25519Pure.Ed25519KeyPair(chiefKeys.Ed25519Seed32, chiefKeys.Ed25519PublicKey32, chiefKeys.DidKey)),
                ("BranchSensei", "Sensei R. Nair", "branch-sensei-1",
                    new Ed25519Pure.Ed25519KeyPair(senseiKeys.Ed25519Seed32, senseiKeys.Ed25519PublicKey32, senseiKeys.DidKey)),
            ],
            bitstringStatusListId: statusListId,
            bitstringStatusListIndex: 42);
        var downgradeRes = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(classicalOnlyVc, pinnedDidWeb, statusList);
        Assert.False(downgradeRes.IsCryptographicallyValid);
        Assert.False(downgradeRes.CompositePqcVerified);
        Assert.Equal(VerificationStatus.TamperedPqcSignatureInvalid, downgradeRes.Status);

        // 5. Minor (<18) full-name leak without revocable [U] Guardian Consent MUST be rejected & redacted fail-closed
        var leakedMinorVc = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:leak",
            certificateCode: "PSK-KYU3-2026-0100",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: issuerDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: true,
            requestedDisplayMode: GodhaPublicDisplayNameMode.FullNameWithGuardianConsent,
            rankOrAwardTitle: "3rd Kyu Brown Belt (Sankyu)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerRootSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1", chiefKeys),
                ("BranchSensei", "Sensei R. Nair", "branch-sensei-1", senseiKeys),
            ]);
        // Valid WITH revocable [U] Guardian Consent:
        Assert.True(GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(leakedMinorVc, pinnedDidWeb, statusList).IsCryptographicallyValid);

        // Revoking consent flag without switching back to InitialsOnly fails DPDP minor check & fail-closed redacts SafeDisplayName
        var unconsentedMinorVc = leakedMinorVc with { HasRevocableGuardianConsent = false };
        var minorViolation = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(unconsentedMinorVc, pinnedDidWeb, statusList);
        Assert.False(minorViolation.IsCryptographicallyValid);
        Assert.False(minorViolation.MinorPrivacyCompliant);
        Assert.Equal("A. K.", minorViolation.SafeDisplayName);

        // 6. Forbidden public PII (e.g., guardianPhone / coachingNotes) or assistant [A] trust ring MUST be rejected
        var piiLeakVc = minorBeltVc with
        {
            AdditionalPublicMetadata = ImmutableDictionary<string, string>.Empty.Add("guardianPhone", "+91-9876543210"),
        };
        var piiRes = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(piiLeakVc, pinnedDidWeb, statusList);
        Assert.False(piiRes.IsCryptographicallyValid);
        Assert.False(piiRes.ZeroForbiddenPii);
    }

    [Fact]
    public void GodhaConnect_VerifyVc_Json_RoundTrip_Verifies_Valid_Tampered_Revoked_MinorInitials_And_W3cDidWeb()
    {
        const string issuerDidWeb = "did:web:puliyanmakkalshotokankarate.org";
        const string statusListId = "https://puliyanmakkalshotokankarate.org/status/belts-2026.json";

        var chiefKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-ed25519", "chief-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-mldsa87", "chief-2026"));
        var senseiKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-ed25519", "sensei-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-mldsa87", "sensei-2026"));
        var statusKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-ed25519", "status-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-mldsa87", "status-2026"));
        var statusEdKeys = new Ed25519Pure.Ed25519KeyPair(statusKeys.Ed25519Seed32, statusKeys.Ed25519PublicKey32, statusKeys.DidKey);
        var minorHolder = Ed25519Pure.FromSeed(Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-cli-ed25519", "minor-2026"));

        var syllabusSha = Ed25519Pure.ComputeSha256Hex("shotokan-karate-kyu-dan-v1:puliyanmakkal-shotokan");
        var ledgerRootSha = Ed25519Pure.ComputeSha256Hex("godha-append-only-ledger-tip-2026-dan1-0042");

        var didWebDoc = new GodhaDidWebKeyDocument(
            DidWeb: issuerDidWeb,
            VerificationMethodPublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{issuerDidWeb}#chief-instructor-1", chiefKeys.Ed25519PublicKey32)
                .Add($"{issuerDidWeb}#branch-sensei-1", senseiKeys.Ed25519PublicKey32),
            StatusListPublicKey: statusKeys.Ed25519PublicKey32,
            VerificationMethodMlDsa87PublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{issuerDidWeb}#chief-instructor-1", chiefKeys.MlDsa87PublicKey2592)
                .Add($"{issuerDidWeb}#branch-sensei-1", senseiKeys.MlDsa87PublicKey2592),
            StatusListMlDsa87PublicKey: statusKeys.MlDsa87PublicKey2592);

        var activeStatus = GodhaConnectShotokanVerifier.CreateSignedDidWebBitstringStatusList(
            statusListId, issuerDidWeb, statusEdKeys, bitLength: 16384);
        var revokedStatus = GodhaConnectShotokanVerifier.RevokeIndexInDidWebStatusList(
            activeStatus, statusEdKeys, 42);

        var validVc = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:dan1:0042",
            certificateCode: "PSK-DAN1-2026-0042",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: issuerDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: false,
            requestedDisplayMode: GodhaPublicDisplayNameMode.InitialsOnly,
            rankOrAwardTitle: "1st Dan Black Belt (Shodan)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerRootSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1", chiefKeys),
                ("BranchSensei", "Sensei R. Nair", "branch-sensei-1", senseiKeys),
            ],
            bitstringStatusListId: statusListId,
            bitstringStatusListIndex: 42);

        var p0 = validVc.ExaminerProofs[0];
        var tamperedCompBytes = Convert.FromBase64String(p0.CompositeSignatureBase64!);
        tamperedCompBytes[64] ^= 0x01;
        var tamperedPqcVc = validVc with
        {
            ExaminerProofs = validVc.ExaminerProofs.SetItem(0, p0 with
            {
                CompositeSignatureBase64 = Convert.ToBase64String(tamperedCompBytes),
                MlDsa87SignatureBase64 = Convert.ToBase64String(tamperedCompBytes.AsSpan(64)),
            }),
        };
        var strippedPqcVc = validVc with
        {
            PqcCryptosuite = null,
            CompositeContext = null,
            ExaminerProofs = validVc.ExaminerProofs.Select(ep => ep with
            {
                PqcCryptosuite = null,
                CompositeContext = null,
                MlDsa87PublicKeyBase64 = null,
                CompositeSignatureBase64 = null,
                MlDsa87SignatureBase64 = null,
            }).ToImmutableArray(),
        };

        var tempDir = Path.Combine(Path.GetTempPath(), $"folium-vc-cli-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var vcValidPath = Path.Combine(tempDir, "vc-valid.json");
            var vcTamperedPath = Path.Combine(tempDir, "vc-tampered.json");
            var vcTamperedPqcPath = Path.Combine(tempDir, "vc-tampered-pqc.json");
            var vcStrippedPqcPath = Path.Combine(tempDir, "vc-stripped-pqc.json");
            var vcLeakedMinorPath = Path.Combine(tempDir, "vc-leaked-minor.json");
            var didWebPath = Path.Combine(tempDir, "did-web.json");
            var w3cDidWebPath = Path.Combine(tempDir, "did-web-w3c.json");
            var statusActivePath = Path.Combine(tempDir, "status-list-active.json");
            var statusRevokedPath = Path.Combine(tempDir, "status-list-revoked.json");

            var validJson = GodhaConnectShotokanJson.SerializeCredential(validVc);
            File.WriteAllText(vcValidPath, validJson);
            File.WriteAllText(vcTamperedPath, validJson.Replace("1st Dan Black Belt (Shodan)", "2nd Dan Black Belt (Nidan)", StringComparison.Ordinal));
            File.WriteAllText(vcTamperedPqcPath, GodhaConnectShotokanJson.SerializeCredential(tamperedPqcVc));
            File.WriteAllText(vcStrippedPqcPath, GodhaConnectShotokanJson.SerializeCredential(strippedPqcVc));
            File.WriteAllText(vcLeakedMinorPath, validJson.Replace("\"A. K.\"", "\"Arjun Krishnan\"", StringComparison.Ordinal));
            File.WriteAllText(didWebPath, GodhaConnectShotokanJson.SerializeDidWebKeyDocument(didWebDoc));
            File.WriteAllText(statusActivePath, GodhaConnectShotokanJson.SerializeStatusList(activeStatus));
            File.WriteAllText(statusRevokedPath, GodhaConnectShotokanJson.SerializeStatusList(revokedStatus));

            // Standard W3C DID Core document using multibase + hex + mldsa87PublicKeyBase64 + status key
            var chiefMultibase = chiefKeys.DidKey["did:key:".Length..];
            var senseiHex = Convert.ToHexString(senseiKeys.Ed25519PublicKey32).ToLowerInvariant();
            var statusB64 = Convert.ToBase64String(statusKeys.Ed25519PublicKey32);
            var chiefMlB64 = Convert.ToBase64String(chiefKeys.MlDsa87PublicKey2592);
            var senseiMlB64 = Convert.ToBase64String(senseiKeys.MlDsa87PublicKey2592);
            var statusMlB64 = Convert.ToBase64String(statusKeys.MlDsa87PublicKey2592);
            var w3cDidJson = $$"""
            {
              "id": "{{issuerDidWeb}}",
              "verificationMethod": [
                {
                  "id": "{{issuerDidWeb}}#chief-instructor-1",
                  "type": "Multikey",
                  "publicKeyMultibase": "{{chiefMultibase}}",
                  "mldsa87PublicKeyBase64": "{{chiefMlB64}}"
                },
                {
                  "id": "{{issuerDidWeb}}#branch-sensei-1",
                  "type": "Ed25519VerificationKey2020",
                  "publicKeyHex": "{{senseiHex}}",
                  "mldsa87PublicKeyBase64": "{{senseiMlB64}}"
                },
                {
                  "id": "{{issuerDidWeb}}#status-list-1",
                  "type": "Ed25519VerificationKey2020",
                  "publicKeyBase64": "{{statusB64}}",
                  "mldsa87PublicKeyBase64": "{{statusMlB64}}"
                }
              ]
            }
            """;
            File.WriteAllText(w3cDidWebPath, w3cDidJson);

            // 1. Valid Composite Ed25519+ML-DSA-87 credential + active Bitstring -> valid=True, VerifiedProof [T], InitialsOnly "A. K."
            var okRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcValidPath, didWebPath, statusActivePath);
            Assert.True(okRes.IsCryptographicallyValid, string.Join("; ", okRes.FailureReasons));
            Assert.True(okRes.CompositePqcVerified);
            Assert.Equal("A. K.", okRes.SafeDisplayName);
            var okLine = GodhaConnectShotokanJson.FormatCliVerdictLine(okRes);
            Assert.Equal(
                "FOLIUM_VC_VERIFY: valid=True code=PSK-DAN1-2026-0042 trustRing=VerifiedProof displayName=\"A. K.\" reason=ok",
                okLine);

            // 2. Standard W3C DID Core did-web.json ALSO verifies identically
            var w3cOkRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcValidPath, w3cDidWebPath, statusActivePath);
            Assert.True(w3cOkRes.IsCryptographicallyValid, string.Join("; ", w3cOkRes.FailureReasons));

            // 3. Tampered payload -> valid=False, UntrustedDraftOrNote, TamperedSignatureInvalid
            var tamperedRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcTamperedPath, didWebPath, statusActivePath);
            Assert.False(tamperedRes.IsCryptographicallyValid);
            Assert.Equal(VerificationStatus.TamperedSignatureInvalid, tamperedRes.Status);
            var tamperedLine = GodhaConnectShotokanJson.FormatCliVerdictLine(tamperedRes);
            Assert.StartsWith("FOLIUM_VC_VERIFY: valid=False code=PSK-DAN1-2026-0042 trustRing=UntrustedDraftOrNote ", tamperedLine, StringComparison.Ordinal);
            Assert.Contains("TamperedSignatureInvalid", tamperedLine, StringComparison.Ordinal);

            // 4. Tampered ML-DSA-87 half only -> valid=False, UntrustedDraftOrNote, TamperedPqcSignatureInvalid
            var tamperedPqcRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcTamperedPqcPath, didWebPath, statusActivePath);
            Assert.False(tamperedPqcRes.IsCryptographicallyValid);
            Assert.Equal(VerificationStatus.TamperedPqcSignatureInvalid, tamperedPqcRes.Status);
            var tamperedPqcLine = GodhaConnectShotokanJson.FormatCliVerdictLine(tamperedPqcRes);
            Assert.StartsWith("FOLIUM_VC_VERIFY: valid=False code=PSK-DAN1-2026-0042 trustRing=UntrustedDraftOrNote ", tamperedPqcLine, StringComparison.Ordinal);
            Assert.Contains("TamperedPqcSignatureInvalid", tamperedPqcLine, StringComparison.Ordinal);

            // 5. Stripped ML-DSA-87 proof -> valid=False, UntrustedDraftOrNote, TamperedPqcSignatureInvalid
            var strippedPqcRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcStrippedPqcPath, didWebPath, statusActivePath);
            Assert.False(strippedPqcRes.IsCryptographicallyValid);
            Assert.Equal(VerificationStatus.TamperedPqcSignatureInvalid, strippedPqcRes.Status);

            // 6. Revoked Bitstring Status List #42 -> valid=False, RevokedByIssuer
            var revokedRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcValidPath, didWebPath, statusRevokedPath);
            Assert.False(revokedRes.IsCryptographicallyValid);
            Assert.Equal(VerificationStatus.RevokedByIssuer, revokedRes.Status);
            var revokedLine = GodhaConnectShotokanJson.FormatCliVerdictLine(revokedRes);
            Assert.StartsWith("FOLIUM_VC_VERIFY: valid=False code=PSK-DAN1-2026-0042 trustRing=UntrustedDraftOrNote ", revokedLine, StringComparison.Ordinal);
            Assert.Contains("RevokedByIssuer", revokedLine, StringComparison.Ordinal);

            // 7. Minor (<18) full-name leak -> valid=False, fail-closed redacted back to "A. K."
            var leakedRes = GodhaConnectShotokanJson.VerifyFilesOffline(vcLeakedMinorPath, didWebPath, statusActivePath);
            Assert.False(leakedRes.IsCryptographicallyValid);
            Assert.False(leakedRes.MinorPrivacyCompliant);
            Assert.Equal("A. K.", leakedRes.SafeDisplayName);
            var leakedLine = GodhaConnectShotokanJson.FormatCliVerdictLine(leakedRes);
            Assert.Contains("displayName=\"A. K.\"", leakedLine, StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Wave33_ZeroFlash_StartupGate_Onboarding_BackupChoice_And_Cnsa2_PqcBackup_Work_EndToEnd()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-wave33-core-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        var customBackupRoot = Path.Combine(tempRoot, "custom-drive");
        Directory.CreateDirectory(stateDir);
        Directory.CreateDirectory(customBackupRoot);

        try
        {
            // 1. FirstRun persists across repeated evaluations (never auto-dismisses!)
            var c1 = new FoliumOnboardingCoordinator(stateDir, currentAppVersion: "0.1.0");
            Assert.Equal(FoliumStartupPhase.FirstRun, c1.EvaluateStartupPhase());
            Assert.Equal(FoliumStartupPhase.FirstRun, c1.EvaluateStartupPhase());

            // Verify all 6 WhatsApp-style backup choices + Innvt One Coming Soon non-persisted guard
            var locations = c1.DetectBackupLocations();
            Assert.Equal(6, locations.Count);
            Assert.Contains(locations, l => l.Provider == InnvtBackupProvider.LocalOnly && l.IsDetected);
            Assert.Contains(locations, l => l.Provider == InnvtBackupProvider.AppleICloudDrive);
            Assert.Contains(locations, l => l.Provider == InnvtBackupProvider.GoogleDrive);
            Assert.Contains(locations, l => l.Provider == InnvtBackupProvider.OneDrive);
            Assert.Contains(locations, l => l.Provider == InnvtBackupProvider.CustomFolder && l.IsDetected);
            Assert.Contains(locations, l => l.Provider == InnvtBackupProvider.InnvtOneFuture && l.IsComingSoon && !l.IsDetected);

            Assert.Throws<ArgumentException>(() =>
                c1.CompleteOnboarding(InnvtBackupProvider.InnvtOneFuture, null, InnvtBackupCadence.Daily));

            // 2. Complete onboarding with CustomFolder + Daily cadence -> Ready on returning 0.1.0 launch
            c1.CompleteOnboarding(InnvtBackupProvider.CustomFolder, customBackupRoot, InnvtBackupCadence.Daily);
            Assert.Equal(FoliumStartupPhase.Ready, c1.EvaluateStartupPhase());

            var cReturning = new FoliumOnboardingCoordinator(stateDir, currentAppVersion: "0.1.0");
            Assert.Equal(FoliumStartupPhase.Ready, cReturning.EvaluateStartupPhase());
            Assert.Equal(InnvtBackupProvider.CustomFolder, cReturning.CurrentState.BackupProvider);
            Assert.Equal(customBackupRoot, cReturning.CurrentState.BackupCustomPath);

            // 3. Version bump to 0.2.0 triggers UpdateWhatsNew ONCE, then Ready on subsequent launches
            var cUpdate = new FoliumOnboardingCoordinator(stateDir, currentAppVersion: "0.2.0");
            Assert.Equal(FoliumStartupPhase.UpdateWhatsNew, cUpdate.EvaluateStartupPhase());
            cUpdate.MarkWhatsNewSeen();
            Assert.Equal(FoliumStartupPhase.Ready, cUpdate.EvaluateStartupPhase());
            var cAfterUpdate = new FoliumOnboardingCoordinator(stateDir, currentAppVersion: "0.2.0");
            Assert.Equal(FoliumStartupPhase.Ready, cAfterUpdate.EvaluateStartupPhase());

            // 4. CNSA 2.0 INNVTKE1 (ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM) + ML-DSA-87 encrypted backup round-trip & tamper rejection
            var engine = new FoliumCredentialEngine();
            var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);
            var crypto = cAfterUpdate.BackupService.CryptoProvider;
            var kemKeys = crypto.GenerateMlKem1024KeyPair();
            var dsaKeys = crypto.GenerateSigningKeyPair(InnvtPqcSignatureAlgorithm.MlDsa87);

            var payload = new FoliumVaultBackupPayload(
                Schema: FoliumPqcBackupService.PayloadSchema,
                AppVersion: "0.2.0",
                HolderDid: fixture.HolderProfile.DidUri,
                HolderDisplayName: fixture.HolderProfile.DisplayName,
                Credentials: fixture.HolderCredentials,
                DisclosurePolicy: SelectiveDisclosurePolicy.CreateMinimalDefault(),
                BackupDestinationSummary: cAfterUpdate.BackupDestinationSummary,
                ExportedAtUtc: DateTimeOffset.UtcNow.ToString("O"));

            var receipt = cAfterUpdate.RunEncryptedBackupSnapshot(payload, kemKeys.PublicKey, dsaKeys.PrivateKey);
            Assert.True(File.Exists(receipt.ArchiveFilePath));
            Assert.True(File.Exists(receipt.ManifestFilePath));
            Assert.StartsWith(customBackupRoot, receipt.ArchiveFilePath, StringComparison.Ordinal);

            var loadedArchive = FoliumPqcBackupService.DeserializeArchive(File.ReadAllText(receipt.ArchiveFilePath, Encoding.UTF8));
            Assert.True(cAfterUpdate.BackupService.TryOpenAndVerifyBackup(
                loadedArchive, kemKeys.PrivateKey, dsaKeys.PublicKey, out var restored, out var err), err);
            Assert.NotNull(restored);
            Assert.Equal(fixture.HolderProfile.DidUri, restored!.HolderDid);
            Assert.Equal(fixture.HolderCredentials.Length, restored.Credentials.Length);

            // 1-byte ciphertext tamper MUST fail closed BEFORE decapsulation
            var rawEnv = Convert.FromBase64String(loadedArchive.EnvelopeBase64);
            rawEnv[^1] ^= 0x01;
            var tamperedArchive = loadedArchive with { EnvelopeBase64 = Convert.ToBase64String(rawEnv) };
            Assert.False(cAfterUpdate.BackupService.TryOpenAndVerifyBackup(
                tamperedArchive, kemKeys.PrivateKey, dsaKeys.PublicKey, out _, out var tamperReason));
            Assert.Equal("ciphertext_sha512_mismatch", tamperReason);

            // Tampering ML-DSA-87 signature with matching SHA-512 MUST fail closed on ML-DSA-87
            var rawSig = Convert.FromBase64String(loadedArchive.SignatureBase64);
            rawSig[0] ^= 0x01;
            var tamperedSigArchive = loadedArchive with { SignatureBase64 = Convert.ToBase64String(rawSig) };
            Assert.False(cAfterUpdate.BackupService.TryOpenAndVerifyBackup(
                tamperedSigArchive, kemKeys.PrivateKey, dsaKeys.PublicKey, out _, out var sigReason));
            Assert.Equal("mldsa87_signature_invalid", sigReason);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void Wave34_Calm_StartupRecovery_ArchiveAndResetForFreshStart_And_LegacyTerms_Guard_Work()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-wave34-core-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        Directory.CreateDirectory(stateDir);

        try
        {
            // 1. Pre-Wave-33 "legacy-*" terms markers MUST NOT silently bypass Wave 33 Visual Onboarding
            Assert.True(FoliumOnboardingCoordinator.RequiresInitialTermsAcceptance(null));
            Assert.True(FoliumOnboardingCoordinator.RequiresInitialTermsAcceptance(""));
            Assert.True(FoliumOnboardingCoordinator.RequiresInitialTermsAcceptance("legacy-2025"));
            Assert.True(FoliumOnboardingCoordinator.RequiresInitialTermsAcceptance("LEGACY-v0"));
            Assert.False(FoliumOnboardingCoordinator.RequiresInitialTermsAcceptance(FoliumOnboardingContent.CurrentTermsVersion));

            var legacyStateJson = """
            {
              "schemaVersion": 1,
              "onboardingCompleted": true,
              "termsAcceptedVersion": "legacy-pre-wave33",
              "lastSeenAppVersion": "0.1.0",
              "backupProvider": 0,
              "backupCadence": 0
            }
            """;
            File.WriteAllText(Path.Combine(stateDir, "onboarding-state.v1.json"), legacyStateJson, Encoding.UTF8);
            var legacyCoordinator = new FoliumOnboardingCoordinator(stateDir, localBackupFallbackRoot: tempRoot, currentAppVersion: "0.1.0");
            Assert.Equal(FoliumStartupPhase.FirstRun, legacyCoordinator.EvaluateStartupPhase());

            // 2. Completing onboarding transitions to Ready; ResetForFreshStart() clears persisted & in-memory state back to FirstRun
            legacyCoordinator.CompleteOnboarding(InnvtBackupProvider.LocalOnly, null, InnvtBackupCadence.Daily);
            Assert.Equal(FoliumStartupPhase.Ready, legacyCoordinator.EvaluateStartupPhase());

            legacyCoordinator.ResetForFreshStart();
            Assert.Equal(FoliumStartupPhase.FirstRun, legacyCoordinator.EvaluateStartupPhase());
            var afterResetReloaded = new FoliumOnboardingCoordinator(stateDir, localBackupFallbackRoot: tempRoot, currentAppVersion: "0.1.0");
            Assert.Equal(FoliumStartupPhase.FirstRun, afterResetReloaded.EvaluateStartupPhase());

            // 3. Corrupt local storage / KDF / state files are detected calmly with zero jargon in visible copy
            var dbPath = Path.Combine(tempRoot, FoliumStartupRecoveryCoordinator.DefaultVaultFileName);
            var kdfPath = $"{dbPath}.kdf.json";
            File.WriteAllText(kdfPath, "{not-valid-kdf-json", Encoding.UTF8);
            File.WriteAllBytes(dbPath, [1, 2, 3, 4]); // truncated corrupt db

            var issue = FoliumStartupRecoveryCoordinator.EvaluateWorkspaceHealth(tempRoot, stateDir, dbPath);
            Assert.NotNull(issue);
            Assert.Equal(FoliumStartupRecoveryKind.ProfileCorruptOrLocked, issue!.Kind);
            Assert.Contains("kdf.json", issue.TechnicalDiagnostics, StringComparison.OrdinalIgnoreCase);

            string[] forbiddenJargon = ["keychain", "sqlcipher", "vault", "sqlite", "argon2", "archive", "start fresh"];
            foreach (var term in forbiddenJargon)
            {
                Assert.DoesNotContain(term, issue.ErrorTitle, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(term, issue.ErrorSummary, StringComparison.OrdinalIgnoreCase);
            }

            // 4. Wave 36 zero-garbage recovery: NO recovery-archives/ folder is ever created!
            Assert.False(Directory.Exists(Path.Combine(tempRoot, "recovery-archives")));
            File.Delete(kdfPath);
            File.Delete(dbPath);

            // Workspace is now clean and routes directly to Wave 33 FirstRun Visual Onboarding!
            Assert.Null(FoliumStartupRecoveryCoordinator.EvaluateWorkspaceHealth(tempRoot, stateDir, dbPath));
            Assert.Equal(FoliumStartupPhase.FirstRun, afterResetReloaded.EvaluateStartupPhase());
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Wave35_And_Wave36_ZeroLoss_ZeroGarbage_SqlCipher_Migrations_RollbackRestore_Downgrade_And_Rekey_Work()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-wave36-db-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        var dbPath = Path.Combine(tempRoot, FoliumStartupRecoveryCoordinator.DefaultVaultFileName);

        try
        {
            var engine = new FoliumCredentialEngine();
            var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);
            var vault = new FoliumVaultStore(dbPath, "wave36-initial-passphrase-2027");

            // 1. Automatic forward migration 0 -> v2 with DeleteTemporarySnapshotAfterVerifiedSuccess=true (ZERO leftover snapshots!)
            var initReport = await vault.InitializeWithMigrationReportAsync(ct);
            Assert.Equal(FoliumVaultMigrationOutcome.Migrated, initReport.Outcome);
            Assert.Equal(0, initReport.InitialSchemaVersion);
            Assert.Equal(FoliumVaultStore.CurrentSchemaVersion, initReport.FinalSchemaVersion);
            Assert.Equal([1, 2], initReport.AppliedVersions);
            Assert.True(initReport.IntegrityCheckPassed);
            Assert.Null(initReport.PreMigrationSnapshotPath);
            Assert.False(string.IsNullOrWhiteSpace(initReport.PreMigrationSnapshotSha384));
            Assert.False(Directory.Exists(vault.SnapshotDirectory));

            await vault.UpsertIdentityAsync(fixture.HolderProfile, ct);
            foreach (var cred in fixture.HolderCredentials)
            {
                var res = engine.VerifyCredentialOffline(cred);
                await vault.UpsertCredentialAsync(cred, res.Status, ct);
            }

            // 2. Re-running migrations when already at v2 is a clean UpToDate no-op with ZERO leftover dirs
            var upToDateReport = await vault.InitializeWithMigrationReportAsync(ct);
            Assert.Equal(FoliumVaultMigrationOutcome.UpToDate, upToDateReport.Outcome);
            Assert.Equal(FoliumVaultStore.CurrentSchemaVersion, upToDateReport.FinalSchemaVersion);
            Assert.False(Directory.Exists(vault.SnapshotDirectory));

            // 3. Failed v3 migration MUST roll back & restore pre-migration snapshot with ZERO data loss!
            var failingMigrations = FoliumVaultStore.CreateCanonicalMigrations().Concat(
            [
                new InnvtSqlMigration(
                    targetVersion: 3,
                    name: "003_simulated_broken_upgrade",
                    description: "Simulates a mid-migration failure to verify automatic zero-loss snapshot restore.",
                    sqlScript: "DELETE FROM proof_credentials; INVALID SQL SYNTAX HERE;"),
            ]).ToArray();

            var failedReport = await vault.RunProtectedMigrationsAsync(failingMigrations, ct);
            Assert.Equal(FoliumVaultMigrationOutcome.RestoredPreMigrationSnapshotAfterFailure, failedReport.Outcome);
            Assert.True(failedReport.RestoredFromSnapshot);
            Assert.True(failedReport.IntegrityCheckPassed);
            Assert.Equal(FoliumVaultStore.CurrentSchemaVersion, failedReport.FinalSchemaVersion);

            var recoveryIssueAfterFail = FoliumStartupRecoveryCoordinator.CreateIssueFromMigrationResult(failedReport, tempRoot);
            Assert.NotNull(recoveryIssueAfterFail);
            Assert.Equal(FoliumStartupRecoveryKind.MigrationFailedRestored, recoveryIssueAfterFail!.Kind);
            Assert.True(recoveryIssueAfterFail.CanRestoreFromBackup);
            Assert.False(string.IsNullOrWhiteSpace(recoveryIssueAfterFail.BackupSummaryPreview));

            // Clean up failed-test snapshot dir before verifying zero-garbage rekey cleanup
            if (Directory.Exists(vault.SnapshotDirectory))
                Directory.Delete(vault.SnapshotDirectory, recursive: true);

            // Confirm ALL data survived intact after automatic restore!
            var reopenedAfterRestore = new FoliumVaultStore(dbPath, "wave36-initial-passphrase-2027");
            var restoredId = await reopenedAfterRestore.LoadPrimaryIdentityAsync(ct);
            Assert.NotNull(restoredId);
            Assert.Equal(fixture.HolderProfile.DidUri, restoredId!.DidUri);
            var restoredHits = await reopenedAfterRestore.SearchCredentialsAsync("Godha", ct: ct);
            Assert.Single(restoredHits);

            // 4. Snapshot-protected SQLCipher re-keying via InnvtDatabaseRekeyCoordinator leaves ZERO leftover snapshots after verified success!
            var rekeyReport = await reopenedAfterRestore.RekeyPassphraseAsync("wave36-rotated-passphrase-2027", ct);
            Assert.True(rekeyReport.IsHealthy, rekeyReport.DiagnosticMessage);
            Assert.True(rekeyReport.IntegrityCheckPassed);
            Assert.Null(rekeyReport.PreMigrationSnapshotPath);
            Assert.False(string.IsNullOrWhiteSpace(rekeyReport.PreMigrationSnapshotSha384));
            Assert.False(Directory.Exists(reopenedAfterRestore.SnapshotDirectory));

            // Old passphrase rejected; new passphrase decrypts exact data!
            var oldPassVault = new FoliumVaultStore(dbPath, "wave36-initial-passphrase-2027");
            await Assert.ThrowsAsync<SqliteException>(() => oldPassVault.InitializeAsync(ct));

            var rotatedVault = new FoliumVaultStore(dbPath, "wave36-rotated-passphrase-2027");
            var rotatedId = await rotatedVault.LoadPrimaryIdentityAsync(ct);
            Assert.NotNull(rotatedId);
            Assert.Equal(fixture.HolderProfile.DidUri, rotatedId!.DidUri);
            Assert.Single(await rotatedVault.SearchCredentialsAsync("Godha", ct: ct));

            // 5. Downgrade protection: schema v99 MUST fail closed with DowngradeDetected -> DowngradeRequired (no Retry, no Restore, zero garbage!)
            var futureMigrations = FoliumVaultStore.CreateCanonicalMigrations().Concat(
            [
                new InnvtSqlMigration(
                    targetVersion: 99,
                    name: "099_future_folium_schema",
                    description: "Simulates a newer Folium version schema to test downgrade protection.",
                    sqlScript: "CREATE TABLE IF NOT EXISTS future_v99_marker (id INTEGER PRIMARY KEY);"),
            ]).ToArray();
            var futureReport = await rotatedVault.RunProtectedMigrationsAsync(futureMigrations, ct);
            Assert.Equal(FoliumVaultMigrationOutcome.Migrated, futureReport.Outcome);
            Assert.Equal(99, futureReport.FinalSchemaVersion);
            Assert.False(Directory.Exists(rotatedVault.SnapshotDirectory));

            var olderClientVault = new FoliumVaultStore(dbPath, "wave36-rotated-passphrase-2027");
            var downgradeReport = await olderClientVault.InitializeWithMigrationReportAsync(ct);
            Assert.Equal(FoliumVaultMigrationOutcome.DowngradeDetected, downgradeReport.Outcome);
            Assert.Equal(99, downgradeReport.InitialSchemaVersion);

            var downgradeIssue = FoliumStartupRecoveryCoordinator.CreateIssueFromMigrationResult(downgradeReport, tempRoot);
            Assert.NotNull(downgradeIssue);
            Assert.Equal(FoliumStartupRecoveryKind.DowngradeRequired, downgradeIssue!.Kind);
            Assert.False(downgradeIssue.CanRetry);
            Assert.False(downgradeIssue.CanRestoreFromBackup);
            Assert.False(Directory.Exists(Path.Combine(tempRoot, "recovery-archives")));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Wave35_CustodyUpgradeMasterKeyProvider_Promotes_Local0600_To_OsKeychain_With_Zero_Secret_Loss()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-wave35-custody-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Ad-hoc build stores a protected secret using Local0600MasterKeyProvider
            using var adHocStorage = FoliumKeyCustodyCoordinator.CreateSecureStorage(tempRoot, osCustodyProvider: null);
            await adHocStorage.SetAsync("folium.holder.backup.key.ref", "sovereign-key-continuity-2027");
            Assert.Equal("sovereign-key-continuity-2027", await adHocStorage.GetAsync("folium.holder.backup.key.ref"));

            var custodyDir = Path.Combine(tempRoot, FoliumKeyCustodyCoordinator.CustodyFolderName);
            var legacyKeyFile = new Local0600MasterKeyProvider(custodyDir, InnvtSecureStorageCustodyMode.MacOsAdHocLocal0600).KeyFilePath;
            Assert.True(File.Exists(legacyKeyFile));

            // 2. Upgrade to Team-ID signed OS custody: CustodyUpgradeMasterKeyProvider promotes exact 32B KEK atomically!
            var mockOsProvider = new InMemoryCustodyTransferProvider(InnvtSecureStorageCustodyMode.MacOsDataProtectionKeychain);
            using var upgradedStorage = FoliumKeyCustodyCoordinator.CreateSecureStorage(tempRoot, osCustodyProvider: mockOsProvider);

            var readAfterUpgrade = await upgradedStorage.GetAsync("folium.holder.backup.key.ref");
            Assert.Equal("sovereign-key-continuity-2027", readAfterUpgrade);
            Assert.True(mockOsProvider.HasStoredKey);
            Assert.False(File.Exists(legacyKeyFile));
            Assert.True(File.Exists(FoliumKeyCustodyCoordinator.ResolveUpgradeMarkerPath(tempRoot)));

            // 3. Subsequent launches read cleanly from OS custody with zero data loss
            using var thirdLaunchStorage = FoliumKeyCustodyCoordinator.CreateSecureStorage(tempRoot, osCustodyProvider: mockOsProvider);
            Assert.Equal("sovereign-key-continuity-2027", await thirdLaunchStorage.GetAsync("folium.holder.backup.key.ref"));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void Wave37_OnboardingContent_TermsHighlights_LegalUrl_And_NonContradictoryCopy_Are_Valid()
    {
        Assert.Equal("https://folium.innvt.in/terms", FoliumOnboardingContent.FullTermsUrl);
        Assert.Equal(4, FoliumOnboardingContent.TermsHighlights.Count);
        Assert.All(FoliumOnboardingContent.TermsHighlights, h =>
        {
            Assert.False(string.IsNullOrWhiteSpace(h.IconGlyph));
            Assert.False(string.IsNullOrWhiteSpace(h.Title));
            Assert.False(string.IsNullOrWhiteSpace(h.Summary));
        });

        Assert.Contains("https://folium.innvt.in/terms", FoliumOnboardingContent.FullAgreementText, StringComparison.Ordinal);
        Assert.Contains("Innvt One", FoliumOnboardingContent.FullAgreementText, StringComparison.Ordinal);
        Assert.DoesNotContain("Pre-Release Template", FoliumOnboardingContent.FullAgreementText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Private & Offline", FoliumOnboardingContent.WelcomeSubtitle + FoliumOnboardingContent.TermsSummary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("100% offline", FoliumOnboardingContent.WelcomeSubtitle + FoliumOnboardingContent.FullAgreementText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("never uses servers", FoliumOnboardingContent.FullAgreementText, StringComparison.OrdinalIgnoreCase);

        foreach (var highlight in FoliumOnboardingContent.CurrentRelease.Highlights)
        {
            Assert.DoesNotContain("100% offline", highlight.UserBenefit, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task Wave38_LiveBackupDestinationMigration_SQLCipherSnapshot_Conflict_Guards_And_CrashRecovery_Work()
    {
        var ct = TestContext.Current.CancellationToken;
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-wave38-mig-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        var cloudA = Path.Combine(tempRoot, "CloudA-GoogleDrive");
        var cloudB = Path.Combine(tempRoot, "CloudB-OneDrive");
        var customDir = Path.Combine(tempRoot, "ExternalDrive-Custom");
        Directory.CreateDirectory(stateDir);
        Directory.CreateDirectory(cloudA);
        Directory.CreateDirectory(cloudB);
        Directory.CreateDirectory(customDir);

        const string vaultPass = "wave38-strong-workspace-passphrase-2027";
        const string foreignPass = "different-workspace-key-passphrase-2027";

        try
        {
            var coord = new FoliumOnboardingCoordinator(stateDir, localBackupFallbackRoot: tempRoot, currentAppVersion: "0.1.0");
            coord.CompleteOnboarding(InnvtBackupProvider.LocalOnly, null, InnvtBackupCadence.Daily);

            // 1. Live vault directory & Local backup root MUST be strictly disjoint siblings (<root>/vault vs <root>/backups)
            Assert.NotEqual(coord.LiveVaultDirectory, coord.LocalBackupRootDirectory);
            Assert.DoesNotContain(coord.LiveVaultDirectory + Path.DirectorySeparatorChar, coord.LocalBackupRootDirectory, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(coord.LocalBackupRootDirectory + Path.DirectorySeparatorChar, coord.LiveVaultDirectory, StringComparison.OrdinalIgnoreCase);

            // Seed real encrypted SQLCipher vault in LiveVaultDirectory
            var engine = new FoliumCredentialEngine();
            var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);
            var liveDbPath = Path.Combine(coord.LiveVaultDirectory, FoliumBackupSnapshotTransferAdapter.VaultFileName);
            var liveVault = new FoliumVaultStore(liveDbPath, vaultPass);
            await liveVault.InitializeAsync(ct);
            await liveVault.UpsertIdentityAsync(fixture.HolderProfile, ct);
            foreach (var cred in fixture.HolderCredentials)
            {
                var verdict = engine.VerifyCredentialOffline(cred);
                await liveVault.UpsertCredentialAsync(cred, verdict.Status, ct);
            }

            // 2. Seed an initial LocalOnly backup, then move LocalOnly -> CloudA (GoogleDrive) with RemoveAfterVerifiedCommit
            using var migCoord = coord.CreateBackupMigrationCoordinator(vaultPass);
            var localBackupDir = coord.ResolveBackupDirectoryFor(InnvtBackupProvider.LocalOnly);
            var seedLocalReq = new InnvtBackupMigrationRequest
            {
                AppId = FoliumOnboardingContent.ApplicationId,
                AppVersion = "0.1.0",
                DatabaseSchemaVersion = FoliumVaultStore.CurrentSchemaVersion,
                KeyFingerprintSha256 = FoliumBackupSnapshotTransferAdapter.ComputeKeyFingerprintSha256(vaultPass),
                LiveVaultDirectory = coord.LiveVaultDirectory,
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.LocalOnly, Path.Combine(tempRoot, "UnusedSeedSource"), InnvtBackupCadence.Daily),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.LocalOnly, localBackupDir, InnvtBackupCadence.Daily),
                OldDisposition = InnvtBackupOldDestinationDisposition.KeepOldCopy,
                FreeSpaceSafetyBufferBytes = 1024,
            };
            var resSeedLocal = await migCoord.MigrateAsync(seedLocalReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, resSeedLocal.Status);
            Assert.True(File.Exists(Path.Combine(localBackupDir, InnvtBackupArchiveManifest.FileName)));
            Assert.True(File.Exists(Path.Combine(localBackupDir, FoliumBackupSnapshotTransferAdapter.VaultFileName)));

            var toCloudAReq = coord.CreateBackupMigrationRequest(
                vaultPassphrase: vaultPass,
                targetProvider: InnvtBackupProvider.GoogleDrive,
                targetCustomPath: null,
                targetCadence: InnvtBackupCadence.Daily,
                oldDisposition: InnvtBackupOldDestinationDisposition.RemoveAfterVerifiedCommit,
                explicitTargetDirectory: cloudA,
                freeSpaceSafetyBufferBytes: 1024);

            var resA = await migCoord.MigrateAsync(toCloudAReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, resA.Status);
            Assert.NotNull(resA.CommittedManifest);
            Assert.Equal(InnvtBackupProvider.GoogleDrive, coord.CurrentState.BackupProvider);
            Assert.True(File.Exists(Path.Combine(cloudA, InnvtBackupArchiveManifest.FileName)));
            Assert.True(File.Exists(Path.Combine(cloudA, FoliumBackupSnapshotTransferAdapter.VaultFileName)));
            Assert.True(File.Exists(Path.Combine(cloudA, FoliumBackupSnapshotTransferAdapter.KdfSidecarFileName)));
            Assert.False(File.Exists(Path.Combine(cloudA, FoliumBackupSnapshotTransferAdapter.VaultFileName + "-wal")));
            Assert.False(File.Exists(Path.Combine(cloudA, FoliumBackupSnapshotTransferAdapter.VaultFileName + "-shm")));
            // Old LocalOnly backup artifacts cleaned up, while live SQLCipher vault remains 100% untouched!
            Assert.False(File.Exists(Path.Combine(localBackupDir, InnvtBackupArchiveManifest.FileName)));
            Assert.False(File.Exists(Path.Combine(localBackupDir, FoliumBackupSnapshotTransferAdapter.VaultFileName)));
            Assert.True(File.Exists(liveDbPath));

            // 3. CloudA -> CloudB (OneDrive) with KeepOldCopy (both destinations stay intact!)
            var toCloudBReq = new InnvtBackupMigrationRequest
            {
                AppId = FoliumOnboardingContent.ApplicationId,
                AppVersion = "0.1.0",
                DatabaseSchemaVersion = FoliumVaultStore.CurrentSchemaVersion,
                KeyFingerprintSha256 = FoliumBackupSnapshotTransferAdapter.ComputeKeyFingerprintSha256(vaultPass),
                LiveVaultDirectory = coord.LiveVaultDirectory,
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.GoogleDrive, cloudA, InnvtBackupCadence.Daily),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.OneDrive, cloudB, InnvtBackupCadence.Weekly),
                OldDisposition = InnvtBackupOldDestinationDisposition.KeepOldCopy,
                FreeSpaceSafetyBufferBytes = 1024,
                CommitPreferenceAsync = (ep, _) =>
                {
                    coord.UpdateBackupPreference(ep.Provider, ep.CustomPath, ep.Cadence);
                    return Task.CompletedTask;
                },
            };
            var resB = await migCoord.MigrateAsync(toCloudBReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, resB.Status);
            Assert.Equal(InnvtBackupProvider.OneDrive, coord.CurrentState.BackupProvider);
            Assert.True(File.Exists(Path.Combine(cloudA, FoliumBackupSnapshotTransferAdapter.VaultFileName)));
            Assert.True(File.Exists(Path.Combine(cloudB, FoliumBackupSnapshotTransferAdapter.VaultFileName)));

            // 4. Target conflict resolution (CloudB -> CloudA which already has a verified matching-key backup):
            var conflictPromptReq = toCloudBReq with
            {
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.OneDrive, cloudB, InnvtBackupCadence.Weekly),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.GoogleDrive, cloudA, InnvtBackupCadence.Daily),
                ConflictResolution = InnvtBackupTargetConflictResolution.Prompt,
            };
            var resConflict = await migCoord.MigrateAsync(conflictPromptReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.TargetBackupConflict, resConflict.Status);
            Assert.NotNull(resConflict.Conflict);
            Assert.True(resConflict.Conflict!.IsVerifiedIntact);
            Assert.True(resConflict.Conflict.KeyFingerprintMatches);

            // 4b. Cancel leaves OneDrive active
            var resCancel = await migCoord.MigrateAsync(
                conflictPromptReq with { ConflictResolution = InnvtBackupTargetConflictResolution.Cancel },
                cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Cancelled, resCancel.Status);
            Assert.Equal(InnvtBackupProvider.OneDrive, coord.CurrentState.BackupProvider);

            // 4c. RestoreFromExistingTarget restores verified backup into live vault cleanly
            var resRestore = await migCoord.MigrateAsync(
                conflictPromptReq with { ConflictResolution = InnvtBackupTargetConflictResolution.RestoreFromExistingTarget },
                cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, resRestore.Status);
            Assert.Equal(InnvtBackupProvider.GoogleDrive, coord.CurrentState.BackupProvider);

            // 4d. Foreign-key target backup rejects Restore (KeyFingerprintMismatch) and allows OverwriteTargetWithCurrent
            using var foreignCoord = coord.CreateBackupMigrationCoordinator(foreignPass);
            var foreignLiveDir = Path.Combine(tempRoot, "ForeignLiveVault");
            var foreignBackupReq = new InnvtBackupMigrationRequest
            {
                AppId = FoliumOnboardingContent.ApplicationId,
                AppVersion = "0.1.0",
                DatabaseSchemaVersion = FoliumVaultStore.CurrentSchemaVersion,
                KeyFingerprintSha256 = FoliumBackupSnapshotTransferAdapter.ComputeKeyFingerprintSha256(foreignPass),
                LiveVaultDirectory = foreignLiveDir,
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.LocalOnly, Path.Combine(tempRoot, "ForeignLocal"), InnvtBackupCadence.Daily),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.CustomFolder, customDir, InnvtBackupCadence.Daily, customDir),
                OldDisposition = InnvtBackupOldDestinationDisposition.KeepOldCopy,
                FreeSpaceSafetyBufferBytes = 1024,
            };
            var resForeignSeed = await foreignCoord.MigrateAsync(foreignBackupReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, resForeignSeed.Status);

            var mismatchedRestoreReq = conflictPromptReq with
            {
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.GoogleDrive, cloudA, InnvtBackupCadence.Daily),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.CustomFolder, customDir, InnvtBackupCadence.Daily, customDir),
                ConflictResolution = InnvtBackupTargetConflictResolution.RestoreFromExistingTarget,
            };
            var resMismatch = await migCoord.MigrateAsync(mismatchedRestoreReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.KeyFingerprintMismatch, resMismatch.Status);

            var resOverwrite = await migCoord.MigrateAsync(
                mismatchedRestoreReq with { ConflictResolution = InnvtBackupTargetConflictResolution.OverwriteTargetWithCurrent },
                cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, resOverwrite.Status);
            Assert.Equal(InnvtBackupProvider.CustomFolder, coord.CurrentState.BackupProvider);

            // 5. Edge-case guards: nested live-vault path, .icloud stub, insufficient free space
            var nestedReq = toCloudBReq with
            {
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.CustomFolder, customDir, InnvtBackupCadence.Daily, customDir),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.CustomFolder, Path.Combine(coord.LiveVaultDirectory, "nested"), InnvtBackupCadence.Daily),
            };
            var resNested = await migCoord.MigrateAsync(nestedReq, cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.InvalidNestedOrLiveVaultPath, resNested.Status);

            var stubSourceDir = Path.Combine(tempRoot, "StubSource");
            Directory.CreateDirectory(stubSourceDir);
            File.WriteAllText(Path.Combine(stubSourceDir, ".folium-vault.db.icloud"), "placeholder");
            var stubTargetDir = Path.Combine(tempRoot, "StubTarget");
            Directory.CreateDirectory(stubTargetDir);
            var resStub = await migCoord.MigrateAsync(
                toCloudBReq with
                {
                    Source = new InnvtBackupEndpoint(InnvtBackupProvider.AppleICloudDrive, stubSourceDir, InnvtBackupCadence.Daily),
                    Target = new InnvtBackupEndpoint(InnvtBackupProvider.LocalOnly, stubTargetDir, InnvtBackupCadence.Daily),
                },
                cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.SourceCloudFilesNotDownloaded, resStub.Status);

            using var lowSpaceCoord = coord.CreateBackupMigrationCoordinator(vaultPass, probe: new LowSpaceTestProbe(512L));
            var lowSpaceTarget = Path.Combine(tempRoot, "LowSpaceTarget");
            Directory.CreateDirectory(lowSpaceTarget);
            var resLowSpace = await lowSpaceCoord.MigrateAsync(
                toCloudBReq with
                {
                    Source = new InnvtBackupEndpoint(InnvtBackupProvider.CustomFolder, customDir, InnvtBackupCadence.Daily, customDir),
                    Target = new InnvtBackupEndpoint(InnvtBackupProvider.LocalOnly, lowSpaceTarget, InnvtBackupCadence.Daily),
                    FreeSpaceSafetyBufferBytes = 1024 * 1024,
                },
                cancellationToken: ct);
            Assert.Equal(InnvtBackupMigrationStatus.InsufficientSpace, resLowSpace.Status);

            // 6. Crash recovery: RecoverInterruptedBackupMigrationAsync cleans orphaned staging & restores aside files
            var interruptedTarget = Path.Combine(tempRoot, "InterruptedTarget");
            var orphanStaging = Path.Combine(interruptedTarget, ".innvt-migration-staging-deadbeef");
            var orphanAside = Path.Combine(interruptedTarget, ".innvt-migration-prev-deadbeef");
            Directory.CreateDirectory(orphanStaging);
            Directory.CreateDirectory(orphanAside);
            File.WriteAllText(Path.Combine(orphanStaging, "partial.tmp"), "incomplete");
            File.WriteAllText(Path.Combine(orphanAside, "prior.enc"), "intact-prior");

            var journalStore = new FileBackupMigrationJournalStore(stateDir);
            await journalStore.SaveAsync(new InnvtBackupMigrationJournalEntry
            {
                MigrationId = "deadbeef",
                Stage = InnvtBackupMigrationStage.Staged,
                Source = new InnvtBackupEndpoint(InnvtBackupProvider.CustomFolder, customDir, InnvtBackupCadence.Daily, customDir),
                Target = new InnvtBackupEndpoint(InnvtBackupProvider.LocalOnly, interruptedTarget, InnvtBackupCadence.Daily),
                StagingDirectoryPath = orphanStaging,
                BackupAsideDirectoryPath = orphanAside,
                Disposition = InnvtBackupOldDestinationDisposition.RemoveAfterVerifiedCommit,
                UpdatedUtc = DateTimeOffset.UtcNow,
            }, ct);

            var recoveryReport = await coord.RecoverInterruptedBackupMigrationAsync(vaultPass, ct);
            Assert.True(recoveryReport.FoundInterruptedMigration);
            Assert.Equal(InnvtBackupMigrationStatus.Succeeded, recoveryReport.Status);
            Assert.False(Directory.Exists(orphanStaging));
            Assert.False(Directory.Exists(orphanAside));
            Assert.True(File.Exists(Path.Combine(interruptedTarget, "prior.enc")));
            Assert.Null(await journalStore.LoadAsync(ct));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    private sealed class LowSpaceTestProbe(long availableBytes) : IBackupDestinationProbe
    {
        public string NormalizeCanonicalPath(string path) => FileSystemBackupDestinationProbe.Instance.NormalizeCanonicalPath(path);

        public Task<InnvtBackupDestinationProbeResult> ProbeWriteAccessAsync(string targetDirectory, CancellationToken cancellationToken) =>
            Task.FromResult(new InnvtBackupDestinationProbeResult(
                IsReachable: true,
                IsWritable: true,
                CanonicalDirectoryPath: NormalizeCanonicalPath(targetDirectory),
                AvailableFreeBytes: availableBytes));

        public Task<IReadOnlyList<string>> DetectUnhydratedCloudStubsAsync(string directory, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());

        public long? TryGetAvailableFreeSpaceBytes(string targetDirectory) => availableBytes;
    }

    private sealed class InMemoryCustodyTransferProvider(InnvtSecureStorageCustodyMode mode) : ICustodyTransferMasterKeyProvider
    {
        private byte[]? _key;

        public InnvtSecureStorageCustodyMode CustodyMode => mode;
        public bool HasStoredKey => _key is not null;

        public MasterKeyOutcome TryReadMasterKey(InnvtAppIdentity identity, string accountName) =>
            _key is null ? MasterKeyOutcome.NotFound(mode) : MasterKeyOutcome.Success(_key, mode);

        public MasterKeyOutcome GetOrCreateMasterKey(InnvtAppIdentity identity, string accountName)
        {
            _key ??= RandomNumberGenerator.GetBytes(MasterKeyOutcome.ExpectedMasterKeyBytes);
            return MasterKeyOutcome.Success(_key, mode);
        }

        public MasterKeyOutcome TryStoreExistingMasterKey(InnvtAppIdentity identity, string accountName, ReadOnlySpan<byte> masterKey)
        {
            _key = masterKey.ToArray();
            return MasterKeyOutcome.Success(_key, mode);
        }

        public bool TryDeleteMasterKey(InnvtAppIdentity identity, string accountName, out MasterKeyCustodyStatus status, out int osStatus)
        {
            _key = null;
            status = MasterKeyCustodyStatus.Success;
            osStatus = 0;
            return true;
        }
    }
}
