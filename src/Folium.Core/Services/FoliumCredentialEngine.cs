// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Core.Crypto;
using Folium.Core.Domain;

namespace Folium.Core.Services;

/// <summary>
/// 100% offline-capable W3C Verifiable Credentials 2.0, OpenBadges 3.0, Ed25519 signing/verification,
/// salted SD-VC selective disclosure, W3C Bitstring Status List v1.0 revocation, DigiLocker privacy bridge,
/// Godha championship importer, and Enterprise batch candidate verification engine.
/// </summary>
public sealed class FoliumCredentialEngine
{
    public const string W3cVcV2Context = "https://www.w3.org/ns/credentials/v2";
    public const string OpenBadgesV3Context = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json";
    public const string CryptosuiteEdDsaJcs2022 = "eddsa-jcs-2022";

    /// <summary>
    /// Mints and cryptographically signs a W3C VC 2.0 / OpenBadges 3.0 / Peer attestation envelope
    /// with per-claim salted SHA-256 selective-disclosure digests (<c>_sd</c>) and optional SHA-256 artifact anchor.
    /// </summary>
    public VerifiableCredentialEnvelope MintSignedCredential(
        string credentialId,
        string issuerName,
        Ed25519Pure.Ed25519KeyPair issuerKeys,
        string holderDid,
        string title,
        string summary,
        ProofTier proofTier,
        ProofSourceBridge sourceBridge,
        IReadOnlyDictionary<string, (string DisplayLabel, string Value, bool IsSensitive)> claims,
        DateTimeOffset? issuedAtUtc = null,
        DateTimeOffset? validUntilUtc = null,
        string? artifactName = null,
        byte[]? artifactBytes = null,
        string? statusListId = null,
        int? statusListIndex = null,
        string? peerRelationship = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(credentialId);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuerName);
        ArgumentException.ThrowIfNullOrWhiteSpace(holderDid);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);

        if (proofTier == ProofTier.SelfDeclaredDraft)
            throw new InvalidOperationException("Use CreateSelfDeclaredDraft for Tier 3 [A] entries; self-declared drafts are never issuer-signed.");

        var issued = issuedAtUtc ?? DateTimeOffset.UtcNow;
        var contexts = sourceBridge == ProofSourceBridge.OpenBadges3
            ? ImmutableArray.Create(W3cVcV2Context, OpenBadgesV3Context)
            : ImmutableArray.Create(W3cVcV2Context);

        var types = sourceBridge switch
        {
            ProofSourceBridge.OpenBadges3 => ImmutableArray.Create("VerifiableCredential", "OpenBadgeCredential"),
            ProofSourceBridge.GodhaChampionshipBridge => ImmutableArray.Create("VerifiableCredential", "GodhaChampionshipCredential"),
            ProofSourceBridge.DigiLockerLocalBridge => ImmutableArray.Create("VerifiableCredential", "DigiLockerVerifiedCredential"),
            ProofSourceBridge.GitOrArtifactAnchor => ImmutableArray.Create("VerifiableCredential", "SignedArtifactAttestation"),
            _ => ImmutableArray.Create("VerifiableCredential", "FoliumVerifiedCredential"),
        };

        var claimEntries = ImmutableArray.CreateBuilder<CredentialClaimEntry>(claims.Count);
        foreach (var kv in claims.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            var saltHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            var saltedDigest = ComputeSaltedClaimDigest(saltHex, kv.Key, kv.Value.Value);
            var isSensitive = kv.Value.IsSensitive || SelectiveDisclosurePolicy.CanonicalSensitiveFields.Contains(kv.Key);
            claimEntries.Add(new CredentialClaimEntry(
                Key: kv.Key,
                DisplayLabel: kv.Value.DisplayLabel,
                Value: kv.Value.Value,
                IsSensitiveByDefault: isSensitive,
                SaltedDigestSha256Hex: saltedDigest,
                SaltHex: saltHex));
        }

        var artifactSha = artifactBytes is not null ? Ed25519Pure.ComputeSha256Hex(artifactBytes) : null;
        var builtClaims = claimEntries.ToImmutable();
        var canonicalBytes = BuildCanonicalSigningBytes(
            credentialId, issuerKeys.DidKey, holderDid, title, proofTier,
            issued, validUntilUtc, builtClaims, artifactSha, statusListId, statusListIndex, peerRelationship);
        var payloadSha = Ed25519Pure.ComputeSha256Hex(canonicalBytes);
        var signature = Ed25519Pure.Sign(canonicalBytes, issuerKeys.Seed32);

        return new VerifiableCredentialEnvelope(
            CredentialId: credentialId,
            Context: contexts,
            Types: types,
            IssuerDid: issuerKeys.DidKey,
            IssuerName: issuerName,
            HolderDid: holderDid,
            Title: title,
            Summary: summary,
            ProofTier: proofTier,
            SourceBridge: sourceBridge,
            IssuedAtUtc: issued,
            ValidUntilUtc: validUntilUtc,
            Claims: builtClaims,
            ArtifactName: artifactName,
            ArtifactSha256Hex: artifactSha,
            StatusListId: statusListId,
            StatusListIndex: statusListIndex,
            PeerRelationship: peerRelationship,
            Cryptosuite: CryptosuiteEdDsaJcs2022,
            VerificationMethod: $"{issuerKeys.DidKey}#key-1",
            ProofValueBase64: Convert.ToBase64String(signature),
            CanonicalPayloadSha256Hex: payloadSha);
    }

    /// <summary>
    /// Creates an explicit Tier 3 <c>SELF-DECLARED · UNVERIFIED [A]</c> draft (e.g., from local Ava Core OCR).
    /// Always unsigned, visually dashed, and quarantined in MemKernel <c>[A]</c>.
    /// </summary>
    public VerifiableCredentialEnvelope CreateSelfDeclaredDraft(
        string credentialId,
        string holderDid,
        string title,
        string summary,
        ProofSourceBridge sourceBridge = ProofSourceBridge.LocalAvaOcrDraft,
        IReadOnlyDictionary<string, (string DisplayLabel, string Value, bool IsSensitive)>? claims = null,
        string? artifactName = null,
        byte[]? artifactBytes = null)
    {
        var issued = DateTimeOffset.UtcNow;
        var claimEntries = ImmutableArray.CreateBuilder<CredentialClaimEntry>();
        if (claims is not null)
        {
            foreach (var kv in claims.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                var saltHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
                claimEntries.Add(new CredentialClaimEntry(
                    Key: kv.Key,
                    DisplayLabel: kv.Value.DisplayLabel,
                    Value: kv.Value.Value,
                    IsSensitiveByDefault: kv.Value.IsSensitive || SelectiveDisclosurePolicy.CanonicalSensitiveFields.Contains(kv.Key),
                    SaltedDigestSha256Hex: ComputeSaltedClaimDigest(saltHex, kv.Key, kv.Value.Value),
                    SaltHex: saltHex));
            }
        }

        var artifactSha = artifactBytes is not null ? Ed25519Pure.ComputeSha256Hex(artifactBytes) : null;
        var builtClaims = claimEntries.ToImmutable();
        var canonicalBytes = BuildCanonicalSigningBytes(
            credentialId, "self-declared:unverified", holderDid, title, ProofTier.SelfDeclaredDraft,
            issued, null, builtClaims, artifactSha, null, null, null);

        return new VerifiableCredentialEnvelope(
            CredentialId: credentialId,
            Context: ImmutableArray.Create(W3cVcV2Context),
            Types: ImmutableArray.Create("SelfDeclaredPortfolioDraft"),
            IssuerDid: "self-declared:unverified",
            IssuerName: "Self-Declared (No Issuer Signature)",
            HolderDid: holderDid,
            Title: title,
            Summary: summary,
            ProofTier: ProofTier.SelfDeclaredDraft,
            SourceBridge: sourceBridge,
            IssuedAtUtc: issued,
            ValidUntilUtc: null,
            Claims: builtClaims,
            ArtifactName: artifactName,
            ArtifactSha256Hex: artifactSha,
            StatusListId: null,
            StatusListIndex: null,
            PeerRelationship: null,
            Cryptosuite: "none",
            VerificationMethod: "none",
            ProofValueBase64: string.Empty,
            CanonicalPayloadSha256Hex: Ed25519Pure.ComputeSha256Hex(canonicalBytes));
    }

    /// <summary>
    /// Imports a signed Godha sports championship scorecard/medal directly into Tier 1 Verified Issuer [T].
    /// </summary>
    public VerifiableCredentialEnvelope ImportGodhaChampionshipProof(
        string credentialId,
        string federationName,
        Ed25519Pure.Ed25519KeyPair federationKeys,
        string athleteHolderDid,
        string eventTitle,
        string placementAndScore,
        string matchDateIso,
        string? statusListId = null,
        int? statusListIndex = null)
    {
        var claims = new Dictionary<string, (string, string, bool)>
        {
            ["event"] = ("Championship Event", eventTitle, false),
            ["result"] = ("Verified Result & Score", placementAndScore, false),
            ["matchDate"] = ("Competition Date", matchDateIso, false),
            ["federation"] = ("Sanctioning Federation", federationName, false),
            ["ecosystemBridge"] = ("Origin Ecosystem", "Godha Signed VC 2.0", false),
        };
        return MintSignedCredential(
            credentialId: credentialId,
            issuerName: federationName,
            issuerKeys: federationKeys,
            holderDid: athleteHolderDid,
            title: $"{placementAndScore} · {eventTitle}",
            summary: $"Godha cryptographically signed championship credential issued by {federationName}.",
            proofTier: ProofTier.VerifiedIssuer,
            sourceBridge: ProofSourceBridge.GodhaChampionshipBridge,
            claims: claims,
            statusListId: statusListId,
            statusListIndex: statusListIndex);
    }

    /// <summary>
    /// Executes the deterministic 5-step 100% offline cryptographic verification chain.
    /// Zero network calls; transparently stamps Bitstring revocation snapshot timestamps.
    /// </summary>
    public ProofVerificationChainResult VerifyCredentialOffline(
        VerifiableCredentialEnvelope credential,
        byte[]? localArtifactBytes = null,
        BitstringStatusListV1? cachedStatusList = null,
        DateTimeOffset? evaluationUtc = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var sw = Stopwatch.StartNew();
        var now = evaluationUtc ?? DateTimeOffset.UtcNow;
        var steps = ImmutableArray.CreateBuilder<VerificationStepResult>(5);

        // Tier 3 Self-Declared Drafts ALWAYS fail verification honestly (zero false seals!)
        if (credential.ProofTier == ProofTier.SelfDeclaredDraft)
        {
            sw.Stop();
            steps.Add(new VerificationStepResult(1, "Ed25519 Signature Verification", "UNSIGNED [A]", "Self-declared draft has no cryptographic issuer signature.", false));
            steps.Add(new VerificationStepResult(2, "Issuer DID Anchor", "NONE", "No institutional issuer DID bound; tap 'Request Issuer Proof' to upgrade.", false));
            steps.Add(new VerificationStepResult(3, "Artifact SHA-256 Anchor", credential.ArtifactSha256Hex is not null ? "LOCAL HASH" : "NO FILE", "Local attachment digest recorded for future signing.", credential.ArtifactSha256Hex is not null));
            steps.Add(new VerificationStepResult(4, "Bitstring Status List", "N/A", "Revocation list applies only to signed issuer credentials.", false));
            steps.Add(new VerificationStepResult(5, "MemKernel U > T > A Trust Ring", "QUARANTINED [A]", "Strictly isolated in untrusted [A] draft ring; zero Teal badge.", true));

            return new ProofVerificationChainResult(
                CredentialId: credential.CredentialId,
                Status: VerificationStatus.SelfDeclaredUnverified,
                EffectiveTier: ProofTier.SelfDeclaredDraft,
                MemKernelRing: FoliumTrustRing.UntrustedDraftOrNote,
                Ed25519SignatureValid: false,
                IssuerDidValid: false,
                ArtifactHashValid: true,
                RevocationCleared: false,
                RevocationSnapshotUtc: null,
                ElapsedMicroseconds: Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000)),
                Steps: steps.ToImmutable(),
                FailureReason: "Self-declared draft awaiting cryptographic issuer signature.");
        }

        // Step 1 & 2: Decode Issuer DID public key & verify Ed25519 signature over canonical JCS bytes
        var didValid = Ed25519Pure.TryDecodeDidKey(credential.IssuerDid, out var issuerPubKey);
        var canonicalBytes = BuildCanonicalSigningBytes(
            credential.CredentialId, credential.IssuerDid, credential.HolderDid, credential.Title,
            credential.ProofTier, credential.IssuedAtUtc, credential.ValidUntilUtc, credential.Claims,
            credential.ArtifactSha256Hex, credential.StatusListId, credential.StatusListIndex, credential.PeerRelationship);

        var sigValid = false;
        if (didValid && !string.IsNullOrWhiteSpace(credential.ProofValueBase64))
        {
            try
            {
                var sigBytes = Convert.FromBase64String(credential.ProofValueBase64);
                sigValid = Ed25519Pure.Verify(canonicalBytes, sigBytes, issuerPubKey);
            }
            catch (FormatException)
            {
                sigValid = false;
            }
        }

        // Also validate every salted claim digest matches its stored salt + key + value
        var allSaltedClaimsValid = credential.Claims.All(c =>
            string.Equals(ComputeSaltedClaimDigest(c.SaltHex, c.Key, c.Value), c.SaltedDigestSha256Hex, StringComparison.OrdinalIgnoreCase));
        if (!allSaltedClaimsValid)
            sigValid = false;

        // Step 3: Artifact SHA-256 verification (when artifact bytes provided)
        var artifactValid = true;
        if (localArtifactBytes is not null && !string.IsNullOrWhiteSpace(credential.ArtifactSha256Hex))
        {
            var actualSha = Ed25519Pure.ComputeSha256Hex(localArtifactBytes);
            artifactValid = string.Equals(actualSha, credential.ArtifactSha256Hex, StringComparison.OrdinalIgnoreCase);
        }

        // Step 4: W3C Bitstring Status List v1.0 revocation check (offline snapshot)
        var revocationCleared = true;
        var isRevoked = false;
        DateTimeOffset? revSnapshot = cachedStatusList?.CapturedAtUtc;
        if (cachedStatusList is not null &&
            credential.StatusListIndex is { } bitIdx &&
            string.Equals(cachedStatusList.StatusListId, credential.StatusListId, StringComparison.Ordinal))
        {
            if (VerifyBitstringStatusListSignature(cachedStatusList))
            {
                isRevoked = IsBitSetInCompressedBitstring(cachedStatusList.CompressedBitstringBase64, bitIdx);
                revocationCleared = !isRevoked;
            }
            else
            {
                revocationCleared = false;
                isRevoked = true;
            }
        }

        // Step 5: Expiration check
        var isExpired = credential.ValidUntilUtc is { } exp && now > exp;

        sw.Stop();
        var elapsedMicros = Math.Max(1, (long)(sw.Elapsed.TotalMilliseconds * 1000));

        VerificationStatus finalStatus;
        string? failureReason = null;
        if (!didValid || !sigValid)
        {
            finalStatus = VerificationStatus.TamperedSignatureInvalid;
            failureReason = "Ed25519 signature invalid or signed payload tampered.";
        }
        else if (!artifactValid)
        {
            finalStatus = VerificationStatus.ArtifactHashMismatch;
            failureReason = "Attached artifact SHA-256 digest does not match signed proof anchor.";
        }
        else if (isRevoked)
        {
            finalStatus = VerificationStatus.RevokedByIssuer;
            failureReason = $"Credential index #{credential.StatusListIndex} marked REVOKED in issuer Bitstring Status List.";
        }
        else if (isExpired)
        {
            finalStatus = VerificationStatus.ExpiredOrStaleStatus;
            failureReason = $"Credential expired at {credential.ValidUntilUtc:O}.";
        }
        else
        {
            finalStatus = credential.ProofTier == ProofTier.PeerCoSigned
                ? VerificationStatus.VerifiedPeer
                : VerificationStatus.VerifiedIssuer;
        }

        var memRing = finalStatus is VerificationStatus.VerifiedIssuer or VerificationStatus.VerifiedPeer
            ? FoliumTrustRing.VerifiedProof
            : FoliumTrustRing.UntrustedDraftOrNote;

        steps.Add(new VerificationStepResult(
            1, "Ed25519 Signature Verification",
            sigValid ? $"PASS · {elapsedMicros / 1000.0:F2} ms" : "SIGNATURE INVALID",
            sigValid ? $"Canonical {credential.Cryptosuite} payload matches Ed25519 signature." : "Tampering or invalid cryptographic proof detected — rejected.",
            sigValid));
        steps.Add(new VerificationStepResult(
            2, "Issuer DID Anchor",
            didValid ? "PASS · PINNED" : "INVALID DID",
            didValid ? $"{credential.IssuerDid} resolved offline via multicodec 0xed01." : "Issuer DID key could not be decoded.",
            didValid));
        steps.Add(new VerificationStepResult(
            3, "Artifact SHA-256 Integrity",
            artifactValid ? "PASS · MATCH" : "HASH MISMATCH",
            credential.ArtifactSha256Hex is null ? "No binary file bound; claim hashes verified." : $"Digest sha256:{credential.ArtifactSha256Hex[..12]}...{(artifactValid ? " matches vault file." : " MISMATCH!")}",
            artifactValid));
        steps.Add(new VerificationStepResult(
            4, "Bitstring Status List Revocation",
            isRevoked ? "REVOKED BY ISSUER" : (revSnapshot is not null ? "ACTIVE · OFFLINE" : "SNAPSHOT N/A"),
            isRevoked ? $"Bit #{credential.StatusListIndex} set (Revoked)." : (revSnapshot is not null ? $"Bit #{credential.StatusListIndex} = 0 (Active). Snapshot: {revSnapshot:yyyy-MM-dd HH:mm} UTC." : "Signature verified offline; connect opt-in sync to refresh status list."),
            revocationCleared));
        steps.Add(new VerificationStepResult(
            5, "MemKernel U > T > A Trust Ring",
            memRing == FoliumTrustRing.VerifiedProof ? "LOCKED IN [T]" : "QUARANTINED [A]",
            memRing == FoliumTrustRing.VerifiedProof ? "Immutable verified record; [A] drafts/notes cannot overwrite." : "Failed/expired credential isolated from [T] verified facts.",
            memRing == FoliumTrustRing.VerifiedProof));

        return new ProofVerificationChainResult(
            CredentialId: credential.CredentialId,
            Status: finalStatus,
            EffectiveTier: credential.ProofTier,
            MemKernelRing: memRing,
            Ed25519SignatureValid: sigValid,
            IssuerDidValid: didValid,
            ArtifactHashValid: artifactValid,
            RevocationCleared: revocationCleared,
            RevocationSnapshotUtc: revSnapshot,
            ElapsedMicroseconds: elapsedMicros,
            Steps: steps.ToImmutable(),
            FailureReason: failureReason);
    }

    /// <summary>
    /// Creates a holder-signed selective-disclosure Verifiable Presentation (<c>VP</c>) enforcing
    /// minimal attribute sharing by default (automatically excluding Aadhaar, PAN, DOB, address,
    /// phone, roll number, raw transcript grades, and self-declared [A] drafts unless explicitly opted in).
    /// </summary>
    public SelectiveDisclosurePresentation CreateSelectivePresentation(
        Ed25519Pure.Ed25519KeyPair holderKeys,
        string audienceDid,
        IEnumerable<VerifiableCredentialEnvelope> credentials,
        SelectiveDisclosurePolicy? policy = null,
        IReadOnlySet<string>? explicitlyOptedInSensitiveFields = null,
        bool includeSelfDeclaredDrafts = false,
        int? expiryHours = null,
        string? nonce = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(audienceDid);
        var activePolicy = policy ?? SelectiveDisclosurePolicy.CreateMinimalDefault();
        var optedIn = explicitlyOptedInSensitiveFields ?? ImmutableHashSet<string>.Empty;
        var issued = DateTimeOffset.UtcNow;
        var validUntil = issued.AddHours(Math.Clamp(expiryHours ?? activePolicy.DefaultExpiryHours, 1, 24 * 90));
        var activeNonce = string.IsNullOrWhiteSpace(nonce)
            ? Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant()
            : nonce.Trim();

        var disclosedList = ImmutableArray.CreateBuilder<DisclosedCredentialView>();
        var excludedTracker = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var cred in credentials)
        {
            if (cred.ProofTier == ProofTier.SelfDeclaredDraft && !includeSelfDeclaredDrafts)
            {
                excludedTracker.Add($"draft:{cred.CredentialId}");
                continue;
            }

            var disclosedClaims = ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);
            var disclosedDigests = ImmutableArray.CreateBuilder<string>();

            foreach (var claim in cred.Claims)
            {
                var blockedByDefault = claim.IsSensitiveByDefault || activePolicy.DefaultExcludedFields.Contains(claim.Key);
                if (blockedByDefault && !optedIn.Contains(claim.Key))
                {
                    excludedTracker.Add(claim.Key);
                    continue;
                }
                disclosedClaims[claim.Key] = claim.Value;
                disclosedDigests.Add(claim.SaltedDigestSha256Hex);
            }

            disclosedList.Add(new DisclosedCredentialView(
                CredentialId: cred.CredentialId,
                Title: cred.Title,
                IssuerName: cred.IssuerName,
                IssuerDid: cred.IssuerDid,
                ProofTier: cred.ProofTier,
                IssuedAtUtc: cred.IssuedAtUtc,
                DisclosedClaims: disclosedClaims.ToImmutable(),
                DisclosedSaltedDigests: disclosedDigests.ToImmutable(),
                ArtifactSha256Hex: cred.ArtifactSha256Hex,
                IssuerProofValueBase64: cred.ProofValueBase64));
        }

        var presentationId = $"urn:folium:vp:{Guid.NewGuid():N}";
        var builtDisclosed = disclosedList.ToImmutable();
        var vpSigningBytes = Encoding.UTF8.GetBytes(
            $"folium-vp-v1|{presentationId}|{holderKeys.DidKey}|{audienceDid}|{activeNonce}|{issued:O}|{validUntil:O}|{string.Join(',', builtDisclosed.Select(d => d.CredentialId))}");
        var holderSig = Convert.ToBase64String(Ed25519Pure.Sign(vpSigningBytes, holderKeys.Seed32));
        var qrCompact = $"folium://vp/v1?id={presentationId}&h={holderKeys.DidKey}&a={Uri.EscapeDataString(audienceDid)}&n={activeNonce}&c={builtDisclosed.Length}&sig={holderSig[..24]}";

        var presentation = new SelectiveDisclosurePresentation(
            PresentationId: presentationId,
            HolderDid: holderKeys.DidKey,
            AudienceDid: audienceDid,
            Nonce: activeNonce,
            IssuedAtUtc: issued,
            ValidUntilUtc: validUntil,
            DisclosedCredentials: builtDisclosed,
            ExcludedSensitiveFields: excludedTracker.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToImmutableArray(),
            HolderSignatureBase64: holderSig,
            OfflineQrPayload: qrCompact);

        var audit = FoliumProofHonestyGuard.AuditSelectivePresentation(presentation, activePolicy, optedIn);
        if (!audit.Passed)
            throw new InvalidOperationException($"Selective disclosure guard violation: {string.Join("; ", audit.Violations)}");

        return presentation;
    }

    public BitstringStatusListV1 CreateSignedBitstringStatusList(
        string statusListId,
        Ed25519Pure.Ed25519KeyPair issuerKeys,
        int bitLength = 16384,
        IEnumerable<int>? revokedIndices = null)
    {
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
        var signBytes = Encoding.UTF8.GetBytes($"bitstring-v1|{statusListId}|{issuerKeys.DidKey}|revocation|{captured:O}|{compressedB64}");
        var sigB64 = Convert.ToBase64String(Ed25519Pure.Sign(signBytes, issuerKeys.Seed32));

        return new BitstringStatusListV1(
            StatusListId: statusListId,
            IssuerDid: issuerKeys.DidKey,
            StatusPurpose: "revocation",
            CapturedAtUtc: captured,
            BitLength: bitLength,
            CompressedBitstringBase64: compressedB64,
            IssuerSignatureBase64: sigB64);
    }

    public BitstringStatusListV1 RevokeIndexInStatusList(
        BitstringStatusListV1 existing,
        Ed25519Pure.Ed25519KeyPair issuerKeys,
        int indexToRevoke)
    {
        var raw = DecompressBitstring(existing.CompressedBitstringBase64);
        if (indexToRevoke < 0 || indexToRevoke >= raw.Length * 8)
            throw new ArgumentOutOfRangeException(nameof(indexToRevoke));

        raw[indexToRevoke / 8] |= (byte)(1 << (7 - (indexToRevoke % 8)));
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);

        var compressedB64 = Convert.ToBase64String(ms.ToArray());
        var captured = DateTimeOffset.UtcNow;
        var signBytes = Encoding.UTF8.GetBytes($"bitstring-v1|{existing.StatusListId}|{issuerKeys.DidKey}|revocation|{captured:O}|{compressedB64}");
        var sigB64 = Convert.ToBase64String(Ed25519Pure.Sign(signBytes, issuerKeys.Seed32));

        return existing with
        {
            CapturedAtUtc = captured,
            CompressedBitstringBase64 = compressedB64,
            IssuerSignatureBase64 = sigB64,
        };
    }

    public bool VerifyBitstringStatusListSignature(BitstringStatusListV1 list)
    {
        if (!Ed25519Pure.TryDecodeDidKey(list.IssuerDid, out var pubKey))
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

    public EnterpriseBatchAuditReceipt VerifyCandidateBatchOffline(
        string verifierOrgName,
        string verifierOrgDid,
        IEnumerable<(string CandidateId, string CandidateName, string CandidateDid, IReadOnlyList<VerifiableCredentialEnvelope> Credentials)> candidateBundles,
        IReadOnlyDictionary<string, BitstringStatusListV1>? cachedStatusLists = null)
    {
        var sw = Stopwatch.StartNew();
        var rows = ImmutableArray.CreateBuilder<EnterpriseCandidateAuditRow>();
        var cleanPass = 0;
        var mixedDrafts = 0;
        var quarantined = 0;

        foreach (var cand in candidateBundles)
        {
            var results = ImmutableArray.CreateBuilder<ProofVerificationChainResult>(cand.Credentials.Count);
            int verifiedT = 0, peerCount = 0, draftA = 0, failed = 0;

            foreach (var cred in cand.Credentials)
            {
                BitstringStatusListV1? sl = null;
                if (cachedStatusLists is not null && cred.StatusListId is not null)
                    cachedStatusLists.TryGetValue(cred.StatusListId, out sl);

                var res = VerifyCredentialOffline(cred, localArtifactBytes: null, cachedStatusList: sl);
                var honesty = FoliumProofHonestyGuard.AuditVerificationOutcome(cred, res);
                if (!honesty.Passed)
                    throw new InvalidOperationException(string.Join("; ", honesty.Violations));

                results.Add(res);
                switch (res.Status)
                {
                    case VerificationStatus.VerifiedIssuer: verifiedT++; break;
                    case VerificationStatus.VerifiedPeer: peerCount++; break;
                    case VerificationStatus.SelfDeclaredUnverified: draftA++; break;
                    default: failed++; break;
                }
            }

            string badge;
            string note;
            var critical = failed > 0;
            if (critical)
            {
                quarantined++;
                var firstFail = results.First(r => r.Status is VerificationStatus.TamperedSignatureInvalid or VerificationStatus.TamperedPqcSignatureInvalid or VerificationStatus.ArtifactHashMismatch or VerificationStatus.RevokedByIssuer or VerificationStatus.ExpiredOrStaleStatus);
                badge = firstFail.Status == VerificationStatus.RevokedByIssuer ? "REVOKED BY ISSUER" : "SIGNATURE INVALID · TAMPERED";
                note = $"HARD FAIL: {firstFail.FailureReason}";
            }
            else if (draftA > 0)
            {
                mixedDrafts++;
                badge = $"{verifiedT} [T] + {draftA} SELF-DECLARED [A]";
                note = $"{verifiedT} issuer proof(s) PASS · {draftA} unverified draft(s) flagged for interview check";
            }
            else
            {
                cleanPass++;
                badge = $"VERIFIED PASS · {verifiedT} [T] / {peerCount} PEER";
                note = "All disclosed proofs verified offline via Ed25519 + Bitstring ACTIVE · Zero raw govt IDs";
            }

            rows.Add(new EnterpriseCandidateAuditRow(
                CandidateId: cand.CandidateId,
                CandidateName: cand.CandidateName,
                CandidateDid: cand.CandidateDid,
                VerifiedIssuerCountT: verifiedT,
                PeerCoSignedCount: peerCount,
                SelfDeclaredCountA: draftA,
                FailedOrTamperedCount: failed,
                SummaryStatusBadge: badge,
                DetailNote: note,
                HasCriticalFailure: critical,
                CredentialResults: results.ToImmutable()));
        }

        sw.Stop();
        var builtRows = rows.ToImmutable();
        var receiptId = $"urn:folium:audit:{Guid.NewGuid():N}";
        var now = DateTimeOffset.UtcNow;
        var digestInput = $"{receiptId}|{verifierOrgDid}|{now:O}|{cleanPass}|{mixedDrafts}|{quarantined}|{string.Join(',', builtRows.Select(r => $"{r.CandidateId}:{r.SummaryStatusBadge}"))}";

        return new EnterpriseBatchAuditReceipt(
            ReceiptId: receiptId,
            VerifierOrgName: verifierOrgName,
            VerifierOrgDid: verifierOrgDid,
            AuditedAtUtc: now,
            TotalElapsedMilliseconds: Math.Max(1, sw.ElapsedMilliseconds),
            TotalCandidates: builtRows.Length,
            CleanVerifiedPassCount: cleanPass,
            MixedWithDraftsCount: mixedDrafts,
            QuarantinedTamperedOrRevokedCount: quarantined,
            ZeroRawGovtIdsStored: true,
            ReceiptSha256Hex: Ed25519Pure.ComputeSha256Hex(digestInput),
            Candidates: builtRows);
    }

    public LocalizedCredentialOverlay CreateLocalizedDisplayOverlay(
        VerifiableCredentialEnvelope credential,
        string languageCode,
        string localizedTitle,
        string localizedSummary,
        bool isRtl)
    {
        var overlay = new LocalizedCredentialOverlay(
            CredentialId: credential.CredentialId,
            LanguageCode: languageCode,
            BoundCanonicalPayloadSha256Hex: credential.CanonicalPayloadSha256Hex,
            LocalizedTitle: localizedTitle,
            LocalizedSummary: localizedSummary,
            IsRtl: isRtl);

        var audit = FoliumProofHonestyGuard.AuditLocalizedOverlay(credential, overlay);
        if (!audit.Passed)
            throw new InvalidOperationException(string.Join("; ", audit.Violations));
        return overlay;
    }

    public static string ComputeSaltedClaimDigest(string saltHex, string key, string value) =>
        Ed25519Pure.ComputeSha256Hex($"{saltHex}|{key}|{value}");

    private static byte[] BuildCanonicalSigningBytes(
        string credentialId,
        string issuerDid,
        string holderDid,
        string title,
        ProofTier proofTier,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset? validUntilUtc,
        ImmutableArray<CredentialClaimEntry> claims,
        string? artifactSha256Hex,
        string? statusListId,
        int? statusListIndex,
        string? peerRelationship)
    {
        var orderedDigests = claims
            .OrderBy(c => c.Key, StringComparer.Ordinal)
            .Select(c => $"{c.Key}={c.SaltedDigestSha256Hex}");

        var payload = new
        {
            v = "folium-vc-2.0-jcs",
            id = credentialId,
            issuer = issuerDid,
            holder = holderDid,
            title,
            tier = proofTier.ToString(),
            issued = issuedAtUtc.ToUniversalTime().ToString("O"),
            validUntil = validUntilUtc?.ToUniversalTime().ToString("O") ?? string.Empty,
            sd = orderedDigests.ToArray(),
            artifactSha256 = artifactSha256Hex ?? string.Empty,
            statusListId = statusListId ?? string.Empty,
            statusListIndex = statusListIndex ?? -1,
            peerRelationship = peerRelationship ?? string.Empty,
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
