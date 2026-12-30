// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using Folium.Core.Domain;
using Innvt.Framework.AI.Abstractions;
using Innvt.Framework.AI.Ava;

namespace Folium.Infrastructure.Memory;

/// <summary>
/// Folium's Cryptographic Proof Provenance Memory layer backed strictly by Innvt Framework's
/// <see cref="IMemKernelStore"/> (<see cref="AvaMemKernelStore"/>).
/// Enforces <c>U &gt; T &gt; A</c> trust isolation so untrusted external claims, local OCR drafts,
/// and recruiter notes (<c>[A]</c>) can NEVER overwrite sovereign user disclosure policies (<c>[U]</c>)
/// or cryptographically verified issuer credentials (<c>[T]</c>).
/// </summary>
public sealed class FoliumMemKernelService : IAsyncDisposable
{
    public const string DisclosurePolicyKey = "folium.policy.minimal_selective_disclosure";
    public const string ProofHonestyLawKey = "folium.policy.cryptographic_proof_honesty";
    public const string HolderDidPublicKey = "folium.identity.public_did";

    private readonly IMemKernelStore _store;

    public FoliumMemKernelService(IMemKernelStore store)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
    }

    public static FoliumMemKernelService CreateDefault(
        int capacityBytes = 512 * 1024,
        string? persistenceSnapshotPath = null)
    {
        var config = new MemKernelStoreConfig(
            CapacityBytes: capacityBytes,
            PersistenceSnapshotPath: persistenceSnapshotPath,
            Namespace: "folium.proofs",
            EnforceStrictTrustPrecedence: true);
        return new FoliumMemKernelService(AvaMemKernelStore.CreateInMemory(config));
    }

    /// <summary>
    /// Opens Folium's MemKernel store backed by live compiled Rust <c>libava_mobile_ffi</c>
    /// (<c>ava_memkernel_*</c> 7-symbol C-ABI) when staged, falling back cleanly to the
    /// deterministic managed 5-zone <c>U &gt; T &gt; A</c> store if native binaries are absent.
    /// </summary>
    public static FoliumMemKernelService CreateWithOptionalNative(
        int capacityBytes = 512 * 1024,
        string? persistenceSnapshotPath = null,
        string? stagedBaseDirectory = null)
    {
        var config = new MemKernelStoreConfig(
            CapacityBytes: capacityBytes,
            PersistenceSnapshotPath: persistenceSnapshotPath,
            Namespace: "folium.proofs",
            EnforceStrictTrustPrecedence: true);

        IAvaMemKernelNativeApi? nativeApi = null;
        if (AvaNativeLibraryApi.TryLoadDefault(out var nativeLib, out _, stagedBaseDirectory) &&
            nativeLib.TryCreateMemKernelNativeApi(out var resolved))
        {
            nativeApi = resolved;
        }

        return new FoliumMemKernelService(AvaMemKernelStore.CreateWithOptionalNative(nativeApi, config));
    }

    public IMemKernelStore Store => _store;
    public bool IsNativeBackendActive => _store.IsNativeBackendActive;

    public async Task SeedSovereignPolicyRulesAsync(
        string holderDid,
        SelectiveDisclosurePolicy policy,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(holderDid);
        ArgumentNullException.ThrowIfNull(policy);

        await _store.UpsertFactAsync(new MemKernelFact(
            Key: DisclosurePolicyKey,
            Value: $"Minimal selective disclosure ON; excluded by default: {string.Join(", ", policy.DefaultExcludedFields.OrderBy(x => x))}.",
            TrustRing: MemKernelTrustRing.User,
            Zone: MemKernelZone.Identity,
            SourceId: "folium:policy:v1",
            Tags: ImmutableArray.Create("disclosure", "privacy", "sovereign")), ct).ConfigureAwait(false);

        await _store.UpsertFactAsync(new MemKernelFact(
            Key: ProofHonestyLawKey,
            Value: "Never award verified [T] badges to self-declared [A] drafts; preserve canonical signed bytes verbatim across all 22 languages.",
            TrustRing: MemKernelTrustRing.User,
            Zone: MemKernelZone.Identity,
            SourceId: "folium:trust-law:v1",
            Tags: ImmutableArray.Create("proof-honesty", "cryptography")), ct).ConfigureAwait(false);

        await _store.UpsertFactAsync(new MemKernelFact(
            Key: HolderDidPublicKey,
            Value: holderDid,
            TrustRing: MemKernelTrustRing.User,
            Zone: MemKernelZone.Identity,
            SourceId: "folium:identity:public",
            Tags: ImmutableArray.Create("did", "global-id")), ct).ConfigureAwait(false);
    }

    public Task<MemKernelUpsertResult> RecordVerifiedIssuerProofAsync(
        string key,
        string verifiedSummary,
        string issuerDidCitation,
        CancellationToken ct = default) =>
        _store.UpsertFactAsync(new MemKernelFact(
            Key: key,
            Value: verifiedSummary,
            TrustRing: MemKernelTrustRing.Tool,
            Zone: MemKernelZone.VerifiedFacts,
            SourceId: issuerDidCitation,
            Tags: ImmutableArray.Create("verified-issuer", "ed25519", "w3c-vc")), ct);

    public Task<MemKernelUpsertResult> RecordUntrustedDraftOrRecruiterNoteAsync(
        string key,
        string draftOrNoteText,
        string originLabel,
        CancellationToken ct = default) =>
        _store.UpsertFactAsync(new MemKernelFact(
            Key: key,
            Value: draftOrNoteText,
            TrustRing: MemKernelTrustRing.Assistant,
            Zone: MemKernelZone.WorkingContext,
            SourceId: originLabel,
            Tags: ImmutableArray.Create("unverified-draft", "external-note")), ct);

    public Task<MemKernelSubagentBrief> BuildPortfolioBriefAsync(
        string curationTask,
        int tokenBudget = 1200,
        CancellationToken ct = default) =>
        _store.BuildSubagentBriefAsync(curationTask, tokenBudget, ct);

    public Task<MemKernelIngestResult> IngestExternalClaimOrReportAsync(
        string task,
        string report,
        FoliumTrustRing trustRing,
        CancellationToken ct = default) =>
        _store.IngestSubagentReportAsync(task, report, MapTrustRing(trustRing), ct);

    public Task<MemKernelSnapshot> SnapshotAsync(CancellationToken ct = default) =>
        _store.SnapshotAsync(ct);

    public static MemKernelTrustRing MapTrustRing(FoliumTrustRing ring) => ring switch
    {
        FoliumTrustRing.UserPolicy => MemKernelTrustRing.User,
        FoliumTrustRing.VerifiedProof => MemKernelTrustRing.Tool,
        _ => MemKernelTrustRing.Assistant,
    };

    public ValueTask DisposeAsync() => _store.DisposeAsync();
}
