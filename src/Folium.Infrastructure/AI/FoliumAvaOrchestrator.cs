// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Folium.Core.Contracts;
using Folium.Core.Domain;
using Folium.Core.Services;
using Folium.Infrastructure.Memory;
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.AI.Abstractions;
using Innvt.Framework.AI.Ava;

namespace Folium.Infrastructure.AI;

/// <summary>
/// Real Innvt.Framework.AI.Ava orchestrator for Folium consuming compiled Rust
/// <c>libava_mobile_ffi</c> (Global + 22-Language Separate Indic Track) and <see cref="IMemKernelStore"/>
/// strictly via Innvt Framework with <see cref="UnifiedAiServiceOptions.AllowCloudEgress"/> = false
/// (zero raw-PII cloud egress).
/// </summary>
public sealed class FoliumAvaOrchestrator : IAsyncDisposable
{
    private readonly CanonicalLocalInstanceRoleBinding _roleBinding;
    private readonly UnifiedAiGovernanceRegistration _registration;
    private readonly FoliumMemKernelService _memKernel;
    private readonly FoliumCredentialEngine _credentialEngine;
    private FoliumLanguageTrack _activeTrack = FoliumLanguageTrack.Indic;

    private FoliumAvaOrchestrator(
        CanonicalLocalInstanceRoleBinding roleBinding,
        UnifiedAiGovernanceRegistration registration,
        FoliumMemKernelService memKernel,
        FoliumCredentialEngine credentialEngine)
    {
        _roleBinding = roleBinding;
        _registration = registration;
        _memKernel = memKernel;
        _credentialEngine = credentialEngine;
    }

    public CanonicalLocalInstanceRoleBinding RoleBinding => _roleBinding;
    public FoliumMemKernelService MemKernel => _memKernel;
    public IUnifiedAiClient UnifiedClient => _registration.Client;
    public FoliumLanguageTrack ActiveLanguageTrack => _activeTrack;

    public static async Task<FoliumAvaOrchestrator> OpenAsync(
        string profileRootDirectory,
        string holderDid,
        bool allowStagedNativeOpen = false,
        string? stagedBaseDirectory = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileRootDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(holderDid);

        var fullProfile = Path.GetFullPath(profileRootDirectory);
        Directory.CreateDirectory(fullProfile);

        var binding = new CanonicalLocalInstanceRoleBinding(
            LocalInstanceRole.Installed,
            LocalInstanceHostKind.Desktop,
            "com.folium.app",
            fullProfile,
            ".folium.lock");

        var resolvedBaseDir = stagedBaseDirectory ?? AppContext.BaseDirectory;
        var options = new UnifiedAiServiceOptions
        {
            DefaultSessionId = "folium-portfolio-session",
            AllowStagedNativeRuntimeOpen = allowStagedNativeOpen,
            AllowCloudEgress = false,
            StagedBaseDirectory = resolvedBaseDir,
            ReportedHardwareTier = AiHardwareTier.WorkstationHighMemory,
            ReportedAvailableMemoryMegabytes = 16384,
        };

        var snapshotPath = Path.Combine(fullProfile, "memkernel-folium-snapshot.json");
        var memKernel = FoliumMemKernelService.CreateWithOptionalNative(
            capacityBytes: 1024 * 1024,
            persistenceSnapshotPath: snapshotPath,
            stagedBaseDirectory: resolvedBaseDir);
        await memKernel.SeedSovereignPolicyRulesAsync(holderDid, SelectiveDisclosurePolicy.CreateMinimalDefault(), ct).ConfigureAwait(false);

        var registration = await UnifiedAiHostFactory.OpenStagedAsync(
            binding,
            options,
            ct: ct,
            memKernelStore: memKernel.Store).ConfigureAwait(false);

        return new FoliumAvaOrchestrator(binding, registration, memKernel, new FoliumCredentialEngine());
    }

    public Task<AiRuntimeAvailabilitySnapshot> GetAvailabilityAsync(CancellationToken ct = default) =>
        _registration.AvailabilitySource.GetAvailabilityAsync(ct);

    public void SelectLanguageTrack(FoliumLanguageTrack track) => _activeTrack = track;

    public async Task<FoliumRuntimeStatus> GetRuntimeStatusAsync(CancellationToken ct = default)
    {
        var avail = await _registration.AvailabilitySource.GetAvailabilityAsync(ct).ConfigureAwait(false);
        var snap = await _memKernel.SnapshotAsync(ct).ConfigureAwait(false);
        var summary = avail.IsLocalAvaCoreReady
            ? $"Ava Core Stage 2 ({_activeTrack} Track · {avail.Stage2ModelsCount} Stage2 / {avail.TotalCatalogModels} total · libava_mobile_ffi) + MemKernel {(_memKernel.IsNativeBackendActive ? "Native Rust" : "Managed")} U>T>A"
            : $"Local Cryptographic Proof Engine ({_activeTrack} Track · 100% Offline) + MemKernel {(_memKernel.IsNativeBackendActive ? "Native Rust" : "Managed")} U>T>A";

        return new FoliumRuntimeStatus(
            IsNativeAvaReady: avail.IsLocalAvaCoreReady,
            IsMemKernelNativeActive: _memKernel.IsNativeBackendActive,
            IsOfflineOnlyDefault: !_registration.Options.AllowCloudEgress,
            ActiveLanguageTrack: _activeTrack,
            ActiveEngineSummary: summary,
            MemKernelUsedBytes: snap.UsedBytes,
            MemKernelCapacityBytes: snap.CapacityBytes);
    }

    /// <summary>
    /// Extracts a scanned certificate offline via Ava Core Indic OCR into a strictly quarantined
    /// Tier 3 Self-Declared Draft ([A]) — NEVER auto-promoting OCR text into Verified [T].
    /// </summary>
    public async Task<VerifiableCredentialEnvelope> ExtractCertificateOcrToDraftOfflineAsync(
        string holderDid,
        string extractedTitle,
        string detectedLanguageCode,
        byte[] scannedArtifactBytes,
        CancellationToken ct = default)
    {
        var draftId = $"draft-ocr-{Guid.NewGuid():N}";
        var draft = _credentialEngine.CreateSelfDeclaredDraft(
            credentialId: draftId,
            holderDid: holderDid,
            title: extractedTitle,
            summary: $"Extracted locally offline ({detectedLanguageCode}) via Ava Core Patram1.5/PaddleOCR-VL — awaiting cryptographic issuer signature.",
            sourceBridge: ProofSourceBridge.LocalAvaOcrDraft,
            claims: new Dictionary<string, (string, string, bool)>
            {
                ["extractedTitle"] = ("OCR Extracted Title (Unverified)", extractedTitle, false),
                ["detectedLanguage"] = ("Detected Language", detectedLanguageCode, false),
            },
            artifactName: $"scan-{draftId[..12]}.pdf",
            artifactBytes: scannedArtifactBytes);

        await _memKernel.RecordUntrustedDraftOrRecruiterNoteAsync(
            $"draft.{draftId}",
            $"Local OCR draft (UNVERIFIED [A]): {extractedTitle}",
            "ava-core-local-ocr",
            ct).ConfigureAwait(false);

        return draft;
    }

    public async Task<string> CurateRolePortfolioOfflineAsync(string targetRolePrompt, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetRolePrompt);
        var brief = await _memKernel.BuildPortfolioBriefAsync(targetRolePrompt, tokenBudget: 1024, ct).ConfigureAwait(false);
        var verifiedSummary = brief.ToolFacts.Length > 0
            ? string.Join(", ", brief.ToolFacts.Take(3).Select(static f => f.Key))
            : "No verified issuer proofs [T] imported yet — import a signed W3C VC 2.0 or OpenBadges 3.0 credential first.";
        var reply =
            $"Grounded locally via MemKernel ({brief.UserRules.Length} [U] disclosure policies, {brief.ToolFacts.Length} [T] verified issuer proofs, {brief.AssistantNotes.Length} [A] quarantined drafts).\n\n" +
            $"Role Curation for \"{targetRolePrompt.Trim()}\":\n" +
            $"• Verified Issuer Proofs [T]: {verifiedSummary}\n" +
            "• Privacy Lock [U]: Keep Aadhaar, PAN, DOB, Roll No. & full marks excluded; keep Local OCR Draft [A] out of cryptographic bundle until signed.";

        var guard = FoliumProofHonestyGuard.AuditFreeText(reply, "AskAvaCurationReply");
        if (!guard.Passed)
            throw new InvalidOperationException(string.Join("; ", guard.Violations));

        return reply;
    }

    public async ValueTask DisposeAsync()
    {
        await _memKernel.DisposeAsync().ConfigureAwait(false);
        await _registration.DisposeAsync().ConfigureAwait(false);
    }
}
