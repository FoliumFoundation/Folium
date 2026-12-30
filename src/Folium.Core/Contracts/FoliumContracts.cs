// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using Folium.Core.Domain;

namespace Folium.Core.Contracts;

public sealed record FoliumRuntimeStatus(
    bool IsNativeAvaReady,
    bool IsMemKernelNativeActive,
    bool IsOfflineOnlyDefault,
    FoliumLanguageTrack ActiveLanguageTrack,
    string ActiveEngineSummary,
    long MemKernelUsedBytes,
    long MemKernelCapacityBytes);

public interface IFoliumVaultStore
{
    string DatabasePath { get; }

    Task InitializeAsync(CancellationToken ct = default);

    Task UpsertIdentityAsync(GlobalIdentityProfile profile, CancellationToken ct = default);

    Task<GlobalIdentityProfile?> LoadPrimaryIdentityAsync(CancellationToken ct = default);

    Task UpsertCredentialAsync(
        VerifiableCredentialEnvelope credential,
        VerificationStatus status,
        CancellationToken ct = default);

    Task<VerifiableCredentialEnvelope?> GetCredentialAsync(string credentialId, CancellationToken ct = default);

    Task<ImmutableArray<PortfolioVaultSummary>> SearchCredentialsAsync(
        string query,
        int limit = 25,
        CancellationToken ct = default);

    Task SavePresentationLogAsync(SelectiveDisclosurePresentation presentation, CancellationToken ct = default);

    Task SaveEnterpriseAuditReceiptAsync(EnterpriseBatchAuditReceipt receipt, CancellationToken ct = default);

    Task SaveDisclosurePolicyAsync(SelectiveDisclosurePolicy policy, CancellationToken ct = default);

    Task<SelectiveDisclosurePolicy?> LoadDisclosurePolicyAsync(CancellationToken ct = default);
}
