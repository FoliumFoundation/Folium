// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Text.Json;
using Folium.Infrastructure.Storage;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Core.Onboarding;
#else
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.Infrastructure.Onboarding;

/// <summary>
/// Platform-neutral startup gate state evaluated synchronously before mounting UI
/// (Zero-Flash 3-State Startup Gate: FirstRun -> UpdateWhatsNew -> Ready).
/// </summary>
public enum FoliumStartupPhase
{
    FirstRun = 0,
    UpdateWhatsNew = 1,
    Ready = 2,
}

/// <summary>
/// Cross-platform onboarding state, startup routing, WhatsApp-style backup destination resolution,
/// Wave 38 live backup destination migration coordination (strictly disjoint live vault vs local
/// backup root), and CNSA 2.0 PQC encrypted backup integration for Folium.
/// Uses Framework Wave 33/38 services in <c>LocalSource</c> builds and Apache-2.0
/// <c>Innvt.Framework.Contracts.Onboarding</c> in <c>OpenSource</c> builds.
/// </summary>
public sealed class FoliumOnboardingCoordinator
{
    public const string LiveVaultSubfolderName = "vault";
    public const string LocalBackupsSubfolderName = "backups";

    private static readonly JsonSerializerOptions ManifestReadOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _stateDirectory;
    private readonly string _workspaceRootDirectory;
    private readonly string _liveVaultDirectory;
    private readonly string _localBackupFallbackRoot;
    private readonly string _currentAppVersion;
    private readonly FoliumPqcBackupService _backupService;

#if !INNVT_FRAMEWORK_OPENSOURCE
    private static readonly InnvtAppIdentity FoliumIdentity = new(
        brandId: "folium",
        displayName: "Folium",
        applicationId: "com.folium.app",
        keychainService: "com.folium.app");

    private readonly IInnvtOnboardingStateStore _store;
    private readonly IInnvtOnboardingGate _gate;
    private readonly InnvtBackupLocationResolver _locationResolver;

    public FoliumOnboardingCoordinator(
        string stateDirectory,
        string? localBackupFallbackRoot = null,
        string currentAppVersion = FoliumOnboardingContent.CurrentAppVersion,
        IInnvtBackupEnvironmentProbe? backupProbe = null,
        FoliumPqcBackupService? backupService = null,
        string? liveVaultDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(currentAppVersion);

        _stateDirectory = Path.GetFullPath(stateDirectory);
        Directory.CreateDirectory(_stateDirectory);

        _workspaceRootDirectory = string.IsNullOrWhiteSpace(localBackupFallbackRoot)
            ? Directory.GetParent(Path.TrimEndingDirectorySeparator(_stateDirectory))?.FullName ?? _stateDirectory
            : Path.GetFullPath(localBackupFallbackRoot);

        // Enforce strictly disjoint sibling folders (<workspace>/vault vs <workspace>/backups)
        // so LocalOnly <-> Cloud/Custom live destination switching never hits InvalidNestedOrLiveVaultPath.
        _liveVaultDirectory = string.IsNullOrWhiteSpace(liveVaultDirectory)
            ? Path.Combine(_workspaceRootDirectory, LiveVaultSubfolderName)
            : Path.GetFullPath(liveVaultDirectory);
        _localBackupFallbackRoot = Path.Combine(_workspaceRootDirectory, LocalBackupsSubfolderName);

        _currentAppVersion = currentAppVersion.Trim();
        _backupService = backupService ?? new FoliumPqcBackupService();

        _store = new InnvtOnboardingStateStore(_stateDirectory);
        _gate = new InnvtOnboardingGate(_store);
        _locationResolver = new InnvtBackupLocationResolver(backupProbe);
    }

    public InnvtOnboardingState CurrentState => _gate.CurrentState;

    public IReadOnlyList<InnvtDetectedBackupLocation> DetectBackupLocations() =>
        _locationResolver.DetectLocations(FoliumOnboardingContent.AppDisplayName, _localBackupFallbackRoot);

    public FoliumStartupPhase EvaluateStartupPhase(bool hasReleaseHighlights = true)
    {
        var decision = _gate.EvaluateStartupRoute(new InnvtOnboardingGateContext(
            currentAppVersion: _currentAppVersion,
            requiredTermsVersion: FoliumOnboardingContent.CurrentTermsVersion,
            hasReleaseHighlightsForCurrentVersion: hasReleaseHighlights));

        return decision switch
        {
            InnvtStartupRouteDecision.FirstTimeOnboarding => FoliumStartupPhase.FirstRun,
            InnvtStartupRouteDecision.WhatsNewUpdate => FoliumStartupPhase.UpdateWhatsNew,
            _ => FoliumStartupPhase.Ready,
        };
    }

    public InnvtOnboardingState CompleteOnboarding(
        InnvtBackupProvider provider,
        string? customFolderPath,
        InnvtBackupCadence cadence) =>
        _gate.CompleteOnboarding(
            currentAppVersion: _currentAppVersion,
            acceptedTermsVersion: FoliumOnboardingContent.CurrentTermsVersion,
            backupProvider: provider,
            backupCustomPath: customFolderPath,
            backupCadence: cadence);

    public InnvtOnboardingState MarkWhatsNewSeen() =>
        _gate.MarkWhatsNewSeen(_currentAppVersion);

    public InnvtOnboardingState UpdateBackupPreference(
        InnvtBackupProvider provider,
        string? customFolderPath,
        InnvtBackupCadence cadence) =>
        _gate.UpdateBackupPreference(provider, customFolderPath, cadence);

    public InnvtOnboardingState ResetForFreshStart() =>
        _gate.ResetForFreshStart();

    public static bool RequiresInitialTermsAcceptance(string? termsAcceptedVersion) =>
        InnvtOnboardingState.RequiresInitialTermsAcceptance(termsAcceptedVersion);

    public string ResolveActiveBackupDirectory()
    {
        var state = CurrentState;
        return ResolveBackupDirectoryFor(state.BackupProvider, state.BackupCustomPath);
    }

    public string ResolveBackupDirectoryFor(InnvtBackupProvider provider, string? customFolderPath = null)
    {
        var safeProvider = provider == InnvtBackupProvider.InnvtOneFuture
            ? InnvtBackupProvider.LocalOnly
            : provider;
        return _locationResolver.ResolveBackupDirectory(
            safeProvider,
            FoliumOnboardingContent.AppDisplayName,
            _localBackupFallbackRoot,
            customFolderPath);
    }

    public InnvtBackupDestinationMigrationCoordinator CreateBackupMigrationCoordinator(
        string vaultPassphrase,
        IBackupDestinationProbe? probe = null,
        IBackupScheduledSyncPauseHandle? pauseHandle = null)
    {
        var adapter = new FoliumBackupSnapshotTransferAdapter(vaultPassphrase, _backupService.CryptoProvider);
        var journalStore = new FileBackupMigrationJournalStore(_stateDirectory);
        return new InnvtBackupDestinationMigrationCoordinator(adapter, journalStore, probe, pauseHandle);
    }

    public InnvtBackupMigrationRequest CreateBackupMigrationRequest(
        string vaultPassphrase,
        InnvtBackupProvider targetProvider,
        string? targetCustomPath,
        InnvtBackupCadence targetCadence,
        InnvtBackupOldDestinationDisposition oldDisposition = InnvtBackupOldDestinationDisposition.RemoveAfterVerifiedCommit,
        InnvtBackupTargetConflictResolution conflictResolution = InnvtBackupTargetConflictResolution.Prompt,
        string? explicitTargetDirectory = null,
        long? freeSpaceSafetyBufferBytes = null)
    {
        var state = CurrentState;
        var sourceProvider = state.BackupProvider == InnvtBackupProvider.InnvtOneFuture
            ? InnvtBackupProvider.LocalOnly
            : state.BackupProvider;
        var sourceDir = ResolveBackupDirectoryFor(sourceProvider, state.BackupCustomPath);
        var targetDir = !string.IsNullOrWhiteSpace(explicitTargetDirectory)
            ? Path.GetFullPath(explicitTargetDirectory)
            : ResolveBackupDirectoryFor(targetProvider, targetCustomPath);

        var effectiveDisposition = oldDisposition == InnvtBackupOldDestinationDisposition.RemoveAfterVerifiedCommit
            && sourceProvider == InnvtBackupProvider.LocalOnly
            && !Directory.Exists(sourceDir)
            ? InnvtBackupOldDestinationDisposition.KeepOldCopy
            : oldDisposition;

        return new InnvtBackupMigrationRequest
        {
            AppId = FoliumOnboardingContent.ApplicationId,
            AppVersion = _currentAppVersion,
            DatabaseSchemaVersion = FoliumVaultStore.CurrentSchemaVersion,
            KeyFingerprintSha256 = FoliumBackupSnapshotTransferAdapter.ComputeKeyFingerprintSha256(vaultPassphrase),
            LiveVaultDirectory = _liveVaultDirectory,
            Source = new InnvtBackupEndpoint(sourceProvider, sourceDir, state.BackupCadence, state.BackupCustomPath),
            Target = new InnvtBackupEndpoint(targetProvider, targetDir, targetCadence, targetCustomPath),
            OldDisposition = effectiveDisposition,
            ConflictResolution = conflictResolution,
            FreeSpaceSafetyBufferBytes = freeSpaceSafetyBufferBytes ?? InnvtBackupMigrationRequest.DefaultFreeSpaceSafetyBufferBytes,
            CommitPreferenceAsync = (endpoint, _) =>
            {
                UpdateBackupPreference(endpoint.Provider, endpoint.CustomPath, endpoint.Cadence);
                return Task.CompletedTask;
            },
        };
    }

    public async Task<InnvtBackupRecoveryReport> RecoverInterruptedBackupMigrationAsync(
        string vaultPassphrase,
        CancellationToken cancellationToken = default)
    {
        using var coordinator = CreateBackupMigrationCoordinator(vaultPassphrase);
        var scanDirs = new List<string>
        {
            ResolveBackupDirectoryFor(InnvtBackupProvider.LocalOnly),
            ResolveActiveBackupDirectory(),
        };
        return await coordinator.RecoverInterruptedMigrationAsync(scanDirs, cancellationToken).ConfigureAwait(false);
    }

    public (DateTimeOffset? LastBackupUtc, long? TotalSizeBytes) TryReadLatestBackupManifestMetadata()
    {
        try
        {
            var dir = ResolveActiveBackupDirectory();
            var manifestPath = Path.Combine(dir, InnvtBackupArchiveManifest.FileName);
            if (!File.Exists(manifestPath))
                return (null, null);

            var manifest = JsonSerializer.Deserialize<InnvtBackupArchiveManifest>(
                File.ReadAllBytes(manifestPath),
                ManifestReadOptions);
            if (manifest is null)
                return (null, null);

            long total = 0;
            foreach (var f in manifest.Files)
                total += f.SizeBytes;
            return (manifest.CreatedUtc, total > 0 ? total : null);
        }
        catch
        {
            return (null, null);
        }
    }

    public string BackupDestinationSummary
    {
        get
        {
            var state = CurrentState;
            var providerName = FormatProviderName(state.BackupProvider);
            var cadence = state.BackupCadence.ToString();
            var suffix = state.BackupProvider == InnvtBackupProvider.CustomFolder && !string.IsNullOrWhiteSpace(state.BackupCustomPath)
                ? $" ({state.BackupCustomPath})"
                : string.Empty;
            return $"{providerName}{suffix} · {cadence} · CNSA 2.0 INNVTKE1 + ML-DSA-87";
        }
    }

    public string TermsAcceptanceSummary =>
        CurrentState.TermsAcceptedVersion is { Length: > 0 } ver
            ? $"Accepted {ver}" + (CurrentState.TermsAcceptedUtc is { } utc ? $" on {utc:yyyy-MM-dd}" : string.Empty)
            : "Pending first-run acceptance";

    public FoliumBackupWriteReceipt RunEncryptedBackupSnapshot(
        FoliumVaultBackupPayload payload,
        ReadOnlySpan<byte> recipientMlKem1024PublicKey,
        ReadOnlySpan<byte> signerMlDsa87PrivateKey,
        DateTimeOffset? createdAtUtc = null)
    {
        var state = CurrentState;
        var provider = state.BackupProvider == InnvtBackupProvider.InnvtOneFuture
            ? InnvtBackupProvider.LocalOnly
            : state.BackupProvider;
        var providerName = FormatProviderName(provider);
        var destinationDir = ResolveActiveBackupDirectory();

        var archive = _backupService.CreateEncryptedBackup(
            payload,
            recipientMlKem1024PublicKey,
            signerMlDsa87PrivateKey,
            providerName,
            createdAtUtc);

        var manifest = InnvtBackupLocationResolver.CreateEncryptedBackupManifest(
            FoliumIdentity,
            _currentAppVersion,
            provider,
            state.BackupCadence,
            createdAtUtc);
        var manifestJson = InnvtBackupLocationResolver.SerializeManifestJson(manifest);

        return _backupService.WriteEncryptedBackupAtomically(
            destinationDir,
            archive,
            manifestJson,
            providerName,
            InnvtBackupLocationResolver.ManifestFileName);
    }

    public static string FormatProviderName(InnvtBackupProvider provider) => provider switch
    {
        InnvtBackupProvider.LocalOnly => "This Device (Local)",
        InnvtBackupProvider.AppleICloudDrive => "iCloud Drive",
        InnvtBackupProvider.GoogleDrive => "Google Drive",
        InnvtBackupProvider.OneDrive => "OneDrive",
        InnvtBackupProvider.CustomFolder => "Custom Folder",
        InnvtBackupProvider.InnvtOneFuture => "Innvt One Cloud Sync (Coming Soon)",
        _ => "This Device (Local)",
    };
#else
    private readonly FileInnvtContractOnboardingStore _store;
    private readonly InnvtContractOnboardingGate _gate;

    public FoliumOnboardingCoordinator(
        string stateDirectory,
        string? localBackupFallbackRoot = null,
        string currentAppVersion = FoliumOnboardingContent.CurrentAppVersion,
        FoliumPqcBackupService? backupService = null,
        string? liveVaultDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(currentAppVersion);

        _stateDirectory = Path.GetFullPath(stateDirectory);
        Directory.CreateDirectory(_stateDirectory);
        _workspaceRootDirectory = string.IsNullOrWhiteSpace(localBackupFallbackRoot)
            ? Directory.GetParent(Path.TrimEndingDirectorySeparator(_stateDirectory))?.FullName ?? _stateDirectory
            : Path.GetFullPath(localBackupFallbackRoot);
        _liveVaultDirectory = string.IsNullOrWhiteSpace(liveVaultDirectory)
            ? Path.Combine(_workspaceRootDirectory, LiveVaultSubfolderName)
            : Path.GetFullPath(liveVaultDirectory);
        _localBackupFallbackRoot = Path.Combine(_workspaceRootDirectory, LocalBackupsSubfolderName);
        _currentAppVersion = currentAppVersion.Trim();
        _backupService = backupService ?? new FoliumPqcBackupService();

        _store = new FileInnvtContractOnboardingStore(_stateDirectory);
        _gate = new InnvtContractOnboardingGate(_store);
    }

    public InnvtContractOnboardingState CurrentState =>
        _store.TryLoad() ?? new InnvtContractOnboardingState(
            HasCompletedOnboarding: false,
            AcceptedTermsVersion: null,
            LastSeenAppVersion: null,
            SelectedBackupProvider: InnvtContractBackupProvider.LocalOnly,
            BackupCadence: InnvtContractBackupCadence.Daily,
            CustomBackupDirectory: null,
            UpdatedAtUtc: DateTimeOffset.UtcNow);

    public IReadOnlyList<InnvtContractBackupLocation> DetectBackupLocations() =>
        InnvtContractBackupDetector.DetectAvailableLocations();

    public FoliumStartupPhase EvaluateStartupPhase(bool hasReleaseHighlights = true)
    {
        var route = _gate.EvaluateStartupRoute(_currentAppVersion, hasReleaseHighlights);
        return route switch
        {
            InnvtContractStartupRoute.FirstTimeOnboarding => FoliumStartupPhase.FirstRun,
            InnvtContractStartupRoute.WhatsNewUpdate => FoliumStartupPhase.UpdateWhatsNew,
            _ => FoliumStartupPhase.Ready,
        };
    }

    public InnvtContractOnboardingState CompleteOnboarding(
        InnvtContractBackupProvider provider,
        string? customFolderPath,
        InnvtContractBackupCadence cadence)
    {
        var safeProvider = provider == InnvtContractBackupProvider.InnvtOneFuture
            ? InnvtContractBackupProvider.LocalOnly
            : provider;
        var next = new InnvtContractOnboardingState(
            HasCompletedOnboarding: true,
            AcceptedTermsVersion: FoliumOnboardingContent.CurrentTermsVersion,
            LastSeenAppVersion: _currentAppVersion,
            SelectedBackupProvider: safeProvider,
            BackupCadence: cadence,
            CustomBackupDirectory: safeProvider == InnvtContractBackupProvider.CustomFolder ? customFolderPath?.Trim() : null,
            UpdatedAtUtc: DateTimeOffset.UtcNow);
        _store.Save(next);
        return next;
    }

    public InnvtContractOnboardingState MarkWhatsNewSeen()
    {
        var next = CurrentState with
        {
            LastSeenAppVersion = _currentAppVersion,
            UpdatedAtUtc = DateTimeOffset.UtcNow,
        };
        _store.Save(next);
        return next;
    }

    public InnvtContractOnboardingState UpdateBackupPreference(
        InnvtContractBackupProvider provider,
        string? customFolderPath,
        InnvtContractBackupCadence cadence)
    {
        var safeProvider = provider == InnvtContractBackupProvider.InnvtOneFuture
            ? InnvtContractBackupProvider.LocalOnly
            : provider;
        var next = CurrentState with
        {
            SelectedBackupProvider = safeProvider,
            CustomBackupDirectory = safeProvider == InnvtContractBackupProvider.CustomFolder ? customFolderPath?.Trim() : null,
            BackupCadence = cadence,
            UpdatedAtUtc = DateTimeOffset.UtcNow,
        };
        _store.Save(next);
        return next;
    }

    public InnvtContractOnboardingState ResetForFreshStart()
    {
        _gate.ResetForFreshStart();
        return CurrentState;
    }

    public static bool RequiresInitialTermsAcceptance(string? termsAcceptedVersion) =>
        InnvtContractOnboardingGate.RequiresInitialTermsAcceptance(termsAcceptedVersion);

    public string ResolveActiveBackupDirectory()
    {
        var state = CurrentState;
        return ResolveBackupDirectoryFor(state.SelectedBackupProvider, state.CustomBackupDirectory);
    }

    public string ResolveBackupDirectoryFor(InnvtContractBackupProvider provider, string? customFolderPath = null)
    {
        if (provider == InnvtContractBackupProvider.CustomFolder &&
            !string.IsNullOrWhiteSpace(customFolderPath))
        {
            return Path.Combine(customFolderPath.Trim(), FoliumOnboardingContent.AppDisplayName, "Backups");
        }

        return Path.Combine(_localBackupFallbackRoot, FoliumOnboardingContent.AppDisplayName, "Backups");
    }

    public InnvtContractBackupDestinationMigrationCoordinator CreateBackupMigrationCoordinator(
        string vaultPassphrase,
        IInnvtContractBackupDestinationProbe? probe = null,
        IInnvtContractBackupScheduledSyncPauseHandle? pauseHandle = null)
    {
        var adapter = new FoliumBackupSnapshotTransferAdapter(vaultPassphrase, _backupService.CryptoProvider);
        var journalStore = new FileContractBackupMigrationJournalStore(_stateDirectory);
        return new InnvtContractBackupDestinationMigrationCoordinator(adapter, journalStore, probe, pauseHandle);
    }

    public InnvtContractBackupMigrationRequest CreateBackupMigrationRequest(
        string vaultPassphrase,
        InnvtContractBackupProvider targetProvider,
        string? targetCustomPath,
        InnvtContractBackupCadence targetCadence,
        InnvtContractBackupOldDestinationDisposition oldDisposition = InnvtContractBackupOldDestinationDisposition.RemoveAfterVerifiedCommit,
        InnvtContractBackupTargetConflictResolution conflictResolution = InnvtContractBackupTargetConflictResolution.Prompt,
        string? explicitTargetDirectory = null,
        long? freeSpaceSafetyBufferBytes = null)
    {
        var state = CurrentState;
        var sourceProvider = state.SelectedBackupProvider == InnvtContractBackupProvider.InnvtOneFuture
            ? InnvtContractBackupProvider.LocalOnly
            : state.SelectedBackupProvider;
        var sourceDir = ResolveBackupDirectoryFor(sourceProvider, state.CustomBackupDirectory);
        var targetDir = !string.IsNullOrWhiteSpace(explicitTargetDirectory)
            ? Path.GetFullPath(explicitTargetDirectory)
            : ResolveBackupDirectoryFor(targetProvider, targetCustomPath);

        var effectiveDisposition = oldDisposition == InnvtContractBackupOldDestinationDisposition.RemoveAfterVerifiedCommit
            && sourceProvider == InnvtContractBackupProvider.LocalOnly
            && !Directory.Exists(sourceDir)
            ? InnvtContractBackupOldDestinationDisposition.KeepOldCopy
            : oldDisposition;

        return new InnvtContractBackupMigrationRequest
        {
            AppId = FoliumOnboardingContent.ApplicationId,
            AppVersion = _currentAppVersion,
            DatabaseSchemaVersion = FoliumVaultStore.CurrentSchemaVersion,
            KeyFingerprintSha256 = FoliumBackupSnapshotTransferAdapter.ComputeKeyFingerprintSha256(vaultPassphrase),
            LiveVaultDirectory = _liveVaultDirectory,
            Source = new InnvtContractBackupEndpoint(sourceProvider, sourceDir, state.BackupCadence, state.CustomBackupDirectory),
            Target = new InnvtContractBackupEndpoint(targetProvider, targetDir, targetCadence, targetCustomPath),
            OldDisposition = effectiveDisposition,
            ConflictResolution = conflictResolution,
            FreeSpaceSafetyBufferBytes = freeSpaceSafetyBufferBytes ?? InnvtContractBackupMigrationRequest.DefaultFreeSpaceSafetyBufferBytes,
            CommitPreferenceAsync = (endpoint, _) =>
            {
                UpdateBackupPreference(endpoint.Provider, endpoint.CustomPath, endpoint.Cadence);
                return Task.CompletedTask;
            },
        };
    }

    public async Task<InnvtContractBackupRecoveryReport> RecoverInterruptedBackupMigrationAsync(
        string vaultPassphrase,
        CancellationToken cancellationToken = default)
    {
        using var coordinator = CreateBackupMigrationCoordinator(vaultPassphrase);
        return await coordinator.RecoverInterruptedMigrationAsync(cancellationToken).ConfigureAwait(false);
    }

    public string BackupDestinationSummary =>
        $"{FormatProviderName(CurrentState.SelectedBackupProvider)} · {CurrentState.BackupCadence} · CNSA 2.0 INNVTKE1 + ML-DSA-87";

    public string TermsAcceptanceSummary =>
        CurrentState.AcceptedTermsVersion is { Length: > 0 } ver
            ? $"Accepted {ver}"
            : "Pending first-run acceptance";

    public FoliumBackupWriteReceipt RunEncryptedBackupSnapshot(
        FoliumVaultBackupPayload payload,
        ReadOnlySpan<byte> recipientMlKem1024PublicKey,
        ReadOnlySpan<byte> signerMlDsa87PrivateKey,
        DateTimeOffset? createdAtUtc = null)
    {
        var state = CurrentState;
        var providerName = FormatProviderName(state.SelectedBackupProvider);
        var destinationDir = ResolveActiveBackupDirectory();

        var archive = _backupService.CreateEncryptedBackup(
            payload,
            recipientMlKem1024PublicKey,
            signerMlDsa87PrivateKey,
            providerName,
            createdAtUtc);

        var manifestJson = JsonSerializer.Serialize(new
        {
            schemaVersion = 1,
            applicationId = FoliumOnboardingContent.ApplicationId,
            appVersion = _currentAppVersion,
            provider = state.SelectedBackupProvider.ToString(),
            cadence = state.BackupCadence.ToString(),
            encryptedAtRest = true,
            createdUtc = (createdAtUtc ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("O"),
        });

        return _backupService.WriteEncryptedBackupAtomically(
            destinationDir,
            archive,
            manifestJson,
            providerName);
    }

    public static string FormatProviderName(InnvtContractBackupProvider provider) => provider switch
    {
        InnvtContractBackupProvider.LocalOnly => "This Device (Local)",
        InnvtContractBackupProvider.AppleICloudDrive => "iCloud Drive",
        InnvtContractBackupProvider.GoogleDrive => "Google Drive",
        InnvtContractBackupProvider.OneDrive => "OneDrive",
        InnvtContractBackupProvider.CustomFolder => "Custom Folder",
        InnvtContractBackupProvider.InnvtOneFuture => "Innvt One Cloud Sync (Coming Soon)",
        _ => "This Device (Local)",
    };
#endif

    public string StateDirectory => _stateDirectory;

    public string WorkspaceRootDirectory => _workspaceRootDirectory;

    public string LiveVaultDirectory => _liveVaultDirectory;

    public string LocalBackupRootDirectory => _localBackupFallbackRoot;

    public string CurrentAppVersion => _currentAppVersion;

    public FoliumPqcBackupService BackupService => _backupService;

    public static FoliumOnboardingCoordinator CreateDefault(string currentAppVersion = FoliumOnboardingContent.CurrentAppVersion)
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
            baseDir = Path.GetTempPath();
        var workspaceRoot = Path.Combine(baseDir, "Folium");
        var stateDir = Path.Combine(workspaceRoot, "state");
        return new FoliumOnboardingCoordinator(stateDir, workspaceRoot, currentAppVersion);
    }
}
