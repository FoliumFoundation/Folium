// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Folium.Infrastructure.Storage;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Core.Onboarding;
using Innvt.Framework.Core.Recovery;
#else
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.Infrastructure.Onboarding;

/// <summary>
/// Platform-neutral startup recovery classification mapped 1:1 to Framework Wave 35
/// <c>InnvtStartupRecoveryReason</c> in <c>LocalSource</c> builds and preserved in <c>OpenSource</c> builds.
/// </summary>
public enum FoliumStartupRecoveryKind
{
    None = 0,
    PermissionDenied = 1,
    UnlockUnavailable = 2,
    ProfileCorruptOrLocked = 3,
    LegacyMigrationAvailable = 4,
    UnknownStartupFailure = 5,
    DowngradeRequired = 6,
    MigrationFailedRestored = 7,
    BackupAvailable = 8,
}

/// <summary>Descriptor for the latest restorable encrypted backup (<c>*.innvtke1.json</c>) or verified pre-migration snapshot (<c>*.pre-v*.bak</c>).</summary>
public sealed record FoliumRestorableBackupCandidate(
    string FilePath,
    string DisplaySummary,
    bool IsPreMigrationSnapshot,
    string? SnapshotManifestPath,
    DateTimeOffset LastWriteUtc);

/// <summary>
/// Calm plain-English startup recovery descriptor keeping all technical/storage diagnostics
/// isolated inside <see cref="TechnicalDiagnostics"/> (collapsed by default behind "Technical details").
/// </summary>
public sealed record FoliumStartupRecoveryIssue(
    FoliumStartupRecoveryKind Kind,
    string ErrorTitle,
    string ErrorSummary,
    string TechnicalDiagnostics,
    string ArchiveDestinationPreview,
    bool CanRetry = true,
    bool CanMigrateLegacyKey = false,
    bool CanRestoreFromBackup = false,
    string? BackupSummaryPreview = null,
    string? DiscoveredBackupPath = null,
    bool CanArchiveAndStartFresh = true);

/// <summary>Outcome of safely archiving an unreadable local profile and resetting onboarding for a fresh start.</summary>
public sealed record FoliumArchiveAndResetOutcome(
    bool Succeeded,
    string? ArchiveDirectoryPath,
    string? ReceiptPath,
    int ArchivedFileCount,
    string StatusMessage,
    string? TechnicalError = null);

/// <summary>Outcome of restoring a verified pre-migration snapshot or validating a restorable encrypted backup.</summary>
public sealed record FoliumBackupRestoreOutcome(
    bool Succeeded,
    string? RestoredSourcePath,
    string? ArchivedPreviousPath,
    bool RoutedToFirstRunOnboarding,
    string StatusMessage,
    string? TechnicalError = null);

/// <summary>
/// Cross-platform Wave 35 startup health probe, restorable backup discovery, snapshot restore,
/// and reversible Archive-and-Start-Fresh recovery engine.
/// Ensures visible UI copy remains calm, jargon-free plain English while technical diagnostics stay
/// collapsed by default, hides Archive &amp; Start Fresh on <c>DowngradeRequired</c>, promotes
/// <c>Restore from Backup</c> when a backup or pre-migration snapshot is available, and guarantees
/// <c>IInnvtOnboardingGate.ResetForFreshStart()</c> routes archived profiles cleanly into Wave 33 Visual Onboarding.
/// </summary>
public static class FoliumStartupRecoveryCoordinator
{
    public const string ArchiveFolderName = "recovery-archives";
    public const string SnapshotFolderName = "migration-snapshots";
    public const string DefaultVaultFileName = "folium-vault.db";
    private const int MinimumSqliteHeaderBytes = 100;

    /// <summary>
    /// Calm, plain-English visible recovery copy with zero raw storage/crypto jargon
    /// (never exposes "keychain", "sqlcipher", "vault", "sqlite", "pragma", "argon2", or stack traces).
    /// </summary>
    public static (string Title, string Summary) ResolveCalmCopy(FoliumStartupRecoveryKind kind) =>
        kind switch
        {
            FoliumStartupRecoveryKind.PermissionDenied => (
                "Folium needs permission to open your saved profile",
                "Permission to unlock your saved profile on this device was declined. Try again after granting access, safely archive your existing files to start fresh, or quit."),
            FoliumStartupRecoveryKind.UnlockUnavailable => (
                "We couldn't unlock your saved Folium profile",
                "Folium couldn't unlock your saved profile on this device right now. Your existing files are safe and unchanged — try again, safely archive them to start fresh, or quit."),
            FoliumStartupRecoveryKind.ProfileCorruptOrLocked => (
                "We couldn't open your saved Folium profile",
                "Another copy of Folium may still be closing, or saved profile data needs recovery. Your existing files have not been deleted — restore from a backup, try again, safely archive them to start fresh, or quit."),
            FoliumStartupRecoveryKind.LegacyMigrationAvailable => (
                "Your Folium profile needs a quick update",
                "Folium found an earlier profile on this device that needs a one-time update. Keep your existing profile, or safely archive it to start fresh."),
            FoliumStartupRecoveryKind.DowngradeRequired => (
                "Update Folium to open your saved profile",
                "This saved profile was created by a newer version of Folium. Your files are safe and untouched — install the latest version of Folium to continue without losing any data."),
            FoliumStartupRecoveryKind.MigrationFailedRestored => (
                "Update paused — your Folium profile is safe",
                "An automatic profile update could not finish cleanly, so Folium restored your pre-update snapshot with zero data loss. Try again, restore from a backup, or inspect technical details."),
            FoliumStartupRecoveryKind.BackupAvailable => (
                "Restore your Folium profile",
                "Folium couldn't open your saved profile, but a verified backup is ready to restore. Your existing files remain safe and unchanged."),
            _ => (
                "Folium couldn't finish starting",
                "Your saved files have not been changed. Try opening Folium again, safely archive your existing data to start fresh, or quit."),
        };

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static InnvtStartupRecoveryReason ToFrameworkReason(FoliumStartupRecoveryKind kind) =>
        kind switch
        {
            FoliumStartupRecoveryKind.None => InnvtStartupRecoveryReason.None,
            FoliumStartupRecoveryKind.PermissionDenied => InnvtStartupRecoveryReason.KeychainDenied,
            FoliumStartupRecoveryKind.UnlockUnavailable => InnvtStartupRecoveryReason.KeychainUnavailable,
            FoliumStartupRecoveryKind.ProfileCorruptOrLocked => InnvtStartupRecoveryReason.ProfileCorruptOrLocked,
            FoliumStartupRecoveryKind.LegacyMigrationAvailable => InnvtStartupRecoveryReason.LegacyMigrationAvailable,
            FoliumStartupRecoveryKind.DowngradeRequired => InnvtStartupRecoveryReason.DowngradeRequired,
            FoliumStartupRecoveryKind.MigrationFailedRestored => InnvtStartupRecoveryReason.MigrationFailedRestored,
            FoliumStartupRecoveryKind.BackupAvailable => InnvtStartupRecoveryReason.BackupAvailable,
            _ => InnvtStartupRecoveryReason.UnknownStartupFailure,
        };
#endif

    /// <summary>
    /// Discovers the newest restorable encrypted backup (<c>*.innvtke1.json</c>) or verified
    /// Wave 35 pre-migration snapshot (<c>*.pre-v*.bak</c> with matching <c>.sha384.json</c> manifest).
    /// </summary>
    public static FoliumRestorableBackupCandidate? DiscoverLatestRestorableBackup(
        string workspaceRootDirectory,
        string? additionalBackupDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(workspaceRootDirectory))
            return null;

        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var candidates = new List<FoliumRestorableBackupCandidate>();

        var backupDirs = new HashSet<string>(StringComparer.Ordinal);
        backupDirs.Add(Path.Combine(normalizedRoot, "Backups"));
        backupDirs.Add(Path.Combine(normalizedRoot, FoliumOnboardingContent.AppDisplayName, "Backups"));
        if (!string.IsNullOrWhiteSpace(additionalBackupDirectory))
        {
            backupDirs.Add(Path.GetFullPath(additionalBackupDirectory));
        }

        foreach (var dir in backupDirs)
        {
            if (!Directory.Exists(dir))
                continue;

            try
            {
                foreach (var file in Directory.EnumerateFiles(dir, "*.innvtke1.json", SearchOption.TopDirectoryOnly))
                {
                    var info = new FileInfo(file);
                    if (info.Length <= 0)
                        continue;

                    var sizeKb = Math.Max(1L, (info.Length + 1023L) / 1024L);
                    var ts = info.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
                    candidates.Add(new FoliumRestorableBackupCandidate(
                        FilePath: info.FullName,
                        DisplaySummary: $"{info.Name} · {sizeKb} KB · {ts}",
                        IsPreMigrationSnapshot: false,
                        SnapshotManifestPath: null,
                        LastWriteUtc: info.LastWriteTimeUtc));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Ignore inaccessible secondary backup directories during discovery.
            }
        }

        var snapshotDir = Path.Combine(normalizedRoot, SnapshotFolderName);
        if (Directory.Exists(snapshotDir))
        {
            try
            {
                foreach (var manifestPath in Directory.EnumerateFiles(snapshotDir, "*.pre-v*.sha384.json", SearchOption.TopDirectoryOnly))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllBytes(manifestPath));
                    if (!doc.RootElement.TryGetProperty("snapshotFileName", out var snapNameEl) ||
                        string.IsNullOrWhiteSpace(snapNameEl.GetString()))
                    {
                        continue;
                    }

                    var snapFile = Path.Combine(snapshotDir, Path.GetFileName(snapNameEl.GetString()!));
                    if (!File.Exists(snapFile))
                        continue;

                    var info = new FileInfo(snapFile);
                    var sizeKb = Math.Max(1L, (info.Length + 1023L) / 1024L);
                    var targetVersion = doc.RootElement.TryGetProperty("targetSchemaVersion", out var vEl) ? vEl.GetInt32() : 0;
                    var ts = info.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
                    var summary = targetVersion > 0
                        ? $"Pre-update snapshot (before schema v{targetVersion}) · {sizeKb} KB · {ts}"
                        : $"Pre-update snapshot · {sizeKb} KB · {ts}";

                    candidates.Add(new FoliumRestorableBackupCandidate(
                        FilePath: info.FullName,
                        DisplaySummary: summary,
                        IsPreMigrationSnapshot: true,
                        SnapshotManifestPath: manifestPath,
                        LastWriteUtc: info.LastWriteTimeUtc));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                // Ignore unreadable snapshot manifests during discovery.
            }
        }

        return candidates
            .OrderByDescending(static c => c.LastWriteUtc)
            .ThenByDescending(static c => c.FilePath, StringComparer.Ordinal)
            .FirstOrDefault();
    }

    /// <summary>Maps a Wave 35 <see cref="FoliumVaultMigrationResult"/> into a calm single-surface recovery issue.</summary>
    public static FoliumStartupRecoveryIssue? CreateIssueFromMigrationResult(
        FoliumVaultMigrationResult result,
        string workspaceRootDirectory,
        string? additionalBackupDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.IsHealthy)
            return null;

        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var archivePreview = Path.Combine(normalizedRoot, ArchiveFolderName);
        var backup = DiscoverLatestRestorableBackup(normalizedRoot, additionalBackupDirectory);

        if (result.Outcome == FoliumVaultMigrationOutcome.DowngradeDetected)
        {
            return BuildIssue(
                FoliumStartupRecoveryKind.DowngradeRequired,
                archivePreview,
                $"Component: SchemaMigrationGuard\nOutcome: {result.Outcome}\nInitialSchemaVersion: {result.InitialSchemaVersion}\nSupportedSchemaVersion: {FoliumVaultStore.CurrentSchemaVersion}\nDetail: {result.DiagnosticMessage}",
                backup: null);
        }

        if (result.Outcome == FoliumVaultMigrationOutcome.RestoredPreMigrationSnapshotAfterFailure)
        {
            return BuildIssue(
                FoliumStartupRecoveryKind.MigrationFailedRestored,
                archivePreview,
                $"Component: SchemaMigrationGuard\nOutcome: {result.Outcome}\nRestoredFromSnapshot: {result.RestoredFromSnapshot}\nSnapshot: {result.PreMigrationSnapshotPath}\nSha384: {result.PreMigrationSnapshotSha384}\nDetail: {result.DiagnosticMessage}",
                backup: backup);
        }

        var kind = backup is not null
            ? FoliumStartupRecoveryKind.BackupAvailable
            : FoliumStartupRecoveryKind.ProfileCorruptOrLocked;

        return BuildIssue(
            kind,
            archivePreview,
            $"Component: SchemaMigrationGuard\nOutcome: {result.Outcome}\nInitialSchemaVersion: {result.InitialSchemaVersion}\nDetail: {result.DiagnosticMessage}",
            backup: backup);
    }

    /// <summary>
    /// Synchronously probes local workspace, persisted onboarding state, and local proof storage files
    /// before mounting the main shell. Returns <c>null</c> when healthy.
    /// </summary>
    public static FoliumStartupRecoveryIssue? EvaluateWorkspaceHealth(
        string workspaceRootDirectory,
        string stateDirectory,
        string? vaultDatabasePath = null,
        string? additionalBackupDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspaceRootDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);

        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var normalizedState = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stateDirectory));
        var archivePreview = Path.Combine(normalizedRoot, ArchiveFolderName);
        var backup = DiscoverLatestRestorableBackup(normalizedRoot, additionalBackupDirectory);

        // 1. Verify onboarding state file readability and JSON structure if present
        var onboardingStatePath = Path.Combine(normalizedState, "onboarding-state.v1.json");
        if (File.Exists(onboardingStatePath))
        {
            var stateError = ProbeOnboardingStateFile(onboardingStatePath);
            if (stateError is not null)
            {
                return BuildIssue(
                    backup is not null ? FoliumStartupRecoveryKind.BackupAvailable : FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
                    archivePreview,
                    $"Component: OnboardingStateStore\nPath: {onboardingStatePath}\nDetail: {stateError}",
                    backup);
            }
        }

        // 2. Verify local encrypted database & KDF sidecar integrity if present
        var dbPath = string.IsNullOrWhiteSpace(vaultDatabasePath)
            ? Path.Combine(normalizedRoot, DefaultVaultFileName)
            : Path.GetFullPath(vaultDatabasePath);
        var kdfPath = $"{dbPath}.kdf.json";

        if (File.Exists(kdfPath))
        {
            var kdfError = ProbeKdfMetadataFile(kdfPath);
            if (kdfError is not null)
            {
                return BuildIssue(
                    backup is not null ? FoliumStartupRecoveryKind.BackupAvailable : FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
                    archivePreview,
                    $"Component: LocalProfileKdfMetadata\nPath: {kdfPath}\nDetail: {kdfError}",
                    backup);
            }
        }

        if (File.Exists(dbPath))
        {
            var dbError = ProbeDatabaseFile(dbPath);
            if (dbError is not null)
            {
                return BuildIssue(
                    backup is not null ? FoliumStartupRecoveryKind.BackupAvailable : FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
                    archivePreview,
                    $"Component: LocalProfileStorage\nPath: {dbPath}\nDetail: {dbError}",
                    backup);
            }
        }

        return null;
    }

    /// <summary>Creates a calm recovery issue from a startup exception without exposing raw jargon in visible copy.</summary>
    public static FoliumStartupRecoveryIssue CreateIssueFromException(
        Exception exception,
        string workspaceRootDirectory,
        FoliumStartupRecoveryKind? kindOverride = null,
        string? additionalBackupDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (exception is FoliumVaultMigrationException migrationEx)
        {
            return CreateIssueFromMigrationResult(migrationEx.Result, workspaceRootDirectory, additionalBackupDirectory)
                ?? BuildIssue(
                    FoliumStartupRecoveryKind.UnknownStartupFailure,
                    Path.Combine(Path.GetFullPath(workspaceRootDirectory), ArchiveFolderName),
                    $"Component: SchemaMigrationGuard\nException: {exception.GetType().FullName}\nMessage: {exception.Message}",
                    DiscoverLatestRestorableBackup(workspaceRootDirectory, additionalBackupDirectory));
        }

        var normalizedRoot = string.IsNullOrWhiteSpace(workspaceRootDirectory)
            ? Path.Combine(Path.GetTempPath(), "Folium")
            : Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var archivePreview = Path.Combine(normalizedRoot, ArchiveFolderName);
        var backup = DiscoverLatestRestorableBackup(normalizedRoot, additionalBackupDirectory);

        var kind = kindOverride ?? exception switch
        {
            UnauthorizedAccessException => FoliumStartupRecoveryKind.PermissionDenied,
            IOException or InvalidDataException or JsonException =>
                backup is not null ? FoliumStartupRecoveryKind.BackupAvailable : FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
            _ => FoliumStartupRecoveryKind.UnknownStartupFailure,
        };

        return BuildIssue(
            kind,
            archivePreview,
            $"Component: StartupBootstrap\nException: {exception.GetType().FullName}\nMessage: {exception.Message}",
            backup);
    }

    /// <summary>
    /// Restores either a verified Wave 35 pre-migration snapshot (<c>*.pre-v*.bak</c> with SHA-384
    /// manifest check) into the target database path or verifies &amp; prepares the newest encrypted
    /// CNSA 2.0 backup (<c>*.innvtke1.json</c>), archiving any unreadable files non-destructively first.
    /// </summary>
    public static FoliumBackupRestoreOutcome RestoreLatestBackup(
        string workspaceRootDirectory,
        FoliumOnboardingCoordinator onboardingCoordinator,
        string? vaultDatabasePath = null,
        string? additionalBackupDirectory = null,
        DateTimeOffset? timestampUtc = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspaceRootDirectory);
        ArgumentNullException.ThrowIfNull(onboardingCoordinator);

        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var candidate = DiscoverLatestRestorableBackup(normalizedRoot, additionalBackupDirectory);
        if (candidate is null)
        {
            return new FoliumBackupRestoreOutcome(
                Succeeded: false,
                RestoredSourcePath: null,
                ArchivedPreviousPath: null,
                RoutedToFirstRunOnboarding: false,
                StatusMessage: "No restorable backup was found on this device. Try again or safely archive your existing files to start fresh.");
        }

        if (candidate.IsPreMigrationSnapshot && candidate.SnapshotManifestPath is not null)
        {
            return RestorePreMigrationSnapshot(normalizedRoot, onboardingCoordinator, candidate, vaultDatabasePath, timestampUtc);
        }

        return RestoreEncryptedBackupArchive(normalizedRoot, onboardingCoordinator, candidate, timestampUtc);
    }

    private static FoliumBackupRestoreOutcome RestorePreMigrationSnapshot(
        string normalizedRoot,
        FoliumOnboardingCoordinator onboardingCoordinator,
        FoliumRestorableBackupCandidate candidate,
        string? vaultDatabasePath,
        DateTimeOffset? timestampUtc)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllBytes(candidate.SnapshotManifestPath!));
            var expectedSha384 = doc.RootElement.TryGetProperty("plaintextSha384", out var shaEl)
                ? shaEl.GetString()
                : null;
            if (string.IsNullOrWhiteSpace(expectedSha384))
            {
                return new FoliumBackupRestoreOutcome(
                    false, candidate.FilePath, null, false,
                    "This backup snapshot couldn't be verified. Nothing was deleted — try another option or quit.",
                    "Missing plaintextSha384 in snapshot manifest.");
            }

            var snapshotBytes = File.ReadAllBytes(candidate.FilePath);
            var actualSha384 = Convert.ToHexStringLower(SHA384.HashData(snapshotBytes));
            if (!string.Equals(actualSha384, expectedSha384, StringComparison.OrdinalIgnoreCase))
            {
                return new FoliumBackupRestoreOutcome(
                    false, candidate.FilePath, null, false,
                    "This backup snapshot failed its integrity check. Nothing was deleted — try archiving to start fresh or quit.",
                    "Snapshot SHA-384 digest mismatch.");
            }

            var targetDbPath = string.IsNullOrWhiteSpace(vaultDatabasePath)
                ? Path.Combine(normalizedRoot, DefaultVaultFileName)
                : Path.GetFullPath(vaultDatabasePath);
            var targetDir = Path.GetDirectoryName(targetDbPath)!;
            Directory.CreateDirectory(targetDir);

            // Preserve any damaged current DB before overwriting
            string? archivedDamagedPath = null;
            if (File.Exists(targetDbPath))
            {
                var stamp = (timestampUtc ?? DateTimeOffset.UtcNow).ToUniversalTime().ToString("yyyyMMdd-HHmmssfff'Z'", CultureInfo.InvariantCulture);
                var quarantineDir = Path.Combine(normalizedRoot, ArchiveFolderName, $"{stamp}-pre-restore");
                Directory.CreateDirectory(quarantineDir);
                archivedDamagedPath = Path.Combine(quarantineDir, Path.GetFileName(targetDbPath));
                File.Copy(targetDbPath, archivedDamagedPath, overwrite: true);
            }

            if (File.Exists(targetDbPath + "-wal"))
                File.Delete(targetDbPath + "-wal");
            if (File.Exists(targetDbPath + "-shm"))
                File.Delete(targetDbPath + "-shm");

            var tmp = Path.Combine(targetDir, $".restore-{Guid.NewGuid():N}.tmp");
            try
            {
                File.WriteAllBytes(tmp, snapshotBytes);
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                File.Move(tmp, targetDbPath, overwrite: true);
            }
            finally
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }

            // If onboarding state itself was corrupt, reset onboarding cleanly so startup unblocks
            var stateFile = Path.Combine(onboardingCoordinator.StateDirectory, "onboarding-state.v1.json");
            var routedToOnboarding = false;
            if (File.Exists(stateFile) && ProbeOnboardingStateFile(stateFile) is not null)
            {
                onboardingCoordinator.ResetForFreshStart();
                routedToOnboarding = true;
            }

            return new FoliumBackupRestoreOutcome(
                Succeeded: true,
                RestoredSourcePath: candidate.FilePath,
                ArchivedPreviousPath: archivedDamagedPath,
                RoutedToFirstRunOnboarding: routedToOnboarding,
                StatusMessage: "Your saved Folium profile was restored from the verified pre-update snapshot.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new FoliumBackupRestoreOutcome(
                false, candidate.FilePath, null, false,
                "We couldn't restore your backup right now. Nothing was deleted — try again or quit.",
                ex.Message);
        }
    }

    private static FoliumBackupRestoreOutcome RestoreEncryptedBackupArchive(
        string normalizedRoot,
        FoliumOnboardingCoordinator onboardingCoordinator,
        FoliumRestorableBackupCandidate candidate,
        DateTimeOffset? timestampUtc)
    {
        try
        {
            var rawJson = File.ReadAllText(candidate.FilePath, Encoding.UTF8);
            var archive = FoliumPqcBackupService.DeserializeArchive(rawJson);
            var envelopeBytes = Convert.FromBase64String(archive.EnvelopeBase64);
            var actualSha512 = Convert.ToHexStringLower(SHA512.HashData(envelopeBytes));
            if (!string.Equals(actualSha512, archive.CiphertextSha512Hex, StringComparison.OrdinalIgnoreCase))
            {
                return new FoliumBackupRestoreOutcome(
                    false, candidate.FilePath, null, false,
                    "This encrypted backup failed its integrity check. Nothing was deleted — try another option or quit.",
                    "Encrypted backup SHA-512 ciphertext digest mismatch.");
            }

            // Archive unreadable local files (preserving Backups/ and migration-snapshots/!) and reset onboarding cleanly
            var excluded = new HashSet<string>(StringComparer.Ordinal) { "Backups", SnapshotFolderName, FoliumOnboardingContent.AppDisplayName };
            string? archivedDir = null;
#if !INNVT_FRAMEWORK_OPENSOURCE
            var archiveRes = ProfileArchiveCoordinator.ArchiveProfile(
                profileDirectory: normalizedRoot,
                excludedLeafNames: excluded,
                timestampUtc: timestampUtc);
            if (!archiveRes.Succeeded)
            {
                return new FoliumBackupRestoreOutcome(
                    false, candidate.FilePath, null, false,
                    "We couldn't prepare your workspace for backup restore right now. Nothing was deleted — try again or quit.",
                    archiveRes.ErrorMessage);
            }
            archivedDir = archiveRes.ArchiveDirectoryPath;
#else
            var archiveOutcome = ArchiveAndResetOpenSource(normalizedRoot, onboardingCoordinator, timestampUtc ?? DateTimeOffset.UtcNow, excluded);
            if (!archiveOutcome.Succeeded)
            {
                return new FoliumBackupRestoreOutcome(
                    false, candidate.FilePath, null, false,
                    archiveOutcome.StatusMessage,
                    archiveOutcome.TechnicalError);
            }
            archivedDir = archiveOutcome.ArchiveDirectoryPath;
#endif
            Directory.CreateDirectory(onboardingCoordinator.StateDirectory);
            onboardingCoordinator.ResetForFreshStart();

            return new FoliumBackupRestoreOutcome(
                Succeeded: true,
                RestoredSourcePath: candidate.FilePath,
                ArchivedPreviousPath: archivedDir,
                RoutedToFirstRunOnboarding: true,
                StatusMessage: "Your encrypted backup passed integrity verification and is ready to unlock in setup.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or FormatException or InvalidDataException)
        {
            return new FoliumBackupRestoreOutcome(
                false, candidate.FilePath, null, false,
                "We couldn't verify this backup file right now. Nothing was deleted — try again or quit.",
                ex.Message);
        }
    }

    /// <summary>
    /// Non-destructively archives existing profile files into a timestamped <c>recovery-archives</c>
    /// subfolder with a SHA-256 receipt and resets onboarding via <c>ResetForFreshStart()</c> so
    /// the app launches directly into Wave 33 first-run Visual Onboarding.
    /// </summary>
    public static FoliumArchiveAndResetOutcome ArchiveAndStartFresh(
        string workspaceRootDirectory,
        FoliumOnboardingCoordinator onboardingCoordinator,
        DateTimeOffset? timestampUtc = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspaceRootDirectory);
        ArgumentNullException.ThrowIfNull(onboardingCoordinator);

        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var stampUtc = timestampUtc ?? DateTimeOffset.UtcNow;

#if !INNVT_FRAMEWORK_OPENSOURCE
        var archiveResult = ProfileArchiveCoordinator.ArchiveProfile(
            profileDirectory: normalizedRoot,
            timestampUtc: stampUtc);
        if (!archiveResult.Succeeded)
        {
            return new FoliumArchiveAndResetOutcome(
                Succeeded: false,
                ArchiveDirectoryPath: archiveResult.ArchiveDirectoryPath,
                ReceiptPath: archiveResult.ReceiptPath,
                ArchivedFileCount: archiveResult.ArchivedRelativeFiles.Count,
                StatusMessage: "We couldn't move your previous profile files right now. Nothing was deleted — try again or quit.",
                TechnicalError: archiveResult.ErrorMessage);
        }

        Directory.CreateDirectory(onboardingCoordinator.StateDirectory);
        onboardingCoordinator.ResetForFreshStart();

        return new FoliumArchiveAndResetOutcome(
            Succeeded: true,
            ArchiveDirectoryPath: archiveResult.ArchiveDirectoryPath,
            ReceiptPath: archiveResult.ReceiptPath,
            ArchivedFileCount: archiveResult.ArchivedRelativeFiles.Count,
            StatusMessage: "Your previous profile was safely archived. You can now set up Folium fresh.");
#else
        return ArchiveAndResetOpenSource(normalizedRoot, onboardingCoordinator, stampUtc, extraExclusions: null);
#endif
    }

    private static FoliumStartupRecoveryIssue BuildIssue(
        FoliumStartupRecoveryKind kind,
        string archivePreview,
        string technicalDiagnostics,
        FoliumRestorableBackupCandidate? backup)
    {
        var (title, summary) = ResolveCalmCopy(kind);
        var diagnostics =
            $"Timestamp (UTC): {DateTimeOffset.UtcNow:O}\n" +
            $"Classification: {kind}\n" +
            technicalDiagnostics;

        var isDowngrade = kind == FoliumStartupRecoveryKind.DowngradeRequired;
        var canRestore = !isDowngrade && backup is not null;

        return new FoliumStartupRecoveryIssue(
            Kind: kind,
            ErrorTitle: title,
            ErrorSummary: summary,
            TechnicalDiagnostics: diagnostics,
            ArchiveDestinationPreview: archivePreview,
            CanRetry: !isDowngrade,
            CanMigrateLegacyKey: kind == FoliumStartupRecoveryKind.LegacyMigrationAvailable,
            CanRestoreFromBackup: canRestore,
            BackupSummaryPreview: canRestore ? backup!.DisplaySummary : null,
            DiscoveredBackupPath: canRestore ? backup!.FilePath : null,
            CanArchiveAndStartFresh: !isDowngrade);
    }

    private static string? ProbeOnboardingStateFile(string filePath)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (info.Length == 0 || info.Length > 65536)
                return $"Unexpected state file size ({info.Length} bytes).";

            var bytes = File.ReadAllBytes(filePath);
            using var doc = JsonDocument.Parse(bytes);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return "State JSON root is not an object.";

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    }

    private static string? ProbeKdfMetadataFile(string kdfPath)
    {
        try
        {
            var raw = File.ReadAllText(kdfPath, Encoding.UTF8);
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return "KDF metadata JSON root is not an object.";

            if (!root.TryGetProperty("schema", out var schemaEl) ||
                !string.Equals(schemaEl.GetString(), FoliumVaultStore.KdfSchema, StringComparison.Ordinal))
                return "Unsupported KDF metadata schema.";

            if (!root.TryGetProperty("algorithm", out var algEl) ||
                !string.Equals(algEl.GetString(), FoliumVaultStore.KdfAlgorithm, StringComparison.Ordinal))
                return "Unsupported KDF metadata algorithm.";

            if (!root.TryGetProperty("memoryKiB", out var memEl) || memEl.GetInt32() < 19456 ||
                !root.TryGetProperty("iterations", out var iterEl) || iterEl.GetInt32() < 2 ||
                !root.TryGetProperty("parallelism", out var parEl) || parEl.GetInt32() < 1)
                return "Weakened or missing Argon2id KDF parameters.";

            if (!root.TryGetProperty("saltBase64", out var saltEl) || string.IsNullOrWhiteSpace(saltEl.GetString()))
                return "Missing KDF salt.";

            var salt = Convert.FromBase64String(saltEl.GetString()!);
            if (salt.Length < FoliumVaultStore.Argon2idSaltBytes)
                return $"KDF salt shorter than {FoliumVaultStore.Argon2idSaltBytes} bytes.";

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or FormatException or InvalidOperationException)
        {
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    }

    private static string? ProbeDatabaseFile(string dbPath)
    {
        try
        {
            var info = new FileInfo(dbPath);
            if (info.Length < MinimumSqliteHeaderBytes)
                return $"Local database file is truncated ({info.Length} bytes; expected >= {MinimumSqliteHeaderBytes} bytes).";

            using var stream = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            Span<byte> header = stackalloc byte[16];
            var read = stream.Read(header);
            if (read < 16)
                return "Unable to read local database header bytes.";

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    }

#if INNVT_FRAMEWORK_OPENSOURCE
    private static FoliumArchiveAndResetOutcome ArchiveAndResetOpenSource(
        string normalizedRoot,
        FoliumOnboardingCoordinator onboardingCoordinator,
        DateTimeOffset timestampUtc,
        IReadOnlySet<string>? extraExclusions)
    {
        if (string.IsNullOrWhiteSpace(normalizedRoot) || normalizedRoot == Path.GetPathRoot(normalizedRoot))
        {
            return new FoliumArchiveAndResetOutcome(
                false, null, null, 0,
                "We couldn't move your previous profile files right now. Nothing was deleted — try again or quit.",
                "Workspace directory must not be a filesystem root.");
        }

        var parentDir = Path.Combine(normalizedRoot, ArchiveFolderName);
        var stamp = timestampUtc.ToUniversalTime().ToString("yyyyMMdd-HHmmssfff'Z'", CultureInfo.InvariantCulture);
        var destDir = Path.Combine(parentDir, $"{stamp}-pre-recovery");
        var suffix = 1;
        while (Directory.Exists(destDir) || File.Exists(destDir))
        {
            destDir = Path.Combine(parentDir, $"{stamp}-pre-recovery-{suffix++}");
        }

        try
        {
            Directory.CreateDirectory(destDir);
            var archived = new List<(string RelPath, long Bytes, string Sha256)>();

            if (Directory.Exists(normalizedRoot))
            {
                foreach (var entry in Directory.EnumerateFileSystemEntries(normalizedRoot))
                {
                    var leaf = Path.GetFileName(entry);
                    if (string.Equals(leaf, ArchiveFolderName, StringComparison.Ordinal) ||
                        (extraExclusions is not null && extraExclusions.Contains(leaf)))
                    {
                        continue;
                    }

                    MoveEntryOpenSource(normalizedRoot, entry, destDir, archived);
                }
            }

            var receiptPath = Path.Combine(destDir, "archive-receipt.json");
            var receiptJson = JsonSerializer.Serialize(new
            {
                schemaVersion = 1,
                archivedAtUtc = stamp,
                fileCount = archived.Count,
                files = archived.Select(f => new { relativePath = f.RelPath, bytes = f.Bytes, sha256 = f.Sha256 }).ToArray(),
            }, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(receiptPath, receiptJson, Encoding.UTF8);

            Directory.CreateDirectory(onboardingCoordinator.StateDirectory);
            onboardingCoordinator.ResetForFreshStart();

            return new FoliumArchiveAndResetOutcome(
                Succeeded: true,
                ArchiveDirectoryPath: destDir,
                ReceiptPath: receiptPath,
                ArchivedFileCount: archived.Count,
                StatusMessage: "Your previous profile was safely archived. You can now set up Folium fresh.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new FoliumArchiveAndResetOutcome(
                false, destDir, null, 0,
                "We couldn't move your previous profile files right now. Nothing was deleted — try again or quit.",
                ex.Message);
        }
    }

    private static void MoveEntryOpenSource(
        string root,
        string sourcePath,
        string destRoot,
        List<(string RelPath, long Bytes, string Sha256)> archived)
    {
        var rel = Path.GetRelativePath(root, sourcePath).Replace('\\', '/');
        if (Directory.Exists(sourcePath))
        {
            Directory.CreateDirectory(Path.Combine(destRoot, rel));
            foreach (var child in Directory.EnumerateFileSystemEntries(sourcePath))
            {
                MoveEntryOpenSource(root, child, destRoot, archived);
            }
            if (!Directory.EnumerateFileSystemEntries(sourcePath).Any())
            {
                Directory.Delete(sourcePath, recursive: false);
            }
            return;
        }

        if (!File.Exists(sourcePath))
            return;

        byte[] hash;
        long len;
        using (var fs = File.OpenRead(sourcePath))
        {
            hash = SHA256.HashData(fs);
            len = fs.Length;
        }

        var target = Path.Combine(destRoot, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        File.Move(sourcePath, target, overwrite: false);
        archived.Add((rel, len, Convert.ToHexStringLower(hash)));
    }
#endif
}
