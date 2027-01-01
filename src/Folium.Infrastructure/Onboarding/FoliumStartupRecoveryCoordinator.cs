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
/// Platform-neutral startup recovery classification mapped 1:1 to Framework Wave 34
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
}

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
    bool CanArchiveAndStartFresh = true);

/// <summary>Outcome of safely archiving an unreadable local profile and resetting onboarding for a fresh start.</summary>
public sealed record FoliumArchiveAndResetOutcome(
    bool Succeeded,
    string? ArchiveDirectoryPath,
    string? ReceiptPath,
    int ArchivedFileCount,
    string StatusMessage,
    string? TechnicalError = null);

/// <summary>
/// Cross-platform Wave 34 startup health probe and reversible Archive-and-Start-Fresh recovery engine.
/// Ensures visible UI copy remains calm, jargon-free plain English while technical diagnostics stay
/// collapsed by default, and guarantees <c>IInnvtOnboardingGate.ResetForFreshStart()</c> routes
/// archived profiles cleanly into Wave 33 Visual Onboarding.
/// </summary>
public static class FoliumStartupRecoveryCoordinator
{
    public const string ArchiveFolderName = "recovery-archives";
    public const string DefaultVaultFileName = "folium-vault.db";
    private const int MinimumSqliteHeaderBytes = 100;

    /// <summary>
    /// Calm, plain-English visible recovery copy with zero raw storage/crypto jargon
    /// (never exposes "keychain", "sqlcipher", "vault", "sqlite", or stack traces).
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
                "Another copy of Folium may still be closing, or saved profile data needs recovery. Your existing files have not been deleted — try again, safely archive them to start fresh, or quit."),
            FoliumStartupRecoveryKind.LegacyMigrationAvailable => (
                "Your Folium profile needs a quick update",
                "Folium found an earlier profile on this device that needs a one-time update. Keep your existing profile, or safely archive it to start fresh."),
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
            _ => InnvtStartupRecoveryReason.UnknownStartupFailure,
        };
#endif

    /// <summary>
    /// Synchronously probes local workspace, persisted onboarding state, and local proof storage files
    /// before mounting the main shell. Returns <c>null</c> when healthy.
    /// </summary>
    public static FoliumStartupRecoveryIssue? EvaluateWorkspaceHealth(
        string workspaceRootDirectory,
        string stateDirectory,
        string? vaultDatabasePath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspaceRootDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(stateDirectory);

        var normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var normalizedState = Path.TrimEndingDirectorySeparator(Path.GetFullPath(stateDirectory));
        var archivePreview = Path.Combine(normalizedRoot, ArchiveFolderName);

        // 1. Verify onboarding state file readability and JSON structure if present
        var onboardingStatePath = Path.Combine(normalizedState, "onboarding-state.v1.json");
        if (File.Exists(onboardingStatePath))
        {
            var stateError = ProbeOnboardingStateFile(onboardingStatePath);
            if (stateError is not null)
            {
                return BuildIssue(
                    FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
                    archivePreview,
                    $"Component: OnboardingStateStore\nPath: {onboardingStatePath}\nDetail: {stateError}");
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
                    FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
                    archivePreview,
                    $"Component: LocalProfileKdfMetadata\nPath: {kdfPath}\nDetail: {kdfError}");
            }
        }

        if (File.Exists(dbPath))
        {
            var dbError = ProbeDatabaseFile(dbPath);
            if (dbError is not null)
            {
                return BuildIssue(
                    FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
                    archivePreview,
                    $"Component: LocalProfileStorage\nPath: {dbPath}\nDetail: {dbError}");
            }
        }

        return null;
    }

    /// <summary>Creates a calm recovery issue from a startup exception without exposing raw jargon in visible copy.</summary>
    public static FoliumStartupRecoveryIssue CreateIssueFromException(
        Exception exception,
        string workspaceRootDirectory,
        FoliumStartupRecoveryKind? kindOverride = null)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var normalizedRoot = string.IsNullOrWhiteSpace(workspaceRootDirectory)
            ? Path.Combine(Path.GetTempPath(), "Folium")
            : Path.TrimEndingDirectorySeparator(Path.GetFullPath(workspaceRootDirectory));
        var archivePreview = Path.Combine(normalizedRoot, ArchiveFolderName);

        var kind = kindOverride ?? exception switch
        {
            UnauthorizedAccessException => FoliumStartupRecoveryKind.PermissionDenied,
            IOException or InvalidDataException or JsonException => FoliumStartupRecoveryKind.ProfileCorruptOrLocked,
            _ => FoliumStartupRecoveryKind.UnknownStartupFailure,
        };

        return BuildIssue(
            kind,
            archivePreview,
            $"Component: StartupBootstrap\nException: {exception.GetType().FullName}\nMessage: {exception.Message}");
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
        return ArchiveAndResetOpenSource(normalizedRoot, onboardingCoordinator, stampUtc);
#endif
    }

    private static FoliumStartupRecoveryIssue BuildIssue(
        FoliumStartupRecoveryKind kind,
        string archivePreview,
        string technicalDiagnostics)
    {
        var (title, summary) = ResolveCalmCopy(kind);
        var diagnostics =
            $"Timestamp (UTC): {DateTimeOffset.UtcNow:O}\n" +
            $"Classification: {kind}\n" +
            technicalDiagnostics;
        return new FoliumStartupRecoveryIssue(
            Kind: kind,
            ErrorTitle: title,
            ErrorSummary: summary,
            TechnicalDiagnostics: diagnostics,
            ArchiveDestinationPreview: archivePreview,
            CanRetry: true,
            CanMigrateLegacyKey: kind == FoliumStartupRecoveryKind.LegacyMigrationAvailable,
            CanArchiveAndStartFresh: true);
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
        DateTimeOffset timestampUtc)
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
                    if (string.Equals(leaf, ArchiveFolderName, StringComparison.Ordinal))
                        continue;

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
