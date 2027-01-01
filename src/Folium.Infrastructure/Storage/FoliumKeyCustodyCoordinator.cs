// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Folium.Infrastructure.Onboarding;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Abstractions.Security;
using Innvt.Framework.Core.Protection;
#endif

namespace Folium.Infrastructure.Storage;

/// <summary>
/// Wave 35 key-custody continuity helper guaranteeing that Folium's local AES-256-GCM Master KEK
/// transitions seamlessly across app updates and future ad-hoc -> Team-ID Developer ID signed upgrades
/// via Framework's <c>CustodyUpgradeMasterKeyProvider</c> + <c>InnvtMasterKeyVaultSecureStorage</c>.
/// </summary>
public static class FoliumKeyCustodyCoordinator
{
    public const string CustodyFolderName = "custody";
    public const string DefaultMasterKeyAccount = "folium-local-master-kek-v1";

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static readonly InnvtAppIdentity FoliumIdentity = new(
        brandId: "folium",
        displayName: "Folium",
        applicationId: FoliumOnboardingContent.ApplicationId,
        keychainService: FoliumOnboardingContent.ApplicationId);

    /// <summary>
    /// Creates a local <c>0600</c> secure storage controller for ad-hoc Mac-First builds, or wraps
    /// an OS <see cref="ICustodyTransferMasterKeyProvider"/> inside <see cref="CustodyUpgradeMasterKeyProvider"/>
    /// so an existing local <c>0600</c> Master KEK is atomically promoted and verified on readback
    /// without breaking encrypted secrets or databases when upgrading to a Team-ID signed release.
    /// </summary>
    public static IInnvtSecureStorageController CreateSecureStorage(
        string workspaceRootDirectory,
        ICustodyTransferMasterKeyProvider? osCustodyProvider = null,
        InnvtSecureStorageCustodyMode legacyLocalMode = InnvtSecureStorageCustodyMode.MacOsAdHocLocal0600)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspaceRootDirectory);
        var custodyDir = Path.Combine(Path.GetFullPath(workspaceRootDirectory), CustodyFolderName);
        Directory.CreateDirectory(custodyDir);

        var options = new InnvtSecureStorageOptions(
            AppIdentity: FoliumIdentity,
            VaultDirectory: custodyDir,
            MasterKeyAccount: DefaultMasterKeyAccount,
            AllowPosixFallbackWhenDesktopKeyringUnavailable: true);

        var localLegacyProvider = new Local0600MasterKeyProvider(custodyDir, legacyLocalMode);
        IMasterKeyProvider provider = osCustodyProvider is not null
            ? new CustodyUpgradeMasterKeyProvider(osCustodyProvider, localLegacyProvider, custodyDir)
            : localLegacyProvider;

        return new InnvtMasterKeyVaultSecureStorage(options, provider);
    }

    public static string ResolveUpgradeMarkerPath(string workspaceRootDirectory) =>
        Path.Combine(Path.GetFullPath(workspaceRootDirectory), CustodyFolderName, CustodyUpgradeMasterKeyProvider.UpgradeMarkerFileName);
#endif
}
