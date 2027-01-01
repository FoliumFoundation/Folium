// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using Avalonia.Collections;
using Avalonia.Media;
using Avalonia.Styling;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Folium.Core.Crypto;
using Folium.Core.Domain;
using Folium.Core.Services;
using Folium.Infrastructure.Memory;
using Folium.Infrastructure.Onboarding;
using Folium.Infrastructure.Storage;
using Innvt.Framework.Avalonia.Controls;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Avalonia.Controls.Onboarding;
#else
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.UI.ViewModels;

/// <summary>Active modal/full-surface Wave 33/34 stage or Settings sheet mounted over the Folium shell.</summary>
public enum FoliumOnboardingOverlayMode
{
    None = 0,
    FirstRunOnboarding = 1,
    WhatsNew = 2,
    SettingsBackup = 3,
    SettingsTerms = 4,
    StartupRecovery = 5,
}

public partial class FoliumShellViewModel : ObservableObject, IAsyncDisposable
{
    private readonly FoliumCredentialEngine _engine = new();
    private readonly FoliumLanguageRegistry _languageRegistry = new();
    private readonly FoliumMemKernelService _memKernel;
    private readonly FoliumSampleWorkspaceFixture _fixture;
    private readonly FoliumOnboardingCoordinator _onboardingCoordinator;
    private readonly string _workspaceRootDirectory;
    private readonly string? _vaultDatabasePath;
    private readonly Action? _onQuitRequested;
    private readonly string? _ephemeralPreviewStateDir;
    private readonly CancellationTokenSource _lifecycleCts = new();

    // Deterministic offline Godha Connect v1 Dual-Key Shotokan Belt VC 2.0 workbench fixture
    private readonly GodhaShotokanBeltCredential _shotokanMinorCredential;
    private readonly GodhaShotokanBeltCredential _shotokanConsentedCredential;
    private readonly GodhaDidWebKeyDocument _shotokanPinnedDidWeb;
    private readonly BitstringStatusListV1 _shotokanActiveStatusList;
    private readonly BitstringStatusListV1 _shotokanRevokedStatusList;

    private bool _disposed;

    [ObservableProperty] private string _activeNavId = "portfolio";
    [ObservableProperty] private string _activeSectionTitle = "Genuine Portfolio";
    [ObservableProperty] private ThemeVariant _activeTheme = ThemeVariant.Dark;
    [ObservableProperty] private bool _isSolidGlass;
    [ObservableProperty] private bool _showSimulatedTrafficLights = true;
    [ObservableProperty] private bool _isCompactViewport;
    [ObservableProperty] private bool _isTabletSplitViewport;

    [ObservableProperty] private bool _isEnterpriseMode;
    [ObservableProperty] private bool _isAskAvaOpen;
    [ObservableProperty] private bool _isSearchPaletteOpen;
    [ObservableProperty] private bool _isSettingsActive;
    [ObservableProperty] private FoliumOnboardingOverlayMode _activeOverlayMode = FoliumOnboardingOverlayMode.None;
    [ObservableProperty] private FoliumStartupRecoveryIssue? _activeRecoveryIssue;
    [ObservableProperty] private string? _recoveryStatusMessage;
    [ObservableProperty] private bool _isRecoveryBusy;
    [ObservableProperty] private string _backupActionStatus =
        "CNSA 2.0 INNVTKE1 (ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM) + ML-DSA-87 ready · Click 'Run Encrypted Backup Now'.";

    [ObservableProperty] private string _searchQuery = string.Empty;
    [ObservableProperty] private string _activeCuratedViewId = "view-systems";
    [ObservableProperty] private string _activeCuratedViewLabel = "Systems Engineer · 3 Verified Proofs";

    [ObservableProperty] private string _activeLanguageCode = "en-IN";
    [ObservableProperty] private string _activeLanguageDisplay = "EN · हिन्दी · മലയാളം (+20)";
    [ObservableProperty] private FoliumLanguageDescriptor? _selectedLanguageItem;
    [ObservableProperty] private FlowDirection _activeFlowDirection = FlowDirection.LeftToRight;
    [ObservableProperty] private bool _isAirGappedOfflineOnly = true;
    [ObservableProperty] private bool _discloseSensitiveRollNumber;

    [ObservableProperty] private string _askAvaPrompt = string.Empty;
    [ObservableProperty] private string _askAvaResponse =
        "Role-tailored portfolio curation runs 100% offline via Ava Core + MemKernel U > T > A. Verified issuer proofs [T] stay strictly isolated from self-declared drafts [A].";

    [ObservableProperty] private GlobalIdentityProfile _holderProfile;
    [ObservableProperty] private VerifiableCredentialEnvelope _selectedCredential;
    [ObservableProperty] private ProofVerificationChainResult _selectedVerificationChain;
    [ObservableProperty] private bool _isSelectedCredentialTamperSimulated;
    [ObservableProperty] private SelectiveDisclosurePresentation _activePresentation;
    [ObservableProperty] private EnterpriseBatchAuditReceipt _enterpriseAudit;
    [ObservableProperty] private string _recoveryPhrasePreview;
    [ObservableProperty] private string _shamirVerificationStatus =
        "2-of-3 Shamir GF(256) ready · Click 'Verify Recovery Kit' to prove offline reconstruction.";

    [ObservableProperty] private GodhaShotokanVerificationResult _shotokanVerificationResult;
    [ObservableProperty] private string _shotokanActiveScenario = "valid";
    [ObservableProperty] private string _shotokanScenarioSummary =
        "PSK-KYU3-2026-0042 · did:web:puliyanmakkalshotokankarate.org · ChiefInstructor + BranchSensei · Minor (<18) InitialsOnly ('A. K.')";

    [ObservableProperty] private string _localizedHeroHeadline = "Built on verified proof, not claims.";
    [ObservableProperty] private string _localizedHeroSubtitle =
        "Self-sovereign Ed25519 Global ID · W3C VC 2.0 + OpenBadges 3.0 + DigiLocker + Godha · Minimal Selective Disclosure ON";

    public AvaloniaList<SpatialNavItem> PrimaryNavItems { get; } = [];
    public AvaloniaList<SpatialCollectionItem> CollectionItems { get; } = [];
    public ObservableCollection<VerifiableCredentialEnvelope> PortfolioCredentials { get; } = [];
    public ObservableCollection<VerifiableCredentialEnvelope> FilteredPortfolioCredentials { get; } = [];
    public ObservableCollection<TrustedPeerConnection> TrustedPeers { get; } = [];
    public ObservableCollection<EnterpriseCandidateAuditRow> EnterpriseCandidates { get; } = [];
    public ObservableCollection<FoliumLanguageDescriptor> AvailableLanguages { get; } = [];

    public FoliumShellViewModel()
        : this(onboardingCoordinator: null, evaluateStartupGate: false)
    {
    }

    public FoliumShellViewModel(
        FoliumOnboardingCoordinator? onboardingCoordinator,
        bool evaluateStartupGate = true,
        string? workspaceRootDirectory = null,
        string? vaultDatabasePath = null,
        FoliumStartupRecoveryIssue? initialRecoveryIssue = null,
        Action? onQuitRequested = null)
    {
        if (onboardingCoordinator is null)
        {
            var previewDir = Path.Combine(Path.GetTempPath(), $"folium-preview-state-{Guid.NewGuid():N}");
            _ephemeralPreviewStateDir = previewDir;
            _onboardingCoordinator = new FoliumOnboardingCoordinator(
                Path.Combine(previewDir, "state"),
                localBackupFallbackRoot: previewDir);
        }
        else
        {
            _onboardingCoordinator = onboardingCoordinator;
        }

        _workspaceRootDirectory = string.IsNullOrWhiteSpace(workspaceRootDirectory)
            ? _onboardingCoordinator.WorkspaceRootDirectory
            : Path.GetFullPath(workspaceRootDirectory);
        _vaultDatabasePath = vaultDatabasePath;
        _onQuitRequested = onQuitRequested;

        _fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(_engine);
        _memKernel = FoliumMemKernelService.CreateDefault();
        _holderProfile = _fixture.HolderProfile;
        _recoveryPhrasePreview = _fixture.RecoveryPhrasePreview;
        _enterpriseAudit = _fixture.SampleEnterpriseAudit;

        var initToken = _lifecycleCts.Token;
        _ = _memKernel.SeedSovereignPolicyRulesAsync(_holderProfile.DidUri, SelectiveDisclosurePolicy.CreateMinimalDefault(), initToken);
        foreach (var cred in _fixture.HolderCredentials)
        {
            PortfolioCredentials.Add(cred);
            FilteredPortfolioCredentials.Add(cred);
            if (cred.ProofTier == ProofTier.VerifiedIssuer)
            {
                _ = _memKernel.RecordVerifiedIssuerProofAsync($"vc.{cred.CredentialId}", cred.Title, cred.IssuerDid, initToken);
            }
            else if (cred.ProofTier == ProofTier.SelfDeclaredDraft)
            {
                _ = _memKernel.RecordUntrustedDraftOrRecruiterNoteAsync($"draft.{cred.CredentialId}", cred.Title, "local-ocr", initToken);
            }
        }

        foreach (var peer in _fixture.TrustedPeers)
            TrustedPeers.Add(peer);

        foreach (var cand in _enterpriseAudit.Candidates)
            EnterpriseCandidates.Add(cand);

        foreach (var lang in _languageRegistry.AllLanguages)
            AvailableLanguages.Add(lang);
        _selectedLanguageItem = AvailableLanguages.FirstOrDefault(l => string.Equals(l.Code, "en-IN", StringComparison.OrdinalIgnoreCase));

        // Seed deterministic Godha Connect v1 Dual-Key Composite Ed25519+ML-DSA-87 Shotokan Belt W3C VC 2.0 interactive fixture
        const string pskDidWeb = "did:web:puliyanmakkalshotokankarate.org";
        const string pskStatusUrl = "https://puliyanmakkalshotokankarate.org/status/belts-2026.json";
        var chiefKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-ed25519", "chief-instructor-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-mldsa87", "chief-instructor-2026"));
        var senseiKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-ed25519", "branch-sensei-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-mldsa87", "branch-sensei-2026"));
        var statusKeys = Ed25519Pure.FromCompositeSeeds(
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-ed25519", "bitstring-status-2026"),
            Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-mldsa87", "bitstring-status-2026"));
        var statusEdKeys = new Ed25519Pure.Ed25519KeyPair(statusKeys.Ed25519Seed32, statusKeys.Ed25519PublicKey32, statusKeys.DidKey);
        var minorHolder = Ed25519Pure.FromSeed(Ed25519Pure.DeriveTestOrDemoFixtureSeed32("psk-ui-ed25519", "minor-student-holder-2026"));
        var syllabusSha = Ed25519Pure.ComputeSha256Hex("shotokan-karate-kyu-dan-v1:puliyanmakkal-shotokan");
        var ledgerSha = Ed25519Pure.ComputeSha256Hex("godha-append-only-ledger-tip-2026-0042");

        _shotokanPinnedDidWeb = new GodhaDidWebKeyDocument(
            DidWeb: pskDidWeb,
            VerificationMethodPublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{pskDidWeb}#chief-instructor-1", chiefKeys.Ed25519PublicKey32)
                .Add($"{pskDidWeb}#branch-sensei-1", senseiKeys.Ed25519PublicKey32),
            StatusListPublicKey: statusKeys.Ed25519PublicKey32,
            VerificationMethodMlDsa87PublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{pskDidWeb}#chief-instructor-1", chiefKeys.MlDsa87PublicKey2592)
                .Add($"{pskDidWeb}#branch-sensei-1", senseiKeys.MlDsa87PublicKey2592),
            StatusListMlDsa87PublicKey: statusKeys.MlDsa87PublicKey2592);

        _shotokanActiveStatusList = GodhaConnectShotokanVerifier.CreateSignedDidWebBitstringStatusList(
            pskStatusUrl, pskDidWeb, statusEdKeys, bitLength: 16384);
        _shotokanRevokedStatusList = GodhaConnectShotokanVerifier.RevokeIndexInDidWebStatusList(
            _shotokanActiveStatusList, statusEdKeys, 42);

        _shotokanMinorCredential = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:0042",
            certificateCode: "PSK-KYU3-2026-0042",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: pskDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: false,
            requestedDisplayMode: GodhaPublicDisplayNameMode.InitialsOnly,
            rankOrAwardTitle: "3rd Kyu Brown Belt (Sankyu)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1", chiefKeys),
                ("BranchSensei", "Sensei R. Nair", "branch-sensei-1", senseiKeys),
            ],
            bitstringStatusListId: pskStatusUrl,
            bitstringStatusListIndex: 42);

        _shotokanConsentedCredential = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
            credentialId: "urn:godha:vc:psk:2026:0042-consent",
            certificateCode: "PSK-KYU3-2026-0042",
            tenantSlug: "puliyanmakkal-shotokan",
            issuerDidWeb: pskDidWeb,
            issuerName: "Puliyanmakkal Shotokan Karate Association",
            holderDid: minorHolder.DidKey,
            holderFullName: "Arjun Krishnan",
            isMinor: true,
            hasRevocableGuardianConsent: true,
            requestedDisplayMode: GodhaPublicDisplayNameMode.FullNameWithGuardianConsent,
            rankOrAwardTitle: "3rd Kyu Brown Belt (Sankyu)",
            branchName: "Kochi Main Dojo",
            syllabusPackSha256: syllabusSha,
            ledgerRootSha256: ledgerSha,
            examinerSigners:
            [
                ("ChiefInstructor", "Shihan K. Puliyanmakkal", "chief-instructor-1", chiefKeys),
                ("BranchSensei", "Sensei R. Nair", "branch-sensei-1", senseiKeys),
            ],
            bitstringStatusListId: pskStatusUrl,
            bitstringStatusListIndex: 42);

        _shotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
            _shotokanMinorCredential, _shotokanPinnedDidWeb, _shotokanActiveStatusList);

        _selectedCredential = _fixture.HolderCredentials[0];
        _selectedVerificationChain = VerifyCredentialWithFixtureContext(_selectedCredential);

        _activePresentation = BuildCurrentPresentation();
        InitializeNavigation();

        // Zero-Flash Wave 34 Startup Gate: StartupRecovery -> FirstRun -> UpdateWhatsNew -> Workspace
        if (initialRecoveryIssue is not null)
        {
            _activeRecoveryIssue = initialRecoveryIssue;
            _activeOverlayMode = FoliumOnboardingOverlayMode.StartupRecovery;
        }
        else if (evaluateStartupGate)
        {
            EvaluateStartupHealthAndRoute();
        }
    }

    public event EventHandler? QuitRequested;

    /// <summary>
    /// Creates a production or test <see cref="FoliumShellViewModel"/> that evaluates local profile
    /// health and the persisted Zero-Flash Wave 34 Startup Gate (<c>StartupRecovery -> FirstRun ->
    /// UpdateWhatsNew -> Workspace</c>) synchronously before UI mount.
    /// </summary>
    public static FoliumShellViewModel CreateWithStartupGate(
        string? stateDirectory = null,
        string currentAppVersion = FoliumOnboardingContent.CurrentAppVersion,
        string? workspaceRootDirectory = null,
        string? vaultDatabasePath = null,
        Action? onQuitRequested = null)
    {
        var effectiveStateDir = string.IsNullOrWhiteSpace(stateDirectory)
            ? Path.Combine(
                string.IsNullOrWhiteSpace(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))
                    ? Path.GetTempPath()
                    : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Folium",
                "state")
            : Path.GetFullPath(stateDirectory);
        var effectiveWorkspaceRoot = string.IsNullOrWhiteSpace(workspaceRootDirectory)
            ? Directory.GetParent(Path.TrimEndingDirectorySeparator(effectiveStateDir))?.FullName ?? effectiveStateDir
            : Path.GetFullPath(workspaceRootDirectory);

        var healthIssue = FoliumStartupRecoveryCoordinator.EvaluateWorkspaceHealth(
            effectiveWorkspaceRoot,
            effectiveStateDir,
            vaultDatabasePath);

        if (healthIssue is not null)
        {
            return CreateForStartupRecovery(
                healthIssue,
                workspaceRootDirectory: effectiveWorkspaceRoot,
                stateDirectory: effectiveStateDir,
                currentAppVersion: currentAppVersion,
                vaultDatabasePath: vaultDatabasePath,
                onQuitRequested: onQuitRequested);
        }

        var coordinator = new FoliumOnboardingCoordinator(
            effectiveStateDir,
            localBackupFallbackRoot: effectiveWorkspaceRoot,
            currentAppVersion: currentAppVersion);
        return new FoliumShellViewModel(
            coordinator,
            evaluateStartupGate: true,
            workspaceRootDirectory: effectiveWorkspaceRoot,
            vaultDatabasePath: vaultDatabasePath,
            onQuitRequested: onQuitRequested);
    }

    /// <summary>
    /// Creates a calm single-surface <see cref="FoliumShellViewModel"/> anchored in
    /// <see cref="FoliumOnboardingOverlayMode.StartupRecovery"/> without failing on unreadable local state.
    /// </summary>
    public static FoliumShellViewModel CreateForStartupRecovery(
        FoliumStartupRecoveryIssue issue,
        string? workspaceRootDirectory = null,
        string? stateDirectory = null,
        string currentAppVersion = FoliumOnboardingContent.CurrentAppVersion,
        string? vaultDatabasePath = null,
        Action? onQuitRequested = null)
    {
        ArgumentNullException.ThrowIfNull(issue);

        var fallbackRoot = string.IsNullOrWhiteSpace(workspaceRootDirectory)
            ? Path.Combine(
                string.IsNullOrWhiteSpace(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData))
                    ? Path.GetTempPath()
                    : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Folium")
            : Path.GetFullPath(workspaceRootDirectory);
        var effectiveStateDir = string.IsNullOrWhiteSpace(stateDirectory)
            ? Path.Combine(fallbackRoot, "state")
            : Path.GetFullPath(stateDirectory);

        var coordinator = new FoliumOnboardingCoordinator(
            effectiveStateDir,
            localBackupFallbackRoot: fallbackRoot,
            currentAppVersion: currentAppVersion);

        return new FoliumShellViewModel(
            coordinator,
            evaluateStartupGate: false,
            workspaceRootDirectory: fallbackRoot,
            vaultDatabasePath: vaultDatabasePath,
            initialRecoveryIssue: issue,
            onQuitRequested: onQuitRequested);
    }

    public FoliumOnboardingCoordinator OnboardingCoordinator => _onboardingCoordinator;

    public string WorkspaceRootDirectory => _workspaceRootDirectory;

#if !INNVT_FRAMEWORK_OPENSOURCE
    public InnvtStartupStage ActiveStartupStage => ActiveOverlayMode switch
    {
        FoliumOnboardingOverlayMode.StartupRecovery => InnvtStartupStage.StartupRecovery,
        FoliumOnboardingOverlayMode.FirstRunOnboarding => InnvtStartupStage.FirstTimeOnboarding,
        FoliumOnboardingOverlayMode.WhatsNew => InnvtStartupStage.WhatsNew,
        _ => InnvtStartupStage.Workspace,
    };
#endif

    public bool IsWorkspaceVisible =>
        ActiveOverlayMode is FoliumOnboardingOverlayMode.None
            or FoliumOnboardingOverlayMode.SettingsBackup
            or FoliumOnboardingOverlayMode.SettingsTerms;
    public bool IsSettingsModalOverlayVisible =>
        ActiveOverlayMode is FoliumOnboardingOverlayMode.SettingsBackup
            or FoliumOnboardingOverlayMode.SettingsTerms;
    public bool IsAnyOnboardingOverlayVisible => ActiveOverlayMode != FoliumOnboardingOverlayMode.None;
    public bool IsStartupRecoveryVisible => ActiveOverlayMode == FoliumOnboardingOverlayMode.StartupRecovery;
    public bool IsFirstRunOnboardingVisible => ActiveOverlayMode == FoliumOnboardingOverlayMode.FirstRunOnboarding;
    public bool IsWhatsNewOverlayVisible => ActiveOverlayMode == FoliumOnboardingOverlayMode.WhatsNew;

    public string BackupDestinationSummary => _onboardingCoordinator.BackupDestinationSummary;
    public string TermsAcceptanceSummary => _onboardingCoordinator.TermsAcceptanceSummary;
    public string VaultKdfSummary =>
        $"SQLCipher 4.19.0 AES-256 · OWASP Argon2id ({FoliumVaultStore.Argon2idMemoryKiB / 1024} MiB, t={FoliumVaultStore.Argon2idIterations}, p={FoliumVaultStore.Argon2idParallelism})";

    public bool IsPortfolioVisible => ActiveNavId == "portfolio";
    public bool IsInspectorVisible => ActiveNavId == "inspector";
    public bool IsShareVisible => ActiveNavId == "share";
    public bool IsTrustGraphVisible => ActiveNavId == "trust";
    public bool IsEnterpriseVisible => ActiveNavId == "enterprise";
    public bool IsVaultVisible => ActiveNavId is "vault" or "settings";

    public string ThemeToggleLabel => ActiveTheme == ThemeVariant.Dark ? "Light" : "Dark";
    public string GlassMaterialLabel => IsSolidGlass ? "Solid Surface" : "Frosted Glass";
    public string OfflineStatusBadge => IsAirGappedOfflineOnly ? "100% OFFLINE VERIFIED" : "OFFLINE + OPT-IN REVOCATION SYNC";
    public string ShortDidDisplay => HolderProfile.DidUri.Length > 26
        ? $"{HolderProfile.DidUri[..16]}...{HolderProfile.DidUri[^6..]}"
        : HolderProfile.DidUri;

    public int VerifiedIssuerCount => PortfolioCredentials.Count(c => c.ProofTier == ProofTier.VerifiedIssuer);
    public int PeerCoSignedCount => PortfolioCredentials.Count(c => c.ProofTier == ProofTier.PeerCoSigned);
    public int SelfDeclaredDraftCount => PortfolioCredentials.Count(c => c.ProofTier == ProofTier.SelfDeclaredDraft);

    public string VerifiedIssuerCounterBadge => $"{VerifiedIssuerCount} VERIFIED ISSUER [T]";
    public string PeerCoSignedCounterBadge => $"{PeerCoSignedCount} PEER CO-SIGNED";
    public string SelfDeclaredCounterBadge => $"{SelfDeclaredDraftCount} SELF-DECLARED DRAFT [A]";

    // Cryptographic Proof Honesty Law: Proof Inspector badges strictly follow live verification verdict!
    public bool SelectedIsVerifiedIssuer =>
        SelectedCredential.ProofTier == ProofTier.VerifiedIssuer &&
        SelectedVerificationChain.IsCryptographicallyVerifiedIssuer;

    public bool SelectedIsPeerCoSigned =>
        SelectedCredential.ProofTier == ProofTier.PeerCoSigned &&
        SelectedVerificationChain.Status == VerificationStatus.VerifiedPeer;

    public bool SelectedIsSelfDeclaredDraft =>
        SelectedCredential.ProofTier == ProofTier.SelfDeclaredDraft;

    public bool SelectedHasVerificationFailure =>
        !SelectedIsVerifiedIssuer && !SelectedIsPeerCoSigned && !SelectedIsSelfDeclaredDraft;

    public bool HasSelectedArtifact => !string.IsNullOrWhiteSpace(SelectedCredential.ArtifactSha256Hex);

    public string SelectedTierBadgeText =>
        SelectedIsVerifiedIssuer ? "VERIFIED ISSUER · [T]"
        : SelectedIsPeerCoSigned ? "PEER CO-SIGNED"
        : SelectedIsSelfDeclaredDraft ? "SELF-DECLARED · UNVERIFIED [A]"
        : SelectedVerificationChain.Status == VerificationStatus.RevokedByIssuer ? "REVOKED BY ISSUER"
        : "SIGNATURE INVALID · TAMPERED";

    public string SelectedCryptosuiteBadgeText =>
        SelectedIsSelfDeclaredDraft
            ? "UNSIGNED DRAFT · QUARANTINED IN [A]"
            : $"W3C VC 2.0 · {SelectedCredential.Cryptosuite.ToUpperInvariant()}";

    // Godha Connect v1 Dual-Key Shotokan Belt workbench presentation helpers
    public bool ShotokanIsValid => ShotokanVerificationResult.IsCryptographicallyValid;
    public bool ShotokanIsFailed => !ShotokanVerificationResult.IsCryptographicallyValid;
    public string ShotokanVerdictBadge =>
        ShotokanVerificationResult.IsCryptographicallyValid
            ? $"VALID · {ShotokanVerificationResult.DistinctVerifiedExaminerCount} KEYS · {ShotokanVerificationResult.SafeDisplayName}"
            : ShotokanVerificationResult.Status == VerificationStatus.RevokedByIssuer
                ? "REVOKED BY ISSUER · BIT #42"
                : ShotokanVerificationResult.Status == VerificationStatus.TamperedPqcSignatureInvalid
                    ? "PQC FAILED · ML-DSA-87 INVALID"
                    : !ShotokanVerificationResult.MinorPrivacyCompliant
                        ? $"DPDP BLOCKED · REDACTED TO {ShotokanVerificationResult.SafeDisplayName}"
                        : "TAMPERED · DUAL-KEY FAILED";

    partial void OnSearchQueryChanged(string value) => RefreshFilteredCredentials();

    partial void OnIsSolidGlassChanged(bool value) => OnPropertyChanged(nameof(GlassMaterialLabel));

    partial void OnIsAirGappedOfflineOnlyChanged(bool value) => OnPropertyChanged(nameof(OfflineStatusBadge));

    partial void OnSelectedLanguageItemChanged(FoliumLanguageDescriptor? value)
    {
        if (value is not null && !string.Equals(value.Code, ActiveLanguageCode, StringComparison.OrdinalIgnoreCase))
            SelectLanguage(value.Code);
    }

    partial void OnSelectedCredentialChanged(VerifiableCredentialEnvelope value) => RaiseSelectedProofChanged();

    partial void OnSelectedVerificationChainChanged(ProofVerificationChainResult value) => RaiseSelectedProofChanged();

    partial void OnShotokanVerificationResultChanged(GodhaShotokanVerificationResult value)
    {
        OnPropertyChanged(nameof(ShotokanIsValid));
        OnPropertyChanged(nameof(ShotokanIsFailed));
        OnPropertyChanged(nameof(ShotokanVerdictBadge));
    }

    partial void OnActiveOverlayModeChanged(FoliumOnboardingOverlayMode value)
    {
#if !INNVT_FRAMEWORK_OPENSOURCE
        OnPropertyChanged(nameof(ActiveStartupStage));
#endif
        OnPropertyChanged(nameof(IsWorkspaceVisible));
        OnPropertyChanged(nameof(IsSettingsModalOverlayVisible));
        OnPropertyChanged(nameof(IsAnyOnboardingOverlayVisible));
        OnPropertyChanged(nameof(IsStartupRecoveryVisible));
        OnPropertyChanged(nameof(IsFirstRunOnboardingVisible));
        OnPropertyChanged(nameof(IsWhatsNewOverlayVisible));
    }

    private void EvaluateStartupHealthAndRoute()
    {
        var issue = FoliumStartupRecoveryCoordinator.EvaluateWorkspaceHealth(
            _workspaceRootDirectory,
            _onboardingCoordinator.StateDirectory,
            _vaultDatabasePath,
            TryResolveAdditionalBackupDirectory());
        if (issue is not null)
        {
            ActiveRecoveryIssue = issue;
            ActiveOverlayMode = FoliumOnboardingOverlayMode.StartupRecovery;
            return;
        }

        ActiveRecoveryIssue = null;
        RecoveryStatusMessage = null;
        var phase = _onboardingCoordinator.EvaluateStartupPhase(hasReleaseHighlights: true);
        ActiveOverlayMode = phase switch
        {
            FoliumStartupPhase.FirstRun => FoliumOnboardingOverlayMode.FirstRunOnboarding,
            FoliumStartupPhase.UpdateWhatsNew => FoliumOnboardingOverlayMode.WhatsNew,
            _ => FoliumOnboardingOverlayMode.None,
        };
    }

    private string? TryResolveAdditionalBackupDirectory()
    {
        try
        {
            return _onboardingCoordinator.ResolveActiveBackupDirectory();
        }
        catch
        {
            return null;
        }
    }

    [RelayCommand]
    private void RetryStartupRecovery()
    {
        if (IsRecoveryBusy)
            return;

        if (ActiveRecoveryIssue?.Kind == FoliumStartupRecoveryKind.DowngradeRequired)
            return;

        var issue = FoliumStartupRecoveryCoordinator.EvaluateWorkspaceHealth(
            _workspaceRootDirectory,
            _onboardingCoordinator.StateDirectory,
            _vaultDatabasePath,
            TryResolveAdditionalBackupDirectory());

        if (issue is null)
        {
            ActiveRecoveryIssue = null;
            RecoveryStatusMessage = null;
            var phase = _onboardingCoordinator.EvaluateStartupPhase(hasReleaseHighlights: true);
            ActiveOverlayMode = phase switch
            {
                FoliumStartupPhase.FirstRun => FoliumOnboardingOverlayMode.FirstRunOnboarding,
                FoliumStartupPhase.UpdateWhatsNew => FoliumOnboardingOverlayMode.WhatsNew,
                _ => FoliumOnboardingOverlayMode.None,
            };
            RefreshOnboardingSummaries();
            return;
        }

        ActiveRecoveryIssue = issue;
        RecoveryStatusMessage = "Your saved profile still couldn't be opened. Try again, restore from a backup, safely archive it to start fresh, or quit.";
    }

    [RelayCommand]
    private void RestoreFromBackupFromRecovery()
    {
        if (IsRecoveryBusy)
            return;

        if (ActiveRecoveryIssue?.Kind == FoliumStartupRecoveryKind.DowngradeRequired)
            return;

        IsRecoveryBusy = true;
        try
        {
            var outcome = FoliumStartupRecoveryCoordinator.RestoreLatestBackup(
                _workspaceRootDirectory,
                _onboardingCoordinator,
                _vaultDatabasePath,
                TryResolveAdditionalBackupDirectory());

            if (!outcome.Succeeded)
            {
                RecoveryStatusMessage = outcome.StatusMessage;
                return;
            }

            ActiveRecoveryIssue = null;
            RecoveryStatusMessage = null;
            RefreshOnboardingSummaries();

            if (outcome.RoutedToFirstRunOnboarding)
            {
                ActiveOverlayMode = FoliumOnboardingOverlayMode.FirstRunOnboarding;
                return;
            }

            var nextPhase = _onboardingCoordinator.EvaluateStartupPhase(hasReleaseHighlights: true);
            ActiveOverlayMode = nextPhase switch
            {
                FoliumStartupPhase.FirstRun => FoliumOnboardingOverlayMode.FirstRunOnboarding,
                FoliumStartupPhase.UpdateWhatsNew => FoliumOnboardingOverlayMode.WhatsNew,
                _ => FoliumOnboardingOverlayMode.None,
            };
        }
        finally
        {
            IsRecoveryBusy = false;
        }
    }

    [RelayCommand]
    private void ArchiveAndStartFreshFromRecovery()
    {
        if (IsRecoveryBusy)
            return;

        if (ActiveRecoveryIssue?.Kind == FoliumStartupRecoveryKind.DowngradeRequired)
            return;

        IsRecoveryBusy = true;
        try
        {
            var outcome = FoliumStartupRecoveryCoordinator.ArchiveAndStartFresh(
                _workspaceRootDirectory,
                _onboardingCoordinator);

            if (!outcome.Succeeded)
            {
                RecoveryStatusMessage = outcome.StatusMessage;
                return;
            }

            ActiveRecoveryIssue = null;
            RecoveryStatusMessage = null;
            RefreshOnboardingSummaries();

            // ResetForFreshStart() clears persisted onboarding so Wave 33 FirstRun always runs next
            var nextPhase = _onboardingCoordinator.EvaluateStartupPhase(hasReleaseHighlights: true);
            ActiveOverlayMode = nextPhase == FoliumStartupPhase.FirstRun
                ? FoliumOnboardingOverlayMode.FirstRunOnboarding
                : FoliumOnboardingOverlayMode.None;
        }
        finally
        {
            IsRecoveryBusy = false;
        }
    }

    [RelayCommand]
    private void RequestQuitFromRecovery()
    {
        QuitRequested?.Invoke(this, EventArgs.Empty);
        _onQuitRequested?.Invoke();
    }

    public void RefreshOnboardingSummaries()
    {
        OnPropertyChanged(nameof(BackupDestinationSummary));
        OnPropertyChanged(nameof(TermsAcceptanceSummary));
    }

#if !INNVT_FRAMEWORK_OPENSOURCE
    public void CompleteFirstRunOnboarding(InnvtOnboardingCompletionArgs args)
    {
        ArgumentNullException.ThrowIfNull(args);
        _onboardingCoordinator.CompleteOnboarding(
            args.BackupProvider,
            args.BackupCustomPath,
            args.BackupCadence);
        RefreshOnboardingSummaries();
        ActiveOverlayMode = FoliumOnboardingOverlayMode.None;
    }
#else
    public void CompleteFirstRunOnboarding(
        InnvtContractBackupProvider provider,
        string? customPath,
        InnvtContractBackupCadence cadence)
    {
        _onboardingCoordinator.CompleteOnboarding(provider, customPath, cadence);
        RefreshOnboardingSummaries();
        ActiveOverlayMode = FoliumOnboardingOverlayMode.None;
    }
#endif

    public void DismissWhatsNewOverlay()
    {
        _onboardingCoordinator.MarkWhatsNewSeen();
        RefreshOnboardingSummaries();
        ActiveOverlayMode = FoliumOnboardingOverlayMode.None;
    }

    public void CompleteSettingsBackupUpdate()
    {
        RefreshOnboardingSummaries();
        BackupActionStatus = $"Backup destination saved: {BackupDestinationSummary}";
        ActiveOverlayMode = FoliumOnboardingOverlayMode.None;
    }

    public void CloseSettingsOverlay()
    {
        if (ActiveOverlayMode is not FoliumOnboardingOverlayMode.FirstRunOnboarding
            and not FoliumOnboardingOverlayMode.StartupRecovery)
        {
            ActiveOverlayMode = FoliumOnboardingOverlayMode.None;
        }
    }

    [RelayCommand]
    private void OpenWhatsNewFromSettings() => ActiveOverlayMode = FoliumOnboardingOverlayMode.WhatsNew;

    [RelayCommand]
    private void OpenTermsFromSettings() => ActiveOverlayMode = FoliumOnboardingOverlayMode.SettingsTerms;

    [RelayCommand]
    private void OpenBackupSettings() => ActiveOverlayMode = FoliumOnboardingOverlayMode.SettingsBackup;

    [RelayCommand]
    private void RunEncryptedBackupNow()
    {
        var pqcBackup = _onboardingCoordinator.BackupService;
        var crypto = pqcBackup.CryptoProvider;
        var kemKeys = crypto.GenerateMlKem1024KeyPair();
        var dsaKeys = crypto.GenerateSigningKeyPair(Innvt.Framework.Contracts.Crypto.InnvtPqcSignatureAlgorithm.MlDsa87);

        var payload = new FoliumVaultBackupPayload(
            Schema: FoliumPqcBackupService.PayloadSchema,
            AppVersion: _onboardingCoordinator.CurrentAppVersion,
            HolderDid: HolderProfile.DidUri,
            HolderDisplayName: HolderProfile.DisplayName,
            Credentials: PortfolioCredentials.ToImmutableArray(),
            DisclosurePolicy: SelectiveDisclosurePolicy.CreateMinimalDefault(),
            BackupDestinationSummary: BackupDestinationSummary,
            ExportedAtUtc: DateTimeOffset.UtcNow.ToString("O"));

        var receipt = _onboardingCoordinator.RunEncryptedBackupSnapshot(
            payload,
            kemKeys.PublicKey,
            dsaKeys.PrivateKey);

        var savedJson = File.ReadAllText(receipt.ArchiveFilePath, Encoding.UTF8);
        var loadedArchive = FoliumPqcBackupService.DeserializeArchive(savedJson);
        var verified = pqcBackup.TryOpenAndVerifyBackup(
            loadedArchive,
            kemKeys.PrivateKey,
            dsaKeys.PublicKey,
            out var reopened,
            out var reason);

        CryptographicOperations.ZeroMemory(kemKeys.PrivateKey);
        CryptographicOperations.ZeroMemory(dsaKeys.PrivateKey);

        BackupActionStatus = verified && reopened is not null
            ? $"CNSA 2.0 BACKUP VERIFIED · {Path.GetFileName(receipt.ArchiveFilePath)} ({receipt.ArchiveBytes:N0} B · {receipt.ProviderDisplayName} · SHA-512 {receipt.CiphertextSha512Hex[..16]}…)"
            : $"CNSA 2.0 BACKUP VERIFICATION FAILED ({reason}).";
    }

    public void SelectSection(string sectionId)
    {
        if (string.IsNullOrWhiteSpace(sectionId))
            return;

        ActiveNavId = sectionId.ToLowerInvariant();
        IsSettingsActive = ActiveNavId is "vault" or "settings";
        IsEnterpriseMode = ActiveNavId == "enterprise";

        ActiveSectionTitle = ActiveNavId switch
        {
            "portfolio" => "Genuine Portfolio",
            "inspector" => "Proof Inspector",
            "share" => "Selective Share",
            "trust" => "Trust Graph",
            "enterprise" => "Enterprise Desk",
            "vault" or "settings" => "Key Vault & Recovery",
            _ => "Genuine Portfolio",
        };

        foreach (var item in PrimaryNavItems)
            item.IsActive = string.Equals(item.Id, ActiveNavId, StringComparison.OrdinalIgnoreCase);

        RaiseVisibilityChanged();
    }

    public void SelectCuratedView(string? viewId)
    {
        var normalized = string.IsNullOrWhiteSpace(viewId) ? "view-systems" : viewId.Trim().ToLowerInvariant();
        ActiveCuratedViewId = normalized;
        ActiveCuratedViewLabel = normalized switch
        {
            "view-fellowship" => "M.Tech Fellowship · Academic Degree + Capstone Peer",
            "view-godha" => "Godha Athletics · Championship Scorecard [T]",
            "view-minimal" => "Public Minimal Bio · Verified Issuer Proofs Only",
            _ => "Systems Engineer · Degree [T] + Godha [T] + Raft Peer",
        };
        ActivePresentation = BuildCurrentPresentation();
        SelectSection("share");
    }

    public void InspectCredential(VerifiableCredentialEnvelope credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        IsSelectedCredentialTamperSimulated = false;
        SelectedCredential = credential;
        SelectedVerificationChain = VerifyCredentialWithFixtureContext(credential);
        SelectSection("inspector");
    }

    public void SelectLanguage(string languageCode)
    {
        var desc = _languageRegistry.FindOrDefault(languageCode);
        ActiveLanguageCode = desc.Code;
        ActiveLanguageDisplay = $"{desc.NativeName} · {desc.Code}";
        ActiveFlowDirection = desc.IsRtl ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;

        var matched = AvailableLanguages.FirstOrDefault(l => string.Equals(l.Code, desc.Code, StringComparison.OrdinalIgnoreCase));
        if (matched is not null && !ReferenceEquals(SelectedLanguageItem, matched))
            SelectedLanguageItem = matched;

        if (string.Equals(desc.Code, "ur-IN", StringComparison.OrdinalIgnoreCase))
        {
            LocalizedHeroHeadline = "عالمی شناخت اور مستند پورٹ فولیو — تصدیق شدہ ثبوت پر مبنی";
            LocalizedHeroSubtitle = "دعووں پر نہیں بلکہ Ed25519 اور W3C VC 2.0 تصدیق شدہ اسناد پر مبنی · کم از کم انتخابی انکشاف فعال [U]";
        }
        else if (string.Equals(desc.Code, "hi-IN", StringComparison.OrdinalIgnoreCase))
        {
            LocalizedHeroHeadline = "सत्यापित प्रमाण पर आधारित — केवल दावों पर नहीं।";
            LocalizedHeroSubtitle = "स्व-संप्रभु Ed25519 ग्लोबल आईडी · W3C VC 2.0 + डिजिलॉकर + गोधा · न्यूनतम चयनात्मक प्रकटीकरण [U]";
        }
        else if (string.Equals(desc.Code, "ml-IN", StringComparison.OrdinalIgnoreCase))
        {
            LocalizedHeroHeadline = "തെളിയിക്കപ്പെട്ട പ്രമാണങ്ങളിൽ അധിഷ്ഠിതം — അവകാശവാദങ്ങളിലല്ല.";
            LocalizedHeroSubtitle = "സ്വയംഭരണ Ed25519 ഗ്ലോബൽ ഐഡി · W3C VC 2.0 + ഡിജിലോക്കർ + ഗോദ · ഓഫ്‌ലൈൻ പരിശോധന [T]";
        }
        else if (string.Equals(desc.Code, "ta-IN", StringComparison.OrdinalIgnoreCase))
        {
            LocalizedHeroHeadline = "சரிபார்க்கப்பட்ட சான்றுகளின் அடிப்படையில் — வெறும் கூற்றுகளால் அல்ல.";
            LocalizedHeroSubtitle = "சுயாதீன Ed25519 உலகளாவிய அடையாளம் · W3C VC 2.0 + டிஜிலாக்கர் + கோதா · ஆஃப்லைன் சரிபார்ப்பு [T]";
        }
        else
        {
            LocalizedHeroHeadline = "Built on verified proof, not claims.";
            LocalizedHeroSubtitle = "Self-sovereign Ed25519 Global ID · W3C VC 2.0 + OpenBadges 3.0 + DigiLocker + Godha · Minimal Selective Disclosure ON";
        }
    }

    [RelayCommand]
    private void InspectCredentialById(string? credentialId)
    {
        if (string.IsNullOrWhiteSpace(credentialId))
            return;

        var found = PortfolioCredentials.FirstOrDefault(c =>
            string.Equals(c.CredentialId, credentialId, StringComparison.OrdinalIgnoreCase));
        if (found is not null)
            InspectCredential(found);
    }

    [RelayCommand]
    private void SimulateSelectedCredentialTamper()
    {
        if (SelectedCredential.ProofTier == ProofTier.SelfDeclaredDraft)
            return;

        var tampered = SelectedCredential with { Title = SelectedCredential.Title + " [TAMPERED]" };
        IsSelectedCredentialTamperSimulated = true;
        SelectedVerificationChain = VerifyCredentialWithFixtureContext(tampered);
    }

    [RelayCommand]
    private void RestoreSelectedCredentialVerification()
    {
        IsSelectedCredentialTamperSimulated = false;
        SelectedVerificationChain = VerifyCredentialWithFixtureContext(SelectedCredential);
    }

    [RelayCommand]
    private void RunShotokanDualKeyVerification(string? scenario)
    {
        var mode = string.IsNullOrWhiteSpace(scenario) ? "valid" : scenario.Trim().ToLowerInvariant();
        ShotokanActiveScenario = mode;

        switch (mode)
        {
            case "revoked":
                ShotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
                    _shotokanMinorCredential, _shotokanPinnedDidWeb, _shotokanRevokedStatusList);
                ShotokanScenarioSummary =
                    "Simulated Revocation: Bit #42 set in signed did:web W3C Bitstring Status List -> fail-closed REVOKED offline.";
                break;

            case "tampered":
                var tampered = _shotokanMinorCredential with { RankOrAwardTitle = "1st Dan Black Belt (Shodan)" };
                ShotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
                    tampered, _shotokanPinnedDidWeb, _shotokanActiveStatusList);
                ShotokanScenarioSummary =
                    "Simulated 1-Byte Rank Tamper: ChiefInstructor + BranchSensei Composite Ed25519+ML-DSA-87 co-signatures rejected offline.";
                break;

            case "tampered-pqc":
                var p0 = _shotokanMinorCredential.ExaminerProofs[0];
                var compBytes = Convert.FromBase64String(p0.CompositeSignatureBase64!);
                compBytes[64] ^= 0x01;
                var tamperedPqcProof = p0 with
                {
                    CompositeSignatureBase64 = Convert.ToBase64String(compBytes),
                    MlDsa87SignatureBase64 = Convert.ToBase64String(compBytes.AsSpan(64)),
                };
                var tamperedPqc = _shotokanMinorCredential with
                {
                    ExaminerProofs = _shotokanMinorCredential.ExaminerProofs.SetItem(0, tamperedPqcProof),
                };
                ShotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
                    tamperedPqc, _shotokanPinnedDidWeb, _shotokanActiveStatusList);
                ShotokanScenarioSummary =
                    "Simulated 1-Byte ML-DSA-87 PQC Tamper: Classical Ed25519 passed, FIPS 204 ML-DSA-87 failed closed (TamperedPqcSignatureInvalid).";
                break;

            case "minor-leak":
                var unconsentedLeak = _shotokanConsentedCredential with { HasRevocableGuardianConsent = false };
                ShotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
                    unconsentedLeak, _shotokanPinnedDidWeb, _shotokanActiveStatusList);
                ShotokanScenarioSummary =
                    "Simulated Minor (<18) Full-Name Leak without [U] Guardian Consent -> blocked & fail-closed redacted to 'A. K.'.";
                break;

            case "guardian-consent":
                ShotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
                    _shotokanConsentedCredential, _shotokanPinnedDidWeb, _shotokanActiveStatusList);
                ShotokanScenarioSummary =
                    "Revocable [U] Guardian Consent Active: Dual-Key Shotokan Belt PASS with FullNameWithGuardianConsent ('Arjun Krishnan').";
                break;

            default:
                ShotokanVerificationResult = GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
                    _shotokanMinorCredential, _shotokanPinnedDidWeb, _shotokanActiveStatusList);
                ShotokanScenarioSummary =
                    "PSK-KYU3-2026-0042 · did:web:puliyanmakkalshotokankarate.org · ChiefInstructor + BranchSensei · Minor (<18) InitialsOnly ('A. K.')";
                break;
        }
    }

    [RelayCommand]
    private void VerifyShamirRecoveryKit()
    {
        var (shard1, shard2, shard3) = Ed25519Pure.SplitSeedShamir2Of3(_fixture.HolderKeys.Seed32);
        var reconstructed13 = Ed25519Pure.ReconstructSeedShamir2Of3(shard1, shard3);
        var reconstructed23 = Ed25519Pure.ReconstructSeedShamir2Of3(shard2, shard3);
        var did13 = Ed25519Pure.FromSeed(reconstructed13).DidKey;
        var did23 = Ed25519Pure.FromSeed(reconstructed23).DidKey;

        var ok = string.Equals(did13, HolderProfile.DidUri, StringComparison.Ordinal) &&
                 string.Equals(did23, HolderProfile.DidUri, StringComparison.Ordinal);

        ShamirVerificationStatus = ok
            ? "SHAMIR 2-OF-3 VERIFIED · Shards (1+3) & (2+3) match active did:key offline (0 private bytes exposed)."
            : "SHAMIR RECOVERY CHECK FAILED.";
    }

    [RelayCommand]
    private void SwitchLanguage(string? languageCode)
    {
        if (!string.IsNullOrWhiteSpace(languageCode))
            SelectLanguage(languageCode);
    }

    [RelayCommand]
    private void ToggleGlassMaterial() => IsSolidGlass = !IsSolidGlass;

    [RelayCommand]
    private void ToggleTheme()
    {
        ActiveTheme = ActiveTheme == ThemeVariant.Dark ? ThemeVariant.Light : ThemeVariant.Dark;
        OnPropertyChanged(nameof(ThemeToggleLabel));
    }

    [RelayCommand]
    private void ToggleAskAva()
    {
        IsAskAvaOpen = !IsAskAvaOpen;
        if (IsAskAvaOpen)
            IsSearchPaletteOpen = false;
    }

    [RelayCommand]
    private void ToggleSearchPalette()
    {
        IsSearchPaletteOpen = !IsSearchPaletteOpen;
        if (IsSearchPaletteOpen)
        {
            IsAskAvaOpen = false;
            RefreshFilteredCredentials();
        }
    }

    [RelayCommand]
    private void OpenSearchResult(VerifiableCredentialEnvelope? credential)
    {
        if (credential is null)
            return;

        IsSearchPaletteOpen = false;
        InspectCredential(credential);
    }

    [RelayCommand]
    private void OpenSettings() => SelectSection("vault");

    [RelayCommand]
    private void OpenSelectiveShare() => SelectSection("share");

    [RelayCommand]
    private void OpenEnterpriseDesk() => SelectSection("enterprise");

    [RelayCommand]
    private void RegenerateSelectivePresentation()
    {
        ActivePresentation = BuildCurrentPresentation();
    }

    [RelayCommand]
    private async Task SendAskAvaAsync()
    {
        if (string.IsNullOrWhiteSpace(AskAvaPrompt))
            return;

        var prompt = AskAvaPrompt.Trim();
        var brief = await _memKernel.BuildPortfolioBriefAsync(prompt, tokenBudget: 800, _lifecycleCts.Token);
        AskAvaResponse =
            $"MemKernel Brief ({brief.UserRules.Length} [U] · {brief.ToolFacts.Length} [T] · {brief.AssistantNotes.Length} [A]):\n" +
            $"For \"{prompt}\" — Recommend disclosing IIT Madras B.Tech [T], Godha 1st Place [T], and Raft Capstone (Peer). " +
            "Sensitive Aadhaar/PAN/Roll No. stay locked OFF by [U]; OCR Draft [A] remains excluded until issuer signs.";
        AskAvaPrompt = string.Empty;
    }

    private ProofVerificationChainResult VerifyCredentialWithFixtureContext(VerifiableCredentialEnvelope credential)
    {
        var artifactBytes = credential.CredentialId == "vc-iitm-btech-2026" ? _fixture.DegreePdfBytes : null;
        var statusList = credential.StatusListId == _fixture.UniversityStatusList.StatusListId
            ? _fixture.UniversityStatusList
            : credential.StatusListId == _fixture.GodhaStatusList.StatusListId
                ? _fixture.GodhaStatusList
                : null;
        return _engine.VerifyCredentialOffline(credential, artifactBytes, statusList);
    }

    private void RefreshFilteredCredentials()
    {
        FilteredPortfolioCredentials.Clear();
        var query = SearchQuery?.Trim() ?? string.Empty;
        foreach (var cred in PortfolioCredentials)
        {
            if (string.IsNullOrEmpty(query) ||
                cred.Title.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                cred.IssuerName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                cred.IssuerDid.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                cred.CredentialId.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                (cred.ArtifactSha256Hex?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false))
            {
                FilteredPortfolioCredentials.Add(cred);
            }
        }
    }

    private SelectiveDisclosurePresentation BuildCurrentPresentation()
    {
        var optedIn = DiscloseSensitiveRollNumber
            ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "rollNumber" }
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        IEnumerable<VerifiableCredentialEnvelope> subset = ActiveCuratedViewId switch
        {
            "view-fellowship" => _fixture.HolderCredentials.Where(c => c.CredentialId is "vc-iitm-btech-2026" or "vc-peer-raft-capstone-2026"),
            "view-godha" => _fixture.HolderCredentials.Where(c => c.CredentialId == "vc-godha-rifle-2026"),
            "view-minimal" => _fixture.HolderCredentials.Where(c => c.ProofTier == ProofTier.VerifiedIssuer),
            _ => _fixture.HolderCredentials,
        };

        return _engine.CreateSelectivePresentation(
            holderKeys: _fixture.HolderKeys,
            audienceDid: _fixture.EnterpriseOrgKeys.DidKey,
            credentials: subset,
            policy: SelectiveDisclosurePolicy.CreateMinimalDefault(),
            explicitlyOptedInSensitiveFields: optedIn,
            includeSelfDeclaredDrafts: false);
    }

    private void InitializeNavigation()
    {
        PrimaryNavItems.Add(new SpatialNavItem { Id = "portfolio", Label = "Genuine Portfolio", IconId = "home", Badge = "4", IsActive = true });
        PrimaryNavItems.Add(new SpatialNavItem { Id = "inspector", Label = "Proof Inspector", IconId = "shield", Badge = "2" });
        PrimaryNavItems.Add(new SpatialNavItem { Id = "share", Label = "Selective Share", IconId = "send", Badge = "QR" });
        PrimaryNavItems.Add(new SpatialNavItem { Id = "trust", Label = "Trust Graph", IconId = "connected-nodes", Badge = "4" });
        PrimaryNavItems.Add(new SpatialNavItem { Id = "enterprise", Label = "Enterprise Desk", IconId = "clipboard-check", Badge = "Org" });

        CollectionItems.Add(new SpatialCollectionItem { Id = "view-systems", Label = "Systems Engineer", Meta = "3" });
        CollectionItems.Add(new SpatialCollectionItem { Id = "view-fellowship", Label = "M.Tech Fellowship", Meta = "2" });
        CollectionItems.Add(new SpatialCollectionItem { Id = "view-godha", Label = "Godha Athletics", Meta = "1" });
        CollectionItems.Add(new SpatialCollectionItem { Id = "view-minimal", Label = "Public Minimal Bio", Meta = "2" });
    }

    private void RaiseSelectedProofChanged()
    {
        OnPropertyChanged(nameof(SelectedIsVerifiedIssuer));
        OnPropertyChanged(nameof(SelectedIsPeerCoSigned));
        OnPropertyChanged(nameof(SelectedIsSelfDeclaredDraft));
        OnPropertyChanged(nameof(SelectedHasVerificationFailure));
        OnPropertyChanged(nameof(HasSelectedArtifact));
        OnPropertyChanged(nameof(SelectedTierBadgeText));
        OnPropertyChanged(nameof(SelectedCryptosuiteBadgeText));
    }

    private void RaiseVisibilityChanged()
    {
        OnPropertyChanged(nameof(IsPortfolioVisible));
        OnPropertyChanged(nameof(IsInspectorVisible));
        OnPropertyChanged(nameof(IsShareVisible));
        OnPropertyChanged(nameof(IsTrustGraphVisible));
        OnPropertyChanged(nameof(IsEnterpriseVisible));
        OnPropertyChanged(nameof(IsVaultVisible));
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
            return;

        _disposed = true;
        try
        {
            await _lifecycleCts.CancelAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
        }

        await _memKernel.DisposeAsync().ConfigureAwait(false);
        _lifecycleCts.Dispose();

        if (!string.IsNullOrEmpty(_ephemeralPreviewStateDir) && Directory.Exists(_ephemeralPreviewStateDir))
        {
            try
            {
                Directory.Delete(_ephemeralPreviewStateDir, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
