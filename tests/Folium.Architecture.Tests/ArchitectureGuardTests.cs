// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Security.Cryptography;
using System.Text.Json;
using Folium.UI.Tokens;

namespace Folium.Architecture.Tests;

/// <summary>
/// Automated ecosystem governance &amp; cryptographic boundary guard tests for Folium:
/// 1. Strict ava-only naming (zero retired legacy identifiers);
/// 2. Zero InnvtSpatialShell forks &amp; direct consumption of Framework FoliumBrandTokens.axaml;
/// 3. Framework Wave 31 brands.folium token parity &amp; WCAG 2.1 AA/AAA validation;
/// 4. Framework Wave 31 PublicSource.json, design/tokens.json &amp; libava_mobile_ffi.dylib SHA-256 pin verification;
/// 5. Zero Ava Rust source copying and zero vanity/opaque-AI-score fields in Domain models.
/// </summary>
public sealed class ArchitectureGuardTests
{
    private static string ResolveAppRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Folium.slnx")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Folium.slnx root directory.");
    }

    [Fact]
    public void Zero_Retired_Legacy_Identifiers_In_App_Repository()
    {
        var appRoot = ResolveAppRoot();
        var bannedA = new string(['j', 'o', 'v', 'i', 't', 'h']);
        var violations = new List<string>();

        foreach (var file in Directory.EnumerateFiles(appRoot, "*.*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(appRoot, file);
            if (rel.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) ||
                rel.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) ||
                rel.StartsWith(".artifacts", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (rel.Contains(bannedA, StringComparison.OrdinalIgnoreCase))
                violations.Add($"Path contains banned identifier: {rel}");

            var ext = Path.GetExtension(file);
            if (ext is ".cs" or ".axaml" or ".csproj" or ".props" or ".targets" or ".json" or ".slnx" or ".plist" or ".xml")
            {
                var content = File.ReadAllText(file);
                if (content.Contains(bannedA, StringComparison.OrdinalIgnoreCase))
                    violations.Add($"Content contains banned identifier: {rel}");
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void Zero_InnvtSpatialShell_Forks_And_Direct_Framework_Brand_Tokens_Used()
    {
        var appRoot = ResolveAppRoot();
        var uiRoot = Path.Combine(appRoot, "src", "Folium.UI");
        var appAxaml = File.ReadAllText(Path.Combine(uiRoot, "App.axaml"));
        var mainShellAxaml = File.ReadAllText(Path.Combine(uiRoot, "Views", "MainShellView.axaml"));

        Assert.Contains("avares://Innvt.Framework.Design/Themes/FoliumBrandTokens.axaml", appAxaml, StringComparison.Ordinal);
        Assert.Contains("avares://Innvt.Framework.Avalonia/Themes/InnvtSpatialShell.axaml", appAxaml, StringComparison.Ordinal);
        Assert.Contains("<fw:InnvtSpatialShell", mainShellAxaml, StringComparison.Ordinal);

        var shellForks = Directory.EnumerateFiles(Path.Combine(appRoot, "src"), "*SpatialShell*.cs", SearchOption.AllDirectories).ToList();
        Assert.Empty(shellForks);

        var rustFiles = Directory.EnumerateFiles(appRoot, "*.rs", SearchOption.AllDirectories).ToList();
        Assert.Empty(rustFiles);
    }

    [Fact]
    public void Framework_Wave31_Design_Tokens_Registers_Exact_Folium_Teal_Platinum_Brand_And_Wcag_Passes()
    {
        var appRoot = ResolveAppRoot();
        var frameworkTokensPath = Path.GetFullPath(Path.Combine(appRoot, "..", "..", "..", "Framework", "design", "tokens.json"));
        Assert.True(File.Exists(frameworkTokensPath), $"Expected Framework tokens.json at {frameworkTokensPath}");

        using var doc = JsonDocument.Parse(File.ReadAllText(frameworkTokensPath));
        var folium = doc.RootElement.GetProperty("brands").GetProperty("folium");

        Assert.Equal("#0F766E", folium.GetProperty("Accent").GetProperty("light").GetString());
        Assert.Equal("#2DD4BF", folium.GetProperty("Accent").GetProperty("dark").GetString());
        Assert.Equal("#115E59", folium.GetProperty("AccentHover").GetProperty("light").GetString());
        Assert.Equal("#5EEAD4", folium.GetProperty("AccentHover").GetProperty("dark").GetString());
        Assert.Equal("#FFFFFF", folium.GetProperty("OnAccent").GetProperty("light").GetString());
        Assert.Equal("#041A18", folium.GetProperty("OnAccent").GetProperty("dark").GetString());
        Assert.Equal("#334155", folium.GetProperty("Secondary").GetProperty("light").GetString());
        Assert.Equal("#94A3B8", folium.GetProperty("Secondary").GetProperty("dark").GetString());
        Assert.Equal("#F8FAFA", folium.GetProperty("Canvas").GetProperty("light").GetString());
        Assert.Equal("#070E0E", folium.GetProperty("Canvas").GetProperty("dark").GetString());

        var eval = FoliumDesignTokenBridge.EvaluateWcagOverlay();
        Assert.True(
            eval.IsValid,
            $"Folium brand overlay WCAG evaluation failed: {eval.RefusalReason} (light={eval.LightContrastRatio:F2}, dark={eval.DarkContrastRatio:F2})");
        Assert.True(eval.LightContrastRatio >= 4.5, $"Light contrast {eval.LightContrastRatio:F2} below WCAG AA 4.5:1");
        Assert.True(eval.DarkContrastRatio >= 7.0, $"Dark contrast {eval.DarkContrastRatio:F2} below WCAG AAA 7.0:1");
    }

    [Fact]
    public void Framework_Wave31_PublicSource_Tokens_And_AvaDylib_Pins_Match_Canonical_Sha256()
    {
        var appRoot = ResolveAppRoot();
        var pinPath = Path.Combine(appRoot, "eng", "FrameworkPin.json");
        var publicSourcePath = Path.GetFullPath(Path.Combine(appRoot, "..", "..", "..", "Framework", "eng", "PublicSource.json"));
        var tokensPath = Path.GetFullPath(Path.Combine(appRoot, "..", "..", "..", "Framework", "design", "tokens.json"));
        var avaDylibPath = Path.GetFullPath(Path.Combine(appRoot, "..", "..", "..", "Framework", "artifacts", "native", "ava", "osx-arm64", "libava_mobile_ffi.dylib"));

        Assert.True(File.Exists(pinPath), $"Expected FrameworkPin.json at {pinPath}");
        Assert.True(File.Exists(publicSourcePath), $"Expected Framework PublicSource.json at {publicSourcePath}");
        Assert.True(File.Exists(tokensPath), $"Expected Framework design/tokens.json at {tokensPath}");
        Assert.True(File.Exists(avaDylibPath), $"Expected Framework libava_mobile_ffi.dylib at {avaDylibPath}");

        using var pinDoc = JsonDocument.Parse(File.ReadAllText(pinPath));
        var pinnedPublicHash = pinDoc.RootElement.GetProperty("frameworkPublicSourceJsonSha256").GetString();
        var pinnedTokensHash = pinDoc.RootElement.GetProperty("frameworkDesignTokensJsonSha256").GetString();
        var pinnedAvaHash = pinDoc.RootElement.GetProperty("avaNativeDylib").GetProperty("sha256").GetString();

        var actualPublicHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(publicSourcePath))).ToLowerInvariant();
        var actualTokensHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(tokensPath))).ToLowerInvariant();
        var actualAvaHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(avaDylibPath))).ToLowerInvariant();

        Assert.Equal(pinnedPublicHash, actualPublicHash);
        Assert.Equal(pinnedTokensHash, actualTokensHash);
        Assert.Equal(pinnedAvaHash, actualAvaHash);
    }

    [Fact]
    public void Domain_Models_Contain_Zero_Vanity_Counters_Or_Opaque_Ai_Trust_Scores()
    {
        var appRoot = ResolveAppRoot();
        var domainFile = Path.Combine(appRoot, "src", "Folium.Core", "Domain", "FoliumDomainModels.cs");
        var text = File.ReadAllText(domainFile);

        Assert.DoesNotContain("FollowerCount", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("LikesCount", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CloutScore", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("AiTrustScore", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Desktop_Application_Sets_Explicit_Folium_Name_And_Zero_Legacy_MacOs_Keychain_Calls()
    {
        var appRoot = ResolveAppRoot();
        var appAxaml = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "App.axaml"));
        var appCs = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "App.axaml.cs"));
        var programCs = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Desktop", "Program.cs"));
        var infoPlist = File.ReadAllText(Path.Combine(appRoot, "packaging", "macos", "Info.plist"));

        Assert.Contains("Name=\"Folium\"", appAxaml, StringComparison.Ordinal);
        Assert.Contains("app.Name = \"Folium\";", appCs, StringComparison.Ordinal);
        Assert.Contains("InnvtApplicationConfigurator.Configure", appCs, StringComparison.Ordinal);
        Assert.Contains("Name = \"Folium\";", programCs, StringComparison.Ordinal);
        Assert.Contains("InnvtDesktopBootstrap.StartDesktopLifetime", programCs, StringComparison.Ordinal);
        Assert.Contains("DesktopShutdownDrainCoordinator", programCs, StringComparison.Ordinal);
        Assert.Contains("<key>CFBundleName</key>", infoPlist, StringComparison.Ordinal);
        Assert.Contains("<key>CFBundleDisplayName</key>", infoPlist, StringComparison.Ordinal);
        Assert.Contains("<string>Folium</string>", infoPlist, StringComparison.Ordinal);

        string[] forbiddenKeychainTokens =
        [
            "SecItem",
            "SecKeychain",
            "/usr/bin/security",
            "Security.framework",
            "Avalonia Application",
        ];

        var violations = new List<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(appRoot, "src"), "*.cs", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(appRoot, file);
            var content = File.ReadAllText(file);
            foreach (var token in forbiddenKeychainTokens)
            {
                if (content.Contains(token, StringComparison.OrdinalIgnoreCase))
                    violations.Add($"{rel} contains forbidden token '{token}'");
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void Folium_DeepLink_UrlScheme_And_VerifyVc_Cli_Contract_Are_Wired_CrossPlatform()
    {
        var appRoot = ResolveAppRoot();
        var macInfoPlist = File.ReadAllText(Path.Combine(appRoot, "packaging", "macos", "Info.plist"));
        var iosInfoPlist = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.iOS", "Info.plist"));
        var winManifest = File.ReadAllText(Path.Combine(appRoot, "packaging", "windows", "Package.appxmanifest"));
        var linuxDesktop = File.ReadAllText(Path.Combine(appRoot, "packaging", "linux", "folium.desktop"));
        var programCs = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Desktop", "Program.cs"));

        foreach (var plist in new[] { macInfoPlist, iosInfoPlist })
        {
            Assert.Contains("<key>CFBundleURLTypes</key>", plist, StringComparison.Ordinal);
            Assert.Contains("<string>Viewer</string>", plist, StringComparison.Ordinal);
            Assert.Contains("<string>com.folium.app.deeplink</string>", plist, StringComparison.Ordinal);
            Assert.Contains("<string>folium</string>", plist, StringComparison.Ordinal);
        }

        Assert.Contains("uap:Protocol Name=\"folium\"", winManifest, StringComparison.Ordinal);
        Assert.Contains("MimeType=x-scheme-handler/folium;", linuxDesktop, StringComparison.Ordinal);

        Assert.Contains("--verify-vc", programCs, StringComparison.Ordinal);
        Assert.Contains("--did-web", programCs, StringComparison.Ordinal);
        Assert.Contains("--status-list", programCs, StringComparison.Ordinal);
        Assert.Contains("GodhaConnectShotokanJson.VerifyFilesOffline", programCs, StringComparison.Ordinal);
        Assert.Contains("GodhaConnectShotokanJson.FormatCliVerdictLine", programCs, StringComparison.Ordinal);
    }

    [Fact]
    public void SnV_P0_2_Zero_BigInteger_In_Crypto_And_Step10_ContractsCrypto_Adopted()
    {
        var appRoot = ResolveAppRoot();
        var cryptoFile = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Core", "Crypto", "Ed25519Pure.cs"));
        var coreCsproj = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Core", "Folium.Core.csproj"));
        var dirBuildProps = File.ReadAllText(Path.Combine(appRoot, "Directory.Build.props"));
        var dirPackagesProps = File.ReadAllText(Path.Combine(appRoot, "Directory.Packages.props"));

        // SnV P0-2: Zero variable-time BigInteger curve math; must delegate to Framework BouncyCastlePqcCryptoProvider
        Assert.DoesNotContain("System.Numerics", cryptoFile, StringComparison.Ordinal);
        Assert.DoesNotContain("BigInteger", cryptoFile, StringComparison.Ordinal);
        Assert.Contains("BouncyCastlePqcCryptoProvider", cryptoFile, StringComparison.Ordinal);
        Assert.Contains("CryptographicOperations.ZeroMemory", cryptoFile, StringComparison.Ordinal);
        Assert.Contains("RandomNumberGenerator.Fill", cryptoFile, StringComparison.Ordinal);

        // Step 10: Innvt.ConsumerMode.props + Innvt.Framework.Contracts.Crypto + CentralPackageTransitivePinningEnabled
        Assert.Contains("Innvt.Framework.Contracts.Crypto.csproj", coreCsproj, StringComparison.Ordinal);
        Assert.Contains("BouncyCastle.Cryptography", coreCsproj, StringComparison.Ordinal);
        Assert.Contains("Microsoft.Bcl.Cryptography", coreCsproj, StringComparison.Ordinal);
        Assert.Contains("Innvt.ConsumerMode.props", dirBuildProps, StringComparison.Ordinal);
        Assert.Contains("<CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>", dirPackagesProps, StringComparison.Ordinal);
    }

    [Fact]
    public void Wave33_Onboarding_Argon2id_Kdf_And_SharedServices_Via_Framework_Boundary_Are_Enforced()
    {
        var appRoot = ResolveAppRoot();
        var vaultStore = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Storage", "FoliumVaultStore.cs"));
        var overlayFactory = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Features", "Onboarding", "FoliumOnboardingOverlayFactory.cs"));
        var dirPackages = File.ReadAllText(Path.Combine(appRoot, "Directory.Packages.props"));

        // SnV Tier-2: Argon2id KDF via IPqcCryptoProvider, zero unsalted SHA-256 vault KDF
        Assert.Contains("DeriveKeyArgon2id", vaultStore, StringComparison.Ordinal);
        Assert.DoesNotContain("SHA256.HashData", vaultStore, StringComparison.Ordinal);

        // Wave 33/38 dual-mode adoption (LocalSource + OpenSource fallback)
        Assert.Contains("InnvtOnboardingFlowHost", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("InnvtBackupDestinationSettingsView", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("InnvtWhatsNewDialog", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("InnvtOssOnboardingView", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("Innvt.Framework.Contracts.Avalonia", dirPackages, StringComparison.Ordinal);

        // Standing 2026-12-30 SharedServices <-> Framework Exclusive Gateway Rule: ZERO direct SharedServices client calls
        var violations = new List<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(appRoot, "src"), "*.cs", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(appRoot, file);
            var text = File.ReadAllText(file);
            if (text.Contains("Innvt.SharedServices", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("InnvtFoundation/SharedServices", StringComparison.OrdinalIgnoreCase))
            {
                violations.Add($"{rel} references SharedServices directly instead of via Framework");
            }
        }

        Assert.Empty(violations);
    }

    [Fact]
    public void Wave34_Calm_StartupRecovery_GateHost_ResetForFreshStart_And_ZeroJargon_Are_Enforced()
    {
        var appRoot = ResolveAppRoot();
        var mainShellAxaml = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Views", "MainShellView.axaml"));
        var overlayFactory = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Features", "Onboarding", "FoliumOnboardingOverlayFactory.cs"));
        var onboardingCoord = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Onboarding", "FoliumOnboardingCoordinator.cs"));
        var recoveryCoord = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Onboarding", "FoliumStartupRecoveryCoordinator.cs"));

        // Wave 34 single-surface startup gate & calm recovery host adoption
        Assert.Contains("InnvtStartupGateOverlayHost", mainShellAxaml, StringComparison.Ordinal);
        Assert.Contains("InnvtStartupRecoveryHost", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("LogoContent = new FoliumLogoSlot", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("IsTechnicalDetailsExpanded = false", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("DetailDiagnostics = issue.TechnicalDiagnostics", overlayFactory, StringComparison.Ordinal);

        // Wave 34/36 ResetForFreshStart() & RequiresInitialTermsAcceptance wired for both LocalSource and OpenSource
        Assert.Contains("_gate.ResetForFreshStart()", onboardingCoord, StringComparison.Ordinal);
        Assert.Contains("RequiresInitialTermsAcceptance", onboardingCoord, StringComparison.Ordinal);
        Assert.Contains("onboardingCoordinator.ResetForFreshStart()", recoveryCoord, StringComparison.Ordinal);

        // Calm visible recovery copy MUST contain zero raw storage/crypto jargon and ZERO archive/start-fresh prompts
        string[] forbiddenJargon = ["keychain", "sqlcipher", "vault", "sqlite", "pragma", "argon2", "database", "archive", "start fresh"];
        foreach (Folium.Infrastructure.Onboarding.FoliumStartupRecoveryKind kind in Enum.GetValues<Folium.Infrastructure.Onboarding.FoliumStartupRecoveryKind>())
        {
            if (kind == Folium.Infrastructure.Onboarding.FoliumStartupRecoveryKind.None)
                continue;

            var (title, summary) = Folium.Infrastructure.Onboarding.FoliumStartupRecoveryCoordinator.ResolveCalmCopy(kind);
            foreach (var term in forbiddenJargon)
            {
                Assert.DoesNotContain(term, title, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(term, summary, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public void Wave35_And_Wave36_ZeroGarbage_Migrations_Rekey_CustodyUpgrade_RestoreFromBackup_And_ZeroArchive_Are_Enforced()
    {
        var appRoot = ResolveAppRoot();
        var vaultStore = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Storage", "FoliumVaultStore.cs"));
        var keyCustody = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Storage", "FoliumKeyCustodyCoordinator.cs"));
        var overlayFactory = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Features", "Onboarding", "FoliumOnboardingOverlayFactory.cs"));
        var globalJson = File.ReadAllText(Path.Combine(appRoot, "global.json"));

        // Wave 35/36 zero-loss & zero-garbage automatic DB migrations + SQLCipher StateChange key re-application
        Assert.Contains("InnvtDatabaseMigrationRunner", vaultStore, StringComparison.Ordinal);
        Assert.Contains("InnvtContractDatabaseMigrationRunner", vaultStore, StringComparison.Ordinal);
        Assert.Contains("InnvtDatabaseRekeyCoordinator", vaultStore, StringComparison.Ordinal);
        Assert.Contains("InnvtContractDatabaseRekeyCoordinator", vaultStore, StringComparison.Ordinal);
        Assert.Contains("conn.StateChange +=", vaultStore, StringComparison.Ordinal);
        Assert.Contains("LegacyBaselineVersionProbeAsync", vaultStore, StringComparison.Ordinal);
        Assert.Contains("DeleteTemporarySnapshotAfterVerifiedSuccess = true", vaultStore, StringComparison.Ordinal);

        // Wave 35 key custody upgrade continuity (ad-hoc 0600 -> Team-ID signed OS keychain)
        Assert.Contains("CustodyUpgradeMasterKeyProvider", keyCustody, StringComparison.Ordinal);
        Assert.Contains("Local0600MasterKeyProvider", keyCustody, StringComparison.Ordinal);

        // Wave 35/36 Restore from Backup & calm hierarchy bindings
        Assert.Contains("CanRestoreFromBackup", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("BackupSummaryPreview", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("RestoreFromBackupCommand", overlayFactory, StringComparison.Ordinal);

        // Wave 36 permanent removal of "Archive & Start Fresh" and garbage directories across 100% of app src/
        string[] forbiddenArchiveTokens =
        [
            "Archive & Start Fresh",
            "ArchiveAndStartFresh",
            "ProfileArchiveCoordinator",
            "recovery-archives",
            "PART_ArchiveButton",
            "PART_ArchiveConfirmBanner",
            "CanArchiveAndStartFresh",
            "ArchiveDestinationPreview",
            "lost-key-",
        ];
        var violations = new List<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(appRoot, "src"), "*.*", SearchOption.AllDirectories))
        {
            var ext = Path.GetExtension(file);
            if (ext is not (".cs" or ".axaml"))
                continue;
            var rel = Path.GetRelativePath(appRoot, file);
            var text = File.ReadAllText(file);
            foreach (var token in forbiddenArchiveTokens)
            {
                if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
                    violations.Add($"{rel} contains permanently removed Wave 36 token '{token}'");
            }
        }
        Assert.Empty(violations);

        // Toolchain lockstep: .NET 10.0.405 + official Xcode 27.3 workload 10.0.405.2
        Assert.Contains("\"version\": \"10.0.405\"", globalJson, StringComparison.Ordinal);
        Assert.Contains("\"workloadVersion\": \"10.0.405.2\"", globalJson, StringComparison.Ordinal);
    }

    [Fact]
    public void Wave37_DraggableOverlayChrome_DisclosureTheme_TermsHighlights_And_HonestCopy_Are_Enforced()
    {
        var appRoot = ResolveAppRoot();
        var appAxaml = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "App.axaml"));
        var appCs = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "App.axaml.cs"));
        var overlayFactory = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Features", "Onboarding", "FoliumOnboardingOverlayFactory.cs"));
        var onboardingContent = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Onboarding", "FoliumOnboardingContent.cs"));

        // Wave 37 DisclosureAndNotice.axaml loaded in both XAML and ApplySharedTheme (desktop + mobile/headless)
        Assert.Contains("avares://Innvt.Framework.Avalonia/Themes/DisclosureAndNotice.axaml", appAxaml, StringComparison.Ordinal);
        Assert.Contains("avares://Innvt.Framework.Avalonia/Themes/DisclosureAndNotice.axaml", appCs, StringComparison.Ordinal);

        // Wave 37 draggable chrome + Google-style Terms & Privacy sheet wiring across onboarding & Settings re-entry
        Assert.Contains("PART_WindowDragStrip", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("BeginMoveDrag", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("TermsHighlights = FoliumOnboardingContent.TermsHighlights", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("FullTermsBody = FoliumOnboardingContent.FullAgreementText", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("FullTermsUrl = FoliumOnboardingContent.FullTermsUrl", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("PART_FullTermsSheet", overlayFactory, StringComparison.Ordinal);
        Assert.DoesNotContain("WrapModalGlassSurface", overlayFactory, StringComparison.Ordinal);

        // Wave 37 honest, non-contradictory copy & official folium.innvt.in legal link (zero template placeholders)
        Assert.Contains("https://folium.innvt.in/terms", onboardingContent, StringComparison.Ordinal);
        Assert.Contains("InnvtTermsHighlight", onboardingContent, StringComparison.Ordinal);
        Assert.Contains("InnvtContractTermsHighlight", onboardingContent, StringComparison.Ordinal);
        Assert.DoesNotContain("Pre-Release Template", onboardingContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Private & Offline", onboardingContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("100% offline", onboardingContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("never uses servers", onboardingContent, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Wave38_And_Wave38_1_BackupMigration_TilingDefaults_PublicDragHelper_And_ZeroSampleDataInSrc_Are_Enforced()
    {
        var appRoot = ResolveAppRoot();
        var mainWindowAxaml = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Desktop", "MainWindow.axaml"));
        var mainWindowCs = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Desktop", "MainWindow.axaml.cs"));
        var overlayFactory = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Features", "Onboarding", "FoliumOnboardingOverlayFactory.cs"));
        var transferAdapter = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.Infrastructure", "Storage", "FoliumBackupSnapshotTransferAdapter.cs"));
        var keyVaultViewCs = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "Views", "KeyVaultSettingsView.axaml.cs"));
        var shellVm = File.ReadAllText(Path.Combine(appRoot, "src", "Folium.UI", "ViewModels", "FoliumShellViewModel.cs"));

        // Wave 38.1: Tiling-safe MainWindow defaults (MinHeight <= 480) & public InnvtOverlayDragHelper (zero duplicate private helpers)
        Assert.Contains("InnvtWindowChrome.ApplyDesktopWindowDefaults", mainWindowCs, StringComparison.Ordinal);
        Assert.Contains("MinHeight=\"480\"", mainWindowAxaml, StringComparison.Ordinal);
        Assert.DoesNotContain("MinHeight=\"600\"", mainWindowAxaml, StringComparison.Ordinal);
        Assert.Contains("InnvtOverlayDragHelper.CreateWindowDragStrip", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("InnvtOverlayDragHelper.AttachBackdropWindowDrag", overlayFactory, StringComparison.Ordinal);
        Assert.DoesNotContain("CreateOverlayWindowDragStrip", overlayFactory, StringComparison.Ordinal);
        Assert.DoesNotContain("AttachEmptyBackdropDrag", overlayFactory, StringComparison.Ordinal);

        // Wave 38: Live backup destination switching adapter (SQLCipher DELETE journal + read-only integrity_check) + Settings view + crash recovery
        Assert.Contains("IBackupSnapshotTransferAdapter", transferAdapter, StringComparison.Ordinal);
        Assert.Contains("IInnvtContractBackupSnapshotTransferAdapter", transferAdapter, StringComparison.Ordinal);
        Assert.Contains("PRAGMA journal_mode = DELETE;", transferAdapter, StringComparison.Ordinal);
        Assert.Contains("PRAGMA integrity_check;", transferAdapter, StringComparison.Ordinal);
        Assert.Contains("InnvtBackupDestinationSettingsView", overlayFactory, StringComparison.Ordinal);
        Assert.Contains("CreateBackupDestinationSettingsView", keyVaultViewCs, StringComparison.Ordinal);
        Assert.Contains("RecoverInterruptedBackupMigrationAsync", shellVm, StringComparison.Ordinal);

        // Human Zero-Sample-Workspace Rule: ZERO sample/demo persona or pre-seeded workspace fixtures anywhere in src/
        Assert.False(File.Exists(Path.Combine(appRoot, "src", "Folium.Core", "Services", "FoliumSampleCorpus.cs")));
        string[] forbiddenSampleTokens =
        [
            "FoliumSampleWorkspaceFixture",
            "Ananya Krishnan",
            "Zenith Systems India",
            "IIT Madras",
            "CS22B048",
            "Dr. Raghav Menon",
            "Try Sample",
        ];
        var violations = new List<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(appRoot, "src"), "*.*", SearchOption.AllDirectories))
        {
            var ext = Path.GetExtension(file);
            if (ext is not (".cs" or ".axaml"))
                continue;
            var rel = Path.GetRelativePath(appRoot, file);
            var text = File.ReadAllText(file);
            foreach (var token in forbiddenSampleTokens)
            {
                if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
                    violations.Add($"{rel} contains forbidden production sample token '{token}'");
            }
        }

        Assert.Empty(violations);
    }
}
