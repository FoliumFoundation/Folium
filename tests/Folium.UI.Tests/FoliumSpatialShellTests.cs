// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Controls.Primitives;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Folium.Core.Crypto;
using Folium.Core.Domain;
using Folium.Core.Services;
using Folium.Core.Tests.Fixtures;
using Folium.Desktop;
using Folium.Infrastructure.Onboarding;
using Folium.Infrastructure.Storage;
using Folium.UI;
using Folium.UI.Controls;
using Folium.UI.Features.Onboarding;
using Folium.UI.ViewModels;
using Folium.UI.Views;
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Avalonia.Controls;
using Innvt.Framework.Avalonia.Controls.Onboarding;
using Innvt.Framework.Avalonia.Presentation;
using Innvt.Framework.Core.Lifecycle;
using Innvt.Framework.Core.Onboarding;
using SkiaSharp;

namespace Folium.UI.Tests;

public sealed class FoliumSpatialShellTests
{
    private static string ResolveArtifactsParityDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Folium.slnx")))
            {
                var workspaceRoot = Path.GetFullPath(Path.Combine(dir.FullName, "..", ".."));
                var outDir = Path.Combine(workspaceRoot, "artifacts", "visual-parity-phase2");
                Directory.CreateDirectory(outDir);
                return outDir;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Folium.slnx workspace root.");
    }

    private static void AssertNonBlankVisual(SKBitmap bmp, string label)
    {
        var uniqueColors = new HashSet<uint>();
        var stepX = Math.Max(1, bmp.Width / 40);
        var stepY = Math.Max(1, bmp.Height / 40);
        for (var y = 0; y < bmp.Height; y += stepY)
        {
            for (var x = 0; x < bmp.Width; x += stepX)
                uniqueColors.Add((uint)bmp.GetPixel(x, y));
        }
        Assert.True(uniqueColors.Count >= 12, $"{label} rendered too few distinct colors ({uniqueColors.Count}); expected rich Sovereign Teal Glass UI.");
    }

    private static void PopulateTestFixtureIntoViewModel(FoliumShellViewModel vm)
    {
        var engine = new FoliumCredentialEngine();
        var fixture = FoliumSampleWorkspaceFixture.CreateDeterministic(engine);
        vm.LoadWorkspaceData(
            holderProfile: fixture.HolderProfile,
            holderKeys: fixture.HolderKeys,
            credentials: fixture.HolderCredentials,
            trustedPeers: fixture.TrustedPeers,
            enterpriseAudit: fixture.SampleEnterpriseAudit,
            artifactBytesByCredentialId: new Dictionary<string, byte[]>
            {
                ["vc-iitm-btech-2026"] = fixture.DegreePdfBytes,
            },
            statusListsById: new Dictionary<string, BitstringStatusListV1>
            {
                [fixture.UniversityStatusList.StatusListId] = fixture.UniversityStatusList,
                [fixture.GodhaStatusList.StatusListId] = fixture.GodhaStatusList,
            },
            presentationAudienceKeys: fixture.EnterpriseOrgKeys);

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

        var pinnedDidWeb = new GodhaDidWebKeyDocument(
            DidWeb: pskDidWeb,
            VerificationMethodPublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{pskDidWeb}#chief-instructor-1", chiefKeys.Ed25519PublicKey32)
                .Add($"{pskDidWeb}#branch-sensei-1", senseiKeys.Ed25519PublicKey32),
            StatusListPublicKey: statusKeys.Ed25519PublicKey32,
            VerificationMethodMlDsa87PublicKeys: ImmutableDictionary<string, byte[]>.Empty
                .Add($"{pskDidWeb}#chief-instructor-1", chiefKeys.MlDsa87PublicKey2592)
                .Add($"{pskDidWeb}#branch-sensei-1", senseiKeys.MlDsa87PublicKey2592),
            StatusListMlDsa87PublicKey: statusKeys.MlDsa87PublicKey2592);

        var activeList = GodhaConnectShotokanVerifier.CreateSignedDidWebBitstringStatusList(pskStatusUrl, pskDidWeb, statusEdKeys, bitLength: 16384);
        var revokedList = GodhaConnectShotokanVerifier.RevokeIndexInDidWebStatusList(activeList, statusEdKeys, 42);

        var minorCred = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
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

        var consentedCred = GodhaConnectShotokanVerifier.MintDualKeyCompositeShotokanBeltCredential(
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

        vm.LoadDualKeyVerificationWorkbench(minorCred, consentedCred, pinnedDidWeb, activeList, revokedList);
    }

    [Fact]
    public async Task Desktop_Dark_Light_Inspector_Enterprise_Share_Vault_Mobile_And_RTL_Urdu_Render_Retina2x()
    {
        var outDir = ResolveArtifactsParityDir();
        FoliumShellViewModel? vm = null;
        try
        {
            HeadlessAvaloniaHarness.RunOnUiThread(() =>
            {
                vm = new FoliumShellViewModel();
                // Verify Zero-Sample-Workspace Rule: fresh production ViewModel starts cleanly empty with real did:key
                Assert.Equal("Your Global ID", vm.HolderProfile.DisplayName);
                Assert.StartsWith("did:key:z6Mk", vm.HolderProfile.DidUri, StringComparison.Ordinal);
                Assert.Empty(vm.PortfolioCredentials);
                Assert.Empty(vm.TrustedPeers);
                Assert.Empty(vm.EnterpriseCandidates);
                Assert.False(vm.HasCredentials);
                Assert.False(vm.HasSelectedCredential);

                var view = new MainShellView { DataContext = vm };

                // 0. Clean Empty Production Start — Desktop Dark Portfolio Home
                using (var emptyBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "00-desktop-empty-production-start-dark-2x.png")))
                {
                    Assert.Equal(2560, emptyBmp.Width);
                    AssertNonBlankVisual(emptyBmp, "Clean Empty Production Start");
                }

                // Populate test-only cryptographic fixture to exercise populated multi-tier visual renders
                PopulateTestFixtureIntoViewModel(vm);

                // 1. Desktop Dark — Individual Genuine Portfolio Home (D01)
                using (var darkBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "01-desktop-portfolio-home-dark-2x.png")))
                {
                    Assert.Equal(2560, darkBmp.Width);
                    Assert.Equal(1600, darkBmp.Height);
                    AssertNonBlankVisual(darkBmp, "Desktop Dark Portfolio Home");
                }

                // 2. Desktop Light — Individual Genuine Portfolio Home (D02)
                vm.ToggleThemeCommand.Execute(null);
                using (var lightBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Light, Path.Combine(outDir, "02-desktop-portfolio-home-light-2x.png")))
                {
                    Assert.Equal(2560, lightBmp.Width);
                    Assert.Equal(1600, lightBmp.Height);
                    AssertNonBlankVisual(lightBmp, "Desktop Light Portfolio Home");
                }

                // 3. Desktop Dark — Cryptographic Proof Inspector (D03)
                vm.ToggleThemeCommand.Execute(null);
                vm.SelectSection("inspector");
                Assert.True(vm.IsInspectorVisible);
                using (var inspBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "03-desktop-proof-inspector-dark-2x.png")))
                {
                    Assert.Equal(2560, inspBmp.Width);
                    AssertNonBlankVisual(inspBmp, "Desktop Dark Proof Inspector");
                }

                // 4. Desktop Dark — Enterprise Issuer & Dual-Key Shotokan Verification Desk (D06)
                vm.SelectSection("enterprise");
                Assert.True(vm.IsEnterpriseVisible);
                using (var entBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "04-desktop-enterprise-desk-dark-2x.png")))
                {
                    Assert.Equal(2560, entBmp.Width);
                    AssertNonBlankVisual(entBmp, "Desktop Dark Enterprise Desk");
                }

                // 5. Mobile 393x852 VisionOS 50px Ornament Dock (M01)
                vm.ShowSimulatedTrafficLights = false;
                vm.SelectSection("portfolio");
                using (var mobileBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 393, 852, ThemeVariant.Dark, Path.Combine(outDir, "05-mobile-ornament-393x852-dark-2x.png")))
                {
                    Assert.Equal(786, mobileBmp.Width);
                    Assert.Equal(1704, mobileBmp.Height);
                    Assert.True(vm.IsCompactViewport);
                    AssertNonBlankVisual(mobileBmp, "Mobile 393x852 Dark Ornament");
                }

                // 6. Live RTL Urdu Light Portfolio View (S02)
                vm.ShowSimulatedTrafficLights = true;
                vm.SelectLanguage("ur-IN");
                Assert.Equal(FlowDirection.RightToLeft, vm.ActiveFlowDirection);
                vm.ToggleThemeCommand.Execute(null);
                using (var rtlBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Light, Path.Combine(outDir, "06-desktop-rtl-urdu-light-2x.png")))
                {
                    Assert.Equal(2560, rtlBmp.Width);
                    AssertNonBlankVisual(rtlBmp, "Desktop Light RTL Urdu Portfolio");
                }

                // 7. Desktop Dark — Selective-Disclosure Presentation Studio (D04)
                vm.SelectLanguage("en-IN");
                vm.ToggleThemeCommand.Execute(null);
                vm.SelectCuratedView("view-systems");
                Assert.True(vm.IsShareVisible);
                using (var shareBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "07-desktop-selective-share-dark-2x.png")))
                {
                    Assert.Equal(2560, shareBmp.Width);
                    AssertNonBlankVisual(shareBmp, "Desktop Dark Selective Share Studio");
                }

                // 8. Desktop Dark — Key Vault, Shamir Recovery & 22 Languages (D07)
                vm.SelectSection("vault");
                Assert.True(vm.IsVaultVisible);
                using (var vaultBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "08-desktop-vault-settings-dark-2x.png")))
                {
                    Assert.Equal(2560, vaultBmp.Width);
                    AssertNonBlankVisual(vaultBmp, "Desktop Dark Key Vault & Recovery");
                }

                Assert.Equal(FlowDirection.LeftToRight, vm.ActiveFlowDirection);
            });
        }
        finally
        {
            if (vm is not null)
                await vm.DisposeAsync();
        }
    }

    [Fact]
    public async Task Interactive_GlobalId_Portfolio_ShotokanVc20_And_ProofHonesty_Workflows_Work_EndToEnd()
    {
        FoliumShellViewModel? vm = null;
        try
        {
            HeadlessAvaloniaHarness.RunOnUiThread(() =>
            {
                vm = new FoliumShellViewModel();
                Assert.Empty(vm.PortfolioCredentials);
                PopulateTestFixtureIntoViewModel(vm);

                // 1. Inspect Tier 1 [T] -> Peer -> Tier 3 [A] OCR Draft enforcing Proof Honesty Law
                vm.InspectCredentialByIdCommand.Execute("vc-godha-rifle-2026");
                Assert.True(vm.IsInspectorVisible);
                Assert.True(vm.SelectedIsVerifiedIssuer);
                Assert.Equal("VERIFIED ISSUER · [T]", vm.SelectedTierBadgeText);

                // Live 1-byte tamper simulation & authentic restore
                vm.SimulateSelectedCredentialTamperCommand.Execute(null);
                Assert.True(vm.SelectedHasVerificationFailure);
                Assert.False(vm.SelectedIsVerifiedIssuer);
                vm.RestoreSelectedCredentialVerificationCommand.Execute(null);
                Assert.True(vm.SelectedIsVerifiedIssuer);

                vm.InspectCredentialByIdCommand.Execute("vc-peer-raft-capstone-2026");
                Assert.True(vm.SelectedIsPeerCoSigned);
                Assert.Equal("PEER CO-SIGNED", vm.SelectedTierBadgeText);

                vm.InspectCredentialByIdCommand.Execute("draft-ocr-embedded-rust-2026");
                Assert.True(vm.SelectedIsSelfDeclaredDraft);
                Assert.False(vm.SelectedIsVerifiedIssuer);
                Assert.Equal("SELF-DECLARED · UNVERIFIED [A]", vm.SelectedTierBadgeText);

                // 2. Interactive Godha Connect v1 Dual-Key Shotokan Belt VC 2.0 workbench
                Assert.True(vm.ShotokanIsValid);
                Assert.NotNull(vm.ShotokanVerificationResult);
                Assert.Equal("A. K.", vm.ShotokanVerificationResult!.SafeDisplayName);

                vm.RunShotokanDualKeyVerificationCommand.Execute("revoked");
                Assert.True(vm.ShotokanIsFailed);
                Assert.Equal(VerificationStatus.RevokedByIssuer, vm.ShotokanVerificationResult!.Status);

                vm.RunShotokanDualKeyVerificationCommand.Execute("tampered");
                Assert.True(vm.ShotokanIsFailed);
                Assert.Equal(VerificationStatus.TamperedSignatureInvalid, vm.ShotokanVerificationResult!.Status);

                vm.RunShotokanDualKeyVerificationCommand.Execute("minor-leak");
                Assert.True(vm.ShotokanIsFailed);
                Assert.False(vm.ShotokanVerificationResult!.MinorPrivacyCompliant);
                Assert.Equal("A. K.", vm.ShotokanVerificationResult!.SafeDisplayName);

                vm.RunShotokanDualKeyVerificationCommand.Execute("guardian-consent");
                Assert.True(vm.ShotokanIsValid);
                Assert.Equal("Arjun Krishnan", vm.ShotokanVerificationResult!.SafeDisplayName);

                // 3. Curated role views & Quick-Search filtering
                vm.SelectCuratedView("view-godha");
                Assert.True(vm.IsShareVisible);
                Assert.NotNull(vm.ActivePresentation);
                Assert.Single(vm.ActivePresentation!.DisclosedCredentials);

                vm.ToggleSearchPaletteCommand.Execute(null);
                Assert.True(vm.IsSearchPaletteOpen);
                vm.SearchQuery = "Godha";
                Assert.Single(vm.FilteredPortfolioCredentials);
                vm.OpenSearchResultCommand.Execute(vm.FilteredPortfolioCredentials[0]);
                Assert.False(vm.IsSearchPaletteOpen);
                Assert.True(vm.IsInspectorVisible);

                // 4. Global ID 2-of-3 Shamir recovery verification & live RTL language switching
                vm.VerifyShamirRecoveryKitCommand.Execute(null);
                Assert.Contains("SHAMIR 2-OF-3 VERIFIED", vm.ShamirVerificationStatus, StringComparison.Ordinal);

                vm.SwitchLanguageCommand.Execute("ks-IN");
                Assert.Equal(FlowDirection.RightToLeft, vm.ActiveFlowDirection);
                vm.SwitchLanguageCommand.Execute("ta-IN");
                Assert.Equal(FlowDirection.LeftToRight, vm.ActiveFlowDirection);
            });
        }
        finally
        {
            if (vm is not null)
                await vm.DisposeAsync();
        }
    }

    [Fact]
    public async Task FoliumDesktopApp_Initializes_Shared_Sovereign_Teal_Identity_And_Sub200ms_NonBlocking_Shutdown()
    {
        FoliumShellViewModel? vm = null;
        HeadlessAvaloniaHarness.RunOnUiThread(() =>
        {
            var app = new FoliumDesktopApp();
            app.Initialize();

            Assert.Equal("Folium", app.Name);
            Assert.True(InnvtApplicationConfigurator.TryGetConfiguredDisplayName(app, out var configuredName));
            Assert.Equal("Folium", configuredName);
            Assert.Equal(3, app.Resources.MergedDictionaries.Count);
            Assert.Equal(5, app.Styles.Count);
            Assert.True(app.TryFindResource("InnvtCalmDisclosureToggleTheme", ThemeVariant.Dark, out var calmTheme));
            Assert.IsType<ControlTheme>(calmTheme);

            vm = new FoliumShellViewModel();
        });

        // Verify Framework Wave 31 DesktopShutdownDrainCoordinator exits < 200 ms cleanly
        var drain = new DesktopShutdownDrainCoordinator();
        using var reg = drain.RegisterParticipant("folium-shell-memkernel", _ => vm!.DisposeAsync());
        var report = await drain.BeginShutdownAsync();

        Assert.Equal(InnvtShutdownPhase.Completed, report.Phase);
        Assert.True(report.Elapsed.TotalMilliseconds < 200.0, $"Shutdown drain took {report.Elapsed.TotalMilliseconds:F1} ms (budget < 200 ms).");
    }

    [Fact]
    public async Task Wave33_ZeroFlash_Onboarding_WhatsNew_SettingsReEntry_And_Desktop_Mobile_Render_Retina2x()
    {
        var outDir = ResolveArtifactsParityDir();
        var tempStateDir = Path.Combine(Path.GetTempPath(), $"folium-ui-wave33-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempStateDir);

        try
        {
            // 1. FirstRun: Zero-Flash Gate hides SpatialShell and mounts persistent InnvtOnboardingFlowHost
            FoliumShellViewModel? vm1 = null;
            try
            {
                HeadlessAvaloniaHarness.RunOnUiThread(() =>
                {
                    vm1 = FoliumShellViewModel.CreateWithStartupGate(tempStateDir, "0.1.0");
                    Assert.Equal(FoliumOnboardingOverlayMode.FirstRunOnboarding, vm1.ActiveOverlayMode);
                    Assert.True(vm1.IsFirstRunOnboardingVisible);
                    Assert.False(vm1.IsWorkspaceVisible);

                    var view = new MainShellView { DataContext = vm1 };
                    Assert.Equal(InnvtStartupStage.FirstTimeOnboarding, view.StartupGate.ActiveStage);
                    Assert.NotNull(view.StartupGate.OnboardingContent);
                    Assert.False(view.Shell.IsVisible);

                    // Render Desktop Dark Step 1 (Visual Welcome + Collapsed Terms)
                    using (var welcomeBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                        view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "09-desktop-wave33-onboarding-welcome-dark-2x.png")))
                    {
                        Assert.Equal(2560, welcomeBmp.Width);
                        AssertNonBlankVisual(welcomeBmp, "Wave 33 Desktop Onboarding Step 1 Welcome");
                    }

                    // Advance host to Step 2 (WhatsApp-Style Backup Choice) and render Desktop & Mobile Retina 2x
                    var flowHost = Assert.IsType<InnvtOnboardingFlowHost>(view.StartupGate.OnboardingContent);
                    flowHost.CurrentStep = InnvtOnboardingStep.Backup;

                    using (var backupBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                        view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "10-desktop-wave33-onboarding-backup-dark-2x.png")))
                    {
                        Assert.Equal(2560, backupBmp.Width);
                        AssertNonBlankVisual(backupBmp, "Wave 33 Desktop Onboarding Step 2 Backup");
                    }

                    using (var mobileOnboardBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                        view, 393, 852, ThemeVariant.Dark, Path.Combine(outDir, "11-mobile-wave33-onboarding-393x852-dark-2x.png")))
                    {
                        Assert.Equal(786, mobileOnboardBmp.Width);
                        AssertNonBlankVisual(mobileOnboardBmp, "Wave 33 Mobile 393x852 Onboarding");
                    }

                    // Completing onboarding persists state and unveils workspace cleanly
                    vm1.CompleteFirstRunOnboarding(new InnvtOnboardingCompletionArgs(
                        InnvtBackupProvider.LocalOnly,
                        null,
                        InnvtBackupCadence.Daily,
                        TermsAccepted: true));
                    Assert.Equal(FoliumOnboardingOverlayMode.None, vm1.ActiveOverlayMode);
                    Assert.Equal(InnvtStartupStage.Workspace, view.StartupGate.ActiveStage);
                    Assert.True(vm1.IsWorkspaceVisible);
                    Assert.Null(view.StartupGate.OnboardingContent);
                });
            }
            finally
            {
                if (vm1 is not null)
                    await vm1.DisposeAsync();
            }

            // 2. Returning launch at same version 0.1.0 -> Ready immediately (ZERO welcome flash!)
            FoliumShellViewModel? vmReady = null;
            try
            {
                HeadlessAvaloniaHarness.RunOnUiThread(() =>
                {
                    vmReady = FoliumShellViewModel.CreateWithStartupGate(tempStateDir, "0.1.0");
                    Assert.Equal(FoliumOnboardingOverlayMode.None, vmReady.ActiveOverlayMode);
                    Assert.True(vmReady.IsWorkspaceVisible);
                    Assert.False(vmReady.IsAnyOnboardingOverlayVisible);
                });
            }
            finally
            {
                if (vmReady is not null)
                    await vmReady.DisposeAsync();
            }

            // 3. Version bump to 0.2.0 -> UpdateWhatsNew shown ONCE, plus Settings Re-Entry & live CNSA 2.0 backup!
            FoliumShellViewModel? vmUpdate = null;
            try
            {
                HeadlessAvaloniaHarness.RunOnUiThread(() =>
                {
                    vmUpdate = FoliumShellViewModel.CreateWithStartupGate(tempStateDir, "0.2.0");
                    Assert.Equal(FoliumOnboardingOverlayMode.WhatsNew, vmUpdate.ActiveOverlayMode);
                    Assert.True(vmUpdate.IsWhatsNewOverlayVisible);
                    Assert.False(vmUpdate.IsWorkspaceVisible);

                    var view = new MainShellView { DataContext = vmUpdate };
                    Assert.Equal(InnvtStartupStage.WhatsNew, view.StartupGate.ActiveStage);
                    Assert.IsType<InnvtWhatsNewDialog>(view.StartupGate.WhatsNewContent);

                    using (var wnBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                        view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "12-desktop-wave33-whats-new-dark-2x.png")))
                    {
                        Assert.Equal(2560, wnBmp.Width);
                        AssertNonBlankVisual(wnBmp, "Wave 33 Desktop What's New Dialog");
                    }

                    vmUpdate.DismissWhatsNewOverlay();
                    Assert.Equal(FoliumOnboardingOverlayMode.None, vmUpdate.ActiveOverlayMode);
                    Assert.Equal(InnvtStartupStage.Workspace, view.StartupGate.ActiveStage);

                    // Settings Re-Entry: What's New, Terms, Backup Destination & live CNSA 2.0 Encrypted Backup!
                    vmUpdate.OpenWhatsNewFromSettingsCommand.Execute(null);
                    Assert.Equal(FoliumOnboardingOverlayMode.WhatsNew, vmUpdate.ActiveOverlayMode);
                    Assert.Equal(InnvtStartupStage.WhatsNew, view.StartupGate.ActiveStage);
                    vmUpdate.CloseSettingsOverlay();

                    vmUpdate.OpenTermsFromSettingsCommand.Execute(null);
                    Assert.Equal(FoliumOnboardingOverlayMode.SettingsTerms, vmUpdate.ActiveOverlayMode);
                    Assert.Equal(InnvtStartupStage.Workspace, view.StartupGate.ActiveStage);
                    Assert.NotNull(view.SettingsOverlay.Content);
                    vmUpdate.CloseSettingsOverlay();

                    vmUpdate.OpenBackupSettingsCommand.Execute(null);
                    Assert.Equal(FoliumOnboardingOverlayMode.SettingsBackup, vmUpdate.ActiveOverlayMode);
                    Assert.Equal(InnvtStartupStage.Workspace, view.StartupGate.ActiveStage);
                    Assert.NotNull(view.SettingsOverlay.Content);
                    vmUpdate.CloseSettingsOverlay();

                    vmUpdate.RunEncryptedBackupNowCommand.Execute(null);
                    Assert.Contains("CNSA 2.0 BACKUP VERIFIED", vmUpdate.BackupActionStatus, StringComparison.Ordinal);
                });
            }
            finally
            {
                if (vmUpdate is not null)
                    await vmUpdate.DisposeAsync();
            }

            // 4. Subsequent launch at 0.2.0 -> Ready immediately (What's New already seen!)
            FoliumShellViewModel? vmAfterUpdate = null;
            try
            {
                HeadlessAvaloniaHarness.RunOnUiThread(() =>
                {
                    vmAfterUpdate = FoliumShellViewModel.CreateWithStartupGate(tempStateDir, "0.2.0");
                    Assert.Equal(FoliumOnboardingOverlayMode.None, vmAfterUpdate.ActiveOverlayMode);
                });
            }
            finally
            {
                if (vmAfterUpdate is not null)
                    await vmAfterUpdate.DisposeAsync();
            }
        }
        finally
        {
            if (Directory.Exists(tempStateDir))
                Directory.Delete(tempStateDir, recursive: true);
        }
    }

    [Fact]
    public async Task Wave34_Calm_SingleSurface_StartupRecovery_ArchiveReset_NonBlockingQuit_And_Desktop_Mobile_Render_Retina2x()
    {
        var outDir = ResolveArtifactsParityDir();
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-ui-wave34-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        Directory.CreateDirectory(stateDir);
        File.WriteAllText(Path.Combine(stateDir, "onboarding-state.v1.json"), "{corrupt-state-json");

        FoliumShellViewModel? vm = null;
        try
        {
            var quitCount = 0;
            HeadlessAvaloniaHarness.RunOnUiThread(() =>
            {
                vm = FoliumShellViewModel.CreateWithStartupGate(
                    stateDirectory: stateDir,
                    currentAppVersion: "0.1.0",
                    workspaceRootDirectory: tempRoot,
                    onQuitRequested: () => quitCount++);

                // 1. Corrupt local profile routes immediately to calm single-surface StartupRecovery (workspace hidden!)
                Assert.Equal(FoliumOnboardingOverlayMode.StartupRecovery, vm.ActiveOverlayMode);
                Assert.True(vm.IsStartupRecoveryVisible);
                Assert.False(vm.IsWorkspaceVisible);
                Assert.Equal(InnvtStartupStage.StartupRecovery, vm.ActiveStartupStage);

                var view = new MainShellView { DataContext = vm };
                Assert.Equal(InnvtStartupStage.StartupRecovery, view.StartupGate.ActiveStage);
                Assert.False(view.Shell.IsVisible);

                var recoveryHost = Assert.IsType<InnvtStartupRecoveryHost>(view.StartupGate.StartupRecoveryContent);
                Assert.IsType<FoliumLogoSlot>(recoveryHost.LogoContent);
                Assert.False(recoveryHost.IsTechnicalDetailsExpanded);
                Assert.False(string.IsNullOrWhiteSpace(recoveryHost.DetailDiagnostics));
                Assert.DoesNotContain("keychain", recoveryHost.ErrorSummary ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("sqlcipher", recoveryHost.ErrorSummary ?? string.Empty, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("vault", recoveryHost.ErrorSummary ?? string.Empty, StringComparison.OrdinalIgnoreCase);

                // 2. Render Retina 2x Desktop Dark, Desktop Light, and Mobile 393x852 Calm Startup Recovery screens
                using (var darkBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "13-desktop-wave34-startup-recovery-dark-2x.png")))
                {
                    Assert.Equal(2560, darkBmp.Width);
                    AssertNonBlankVisual(darkBmp, "Wave 34 Desktop Dark Startup Recovery");
                }

                vm.ToggleThemeCommand.Execute(null);
                using (var lightBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Light, Path.Combine(outDir, "14-desktop-wave34-startup-recovery-light-2x.png")))
                {
                    Assert.Equal(2560, lightBmp.Width);
                    AssertNonBlankVisual(lightBmp, "Wave 34 Desktop Light Startup Recovery");
                }

                vm.ToggleThemeCommand.Execute(null);
                using (var mobileBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 393, 852, ThemeVariant.Dark, Path.Combine(outDir, "15-mobile-wave34-startup-recovery-393x852-dark-2x.png")))
                {
                    Assert.Equal(786, mobileBmp.Width);
                    AssertNonBlankVisual(mobileBmp, "Wave 34 Mobile 393x852 Dark Startup Recovery");
                }

                // 3. Retry while still broken updates calm status in-place without losing the recovery surface
                vm.RetryStartupRecoveryCommand.Execute(null);
                Assert.Equal(InnvtStartupStage.StartupRecovery, view.StartupGate.ActiveStage);
                Assert.Same(recoveryHost, view.StartupGate.StartupRecoveryContent);
                Assert.False(string.IsNullOrWhiteSpace(recoveryHost.StatusMessage));

                // 4. Non-blocking Quit MUST fire immediately even if busy & ZERO Archive button exists in visual tree!
                Assert.DoesNotContain(recoveryHost.GetVisualDescendants().OfType<Button>(), b => b.Name == "PART_ArchiveButton");
                vm.IsRecoveryBusy = true;
                vm.RequestQuitFromRecoveryCommand.Execute(null);
                Assert.Equal(1, quitCount);
                vm.IsRecoveryBusy = false;

                // 5. Once unreadable state file is cleared, Retry transitions cleanly into Wave 33 FirstTimeOnboarding with ZERO garbage dirs!
                File.Delete(Path.Combine(stateDir, "onboarding-state.v1.json"));
                vm.RetryStartupRecoveryCommand.Execute(null);
                Assert.Equal(FoliumOnboardingOverlayMode.FirstRunOnboarding, vm.ActiveOverlayMode);
                Assert.Equal(InnvtStartupStage.FirstTimeOnboarding, view.StartupGate.ActiveStage);
                Assert.Null(view.StartupGate.StartupRecoveryContent);
                Assert.NotNull(view.StartupGate.OnboardingContent);
                Assert.False(Directory.Exists(Path.Combine(tempRoot, "recovery-archives")));
            });
        }
        finally
        {
            if (vm is not null)
                await vm.DisposeAsync();
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Wave35_Calm_RestoreFromBackup_And_DowngradeProtection_Hierarchy_Render_Retina2x()
    {
        var outDir = ResolveArtifactsParityDir();
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-ui-wave35-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        var snapshotDir = Path.Combine(tempRoot, FoliumStartupRecoveryCoordinator.SnapshotFolderName);
        Directory.CreateDirectory(stateDir);
        Directory.CreateDirectory(snapshotDir);

        // Seed a verified pre-migration snapshot (.pre-v2.bak + .sha384.json) AND a truncated corrupt DB
        var dbPath = Path.Combine(tempRoot, FoliumStartupRecoveryCoordinator.DefaultVaultFileName);
        var healthySnapshotBytes = new byte[4096];
        System.Text.Encoding.UTF8.GetBytes("SQLite format 3\0").CopyTo(healthySnapshotBytes, 0);
        var snapFileName = "folium-vault.db.pre-v2.20270101-120000000Z.bak";
        var snapPath = Path.Combine(snapshotDir, snapFileName);
        File.WriteAllBytes(snapPath, healthySnapshotBytes);
        var snapSha = Convert.ToHexStringLower(System.Security.Cryptography.SHA384.HashData(healthySnapshotBytes));
        File.WriteAllText(
            Path.Combine(snapshotDir, "folium-vault.db.pre-v2.20270101-120000000Z.sha384.json"),
            $$"""{"schemaVersion":1,"applicationId":"com.folium.app","appVersion":"0.1.0","targetSchemaVersion":2,"plaintextSha384":"{{snapSha}}","snapshotFileName":"{{snapFileName}}","createdUtc":"2027-01-01T12:00:00Z"}""");

        // Corrupt current DB triggers BackupAvailable with RestoreFromBackup promoted to primary & Archive calm secondary!
        File.WriteAllBytes(dbPath, [1, 2, 3]);

        FoliumShellViewModel? vmBackup = null;
        FoliumShellViewModel? vmDowngrade = null;
        try
        {
            HeadlessAvaloniaHarness.RunOnUiThread(() =>
            {
                // 1. Corrupt DB + verified snapshot -> BackupAvailable with Restore from Backup primary & resting Archive secondary!
                vmBackup = FoliumShellViewModel.CreateWithStartupGate(
                    stateDirectory: stateDir,
                    currentAppVersion: "0.1.0",
                    workspaceRootDirectory: tempRoot,
                    vaultDatabasePath: dbPath);

                Assert.Equal(FoliumOnboardingOverlayMode.StartupRecovery, vmBackup.ActiveOverlayMode);
                Assert.NotNull(vmBackup.ActiveRecoveryIssue);
                Assert.Equal(FoliumStartupRecoveryKind.BackupAvailable, vmBackup.ActiveRecoveryIssue!.Kind);
                Assert.True(vmBackup.ActiveRecoveryIssue.CanRestoreFromBackup);
                Assert.False(string.IsNullOrWhiteSpace(vmBackup.ActiveRecoveryIssue.BackupSummaryPreview));

                var view = new MainShellView { DataContext = vmBackup };
                var host = Assert.IsType<InnvtStartupRecoveryHost>(view.StartupGate.StartupRecoveryContent);
                Assert.True(host.CanRestoreFromBackup);
                Assert.False(string.IsNullOrWhiteSpace(host.BackupSummaryPreview));

                // Render Desktop Dark, Desktop Light & Mobile 393x852 Retina 2x PNGs
                using (var darkBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "16-desktop-wave35-restore-backup-dark-2x.png")))
                {
                    Assert.Equal(2560, darkBmp.Width);
                    AssertNonBlankVisual(darkBmp, "Wave 35 Desktop Dark Restore from Backup");
                }

                // Verify Wave 36 zero-archive resting button hierarchy (Restore=primary, Try Again & Quit=secondary, ZERO Archive button!)
                var restoreBtn = host.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_RestoreBackupButton");
                var retryBtn = host.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_RetryButton");
                var quitBtn = host.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_QuitButton");
                Assert.True(restoreBtn.IsVisible);
                Assert.Contains("primary", restoreBtn.Classes);
                Assert.True(retryBtn.IsVisible);
                Assert.Contains("secondary", retryBtn.Classes);
                Assert.True(quitBtn.IsVisible);
                Assert.DoesNotContain(host.GetVisualDescendants().OfType<Button>(), b => b.Name == "PART_ArchiveButton");

                vmBackup.ToggleThemeCommand.Execute(null);
                using (var lightBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 1280, 800, ThemeVariant.Light, Path.Combine(outDir, "17-desktop-wave35-restore-backup-light-2x.png")))
                {
                    Assert.Equal(2560, lightBmp.Width);
                    AssertNonBlankVisual(lightBmp, "Wave 36 Desktop Light Restore from Backup");
                }

                vmBackup.ToggleThemeCommand.Execute(null);
                using (var mobileBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    view, 393, 852, ThemeVariant.Dark, Path.Combine(outDir, "18-mobile-wave35-restore-backup-393x852-dark-2x.png")))
                {
                    Assert.Equal(786, mobileBmp.Width);
                    AssertNonBlankVisual(mobileBmp, "Wave 36 Mobile 393x852 Restore from Backup");
                }

                // Execute Restore from Backup -> restores exact snapshot bytes & routes cleanly out of StartupRecovery with ZERO recovery-archives!
                vmBackup.RestoreFromBackupFromRecoveryCommand.Execute(null);
                Assert.NotEqual(FoliumOnboardingOverlayMode.StartupRecovery, vmBackup.ActiveOverlayMode);
                Assert.Equal(healthySnapshotBytes, File.ReadAllBytes(dbPath));
                Assert.False(Directory.Exists(Path.Combine(tempRoot, "recovery-archives")));

                // 2. DowngradeRequired -> hides Try Again & Restore, ZERO Archive button, keeping calm Quit + Technical details!
                var downgradeReport = new FoliumVaultMigrationResult(
                    FoliumVaultMigrationOutcome.DowngradeDetected,
                    InitialSchemaVersion: 99,
                    FinalSchemaVersion: 99,
                    AppliedVersions: Array.Empty<int>(),
                    PreMigrationSnapshotPath: null,
                    PreMigrationSnapshotSha384: null,
                    IntegrityCheckPassed: true,
                    RestoredFromSnapshot: false,
                    DiagnosticMessage: "Database schema v99 is newer than max supported v2 in com.folium.app.");
                var downgradeIssue = FoliumStartupRecoveryCoordinator.CreateIssueFromMigrationResult(downgradeReport, tempRoot)!;

                vmDowngrade = FoliumShellViewModel.CreateForStartupRecovery(downgradeIssue, workspaceRootDirectory: tempRoot);
                var downgradeView = new MainShellView { DataContext = vmDowngrade };
                var downgradeHost = Assert.IsType<InnvtStartupRecoveryHost>(downgradeView.StartupGate.StartupRecoveryContent);
                Assert.Equal(InnvtStartupRecoveryReason.DowngradeRequired, downgradeHost.Reason);
                Assert.False(downgradeHost.CanRetry);
                Assert.False(downgradeHost.CanRestoreFromBackup);

                using (var dgBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    downgradeView, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "19-desktop-wave35-downgrade-protection-dark-2x.png")))
                {
                    Assert.Equal(2560, dgBmp.Width);
                    AssertNonBlankVisual(dgBmp, "Wave 36 Desktop Dark Downgrade Protection");
                }

                var dgRetryBtn = downgradeHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_RetryButton");
                var dgQuitBtn = downgradeHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_QuitButton");
                Assert.DoesNotContain(downgradeHost.GetVisualDescendants().OfType<Button>(), b => b.Name == "PART_ArchiveButton");
                Assert.False(dgRetryBtn.IsVisible);
                Assert.True(dgQuitBtn.IsVisible);
                Assert.True(dgQuitBtn.IsEnabled);
            });
        }
        finally
        {
            if (vmBackup is not null)
                await vmBackup.DisposeAsync();
            if (vmDowngrade is not null)
                await vmDowngrade.DisposeAsync();
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Wave37_DraggableOverlayChrome_GoogleStyleTermsSheet_SuppressesFluentBlue_And_RendersRetina2x()
    {
        var outDir = ResolveArtifactsParityDir();
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-ui-wave37-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        Directory.CreateDirectory(stateDir);

        FoliumShellViewModel? vm = null;
        try
        {
            HeadlessAvaloniaHarness.RunOnUiThread(() =>
            {
                static void AssertDragStripReady(Control root, string label)
                {
                    var strip = root.GetVisualDescendants()
                        .OfType<Border>()
                        .FirstOrDefault(static b => b.Name == "PART_WindowDragStrip");
                    Assert.True(strip is not null, $"{label} missing PART_WindowDragStrip.");
                    Assert.True(strip!.IsHitTestVisible, $"{label} PART_WindowDragStrip must be hit-test visible.");
                    Assert.True(strip.Height >= 44d, $"{label} PART_WindowDragStrip height {strip.Height} < 44px.");
                    Assert.Equal(Brushes.Transparent, strip.Background);
                    if (OperatingSystem.IsMacOS())
                    {
                        Assert.True(strip.Margin.Left >= 78d, $"{label} PART_WindowDragStrip left margin {strip.Margin.Left} < 78px traffic light inset.");
                    }
                }

                static void AssertNotFluentBlue(IBrush? brush, string label)
                {
                    if (brush is ISolidColorBrush solid)
                    {
                        var c = solid.Color;
                        var isFluentBlue = c.A > 180 && c.R < 50 && c.B > 170;
                        Assert.False(isFluentBlue, $"{label} unexpectedly rendered Fluent checked blue #{c.A:X2}{c.R:X2}{c.G:X2}{c.B:X2}.");
                    }
                }

                static void SettleWindow(Window win)
                {
                    Dispatcher.UIThread.RunJobs();
                    win.UpdateLayout();
                    Dispatcher.UIThread.RunJobs();
                    win.UpdateLayout();
                }

                // 1. Verify DisclosureAndNotice.axaml registered InnvtCalmDisclosureToggleTheme on Application
                Assert.NotNull(Application.Current);
                Assert.True(Application.Current!.TryFindResource("InnvtCalmDisclosureToggleTheme", ThemeVariant.Dark, out var calmTheme));
                Assert.IsType<ControlTheme>(calmTheme);

                // 2. Verify Onboarding Step 1 (construction-time IsReducedMotion=true): draggable chrome, calm disclosure in Dark & Light, highlights & Full Terms Sheet
                var coordinator = new FoliumOnboardingCoordinator(stateDir, localBackupFallbackRoot: tempRoot, currentAppVersion: "0.1.0");
                foreach (var theme in new[] { ThemeVariant.Dark, ThemeVariant.Light })
                {
                    var flowHost = FoliumOnboardingOverlayFactory.BuildOnboardingFlowHost(
                        coordinator,
                        isSolid: false,
                        initialEnterpriseDesk: false,
                        setEnterprisePerspective: _ => { },
                        onCompleted: _ => { },
                        isReducedMotion: true);

                    var win = new Window
                    {
                        Width = 1280,
                        Height = 800,
                        RequestedThemeVariant = theme,
                        Content = flowHost,
                    };
                    try
                    {
                        win.Show();
                        SettleWindow(win);
                        AssertDragStripReady(flowHost, $"Onboarding ({theme})");

                        var toggle = flowHost.GetVisualDescendants().OfType<ToggleButton>().First(b => b.Name == "PART_AgreementToggle");
                        var body = flowHost.GetVisualDescendants().OfType<Border>().First(b => b.Name == "PART_AgreementBody");
                        var overlay = flowHost.GetVisualDescendants().OfType<Grid>().First(g => g.Name == "PART_FullTermsOverlay");
                        Assert.False(body.IsVisible);
                        Assert.False(overlay.IsVisible);

                        toggle.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        SettleWindow(win);
                        Assert.True(toggle.IsChecked);
                        Assert.True(body.IsVisible);

                        var toggleBorder = toggle.GetVisualDescendants().OfType<Border>().First(b => b.Name == "PART_DisclosureToggleBorder");
                        AssertNotFluentBlue(toggle.Background, $"Toggle ({theme})");
                        AssertNotFluentBlue(toggleBorder.Background, $"ToggleBorder ({theme})");

                        Assert.NotNull(flowHost.GetVisualDescendants().OfType<Grid>().FirstOrDefault(g => g.Name == "PART_TermsHighlight_0"));
                        Assert.NotNull(flowHost.GetVisualDescendants().OfType<Grid>().FirstOrDefault(g => g.Name == "PART_TermsHighlight_3"));

                        var readMore = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_ReadFullTermsButton");
                        readMore.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        SettleWindow(win);
                        Assert.True(flowHost.IsFullTermsOpen);
                        Assert.True(overlay.IsVisible);

                        var openUrlBtn = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_OpenFullTermsUrlButton");
                        Assert.True(openUrlBtn.IsVisible);
                        var fullDoc = flowHost.GetVisualDescendants().OfType<TextBlock>().First(t => t.Name == "PART_FullTermsDocumentText").Text ?? string.Empty;
                        Assert.Contains("https://folium.innvt.in/terms", fullDoc, StringComparison.Ordinal);
                        Assert.DoesNotContain("Pre-Release Template", fullDoc, StringComparison.OrdinalIgnoreCase);

                        var closeTerms = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_CloseFullTermsButton");
                        closeTerms.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        SettleWindow(win);
                        Assert.False(flowHost.IsFullTermsOpen);
                        Assert.False(overlay.IsVisible);

                        // Wave 37.1 hotfix guard: live post-Show() IsReducedMotion toggle (true -> false -> true)
                        // MUST NOT throw InvalidOperationException from ControlTheme hot-swapping or corrupt calm disclosure styling.
                        flowHost.IsReducedMotion = false;
                        SettleWindow(win);
                        toggle.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        SettleWindow(win);
                        Assert.False(body.IsVisible);

                        flowHost.IsReducedMotion = true;
                        SettleWindow(win);
                        toggle.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                        SettleWindow(win);
                        Assert.True(body.IsVisible);
                        AssertNotFluentBlue(toggle.Background, $"Toggle post-IsReducedMotion ({theme})");
                        AssertNotFluentBlue(toggleBorder.Background, $"ToggleBorder post-IsReducedMotion ({theme})");
                    }
                    finally
                    {
                        win.Content = null;
                        win.Close();
                        Dispatcher.UIThread.RunJobs();
                    }
                }

                // 3. Verify Startup Recovery, What's New, Settings Backup, and Settings Terms (incl. nested Full Terms Sheet) expose draggable PART_WindowDragStrip
                var sampleRecoveryIssue = FoliumStartupRecoveryCoordinator.CreateIssueFromException(
                    new IOException("Simulated locked workspace"), tempRoot);
                var noopCmd = new CommunityToolkit.Mvvm.Input.RelayCommand(() => { });
                var recoveryHost = FoliumOnboardingOverlayFactory.BuildStartupRecoveryHost(
                    sampleRecoveryIssue,
                    isSolid: false,
                    isBusy: false,
                    statusMessage: null,
                    retryCommand: noopCmd,
                    restoreFromBackupCommand: noopCmd,
                    quitCommand: noopCmd);
                var whatsNew = FoliumOnboardingOverlayFactory.BuildWhatsNewDialog(isSolid: false, onContinue: () => { }, isReducedMotion: true);
                var settingsBackup = FoliumOnboardingOverlayFactory.BuildBackupPreferencesSheet(
                    coordinator,
                    "wave37-test-passphrase-2027",
                    isSolid: false,
                    runBackupNowAsync: () => Task.FromResult((DateTimeOffset.UtcNow, 4096L)),
                    onSaved: _ => { },
                    onCancelled: () => { },
                    isReducedMotion: true);
                var settingsTerms = FoliumOnboardingOverlayFactory.BuildTermsReviewSheet(coordinator, isSolid: false, onClose: () => { }, isReducedMotion: true);

                foreach (var (name, control) in new (string, Control)[]
                         {
                             ("StartupRecovery", recoveryHost),
                             ("WhatsNew", whatsNew),
                             ("SettingsBackup", settingsBackup),
                             ("SettingsTerms", settingsTerms),
                         })
                {
                    var win = new Window { Width = 1280, Height = 800, RequestedThemeVariant = ThemeVariant.Dark, Content = control };
                    try
                    {
                        win.Show();
                        SettleWindow(win);
                        AssertDragStripReady(control, name);

                        if (name == "SettingsTerms")
                        {
                            var readMore = control.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_ReadFullTermsButton");
                            var fullOverlay = control.GetVisualDescendants().OfType<Grid>().First(g => g.Name == "PART_FullTermsOverlay");
                            Assert.False(fullOverlay.IsVisible);
                            readMore.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                            SettleWindow(win);
                            Assert.True(fullOverlay.IsVisible);
                            Assert.Contains("https://folium.innvt.in/terms", control.GetVisualDescendants().OfType<TextBlock>().First(t => t.Name == "PART_FullTermsDocumentText").Text ?? string.Empty, StringComparison.Ordinal);

                            var doneBtn = control.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_DoneFullTermsButton");
                            doneBtn.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                            SettleWindow(win);
                            Assert.False(fullOverlay.IsVisible);

                            // Wave 37.1: post-Show() IsReducedMotion toggle (true -> false -> true) on Settings Terms accordion
                            var termsCard = control.GetVisualDescendants().OfType<InnvtExpandableAgreementCard>().First();
                            termsCard.IsReducedMotion = false;
                            SettleWindow(win);
                            termsCard.IsReducedMotion = true;
                            SettleWindow(win);
                            Assert.True(termsCard.IsExpanded);
                        }
                    }
                    finally
                    {
                        win.Content = null;
                        win.Close();
                        Dispatcher.UIThread.RunJobs();
                    }
                }

                // 4. Render Retina 2x visual parity captures for Wave 37 Expanded Terms (Dark/Light/Mobile) & Full Terms Sheet
                vm = FoliumShellViewModel.CreateWithStartupGate(stateDir, "0.1.0");
                var shellView = new MainShellView { UseReducedMotionForOverlays = true, DataContext = vm };
                var mountedHost = Assert.IsType<InnvtOnboardingFlowHost>(shellView.StartupGate.OnboardingContent);

                // Expand agreement card via welcome step and capture Desktop Dark, Desktop Light & Mobile
                var welcomeCard = mountedHost.GetVisualDescendants().OfType<InnvtExpandableAgreementCard>().FirstOrDefault();
                if (welcomeCard is null)
                {
                    // Force template materialization once via first render, then expand
                    using var _ = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                        shellView, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "20-desktop-wave37-onboarding-welcome-collapsed-dark-2x.png"));
                    welcomeCard = mountedHost.GetVisualDescendants().OfType<InnvtExpandableAgreementCard>().First();
                }

                welcomeCard.IsExpanded = true;
                using (var expandedDark = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    shellView, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "21-desktop-wave37-onboarding-terms-expanded-dark-2x.png")))
                {
                    Assert.Equal(2560, expandedDark.Width);
                    AssertNonBlankVisual(expandedDark, "Wave 37 Desktop Dark Terms Expanded");
                }

                vm.ToggleThemeCommand.Execute(null);
                using (var expandedLight = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    shellView, 1280, 800, ThemeVariant.Light, Path.Combine(outDir, "22-desktop-wave37-onboarding-terms-expanded-light-2x.png")))
                {
                    Assert.Equal(2560, expandedLight.Width);
                    AssertNonBlankVisual(expandedLight, "Wave 37 Desktop Light Terms Expanded");
                }

                vm.ToggleThemeCommand.Execute(null);
                mountedHost.IsFullTermsOpen = true;
                using (var fullSheetDark = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    shellView, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "23-desktop-wave37-full-terms-sheet-dark-2x.png")))
                {
                    Assert.Equal(2560, fullSheetDark.Width);
                    AssertNonBlankVisual(fullSheetDark, "Wave 37 Desktop Dark Full Terms Sheet");
                }

                mountedHost.IsFullTermsOpen = false;
                using (var mobileExpanded = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    shellView, 393, 852, ThemeVariant.Dark, Path.Combine(outDir, "24-mobile-wave37-onboarding-terms-393x852-dark-2x.png")))
                {
                    Assert.Equal(786, mobileExpanded.Width);
                    AssertNonBlankVisual(mobileExpanded, "Wave 37 Mobile 393x852 Dark Terms Expanded");
                }
            });
        }
        finally
        {
            if (vm is not null)
                await vm.DisposeAsync();
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task Wave38_And_Wave38_1_SplitBackFooter_LiveSettingsBackupMigration_And_TilingSafeMainWindow_Work()
    {
        var outDir = ResolveArtifactsParityDir();
        var tempRoot = Path.Combine(Path.GetTempPath(), $"folium-ui-wave38-{Guid.NewGuid():N}");
        var stateDir = Path.Combine(tempRoot, "state");
        var cloudTargetDir = Path.Combine(tempRoot, "CloudTarget-GoogleDrive");
        Directory.CreateDirectory(stateDir);
        Directory.CreateDirectory(cloudTargetDir);

        const string vaultPass = "wave38-ui-workspace-passphrase-2027";
        FoliumShellViewModel? vm = null;

        try
        {
            // Seed an existing verified backup in cloudTargetDir with a DIFFERENT key fingerprint to verify Settings conflict sheet
            var foreignCoord = new FoliumOnboardingCoordinator(
                Path.Combine(tempRoot, "foreign-state"),
                localBackupFallbackRoot: Path.Combine(tempRoot, "foreign-ws"),
                currentAppVersion: "0.1.0");
            using (var foreignMig = foreignCoord.CreateBackupMigrationCoordinator("foreign-key-passphrase-2027"))
            {
                var seedReq = foreignCoord.CreateBackupMigrationRequest(
                    vaultPassphrase: "foreign-key-passphrase-2027",
                    targetProvider: InnvtBackupProvider.GoogleDrive,
                    targetCustomPath: null,
                    targetCadence: InnvtBackupCadence.Daily,
                    explicitTargetDirectory: cloudTargetDir,
                    freeSpaceSafetyBufferBytes: 1024);
                var seedRes = await foreignMig.MigrateAsync(seedReq, cancellationToken: TestContext.Current.CancellationToken);
                Assert.Equal(InnvtBackupMigrationStatus.Succeeded, seedRes.Status);
            }

            HeadlessAvaloniaHarness.RunOnUiThread(() =>
            {
                static void SettleWindow(Window win)
                {
                    Dispatcher.UIThread.RunJobs();
                    win.UpdateLayout();
                    Dispatcher.UIThread.RunJobs();
                    win.UpdateLayout();
                }

                // 1. Wave 38.1: MainWindow enforces tiling-safe defaults (MinWidth <= 480, MinHeight <= 480, CanResize=true)
                vm = FoliumShellViewModel.CreateWithStartupGate(
                    stateDirectory: stateDir,
                    currentAppVersion: "0.1.0",
                    workspaceRootDirectory: tempRoot,
                    workspaceVaultPassphrase: vaultPass);
                var mainWindow = new MainWindow(vm);
                Assert.True(mainWindow.CanResize);
                Assert.True(mainWindow.MinWidth <= 480d, $"MainWindow MinWidth {mainWindow.MinWidth} exceeds tiling-safe 480px.");
                Assert.True(mainWindow.MinHeight <= 480d, $"MainWindow MinHeight {mainWindow.MinHeight} exceeds tiling-safe 480px.");
                Assert.Equal(1280d, mainWindow.Width);
                Assert.Equal(800d, mainWindow.Height);
                Assert.True(mainWindow.ExtendClientAreaToDecorationsHint);

                // 2. Wave 38 Pillar A: Onboarding Step 2 split Back footer (96x40, chevron-left) & TitleBar role on drag strip
                var flowHost = FoliumOnboardingOverlayFactory.BuildOnboardingFlowHost(
                    vm.OnboardingCoordinator,
                    isSolid: false,
                    initialEnterpriseDesk: false,
                    setEnterprisePerspective: _ => { },
                    onCompleted: _ => { },
                    isReducedMotion: true);
                flowHost.CurrentStep = InnvtOnboardingStep.Backup;

                var step2Win = new Window { Width = 1280, Height = 800, RequestedThemeVariant = ThemeVariant.Dark, Content = flowHost };
                try
                {
                    step2Win.Show();
                    SettleWindow(step2Win);

                    var strip = flowHost.GetVisualDescendants().OfType<Border>().First(b => b.Name == "PART_WindowDragStrip");
                    Assert.Equal("TitleBar", WindowDecorationProperties.GetElementRole(strip).ToString());

                    var backBtn = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_BackupBackButton");
                    var backIcon = backBtn.GetVisualDescendants().OfType<IconView>().First(i => i.Name == "PART_BackupBackButton_Icon");
                    var setupLaterBtn = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_SetupLaterButton");
                    var continueBtn = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_BackupContinueButton");

                    Assert.Equal("chevron-left", backIcon.IconId);
                    Assert.True(backBtn.Bounds.Width >= 96d, $"Step 2 Back button too narrow: {backBtn.Bounds.Width:F1}");
                    Assert.True(backBtn.Bounds.Height >= 40d, $"Step 2 Back button too short: {backBtn.Bounds.Height:F1}");
                    Assert.True(backBtn.TranslatePoint(new Point(0, 0), flowHost)!.Value.X < setupLaterBtn.TranslatePoint(new Point(0, 0), flowHost)!.Value.X);
                    Assert.True(setupLaterBtn.TranslatePoint(new Point(0, 0), flowHost)!.Value.X < continueBtn.TranslatePoint(new Point(0, 0), flowHost)!.Value.X);

                    // Step 3 Quick Start split Back / Open Folium footer
                    continueBtn.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    SettleWindow(step2Win);
                    Assert.Equal(InnvtOnboardingStep.ProductQuickStart, flowHost.CurrentStep);
                    var qBack = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_QuickStartBackButton");
                    var qFinish = flowHost.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_FinishButton");
                    Assert.True(qBack.Bounds.Width >= 96d);
                    Assert.True(qBack.TranslatePoint(new Point(0, 0), flowHost)!.Value.X < qFinish.TranslatePoint(new Point(0, 0), flowHost)!.Value.X);
                }
                finally
                {
                    step2Win.Content = null;
                    step2Win.Close();
                    Dispatcher.UIThread.RunJobs();
                }

                // Render Step 2 Split Back Footer Retina 2x PNG
                var renderHost = FoliumOnboardingOverlayFactory.BuildOnboardingFlowHost(
                    vm.OnboardingCoordinator,
                    isSolid: false,
                    initialEnterpriseDesk: false,
                    setEnterprisePerspective: _ => { },
                    onCompleted: _ => { },
                    isReducedMotion: true);
                renderHost.CurrentStep = InnvtOnboardingStep.Backup;
                using (var step2Bmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    renderHost, 1280, 800, ThemeVariant.Dark, Path.Combine(outDir, "25-desktop-wave38-step2-split-back-footer-dark-2x.png")))
                {
                    Assert.Equal(2560, step2Bmp.Width);
                    AssertNonBlankVisual(step2Bmp, "Wave 38 Desktop Step 2 Split Back Footer");
                }

                // 3. Wave 38 Pillar B: Live Settings Backup Destination View + Migration Conflict Sheet + Overwrite
                vm.CompleteFirstRunOnboarding(new InnvtOnboardingCompletionArgs(
                    InnvtBackupProvider.LocalOnly, null, InnvtBackupCadence.Daily, TermsAccepted: true));
                vm.SelectSection("vault");

                var settingsView = FoliumOnboardingOverlayFactory.CreateBackupDestinationSettingsView(
                    vm.OnboardingCoordinator,
                    vaultPass,
                    isSolid: false,
                    runBackupNowAsync: () => vm.RunEncryptedBackupNowAsync(),
                    onMigrationCompleted: res => vm.HandleBackupMigrationCompleted(res),
                    isReducedMotion: true,
                    openPickerInitially: true);

                var settingsWin = new Window { Width = 960, Height = 820, RequestedThemeVariant = ThemeVariant.Dark, Content = settingsView };
                try
                {
                    settingsWin.Show();
                    SettleWindow(settingsWin);

                    static T WaitPumpingUiThread<T>(Task<T> task)
                    {
                        var deadline = DateTime.UtcNow.AddSeconds(15);
                        while (!task.IsCompleted)
                        {
                            Dispatcher.UIThread.RunJobs();
                            if (DateTime.UtcNow > deadline)
                                throw new TimeoutException("Timed out waiting for async UI migration task.");
                            Thread.Sleep(10);
                        }

                        Dispatcher.UIThread.RunJobs();
                        return task.GetAwaiter().GetResult();
                    }

                    using var migCoord = vm.OnboardingCoordinator.CreateBackupMigrationCoordinator(vaultPass);
                    var req = vm.OnboardingCoordinator.CreateBackupMigrationRequest(
                        vaultPassphrase: vaultPass,
                        targetProvider: InnvtBackupProvider.GoogleDrive,
                        targetCustomPath: null,
                        targetCadence: InnvtBackupCadence.Daily,
                        explicitTargetDirectory: cloudTargetDir,
                        freeSpaceSafetyBufferBytes: 1024);

                    var conflictRes = WaitPumpingUiThread(settingsView.RunMigrationAsync(migCoord, req));
                    SettleWindow(settingsWin);

                    Assert.Equal(InnvtBackupMigrationStatus.TargetBackupConflict, conflictRes.Status);
                    Assert.True(settingsView.MigrationSheet.IsOpen);
                    Assert.Equal(InnvtBackupMigrationSheetMode.ConflictResolution, settingsView.MigrationSheet.Mode);
                    Assert.False(settingsView.MigrationSheet.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_ConflictRestoreButton").IsEnabled);

                    // Overwrite via ConflictResolution completes migration cleanly
                    var overwriteRes = WaitPumpingUiThread(settingsView.RunMigrationAsync(
                        migCoord,
                        req with { ConflictResolution = InnvtBackupTargetConflictResolution.OverwriteTargetWithCurrent }));
                    SettleWindow(settingsWin);

                    Assert.Equal(InnvtBackupMigrationStatus.Succeeded, overwriteRes.Status);
                    Assert.False(settingsView.MigrationSheet.IsOpen);
                    Assert.Equal(InnvtBackupProvider.GoogleDrive, settingsView.ActiveProvider);
                    Assert.Equal(InnvtBackupProvider.GoogleDrive, vm.OnboardingCoordinator.CurrentState.BackupProvider);

                    // Post-Show IsReducedMotion toggle preserves ControlTheme stability
                    var changeBtn = settingsView.GetVisualDescendants().OfType<Button>().First(b => b.Name == "PART_ChangeDestinationButton");
                    var initialTheme = changeBtn.Theme;
                    settingsView.IsReducedMotion = false;
                    SettleWindow(settingsWin);
                    settingsView.IsReducedMotion = true;
                    SettleWindow(settingsWin);
                    Assert.Same(initialTheme, changeBtn.Theme);
                }
                finally
                {
                    settingsWin.Content = null;
                    settingsWin.Close();
                    Dispatcher.UIThread.RunJobs();
                }

                // Render Wave 38 Settings Backup Picker Retina 2x PNG
                var pickerRender = FoliumOnboardingOverlayFactory.CreateBackupDestinationSettingsView(
                    vm.OnboardingCoordinator,
                    vaultPass,
                    isSolid: false,
                    runBackupNowAsync: () => vm.RunEncryptedBackupNowAsync(),
                    isReducedMotion: true,
                    openPickerInitially: true);
                using (var pickerBmp = HeadlessAvaloniaHarness.RenderRetina2xToPng(
                    new Border { Padding = new Thickness(24), Child = pickerRender },
                    960, 820, ThemeVariant.Dark, Path.Combine(outDir, "26-desktop-wave38-settings-backup-picker-dark-2x.png")))
                {
                    Assert.Equal(1920, pickerBmp.Width);
                    AssertNonBlankVisual(pickerBmp, "Wave 38 Settings Backup Destination Picker");
                }
            });
        }
        finally
        {
            if (vm is not null)
                await vm.DisposeAsync();
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }
}
