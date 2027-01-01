// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.VisualTree;
using Folium.Core.Domain;
using Folium.Desktop;
using Folium.Infrastructure.Onboarding;
using Folium.UI;
using Folium.UI.Controls;
using Folium.UI.ViewModels;
using Folium.UI.Views;
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Avalonia.Controls;
using Innvt.Framework.Avalonia.Controls.Onboarding;
using Innvt.Framework.Avalonia.Presentation;
using Innvt.Framework.Core.Lifecycle;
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
                var view = new MainShellView { DataContext = vm };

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
                Assert.Equal("A. K.", vm.ShotokanVerificationResult.SafeDisplayName);

                vm.RunShotokanDualKeyVerificationCommand.Execute("revoked");
                Assert.True(vm.ShotokanIsFailed);
                Assert.Equal(VerificationStatus.RevokedByIssuer, vm.ShotokanVerificationResult.Status);

                vm.RunShotokanDualKeyVerificationCommand.Execute("tampered");
                Assert.True(vm.ShotokanIsFailed);
                Assert.Equal(VerificationStatus.TamperedSignatureInvalid, vm.ShotokanVerificationResult.Status);

                vm.RunShotokanDualKeyVerificationCommand.Execute("minor-leak");
                Assert.True(vm.ShotokanIsFailed);
                Assert.False(vm.ShotokanVerificationResult.MinorPrivacyCompliant);
                Assert.Equal("A. K.", vm.ShotokanVerificationResult.SafeDisplayName);

                vm.RunShotokanDualKeyVerificationCommand.Execute("guardian-consent");
                Assert.True(vm.ShotokanIsValid);
                Assert.Equal("Arjun Krishnan", vm.ShotokanVerificationResult.SafeDisplayName);

                // 3. Curated role views & Quick-Search filtering
                vm.SelectCuratedView("view-godha");
                Assert.True(vm.IsShareVisible);
                Assert.Single(vm.ActivePresentation.DisclosedCredentials);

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
            Assert.Equal(4, app.Styles.Count);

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
                    var flowHost = (view.StartupGate.OnboardingContent as Avalonia.Visual)?.GetVisualDescendants().OfType<InnvtOnboardingFlowHost>().FirstOrDefault()
                        ?? (view.StartupGate.OnboardingContent as Avalonia.Controls.Grid)?.Children.OfType<InnvtOnboardingFlowHost>().FirstOrDefault();
                    Assert.NotNull(flowHost);
                    flowHost!.CurrentStep = InnvtOnboardingStep.Backup;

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

                // 4. Non-blocking Quit MUST fire immediately even if busy
                vm.IsRecoveryBusy = true;
                vm.RequestQuitFromRecoveryCommand.Execute(null);
                Assert.Equal(1, quitCount);
                vm.IsRecoveryBusy = false;

                // 5. Archive & Start Fresh moves corrupt profile to recovery-archives/ + calls ResetForFreshStart() -> FirstTimeOnboarding!
                vm.ArchiveAndStartFreshFromRecoveryCommand.Execute(null);
                Assert.Equal(FoliumOnboardingOverlayMode.FirstRunOnboarding, vm.ActiveOverlayMode);
                Assert.Equal(InnvtStartupStage.FirstTimeOnboarding, view.StartupGate.ActiveStage);
                Assert.Null(view.StartupGate.StartupRecoveryContent);
                Assert.NotNull(view.StartupGate.OnboardingContent);
                Assert.True(Directory.Exists(Path.Combine(tempRoot, FoliumStartupRecoveryCoordinator.ArchiveFolderName)));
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
