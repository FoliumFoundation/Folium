// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Styling;
using Folium.Core.Crypto;
using Folium.Core.Services;
using Folium.Infrastructure.AI;
using Folium.Infrastructure.Memory;
using Folium.Infrastructure.Onboarding;
using Folium.Infrastructure.Storage;
using Folium.UI;
using Folium.UI.ViewModels;
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Avalonia.Desktop;
using Innvt.Framework.Avalonia.Presentation;
using Innvt.Framework.Core.Lifecycle;

namespace Folium.Desktop;

internal static class Program
{
    private static readonly InnvtDesktopBootstrapOptions BootstrapOptions = new(
        UseInterFont: true,
        ShowInDockOnMacOs: true,
        EnableTraceLogging: true,
        ShutdownMode: ShutdownMode.OnLastWindowClose);

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length > 0 && string.Equals(args[0], "--cold-launch-smoke", StringComparison.Ordinal))
        {
            return RunColdLaunchSmoke();
        }

        if (HasVerifyVcFlag(args))
        {
            return RunVerifyVcCli(args);
        }

        var drainCoordinator = new DesktopShutdownDrainCoordinator();
        return InnvtDesktopBootstrap.StartDesktopLifetime<FoliumDesktopApp>(
            FoliumApp.Identity,
            args,
            onLifetimeCreated: (lifetime, coordinator) =>
            {
                if (Application.Current is FoliumDesktopApp desktopApp)
                {
                    desktopApp.AttachLifecycleCoordinator(coordinator);
                }
            },
            drainCoordinator: drainCoordinator,
            options: BootstrapOptions);
    }

    private static bool HasVerifyVcFlag(string[] args)
    {
        foreach (var arg in args)
        {
            if (string.Equals(arg, "--verify-vc", StringComparison.Ordinal) ||
                arg.StartsWith("--verify-vc=", StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    private static int RunVerifyVcCli(string[] args)
    {
        string? vcPath = null;
        string? didWebPath = null;
        string? statusListPath = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (string.Equals(arg, "--verify-vc", StringComparison.Ordinal))
            {
                if (i + 1 >= args.Length)
                {
                    Console.WriteLine(GodhaConnectShotokanJson.FormatCliErrorLine("cli_error:missing_value_for_--verify-vc"));
                    return 2;
                }
                vcPath = args[++i];
            }
            else if (arg.StartsWith("--verify-vc=", StringComparison.Ordinal))
            {
                vcPath = arg["--verify-vc=".Length..];
            }
            else if (string.Equals(arg, "--did-web", StringComparison.Ordinal))
            {
                if (i + 1 >= args.Length)
                {
                    Console.WriteLine(GodhaConnectShotokanJson.FormatCliErrorLine("cli_error:missing_value_for_--did-web"));
                    return 2;
                }
                didWebPath = args[++i];
            }
            else if (arg.StartsWith("--did-web=", StringComparison.Ordinal))
            {
                didWebPath = arg["--did-web=".Length..];
            }
            else if (string.Equals(arg, "--status-list", StringComparison.Ordinal))
            {
                if (i + 1 >= args.Length)
                {
                    Console.WriteLine(GodhaConnectShotokanJson.FormatCliErrorLine("cli_error:missing_value_for_--status-list"));
                    return 2;
                }
                statusListPath = args[++i];
            }
            else if (arg.StartsWith("--status-list=", StringComparison.Ordinal))
            {
                statusListPath = arg["--status-list=".Length..];
            }
            else
            {
                Console.WriteLine(GodhaConnectShotokanJson.FormatCliErrorLine($"cli_error:unknown_argument:{arg}"));
                return 2;
            }
        }

        if (string.IsNullOrWhiteSpace(vcPath) || string.IsNullOrWhiteSpace(didWebPath))
        {
            Console.WriteLine(GodhaConnectShotokanJson.FormatCliErrorLine(
                "cli_error:usage:Folium.Desktop --verify-vc <vc.json> --did-web <did.json> [--status-list <status-list.json>]"));
            return 2;
        }

        try
        {
            var result = GodhaConnectShotokanJson.VerifyFilesOffline(vcPath, didWebPath, statusListPath);
            Console.WriteLine(GodhaConnectShotokanJson.FormatCliVerdictLine(result));
            return result.IsCryptographicallyValid ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine(GodhaConnectShotokanJson.FormatCliErrorLine($"cli_error:{ex.GetType().Name}:{ex.Message}"));
            return 2;
        }
    }

    private static int RunColdLaunchSmoke()
    {
        FoliumSqlCipherRuntime.EnsureInitialized();

        // 1. Constant-time BouncyCastle RFC 8032 Ed25519 + CNSA 2.0 Composite Ed25519+ML-DSA-87 self-check + 1-byte tamper rejection
        var rfcSeed1 = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var keyPair = Ed25519Pure.FromSeed(rfcSeed1);
        var didDecoded = Ed25519Pure.TryDecodeDidKey(keyPair.DidKey, out var decodedPub) &&
                         decodedPub.AsSpan().SequenceEqual(keyPair.PublicKey32);
        var payload = Encoding.UTF8.GetBytes("folium-cold-launch-smoke-v0.1.0");
        var signature = Ed25519Pure.Sign(payload, keyPair.Seed32);
        var tamperedPayload = (byte[])payload.Clone();
        tamperedPayload[0] ^= 0x01;
        var ed25519Ok = didDecoded &&
                        Ed25519Pure.Verify(payload, signature, keyPair.PublicKey32) &&
                        !Ed25519Pure.Verify(tamperedPayload, signature, keyPair.PublicKey32);

        var pqcKeyPair = Ed25519Pure.GenerateCompositePqcKeyPair();
        var pqcSig = Ed25519Pure.SignCompositeEd25519MlDsa87(
            payload,
            pqcKeyPair.Ed25519Seed32,
            pqcKeyPair.MlDsa87Seed32,
            GodhaConnectShotokanVerifier.CanonicalCompositeContextBytes);
        var pqcTamperedSig = (byte[])pqcSig.Clone();
        pqcTamperedSig[64] ^= 0x01;
        var pqcCompositeOk =
            Ed25519Pure.VerifyCompositeEd25519MlDsa87(
                payload, pqcSig, pqcKeyPair.Ed25519PublicKey32, pqcKeyPair.MlDsa87PublicKey2592, GodhaConnectShotokanVerifier.CanonicalCompositeContextBytes) &&
            !Ed25519Pure.VerifyCompositeEd25519MlDsa87(
                payload, pqcTamperedSig, pqcKeyPair.Ed25519PublicKey32, pqcKeyPair.MlDsa87PublicKey2592, GodhaConnectShotokanVerifier.CanonicalCompositeContextBytes);

        var tempProfile = Path.Combine(Path.GetTempPath(), $"folium-smoke-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempProfile);
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var orchestrator = FoliumAvaOrchestrator.OpenAsync(
                profileRootDirectory: tempProfile,
                holderDid: keyPair.DidKey,
                allowStagedNativeOpen: true,
                stagedBaseDirectory: AppContext.BaseDirectory,
                ct: cts.Token).GetAwaiter().GetResult();
            try
            {
                var status = orchestrator.GetRuntimeStatusAsync(cts.Token).GetAwaiter().GetResult();
                var avail = orchestrator.GetAvailabilityAsync(cts.Token).GetAwaiter().GetResult();

                // Verify live native Rust ava_memkernel_* blocks [A] overwrites of [U] policy
                var denyU = orchestrator.MemKernel.RecordUntrustedDraftOrRecruiterNoteAsync(
                    FoliumMemKernelService.DisclosurePolicyKey,
                    "Attempt to weaken [U] selective disclosure from [A]",
                    "cold-launch-smoke",
                    cts.Token).GetAwaiter().GetResult();

                var vm = new FoliumShellViewModel();

                // Verify < 200 ms non-blocking Framework Wave 31 DesktopShutdownDrainCoordinator exit
                var drain = new DesktopShutdownDrainCoordinator();
                using var reg = drain.RegisterParticipant("folium-shell-memkernel", _ => vm.DisposeAsync());
                var shutdownReport = drain.BeginShutdownAsync().GetAwaiter().GetResult();
                var fastCloseOk = shutdownReport.Phase == InnvtShutdownPhase.Completed &&
                                  shutdownReport.Elapsed.TotalMilliseconds < 200.0;

                var trustRingOk = !denyU.Accepted &&
                                  string.Equals(denyU.RefusalCode, "trust_ring_violation", StringComparison.Ordinal);

                if (!status.IsNativeAvaReady ||
                    !status.IsMemKernelNativeActive ||
                    !status.IsOfflineOnlyDefault ||
                    !trustRingOk ||
                    !ed25519Ok ||
                    !pqcCompositeOk ||
                    !fastCloseOk ||
                    avail.Stage2ModelsCount != 6 ||
                    avail.TotalCatalogModels < 6 ||
                    vm.AvailableLanguages.Count != 23)
                {
                    Console.Error.WriteLine(
                        $"COLD_LAUNCH_SMOKE_FAILED: sqlcipher={FoliumSqlCipherRuntime.LoadedSqliteVersion} nativeAva={status.IsNativeAvaReady} memKernelNative={status.IsMemKernelNativeActive} trustRing={denyU.RefusalCode} stage2={avail.Stage2ModelsCount} total={avail.TotalCatalogModels} ed25519={ed25519Ok} pqcComposite={pqcCompositeOk} shutdownMs={shutdownReport.Elapsed.TotalMilliseconds:F1} languages={vm.AvailableLanguages.Count} offlineOnly={status.IsOfflineOnlyDefault}");
                    return 1;
                }

                Console.WriteLine(
                    $"COLD_LAUNCH_SMOKE_OK: sqlcipher={FoliumSqlCipherRuntime.LoadedSqliteVersion} nativeAva={status.IsNativeAvaReady} memKernelNative={status.IsMemKernelNativeActive} trustRing={denyU.RefusalCode} stage2={avail.Stage2ModelsCount} liveCatalog={avail.TotalCatalogModels} ed25519={ed25519Ok} pqcComposite={pqcCompositeOk} shutdownMs={shutdownReport.Elapsed.TotalMilliseconds:F1} languages={vm.AvailableLanguages.Count} offlineOnly={status.IsOfflineOnlyDefault}");
                return 0;
            }
            finally
            {
                orchestrator.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        finally
        {
            if (Directory.Exists(tempProfile))
                Directory.Delete(tempProfile, recursive: true);
        }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        InnvtDesktopBootstrap.Build<FoliumDesktopApp>(
            FoliumApp.Identity,
            options: BootstrapOptions);
}

public sealed class FoliumDesktopApp : Application
{
    private InnvtDesktopLifecycleCoordinator? _lifecycleCoordinator;
    private IDisposable? _viewModelDrainRegistration;
    private FoliumShellViewModel? _shellViewModel;

    public void AttachLifecycleCoordinator(InnvtDesktopLifecycleCoordinator coordinator)
    {
        _lifecycleCoordinator = coordinator;
        BindPendingWindowAndDrain();
    }

    public override void Initialize()
    {
        InnvtApplicationConfigurator.Configure(this, FoliumApp.Identity);
        Name = "Folium";
        RequestedThemeVariant = ThemeVariant.Dark;
        FoliumApp.ApplySharedTheme(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            void RequestQuit()
            {
                if (!desktop.TryShutdown(0))
                {
                    desktop.Shutdown(0);
                }
            }

            try
            {
                _shellViewModel = FoliumShellViewModel.CreateWithStartupGate(onQuitRequested: RequestQuit);
            }
            catch (Exception ex)
            {
                var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (string.IsNullOrWhiteSpace(baseDir))
                    baseDir = Path.GetTempPath();
                var workspaceRoot = Path.Combine(baseDir, "Folium");
                var issue = FoliumStartupRecoveryCoordinator.CreateIssueFromException(ex, workspaceRoot);
                _shellViewModel = FoliumShellViewModel.CreateForStartupRecovery(
                    issue,
                    workspaceRootDirectory: workspaceRoot,
                    onQuitRequested: RequestQuit);
            }

            var mainWindow = new MainWindow(_shellViewModel);
            desktop.MainWindow = mainWindow;
            BindPendingWindowAndDrain();
        }
        base.OnFrameworkInitializationCompleted();
    }

    private void BindPendingWindowAndDrain()
    {
        if (_lifecycleCoordinator is null)
            return;

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop &&
            desktop.MainWindow is { } mainWindow)
        {
            _lifecycleCoordinator.AttachWindow(mainWindow);
        }

        if (_shellViewModel is not null && _viewModelDrainRegistration is null)
        {
            var vm = _shellViewModel;
            _viewModelDrainRegistration = _lifecycleCoordinator.DrainCoordinator.RegisterParticipant(
                "folium-shell-memkernel",
                _ => vm.DisposeAsync());
        }
    }
}
