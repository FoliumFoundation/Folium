// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Markup.Xaml.Styling;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Folium.Infrastructure.Onboarding;
using Folium.UI.ViewModels;
using Folium.UI.Views;
using Innvt.Framework.Abstractions.Lifecycle;
using Innvt.Framework.Avalonia.Presentation;

namespace Folium.UI;

public sealed class FoliumApp : Application
{
    public static readonly InnvtAppIdentity Identity = new(
        brandId: "folium",
        displayName: "Folium",
        applicationId: "com.folium.app",
        keychainService: "com.folium.app");

    private bool _initialized;

    public override void Initialize()
    {
        if (_initialized)
            return;
        AvaloniaXamlLoader.Load(this);
        InnvtApplicationConfigurator.Configure(this, Identity);
        _initialized = true;
    }

    /// <summary>
    /// Attaches fresh, unowned ResourceInclude and StyleInclude instances for Innvt Framework's
    /// DesignTokens, FoliumBrandTokens (Sovereign Verified Teal &amp; Cryptographic Platinum),
    /// FluentTheme, InnvtSpatialShell, and Folium proof-tier styles directly to a host Application.
    /// </summary>
    public static void ApplySharedTheme(Application app)
    {
        ArgumentNullException.ThrowIfNull(app);
        InnvtApplicationConfigurator.Configure(app, Identity);
        app.Name = "Folium";
        app.RequestedThemeVariant ??= ThemeVariant.Dark;

        var baseUri = new Uri("avares://Folium.UI/");
        if (app.Resources.MergedDictionaries.Count == 0)
        {
            app.Resources.MergedDictionaries.Add(new ResourceInclude(baseUri)
            {
                Source = new Uri("avares://Innvt.Framework.Design/Themes/DesignTokens.axaml"),
            });
            app.Resources.MergedDictionaries.Add(new ResourceInclude(baseUri)
            {
                Source = new Uri("avares://Innvt.Framework.Design/Themes/FoliumBrandTokens.axaml"),
            });
            app.Resources.MergedDictionaries.Add(new ResourceInclude(baseUri)
            {
                Source = new Uri("avares://Folium.UI/Tokens/FoliumTheme.axaml"),
            });
        }

        if (app.Styles.Count == 0)
        {
            app.Styles.Add(new FluentTheme(null));
            app.Styles.Add(new StyleInclude(baseUri)
            {
                Source = new Uri("avares://Innvt.Framework.Design/Themes/InnvtTheme.axaml"),
            });
            app.Styles.Add(new StyleInclude(baseUri)
            {
                Source = new Uri("avares://Innvt.Framework.Avalonia/Themes/InnvtSpatialShell.axaml"),
            });
            app.Styles.Add(new StyleInclude(baseUri)
            {
                Source = new Uri("avares://Innvt.Framework.Avalonia/Themes/DisclosureAndNotice.axaml"),
            });
            app.Styles.Add(new StyleInclude(baseUri)
            {
                Source = new Uri("avares://Folium.UI/Tokens/FoliumStyles.axaml"),
            });
        }
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is ISingleViewApplicationLifetime singleView)
        {
            FoliumShellViewModel vm;
            try
            {
                vm = FoliumShellViewModel.CreateWithStartupGate();
            }
            catch (Exception ex)
            {
                var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (string.IsNullOrWhiteSpace(baseDir))
                    baseDir = Path.GetTempPath();
                var workspaceRoot = Path.Combine(baseDir, "Folium");
                var issue = FoliumStartupRecoveryCoordinator.CreateIssueFromException(ex, workspaceRoot);
                vm = FoliumShellViewModel.CreateForStartupRecovery(issue, workspaceRootDirectory: workspaceRoot);
            }

            vm.ShowSimulatedTrafficLights = false;
            singleView.MainView = new MainShellView { DataContext = vm };
        }
        base.OnFrameworkInitializationCompleted();
    }
}
