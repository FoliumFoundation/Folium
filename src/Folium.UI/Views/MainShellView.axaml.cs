// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.LogicalTree;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Folium.UI.Controls;
using Folium.UI.Features.Onboarding;
using Folium.UI.ViewModels;
using Innvt.Framework.Avalonia.Controls;

namespace Folium.UI.Views;

public partial class MainShellView : UserControl
{
    private bool _brandMarkMounted;
    private FoliumShellViewModel? _boundViewModel;
    private FoliumOnboardingOverlayMode _renderedOverlayMode = FoliumOnboardingOverlayMode.None;
    private bool _renderedOverlaySolid;

    public MainShellView()
    {
        InitializeComponent();
        AttachFoliumBrandMark();

        var drawerAvaMark = InnvtBrandMarks.CreateAvaSereneHoverMonochromeMark(15d);
        drawerAvaMark.Name = "PART_AskAvaDrawerMark";
        drawerAvaMark.Bind(Shape.FillProperty, AskAvaDrawerTitle.GetObservable(TextBlock.ForegroundProperty));
        AskAvaDrawerMarkHost.Content = drawerAvaMark;

        SpatialShell.AttachedToVisualTree += (_, _) => AttachFoliumBrandMark();
        SpatialShell.NavItemSelected += (_, args) =>
        {
            if (DataContext is FoliumShellViewModel vm)
                vm.SelectSection(args.Item.Id);
        };
        SpatialShell.CollectionItemSelected += (_, args) =>
        {
            if (DataContext is FoliumShellViewModel vm)
                vm.SelectCuratedView(args.Item.Id);
        };
        SpatialShell.PropertyChanged += (_, args) =>
        {
            if (args.Property == InnvtSpatialShell.IsCompactLayoutProperty)
                SyncCompactLayoutState();
        };
        SpatialShell.LayoutUpdated += (_, _) =>
        {
            AttachFoliumBrandMark();
            SyncCompactLayoutState();
        };
        SpatialShell.SizeChanged += (_, _) => SyncCompactLayoutState();
        SizeChanged += (_, _) => SyncCompactLayoutState();
        DataContextChanged += (_, _) =>
        {
            BindViewModelEvents();
            SyncCompactLayoutState();
            SyncOnboardingOverlay();
        };

        AddHandler(KeyDownEvent, OnShellKeyDown, RoutingStrategies.Tunnel);
    }

    public InnvtSpatialShell Shell => SpatialShell;

    public ContentControl OverlayHost => OnboardingOverlayHost;

    private void BindViewModelEvents()
    {
        if (_boundViewModel is not null)
            _boundViewModel.PropertyChanged -= OnViewModelPropertyChanged;

        _boundViewModel = DataContext as FoliumShellViewModel;
        if (_boundViewModel is not null)
            _boundViewModel.PropertyChanged += OnViewModelPropertyChanged;
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(FoliumShellViewModel.ActiveOverlayMode) or nameof(FoliumShellViewModel.IsSolidGlass))
            SyncOnboardingOverlay();
    }

    private void SyncOnboardingOverlay()
    {
        if (DataContext is not FoliumShellViewModel vm)
        {
            OnboardingOverlayHost.Content = null;
            _renderedOverlayMode = FoliumOnboardingOverlayMode.None;
            return;
        }

        var mode = vm.ActiveOverlayMode;
        if (mode == FoliumOnboardingOverlayMode.None)
        {
            OnboardingOverlayHost.Content = null;
            _renderedOverlayMode = FoliumOnboardingOverlayMode.None;
            return;
        }

        if (_renderedOverlayMode == mode && _renderedOverlaySolid == vm.IsSolidGlass && OnboardingOverlayHost.Content is not null)
            return;

        _renderedOverlayMode = mode;
        _renderedOverlaySolid = vm.IsSolidGlass;

        OnboardingOverlayHost.Content = mode switch
        {
            FoliumOnboardingOverlayMode.FirstRunOnboarding =>
#if !INNVT_FRAMEWORK_OPENSOURCE
                FoliumOnboardingOverlayFactory.BuildOnboardingFlowHost(
                    vm.OnboardingCoordinator,
                    vm.IsSolidGlass,
                    vm.IsEnterpriseMode,
                    isEnterprise => vm.SelectSection(isEnterprise ? "enterprise" : "portfolio"),
                    args => vm.CompleteFirstRunOnboarding(args)),
#else
                FoliumOnboardingOverlayFactory.BuildOnboardingFlowHost(
                    vm.OnboardingCoordinator,
                    vm.IsSolidGlass,
                    vm.IsEnterpriseMode,
                    isEnterprise => vm.SelectSection(isEnterprise ? "enterprise" : "portfolio"),
                    (provider, customPath, cadence) => vm.CompleteFirstRunOnboarding(provider, customPath, cadence)),
#endif
            FoliumOnboardingOverlayMode.WhatsNew =>
                FoliumOnboardingOverlayFactory.BuildWhatsNewDialog(
                    vm.IsSolidGlass,
                    () => vm.DismissWhatsNewOverlay()),
            FoliumOnboardingOverlayMode.SettingsBackup =>
                FoliumOnboardingOverlayFactory.BuildBackupPreferencesSheet(
                    vm.OnboardingCoordinator,
                    vm.IsSolidGlass,
                    () => vm.CompleteSettingsBackupUpdate(),
                    () => vm.CloseSettingsOverlay()),
            FoliumOnboardingOverlayMode.SettingsTerms =>
                FoliumOnboardingOverlayFactory.BuildTermsReviewSheet(
                    vm.OnboardingCoordinator,
                    vm.IsSolidGlass,
                    () => vm.CloseSettingsOverlay()),
            _ => null,
        };
    }

    private void OnShellKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not FoliumShellViewModel vm)
            return;

        // FirstRun onboarding is persistent and NEVER dismissed by Escape or accidental workspace shortcuts
        if (vm.ActiveOverlayMode == FoliumOnboardingOverlayMode.FirstRunOnboarding)
            return;

        if (e.Key == Key.Escape)
        {
            if (vm.ActiveOverlayMode == FoliumOnboardingOverlayMode.WhatsNew)
            {
                vm.DismissWhatsNewOverlay();
                e.Handled = true;
                return;
            }
            if (vm.ActiveOverlayMode is FoliumOnboardingOverlayMode.SettingsBackup or FoliumOnboardingOverlayMode.SettingsTerms)
            {
                vm.CloseSettingsOverlay();
                e.Handled = true;
                return;
            }
            if (vm.IsSearchPaletteOpen)
            {
                vm.ToggleSearchPaletteCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (vm.IsAskAvaOpen)
            {
                vm.ToggleAskAvaCommand.Execute(null);
                e.Handled = true;
                return;
            }
        }

        // Cross-platform primary modifier: Command on macOS, Control on Windows/Linux
        var hasPrimaryMod = e.KeyModifiers.HasFlag(KeyModifiers.Meta) || e.KeyModifiers.HasFlag(KeyModifiers.Control);
        if (!hasPrimaryMod)
            return;

        var hasShift = e.KeyModifiers.HasFlag(KeyModifiers.Shift);
        if (e.Key == Key.K && !hasShift)
        {
            vm.ToggleSearchPaletteCommand.Execute(null);
            if (vm.IsSearchPaletteOpen)
                Dispatcher.UIThread.Post(() => QuickSearchInput.Focus(), DispatcherPriority.Input);
            e.Handled = true;
            return;
        }

        if (e.Key == Key.A && hasShift)
        {
            vm.ToggleAskAvaCommand.Execute(null);
            e.Handled = true;
            return;
        }

        if (e.Key == Key.L && hasShift)
        {
            vm.ToggleThemeCommand.Execute(null);
            e.Handled = true;
            return;
        }

        if (hasShift)
            return;

        var targetSection = e.Key switch
        {
            Key.D1 => "portfolio",
            Key.D2 => "inspector",
            Key.D3 => "share",
            Key.D4 => "trust",
            Key.D5 => "enterprise",
            Key.OemComma => "vault",
            _ => null,
        };

        if (targetSection is not null)
        {
            vm.SelectSection(targetSection);
            e.Handled = true;
        }
    }

    private void AttachFoliumBrandMark()
    {
        if (_brandMarkMounted)
            return;

        var topBar = SpatialShell.GetLogicalDescendants()
            .OfType<Border>()
            .FirstOrDefault(b => b.Name == "PART_TopBar")
            ?? SpatialShell.GetVisualDescendants()
                .OfType<Border>()
                .FirstOrDefault(b => b.Name == "PART_TopBar");

        var brandBadge = topBar?.GetLogicalDescendants()
            .OfType<Border>()
            .FirstOrDefault(b => b.Width == 24d && b.Height == 24d && b.Child is IconView)
            ?? topBar?.GetVisualDescendants()
                .OfType<Border>()
                .FirstOrDefault(b => b.Width == 24d && b.Height == 24d && b.Child is IconView);

        if (brandBadge is null)
            return;

        brandBadge.Child = new FoliumLogoSlot
        {
            Name = "PART_FoliumTopBarLogo",
            SlotSize = 20d,
            ShowBadgeContainer = false,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _brandMarkMounted = true;
    }

    private void SyncCompactLayoutState()
    {
        var compact = SpatialShell.IsCompactLayout;
        var w = Bounds.Width;
        var tabletSplit = !compact && w >= 680d && w <= 1040d;
        if (DataContext is FoliumShellViewModel vm)
        {
            if (vm.IsCompactViewport != compact)
                vm.IsCompactViewport = compact;
            if (vm.IsTabletSplitViewport != tabletSplit)
                vm.IsTabletSplitViewport = tabletSplit;
        }

        SpatialShell.Margin = compact ? new Thickness(0) : new Thickness(10);
        SpatialShell.ShellCornerRadius = compact ? new CornerRadius(0) : new CornerRadius(20);
    }
}
