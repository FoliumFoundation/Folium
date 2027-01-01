// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Windows.Input;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.VisualTree;
using CommunityToolkit.Mvvm.Input;
using Folium.Infrastructure.Onboarding;
using Folium.UI.Controls;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Avalonia.Controls;
using Innvt.Framework.Avalonia.Presentation;
#else
using Innvt.Framework.Contracts.Avalonia;
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.UI.Features.Onboarding;

/// <summary>
/// Builds cross-platform Wave 33/37 onboarding, What's New, startup recovery, backup preference,
/// and Google-style Terms &amp; Privacy overlays for Folium with draggable top window chrome
/// (<c>PART_WindowDragStrip</c>) and empty-backdrop <c>BeginMoveDrag</c> across macOS/Windows/Linux,
/// using Framework shared controls in <c>LocalSource</c> builds and Apache-2.0 contracts in
/// <c>OpenSource</c> builds.
/// </summary>
public static class FoliumOnboardingOverlayFactory
{
    private const double OverlayDragStripHeight = 44d;
    private const double MacOsTrafficLightLeftInset = 78d;

    private static async Task<string?> PickFolderFromControlAsync(Control anchor)
    {
        var topLevel = TopLevel.GetTopLevel(anchor);
        if (topLevel?.StorageProvider is not { CanPickFolder: true } provider)
        {
            return null;
        }

        var folders = await provider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose Encrypted Folium Backup Folder",
            AllowMultiple = false,
        }).ConfigureAwait(true);

        return folders.Count > 0 ? folders[0].TryGetLocalPath() : null;
    }

    private static Border CreateOverlayWindowDragStrip()
    {
#if !INNVT_FRAMEWORK_OPENSOURCE
        var leftInset = OperatingSystem.IsMacOS() ? InnvtWindowChrome.MacOsTrafficLightLeftInset : 0d;
#else
        var leftInset = OperatingSystem.IsMacOS() ? MacOsTrafficLightLeftInset : 0d;
#endif
        var strip = new Border
        {
            Name = "PART_WindowDragStrip",
            Height = OverlayDragStripHeight,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(leftInset, 0d, 0d, 0d),
            Background = Brushes.Transparent,
            IsHitTestVisible = true,
            ZIndex = 3,
        };
        strip.PointerPressed += static (sender, e) =>
        {
            if (sender is Visual visual)
            {
                TryBeginMoveDrag(visual, e);
            }
        };
        return strip;
    }

    private static void AttachEmptyBackdropDrag(Control backdrop)
    {
        backdrop.PointerPressed += static (sender, e) =>
        {
            if (sender is Visual visual && !IsFromInteractiveDescendant(e.Source as Visual))
            {
                TryBeginMoveDrag(visual, e);
            }
        };
    }

    private static void TryBeginMoveDrag(Visual visual, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(visual).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (TopLevel.GetTopLevel(visual) is Window window)
        {
            e.Handled = true;
            window.BeginMoveDrag(e);
        }
    }

    private static bool IsFromInteractiveDescendant(Visual? source)
    {
        for (var current = source; current is not null; current = current.GetVisualParent())
        {
            if (current is Button or ToggleButton or TextBox or ScrollBar or Thumb or CheckBox or RadioButton or ComboBox)
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryParseHttpUri(string? url, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var parsed))
        {
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        uri = parsed;
        return true;
    }

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static InnvtStartupRecoveryHost BuildStartupRecoveryHost(
        FoliumStartupRecoveryIssue issue,
        bool isSolid,
        bool isBusy,
        string? statusMessage,
        ICommand retryCommand,
        ICommand restoreFromBackupCommand,
        ICommand quitCommand,
        ICommand? migrateLegacyCommand = null)
    {
        ArgumentNullException.ThrowIfNull(issue);
        ArgumentNullException.ThrowIfNull(retryCommand);
        ArgumentNullException.ThrowIfNull(restoreFromBackupCommand);
        ArgumentNullException.ThrowIfNull(quitCommand);

        return new InnvtStartupRecoveryHost
        {
            Name = "FoliumStartupRecoveryHost",
            AppDisplayName = FoliumOnboardingContent.AppDisplayName,
            LogoContent = new FoliumLogoSlot
            {
                Name = "PART_FoliumRecoveryLogo",
                SlotSize = 40d,
                ShowBadgeContainer = true,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            },
            Reason = FoliumStartupRecoveryCoordinator.ToFrameworkReason(issue.Kind),
            ErrorTitle = issue.ErrorTitle,
            ErrorSummary = issue.ErrorSummary,
            DetailDiagnostics = issue.TechnicalDiagnostics,
            CanRetry = issue.CanRetry,
            CanMigrateLegacyKey = issue.CanMigrateLegacyKey && migrateLegacyCommand is not null,
            CanRestoreFromBackup = issue.CanRestoreFromBackup,
            BackupSummaryPreview = issue.BackupSummaryPreview,
            IsSolid = isSolid,
            IsBusy = isBusy,
            BusyMessage = "Updating your recovery state…",
            StatusMessage = statusMessage,
            IsTechnicalDetailsExpanded = false,
            RetryCommand = retryCommand,
            RestoreFromBackupCommand = restoreFromBackupCommand,
            MigrateLegacyCommand = migrateLegacyCommand,
            QuitCommand = quitCommand,
        };
    }

    public static InnvtOnboardingFlowHost BuildOnboardingFlowHost(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        bool initialEnterpriseDesk,
        Action<bool> setEnterprisePerspective,
        Action<InnvtOnboardingCompletionArgs> onCompleted,
        bool isReducedMotion = false)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(setEnterprisePerspective);
        ArgumentNullException.ThrowIfNull(onCompleted);

        var logo = new FoliumLogoSlot
        {
            Name = "PART_FoliumOnboardingHeroLogo",
            SlotSize = 68d,
            ShowBadgeContainer = true,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var state = coordinator.CurrentState;
        var host = new InnvtOnboardingFlowHost
        {
            Name = "FoliumOnboardingFlowHost",
            AppDisplayName = FoliumOnboardingContent.AppDisplayName,
            LogoContent = logo,
            Headline = FoliumOnboardingContent.WelcomeHeadline,
            Subtitle = FoliumOnboardingContent.WelcomeSubtitle,
            StoryItems = FoliumOnboardingContent.StoryItems,
            TermsSummary = FoliumOnboardingContent.TermsSummary,
            FullAgreementText = FoliumOnboardingContent.FullAgreementText,
            FullTermsBody = FoliumOnboardingContent.FullAgreementText,
            FullTermsUrl = FoliumOnboardingContent.FullTermsUrl,
            TermsHighlights = FoliumOnboardingContent.TermsHighlights,
            DetectedLocations = coordinator.DetectBackupLocations(),
            SelectedBackupProvider = state.BackupProvider == InnvtBackupProvider.InnvtOneFuture
                ? InnvtBackupProvider.LocalOnly
                : state.BackupProvider,
            BackupCustomPath = state.BackupCustomPath,
            SelectedBackupCadence = state.BackupCadence,
            QuickStartTitle = "Choose your starting desk",
            QuickStartSubtitle = "Switch freely between your Individual Portfolio and Enterprise Verification Desk anytime.",
            FinishButtonText = "Open Folium",
            IsSolid = isSolid,
            IsReducedMotion = isReducedMotion,
            ProductQuickStartContent = BuildPerspectiveQuickStart(initialEnterpriseDesk, setEnterprisePerspective),
        };

        host.BrowseFolderCommand = new AsyncRelayCommand(async () =>
        {
            var picked = await PickFolderFromControlAsync(host).ConfigureAwait(true);
            if (!string.IsNullOrWhiteSpace(picked))
            {
                host.SelectedBackupProvider = InnvtBackupProvider.CustomFolder;
                host.BackupCustomPath = picked;
            }
        });

        host.OnboardingCompleted += (_, args) => onCompleted(args);

        // Return InnvtOnboardingFlowHost directly with zero outer wrapper so Framework Wave 37
        // PART_WindowDragStrip and empty-backdrop BeginMoveDrag span the full window unobstructed.
        return host;
    }

    public static InnvtWhatsNewDialog BuildWhatsNewDialog(
        bool isSolid,
        Action onContinue,
        bool isReducedMotion = false)
    {
        ArgumentNullException.ThrowIfNull(onContinue);

        var dialog = new InnvtWhatsNewDialog
        {
            Name = "FoliumWhatsNewDialog",
            AppDisplayName = FoliumOnboardingContent.AppDisplayName,
            LogoContent = new FoliumLogoSlot
            {
                Name = "PART_FoliumWhatsNewLogo",
                SlotSize = 56d,
                ShowBadgeContainer = true,
                HorizontalAlignment = HorizontalAlignment.Center,
            },
            Release = FoliumOnboardingContent.CurrentRelease,
            IsSolid = isSolid,
            IsReducedMotion = isReducedMotion,
        };
        dialog.ContinueRequested += (_, _) => onContinue();
        return dialog;
    }

    public static Control BuildBackupPreferencesSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onSaved,
        Action onCancelled,
        bool isReducedMotion = false)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(onSaved);
        ArgumentNullException.ThrowIfNull(onCancelled);

        var state = coordinator.CurrentState;
        var step = new InnvtBackupPreferenceStep
        {
            Name = "FoliumSettingsBackupStep",
            DetectedLocations = coordinator.DetectBackupLocations(),
            SelectedProvider = state.BackupProvider == InnvtBackupProvider.InnvtOneFuture
                ? InnvtBackupProvider.LocalOnly
                : state.BackupProvider,
            CustomFolderPath = state.BackupCustomPath,
            SelectedCadence = state.BackupCadence,
            ShowBackButton = false,
            ContinueButtonText = "Save Backup Destination",
            SetupLaterButtonText = "Cancel",
            IsReducedMotion = isReducedMotion,
        };

        var errorText = new TextBlock
        {
            Name = "PART_FoliumSettingsBackupError",
            TextWrapping = TextWrapping.Wrap,
            IsVisible = false,
            Foreground = new SolidColorBrush(Color.Parse("#FB7185")),
        };

        step.BrowseFolderCommand = new AsyncRelayCommand(async () =>
        {
            var picked = await PickFolderFromControlAsync(step).ConfigureAwait(true);
            if (!string.IsNullOrWhiteSpace(picked))
            {
                step.SelectedProvider = InnvtBackupProvider.CustomFolder;
                step.CustomFolderPath = picked;
                errorText.IsVisible = false;
            }
        });

        step.ContinueRequested += (_, _) =>
        {
            if (step.SelectedProvider == InnvtBackupProvider.CustomFolder &&
                string.IsNullOrWhiteSpace(step.CustomFolderPath))
            {
                errorText.Text = "Please choose or enter a backup folder path before saving.";
                errorText.IsVisible = true;
                return;
            }

            errorText.IsVisible = false;
            coordinator.UpdateBackupPreference(step.SelectedProvider, step.CustomFolderPath, step.SelectedCadence);
            onSaved();
        };

        step.SetupLaterRequested += (_, _) => onCancelled();

        return CreateDraggableModalOverlay(
            isSolid,
            new StackPanel
            {
                Spacing = 10,
                Children = { step, errorText },
            });
    }

    public static Control BuildTermsReviewSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onClose,
        bool isReducedMotion = false)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(onClose);

        var agreementCard = new InnvtExpandableAgreementCard
        {
            Name = "FoliumSettingsTermsCard",
            SummaryText = $"{FoliumOnboardingContent.TermsSummary} ({coordinator.TermsAcceptanceSummary})",
            FullAgreementText = FoliumOnboardingContent.FullAgreementText,
            FullTermsBody = FoliumOnboardingContent.FullAgreementText,
            FullTermsUrl = FoliumOnboardingContent.FullTermsUrl,
            TermsHighlights = FoliumOnboardingContent.TermsHighlights,
            IsExpanded = true,
            IsReducedMotion = isReducedMotion,
        };

        var fullTermsOverlay = BuildSettingsFullTermsModal(
            isSolid,
            FoliumOnboardingContent.FullAgreementText,
            FoliumOnboardingContent.FullTermsUrl);

        agreementCard.ReadFullTermsRequested += (_, _) => fullTermsOverlay.IsVisible = true;

        var closeBtn = new Button
        {
            Name = "PART_CloseFoliumTermsSheetButton",
            Content = "Close",
            HorizontalAlignment = HorizontalAlignment.Right,
            MinHeight = 40,
            Padding = new Thickness(20, 8),
        };
        closeBtn.Classes.Add("primary");
        AutomationProperties.SetName(closeBtn, "Close Terms and Privacy sheet");
        closeBtn.Click += (_, _) => onClose();

        return CreateDraggableModalOverlay(
            isSolid,
            new StackPanel
            {
                Spacing = 14,
                Children =
                {
                    new TextBlock
                    {
                        Text = "Terms, User Agreement & Privacy",
                        FontSize = 20,
                        FontWeight = FontWeight.SemiBold,
                        TextWrapping = TextWrapping.Wrap,
                    },
                    agreementCard,
                    closeBtn,
                },
            },
            nestedModalOverlay: fullTermsOverlay);
    }

    private static Grid BuildSettingsFullTermsModal(bool isSolid, string fullTermsBody, string? fullTermsUrl)
    {
        var overlay = new Grid
        {
            Name = "PART_FullTermsOverlay",
            IsVisible = false,
            ZIndex = 20,
        };

        var scrim = new Border
        {
            Name = "PART_FullTermsScrim",
            Background = new SolidColorBrush(Color.FromArgb(172, 7, 14, 14)),
        };
        scrim.PointerPressed += (_, e) =>
        {
            if (e.GetCurrentPoint(scrim).Properties.IsLeftButtonPressed)
            {
                e.Handled = true;
                overlay.IsVisible = false;
            }
        };

        var title = new TextBlock
        {
            Name = "PART_FullTermsTitle",
            Text = "Terms, User Agreement & Privacy",
            FontSize = 17,
            FontWeight = FontWeight.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
        };

        var openUrlBtn = new Button
        {
            Name = "PART_OpenFullTermsUrlButton",
            Content = "Open in Browser",
            MinHeight = 36,
            Padding = new Thickness(12, 6),
            IsVisible = TryParseHttpUri(fullTermsUrl, out _),
        };
        openUrlBtn.Classes.Add("subtle");
        openUrlBtn.Click += async (_, _) =>
        {
            if (TryParseHttpUri(fullTermsUrl, out var uri) && uri is not null && TopLevel.GetTopLevel(openUrlBtn) is { } topLevel)
            {
                try
                {
                    await topLevel.Launcher.LaunchUriAsync(uri);
                }
                catch
                {
                    // Host OS launcher failure never throws out of modal UI.
                }
            }
        };

        var closeBtn = new Button
        {
            Name = "PART_CloseFullTermsButton",
            Content = "Close",
            MinHeight = 40,
            Padding = new Thickness(14, 8),
        };
        closeBtn.Classes.Add("subtle");
        AutomationProperties.SetName(closeBtn, "Close Terms & Privacy");
        closeBtn.Click += (_, _) => overlay.IsVisible = false;

        var doneBtn = new Button
        {
            Name = "PART_DoneFullTermsButton",
            Content = "Done",
            MinHeight = 40,
            Padding = new Thickness(20, 8),
            HorizontalAlignment = HorizontalAlignment.Right,
        };
        doneBtn.Classes.Add("primary");
        AutomationProperties.SetName(doneBtn, "Done reading Terms & Privacy");
        doneBtn.Click += (_, _) => overlay.IsVisible = false;

        var docText = new TextBlock
        {
            Name = "PART_FullTermsDocumentText",
            Text = fullTermsBody,
            FontSize = 13,
            LineHeight = 22,
            TextWrapping = TextWrapping.Wrap,
        };

        var headerActions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            Children = { openUrlBtn, closeBtn },
        };
        var headerGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,Auto"),
            ColumnSpacing = 8,
            Margin = new Thickness(20, 14),
        };
        Grid.SetColumn(title, 0);
        Grid.SetColumn(headerActions, 1);
        headerGrid.Children.Add(title);
        headerGrid.Children.Add(headerActions);

        var topDivider = new Border { Height = 1, Background = new SolidColorBrush(Color.FromArgb(40, 148, 163, 184)) };
        var bottomDivider = new Border { Height = 1, Background = new SolidColorBrush(Color.FromArgb(40, 148, 163, 184)) };

        var scroller = new ScrollViewer
        {
            Name = "PART_FullTermsSheetScroller",
            MaxHeight = 430,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = new Border
            {
                Padding = new Thickness(20, 16),
                Child = docText,
            },
        };

        var footerWrap = new Border
        {
            Padding = new Thickness(20, 12),
            Child = doneBtn,
        };

        var sheetGrid = new Grid
        {
            RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto,Auto"),
        };
        var topBlock = new StackPanel { Children = { headerGrid, topDivider } };
        Grid.SetRow(topBlock, 0);
        Grid.SetRow(scroller, 2);
        Grid.SetRow(bottomDivider, 3);
        Grid.SetRow(footerWrap, 4);
        sheetGrid.Children.Add(topBlock);
        sheetGrid.Children.Add(scroller);
        sheetGrid.Children.Add(bottomDivider);
        sheetGrid.Children.Add(footerWrap);

        var sheet = new GlassSurface
        {
            Name = "PART_FullTermsSheet",
            IsSolid = isSolid,
            IsElevated = true,
            MaxWidth = 620,
            MaxHeight = 620,
            Margin = new Thickness(20, 48, 20, 20),
            CornerRadius = new CornerRadius(20),
            BorderThickness = new Thickness(1),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Center,
            Child = sheetGrid,
        };

        overlay.Children.Add(scrim);
        overlay.Children.Add(sheet);
        return overlay;
    }

    private static Control BuildPerspectiveQuickStart(bool initialEnterpriseDesk, Action<bool> setEnterprisePerspective)
    {
        var portfolioRadio = new RadioButton
        {
            Name = "PART_FoliumQuickStartIndividual",
            Content = "Individual Global ID & Genuine Portfolio — Personal credentials & selective QR share",
            GroupName = "FoliumOnboardingPerspective",
            IsChecked = !initialEnterpriseDesk,
        };
        var enterpriseRadio = new RadioButton
        {
            Name = "PART_FoliumQuickStartEnterprise",
            Content = "Enterprise Verification Desk — Local batch & Dual-Key VC 2.0 credential verification",
            GroupName = "FoliumOnboardingPerspective",
            IsChecked = initialEnterpriseDesk,
        };
        portfolioRadio.IsCheckedChanged += (_, _) =>
        {
            if (portfolioRadio.IsChecked == true)
                setEnterprisePerspective(false);
        };
        enterpriseRadio.IsCheckedChanged += (_, _) =>
        {
            if (enterpriseRadio.IsChecked == true)
                setEnterprisePerspective(true);
        };

        return new Border
        {
            CornerRadius = new CornerRadius(14),
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Color.FromArgb(90, 45, 212, 191)),
            Padding = new Thickness(14),
            Child = new StackPanel
            {
                Spacing = 8,
                Children = { portfolioRadio, enterpriseRadio },
            },
        };
    }

    private static Grid CreateDraggableModalOverlay(bool isSolid, Control content, Control? nestedModalOverlay = null)
    {
        var scrim = new Border
        {
            Name = "PART_SettingsOverlayScrim",
            Background = new SolidColorBrush(Color.FromArgb(156, 7, 14, 14)),
            ZIndex = 0,
        };
        var dragStrip = CreateOverlayWindowDragStrip();
        var surface = new GlassSurface
        {
            Name = "PART_SettingsModalSurface",
            IsSolid = isSolid,
            IsElevated = true,
            CornerRadius = new CornerRadius(20),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(22),
            MaxWidth = 720,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Center,
            Child = content,
        };

        var scroller = new ScrollViewer
        {
            Name = "PART_SettingsOverlayScroller",
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            ZIndex = 2,
            Content = new Grid
            {
                Margin = new Thickness(16, 48, 16, 20),
                Children = { surface },
            },
        };

        AttachEmptyBackdropDrag(scrim);
        AttachEmptyBackdropDrag(scroller);

        var root = new Grid
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Children = { scrim, scroller, dragStrip },
        };
        if (nestedModalOverlay is not null)
        {
            root.Children.Add(nestedModalOverlay);
        }

        return root;
    }
#else
    private static Grid WrapOpenSourceDraggableOverlay(string rootName, Control body)
    {
        var backdrop = new Border
        {
            Name = "PART_BackdropDragSurface",
            Background = Brushes.Transparent,
            ZIndex = 0,
        };
        var dragStrip = CreateOverlayWindowDragStrip();
        var scroller = new ScrollViewer
        {
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            ZIndex = 2,
            Content = new Grid
            {
                Margin = new Thickness(16, 48, 16, 20),
                Children = { body },
            },
        };
        AttachEmptyBackdropDrag(backdrop);
        AttachEmptyBackdropDrag(scroller);
        return new Grid
        {
            Name = rootName,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Children = { backdrop, scroller, dragStrip },
        };
    }

    public static Control BuildStartupRecoveryHost(
        FoliumStartupRecoveryIssue issue,
        bool isSolid,
        bool isBusy,
        string? statusMessage,
        ICommand retryCommand,
        ICommand restoreFromBackupCommand,
        ICommand quitCommand,
        ICommand? migrateLegacyCommand = null)
    {
        ArgumentNullException.ThrowIfNull(issue);
        ArgumentNullException.ThrowIfNull(retryCommand);
        ArgumentNullException.ThrowIfNull(restoreFromBackupCommand);
        ArgumentNullException.ThrowIfNull(quitCommand);

        var actions = new WrapPanel { Orientation = Orientation.Horizontal };
        if (issue.CanRetry)
            actions.Children.Add(new Button { Name = "PART_RetryButton", Content = "Try Again", Command = retryCommand, IsEnabled = !isBusy });
        if (issue.CanRestoreFromBackup)
            actions.Children.Add(new Button { Name = "PART_RestoreBackupButton", Content = "Restore from Backup", Command = restoreFromBackupCommand, IsEnabled = !isBusy });
        actions.Children.Add(new Button { Name = "PART_QuitButton", Content = "Quit", Command = quitCommand, IsEnabled = true });

        var techDetails = new Expander
        {
            Name = "PART_TechnicalDetailsExpander",
            Header = "Technical details",
            IsExpanded = false,
            Content = new TextBlock { Text = issue.TechnicalDiagnostics, TextWrapping = TextWrapping.Wrap, FontSize = 11 },
        };

        var stack = new StackPanel
        {
            Spacing = 12,
            Margin = new Thickness(24),
            MaxWidth = 580,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Children =
            {
                new FoliumLogoSlot { Name = "PART_FoliumRecoveryLogo", SlotSize = 40d, ShowBadgeContainer = true, HorizontalAlignment = HorizontalAlignment.Left },
                new TextBlock { Text = FoliumOnboardingContent.AppDisplayName, FontSize = 13, FontWeight = FontWeight.SemiBold, Opacity = 0.72 },
                new TextBlock { Text = issue.ErrorTitle, FontSize = 20, FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap },
                new TextBlock { Text = issue.ErrorSummary, TextWrapping = TextWrapping.Wrap },
            },
        };

        if (issue.CanRestoreFromBackup && !string.IsNullOrWhiteSpace(issue.BackupSummaryPreview))
        {
            stack.Children.Add(new TextBlock
            {
                Name = "PART_BackupSummaryText",
                Text = $"Latest encrypted backup: {issue.BackupSummaryPreview}",
                TextWrapping = TextWrapping.Wrap,
            });
        }

        stack.Children.Add(techDetails);
        if (!string.IsNullOrWhiteSpace(statusMessage))
        {
            stack.Children.Add(new TextBlock { Text = statusMessage, TextWrapping = TextWrapping.Wrap });
        }

        stack.Children.Add(actions);

        return WrapOpenSourceDraggableOverlay("FoliumStartupRecoveryHost", stack);
    }

    public static Control BuildOnboardingFlowHost(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        bool initialEnterpriseDesk,
        Action<bool> setEnterprisePerspective,
        Action<InnvtContractBackupProvider, string?, InnvtContractBackupCadence> onCompleted,
        bool isReducedMotion = false)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(onCompleted);

        var view = new InnvtOssOnboardingView(
            FoliumOnboardingContent.AppDisplayName,
            FoliumOnboardingContent.WelcomeSubtitle,
            FoliumOnboardingContent.FullAgreementText);
        view.Completed += (_, provider) =>
            onCompleted(provider, view.CustomFolderPath, InnvtContractBackupCadence.Daily);
        return WrapOpenSourceDraggableOverlay("FoliumOnboardingFlowHost", view);
    }

    public static Control BuildWhatsNewDialog(
        bool isSolid,
        Action onContinue,
        bool isReducedMotion = false)
    {
        var release = FoliumOnboardingContent.CurrentRelease;
        var continueButton = new Button
        {
            Name = "PART_ContinueButton",
            Content = "Continue to Folium",
            HorizontalAlignment = HorizontalAlignment.Center,
        };
        continueButton.Click += (_, _) => onContinue();

        var stack = new StackPanel { Spacing = 12, Margin = new Thickness(24), MaxWidth = 560 };
        stack.Children.Add(new TextBlock
        {
            Text = $"What's New in {FoliumOnboardingContent.AppDisplayName} {release.Version}",
            FontSize = 22,
            FontWeight = FontWeight.SemiBold,
        });
        stack.Children.Add(new TextBlock { Text = release.Headline, TextWrapping = TextWrapping.Wrap });
        foreach (var item in release.Highlights)
        {
            stack.Children.Add(new TextBlock { Text = $"{item.Title}: {item.Summary}", TextWrapping = TextWrapping.Wrap });
        }
        stack.Children.Add(continueButton);
        return WrapOpenSourceDraggableOverlay("FoliumWhatsNewDialog", stack);
    }

    public static Control BuildBackupPreferencesSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onSaved,
        Action onCancelled,
        bool isReducedMotion = false)
    {
        var box = new TextBox
        {
            Text = coordinator.CurrentState.CustomBackupDirectory ?? string.Empty,
            PlaceholderText = "Optional custom folder path",
        };
        var save = new Button { Content = "Save Backup Destination" };
        save.Click += (_, _) =>
        {
            var provider = string.IsNullOrWhiteSpace(box.Text)
                ? InnvtContractBackupProvider.LocalOnly
                : InnvtContractBackupProvider.CustomFolder;
            coordinator.UpdateBackupPreference(provider, box.Text, InnvtContractBackupCadence.Daily);
            onSaved();
        };
        var cancel = new Button { Content = "Cancel" };
        cancel.Click += (_, _) => onCancelled();
        return WrapOpenSourceDraggableOverlay(
            "FoliumSettingsBackupOverlay",
            new StackPanel
            {
                Spacing = 10,
                Margin = new Thickness(24),
                MaxWidth = 560,
                Children =
                {
                    new TextBlock { Text = "Encrypted Backup Destination", FontSize = 18, FontWeight = FontWeight.SemiBold },
                    box,
                    save,
                    cancel,
                },
            });
    }

    public static Control BuildTermsReviewSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onClose,
        bool isReducedMotion = false)
    {
        var close = new Button { Content = "Close" };
        close.Click += (_, _) => onClose();
        return WrapOpenSourceDraggableOverlay(
            "FoliumSettingsTermsOverlay",
            new StackPanel
            {
                Spacing = 12,
                Margin = new Thickness(24),
                MaxWidth = 560,
                Children =
                {
                    new TextBlock
                    {
                        Text = "Terms, User Agreement & Privacy",
                        FontSize = 20,
                        FontWeight = FontWeight.SemiBold,
                    },
                    new TextBlock { Text = FoliumOnboardingContent.FullAgreementText, TextWrapping = TextWrapping.Wrap },
                    close,
                },
            });
    }
#endif
}
