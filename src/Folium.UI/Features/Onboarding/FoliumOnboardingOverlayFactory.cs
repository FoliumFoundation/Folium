// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Windows.Input;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using CommunityToolkit.Mvvm.Input;
using Folium.Infrastructure.Onboarding;
using Folium.UI.Controls;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Abstractions.Onboarding;
using Innvt.Framework.Avalonia.Controls;
#else
using Innvt.Framework.Contracts.Avalonia;
using Innvt.Framework.Contracts.Onboarding;
#endif

namespace Folium.UI.Features.Onboarding;

/// <summary>
/// Builds cross-platform Wave 33 onboarding, What's New, backup preference, and Terms &amp; Self-Custody
/// Privacy review overlays for Folium using Framework shared controls in <c>LocalSource</c> builds and
/// Apache-2.0 <see cref="InnvtOssOnboardingView"/> / contract fallbacks in <c>OpenSource</c> builds.
/// </summary>
public static class FoliumOnboardingOverlayFactory
{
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

#if !INNVT_FRAMEWORK_OPENSOURCE
    public static InnvtStartupRecoveryHost BuildStartupRecoveryHost(
        FoliumStartupRecoveryIssue issue,
        bool isSolid,
        bool isBusy,
        string? statusMessage,
        ICommand retryCommand,
        ICommand restoreFromBackupCommand,
        ICommand archiveAndStartFreshCommand,
        ICommand quitCommand,
        ICommand? migrateLegacyCommand = null)
    {
        ArgumentNullException.ThrowIfNull(issue);
        ArgumentNullException.ThrowIfNull(retryCommand);
        ArgumentNullException.ThrowIfNull(restoreFromBackupCommand);
        ArgumentNullException.ThrowIfNull(archiveAndStartFreshCommand);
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
            ArchiveDestinationPreview = issue.ArchiveDestinationPreview,
            CanRetry = issue.CanRetry,
            CanMigrateLegacyKey = issue.CanMigrateLegacyKey && migrateLegacyCommand is not null,
            CanRestoreFromBackup = issue.CanRestoreFromBackup,
            BackupSummaryPreview = issue.BackupSummaryPreview,
            CanArchiveAndStartFresh = issue.CanArchiveAndStartFresh,
            IsSolid = isSolid,
            IsBusy = isBusy,
            BusyMessage = "Updating your recovery state…",
            StatusMessage = statusMessage,
            IsTechnicalDetailsExpanded = false,
            RetryCommand = retryCommand,
            RestoreFromBackupCommand = restoreFromBackupCommand,
            MigrateLegacyCommand = migrateLegacyCommand,
            ArchiveAndStartFreshCommand = archiveAndStartFreshCommand,
            QuitCommand = quitCommand,
        };
    }

    public static Control BuildOnboardingFlowHost(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        bool initialEnterpriseDesk,
        Action<bool> setEnterprisePerspective,
        Action<InnvtOnboardingCompletionArgs> onCompleted)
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
            IsReducedMotion = false,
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

        var backdrop = new Grid();
        backdrop.Children.Add(host);
        return backdrop;
    }

    public static Control BuildWhatsNewDialog(bool isSolid, Action onContinue)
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
            IsReducedMotion = false,
        };
        dialog.ContinueRequested += (_, _) => onContinue();
        return dialog;
    }

    public static Control BuildBackupPreferencesSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onSaved,
        Action onCancelled)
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
            IsReducedMotion = false,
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

        return WrapModalGlassSurface(isSolid, new StackPanel
        {
            Spacing = 10,
            Children = { step, errorText },
        });
    }

    public static Control BuildTermsReviewSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onClose)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(onClose);

        var agreementCard = new InnvtExpandableAgreementCard
        {
            Name = "FoliumSettingsTermsCard",
            SummaryText = $"{FoliumOnboardingContent.TermsSummary} ({coordinator.TermsAcceptanceSummary})",
            FullAgreementText = FoliumOnboardingContent.FullAgreementText,
            IsExpanded = true,
            IsReducedMotion = false,
        };

        var closeBtn = new Button
        {
            Name = "PART_CloseFoliumTermsSheetButton",
            Content = "Close",
            HorizontalAlignment = HorizontalAlignment.Right,
            MinHeight = 40,
            Padding = new Thickness(20, 8),
        };
        closeBtn.Classes.Add("primary");
        AutomationProperties.SetName(closeBtn, "Close Terms and Self-Custody Privacy sheet");
        closeBtn.Click += (_, _) => onClose();

        return WrapModalGlassSurface(isSolid, new StackPanel
        {
            Spacing = 14,
            Children =
            {
                new TextBlock
                {
                    Text = "Terms & Cryptographic Self-Custody Privacy",
                    FontSize = 20,
                    FontWeight = FontWeight.SemiBold,
                    TextWrapping = TextWrapping.Wrap,
                },
                agreementCard,
                closeBtn,
            },
        });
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
            Content = "Enterprise Verification Desk — Offline batch & Dual-Key Shotokan Belt verification",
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

    private static Control WrapModalGlassSurface(bool isSolid, Control content)
    {
        var scrim = new Border
        {
            Background = new SolidColorBrush(Color.FromArgb(156, 7, 14, 14)),
        };
        var surface = new GlassSurface
        {
            IsSolid = isSolid,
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
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
            Content = new Grid
            {
                Margin = new Thickness(16),
                Children = { surface },
            },
        };
        return new Grid { Children = { scrim, scroller } };
    }
#else
    public static Control BuildStartupRecoveryHost(
        FoliumStartupRecoveryIssue issue,
        bool isSolid,
        bool isBusy,
        string? statusMessage,
        ICommand retryCommand,
        ICommand restoreFromBackupCommand,
        ICommand archiveAndStartFreshCommand,
        ICommand quitCommand,
        ICommand? migrateLegacyCommand = null)
    {
        ArgumentNullException.ThrowIfNull(issue);
        ArgumentNullException.ThrowIfNull(retryCommand);
        ArgumentNullException.ThrowIfNull(restoreFromBackupCommand);
        ArgumentNullException.ThrowIfNull(archiveAndStartFreshCommand);
        ArgumentNullException.ThrowIfNull(quitCommand);

        var actions = new WrapPanel { Orientation = Orientation.Horizontal };
        if (issue.CanRetry)
            actions.Children.Add(new Button { Name = "PART_RetryButton", Content = "Try Again", Command = retryCommand, IsEnabled = !isBusy });
        if (issue.CanRestoreFromBackup)
            actions.Children.Add(new Button { Name = "PART_RestoreBackupButton", Content = "Restore from Backup", Command = restoreFromBackupCommand, IsEnabled = !isBusy });
        if (issue.CanArchiveAndStartFresh)
            actions.Children.Add(new Button { Name = "PART_ArchiveButton", Content = "Archive & Start Fresh", Command = archiveAndStartFreshCommand, IsEnabled = !isBusy });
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

        return new ScrollViewer
        {
            Name = "FoliumStartupRecoveryHost",
            HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
            VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto,
            Content = stack,
        };
    }

    public static Control BuildOnboardingFlowHost(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        bool initialEnterpriseDesk,
        Action<bool> setEnterprisePerspective,
        Action<InnvtContractBackupProvider, string?, InnvtContractBackupCadence> onCompleted)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(onCompleted);

        var view = new InnvtOssOnboardingView(
            FoliumOnboardingContent.AppDisplayName,
            FoliumOnboardingContent.WelcomeSubtitle,
            FoliumOnboardingContent.FullAgreementText);
        view.Completed += (_, provider) =>
            onCompleted(provider, view.CustomFolderPath, InnvtContractBackupCadence.Daily);
        return view;
    }

    public static Control BuildWhatsNewDialog(bool isSolid, Action onContinue)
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
        return new ScrollViewer { Content = stack };
    }

    public static Control BuildBackupPreferencesSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onSaved,
        Action onCancelled)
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
        return new StackPanel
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
        };
    }

    public static Control BuildTermsReviewSheet(
        FoliumOnboardingCoordinator coordinator,
        bool isSolid,
        Action onClose)
    {
        var close = new Button { Content = "Close" };
        close.Click += (_, _) => onClose();
        return new ScrollViewer
        {
            Content = new StackPanel
            {
                Spacing = 12,
                Margin = new Thickness(24),
                MaxWidth = 560,
                Children =
                {
                    new TextBlock
                    {
                        Text = "Terms & Cryptographic Self-Custody Privacy",
                        FontSize = 20,
                        FontWeight = FontWeight.SemiBold,
                    },
                    new TextBlock { Text = FoliumOnboardingContent.FullAgreementText, TextWrapping = TextWrapping.Wrap },
                    close,
                },
            },
        };
    }
#endif
}
