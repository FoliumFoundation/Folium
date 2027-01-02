// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.ComponentModel;
using Avalonia.Controls;
using Folium.UI.Features.Onboarding;
using Folium.UI.ViewModels;
#if !INNVT_FRAMEWORK_OPENSOURCE
using Innvt.Framework.Avalonia.Controls;
#endif

namespace Folium.UI.Views;

public partial class KeyVaultSettingsView : UserControl
{
    private FoliumShellViewModel? _boundViewModel;

    public KeyVaultSettingsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) => BindBackupSettingsView();
    }

#if !INNVT_FRAMEWORK_OPENSOURCE
    public InnvtBackupDestinationSettingsView? EmbeddedBackupSettingsView =>
        BackupDestinationSettingsHost.Content as InnvtBackupDestinationSettingsView;
#endif

    private void BindBackupSettingsView()
    {
        if (_boundViewModel is not null)
            _boundViewModel.PropertyChanged -= OnViewModelPropertyChanged;

        _boundViewModel = DataContext as FoliumShellViewModel;
        if (_boundViewModel is null)
        {
            BackupDestinationSettingsHost.Content = null;
            return;
        }

        _boundViewModel.PropertyChanged += OnViewModelPropertyChanged;
        MountBackupSettingsView(_boundViewModel);
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_boundViewModel is null)
            return;

#if !INNVT_FRAMEWORK_OPENSOURCE
        if (BackupDestinationSettingsHost.Content is InnvtBackupDestinationSettingsView settingsView)
        {
            if (e.PropertyName == nameof(FoliumShellViewModel.IsSolidGlass))
            {
                settingsView.IsSolid = _boundViewModel.IsSolidGlass;
            }
            else if (e.PropertyName == nameof(FoliumShellViewModel.BackupDestinationSummary))
            {
                var state = _boundViewModel.OnboardingCoordinator.CurrentState;
                settingsView.ActiveProvider = state.BackupProvider;
                settingsView.ActiveDirectoryPath = _boundViewModel.OnboardingCoordinator.ResolveActiveBackupDirectory();
                settingsView.ActiveCadence = state.BackupCadence;
            }
        }
#endif
    }

    private void MountBackupSettingsView(FoliumShellViewModel vm)
    {
#if !INNVT_FRAMEWORK_OPENSOURCE
        BackupDestinationSettingsHost.Content = FoliumOnboardingOverlayFactory.CreateBackupDestinationSettingsView(
            vm.OnboardingCoordinator,
            vm.WorkspaceVaultPassphrase,
            vm.IsSolidGlass,
            () => vm.RunEncryptedBackupNowAsync(),
            onMigrationCompleted: result => vm.HandleBackupMigrationCompleted(result));
#else
        var btn = new Button
        {
            Content = "Manage Encrypted Backup Destination",
            Command = vm.OpenBackupSettingsCommand,
        };
        BackupDestinationSettingsHost.Content = btn;
#endif
    }
}
