// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Avalonia.Controls;
using Folium.UI.ViewModels;
using Innvt.Framework.Avalonia.Presentation;

namespace Folium.Desktop;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        InnvtWindowChrome.ApplyDesktopWindowDefaults(
            this,
            defaultWidth: 1280d,
            defaultHeight: 800d,
            minWidth: 380d,
            minHeight: 480d,
            allowTransparency: true);
    }

    public MainWindow(FoliumShellViewModel viewModel) : this()
    {
        DataContext = viewModel;
        viewModel.ShowSimulatedTrafficLights = false;
        viewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(FoliumShellViewModel.IsSolidGlass))
                InnvtWindowChrome.ApplyForMaterial(this, isSolid: viewModel.IsSolidGlass);
        };
    }
}
