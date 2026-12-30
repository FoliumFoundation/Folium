// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Avalonia;
using Avalonia.iOS;
using Folium.UI;
using Foundation;

namespace Folium.iOS;

[Register("AppDelegate")]
public sealed class AppDelegate : AvaloniaAppDelegate<FoliumApp>
{
    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder)
    {
        SQLitePCL.raw.InstallAndFreezeProvider(new SQLitePCL.SQLite3Provider_internal());
        return base.CustomizeAppBuilder(builder).WithInterFont();
    }
}
