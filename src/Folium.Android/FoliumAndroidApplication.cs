// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Android.App;
using Android.Runtime;
using Avalonia;
using Avalonia.Android;
using Folium.Infrastructure.Storage;
using Folium.UI;

namespace Folium.Android;

[Application]
public sealed class FoliumAndroidApplication : AvaloniaAndroidApplication<FoliumApp>
{
    public FoliumAndroidApplication(nint javaReference, JniHandleOwnership transfer)
        : base(javaReference, transfer)
    {
    }

    protected override AppBuilder CustomizeAppBuilder(AppBuilder builder)
    {
        FoliumSqlCipherRuntime.EnsureInitialized();
        return base.CustomizeAppBuilder(builder).WithInterFont();
    }
}
