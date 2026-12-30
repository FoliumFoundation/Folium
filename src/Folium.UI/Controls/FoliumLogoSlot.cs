// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Layout;
using Avalonia.Media;

namespace Folium.UI.Controls;

/// <summary>
/// Reusable 24x24 (r=8) Sovereign Verified Folio-Seal Logo Slot mirroring Figma master component 3:2.
/// Enables a single atomic asset swap once Human delivers final custom Logo/Folium.svg.
/// </summary>
public sealed class FoliumLogoSlot : ContentControl
{
    public static readonly StyledProperty<double> SlotSizeProperty =
        AvaloniaProperty.Register<FoliumLogoSlot, double>(nameof(SlotSize), 24d);

    public static readonly StyledProperty<bool> ShowBadgeContainerProperty =
        AvaloniaProperty.Register<FoliumLogoSlot, bool>(nameof(ShowBadgeContainer), true);

    public double SlotSize
    {
        get => GetValue(SlotSizeProperty);
        set => SetValue(SlotSizeProperty, value);
    }

    public bool ShowBadgeContainer
    {
        get => GetValue(ShowBadgeContainerProperty);
        set => SetValue(ShowBadgeContainerProperty, value);
    }

    public FoliumLogoSlot()
    {
        RebuildVisual();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == SlotSizeProperty || change.Property == ShowBadgeContainerProperty)
            RebuildVisual();
    }

    private void RebuildVisual()
    {
        var iconDim = ShowBadgeContainer ? Math.Max(14d, SlotSize - 8d) : SlotSize;
        var canvas = new Canvas
        {
            Width = 24,
            Height = 24,
        };

        var folioOutline = new Avalonia.Controls.Shapes.Path
        {
            Data = Geometry.Parse("M5,4.5 C5,3.67 5.67,3 6.5,3 L14.5,3 L19,7.5 L19,19.5 C19,20.33 18.33,21 17.5,21 L6.5,21 C5.67,21 5,20.33 5,19.5 Z"),
            StrokeThickness = 1.8,
            StrokeJoin = PenLineJoin.Round,
        };
        folioOutline.Bind(Shape.StrokeProperty, this.GetResourceObservable("InnvtAccentBrush"));

        var foldCorner = new Avalonia.Controls.Shapes.Path
        {
            Data = Geometry.Parse("M14,3 L14,8 L19,8"),
            StrokeThickness = 1.6,
            StrokeJoin = PenLineJoin.Round,
        };
        foldCorner.Bind(Shape.StrokeProperty, this.GetResourceObservable("InnvtBrandAccentHoverBrush"));

        var verifiedCheck = new Avalonia.Controls.Shapes.Path
        {
            Data = Geometry.Parse("M9,13.5 L11.2,15.7 L15.4,11.3"),
            StrokeThickness = 1.9,
            StrokeLineCap = PenLineCap.Round,
            StrokeJoin = PenLineJoin.Round,
        };
        verifiedCheck.Bind(Shape.StrokeProperty, this.GetResourceObservable("InnvtAccentBrush"));

        canvas.Children.Add(folioOutline);
        canvas.Children.Add(foldCorner);
        canvas.Children.Add(verifiedCheck);

        var viewbox = new Viewbox
        {
            Width = iconDim,
            Height = iconDim,
            Child = canvas,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };

        if (!ShowBadgeContainer)
        {
            Content = viewbox;
            return;
        }

        var badge = new Border
        {
            Width = SlotSize,
            Height = SlotSize,
            CornerRadius = new CornerRadius(Math.Min(10d, SlotSize / 3d)),
            BorderThickness = new Thickness(1),
            Child = viewbox,
        };
        badge.Bind(Border.BackgroundProperty, this.GetResourceObservable("InnvtAccentSoftBrush"));
        badge.Bind(Border.BorderBrushProperty, this.GetResourceObservable("InnvtAccentBorderBrush"));
        Content = badge;
    }
}
