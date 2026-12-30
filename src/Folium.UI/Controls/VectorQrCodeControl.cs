// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Security.Cryptography;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Media;

namespace Folium.UI.Controls;

/// <summary>
/// Pure vector 21x21 Offline QR Presentation preview bound deterministically to the signed
/// Verifiable Presentation payload — zero raster images.
/// </summary>
public sealed class VectorQrCodeControl : ContentControl
{
    public static readonly StyledProperty<string> PayloadProperty =
        AvaloniaProperty.Register<VectorQrCodeControl, string>(nameof(Payload), "folium://vp/v1");

    public static readonly StyledProperty<double> QrSizeProperty =
        AvaloniaProperty.Register<VectorQrCodeControl, double>(nameof(QrSize), 184d);

    public string Payload
    {
        get => GetValue(PayloadProperty);
        set => SetValue(PayloadProperty, value);
    }

    public double QrSize
    {
        get => GetValue(QrSizeProperty);
        set => SetValue(QrSizeProperty, value);
    }

    public VectorQrCodeControl()
    {
        RebuildQr();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == PayloadProperty || change.Property == QrSizeProperty)
            RebuildQr();
    }

    private void RebuildQr()
    {
        const int modules = 21;
        const double cell = 8d;
        var canvas = new Canvas { Width = modules * cell, Height = modules * cell };
        var darkInk = new SolidColorBrush(Color.Parse("#041A18"));
        var tealInk = new SolidColorBrush(Color.Parse("#0F766E"));
        var whiteInk = Brushes.White;

        void AddRect(int gx, int gy, int w, int h, IBrush fill, double r = 0d)
        {
            var rect = new Rectangle { Width = w * cell, Height = h * cell, Fill = fill, RadiusX = r, RadiusY = r };
            Canvas.SetLeft(rect, gx * cell);
            Canvas.SetTop(rect, gy * cell);
            canvas.Children.Add(rect);
        }

        void DrawFinder(int gx, int gy)
        {
            AddRect(gx, gy, 7, 7, darkInk);
            AddRect(gx + 1, gy + 1, 5, 5, whiteInk);
            AddRect(gx + 2, gy + 2, 3, 3, tealInk);
        }

        DrawFinder(0, 0);
        DrawFinder(14, 0);
        DrawFinder(0, 14);

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(Payload ?? "folium"));
        for (var r = 0; r < modules; r++)
        {
            for (var c = 0; c < modules; c++)
            {
                if ((r < 8 && c < 8) || (r < 8 && c > 12) || (r > 12 && c < 8))
                    continue;
                var byteVal = hash[(r * 7 + c * 3) % hash.Length];
                var bit = (byteVal >> ((r + c) % 8)) & 1;
                if (bit == 1)
                    AddRect(c, r, 1, 1, darkInk, 1.2);
            }
        }

        var box = new Viewbox { Width = QrSize, Height = QrSize, Child = canvas };
        var frame = new Border
        {
            Background = Brushes.White,
            BorderBrush = tealInk,
            BorderThickness = new Thickness(1.5),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(12),
            Child = box,
            HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Center,
        };
        Content = frame;
    }
}
