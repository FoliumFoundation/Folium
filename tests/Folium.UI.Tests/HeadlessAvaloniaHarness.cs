// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Avalonia.Threading;
using Folium.UI;
using SkiaSharp;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Folium.UI.Tests;

public static class HeadlessAvaloniaHarness
{
    private static readonly object Gate = new();
    private static readonly BlockingCollection<Action> UiWorkQueue = new();
    private static Thread? _uiThread;
    private static bool _initialized;

    public static void EnsureInitialized()
    {
        if (_initialized)
            return;

        lock (Gate)
        {
            if (_initialized)
                return;

            using var ready = new ManualResetEventSlim(false);
            ExceptionDispatchInfo? initError = null;

            _uiThread = new Thread(() =>
            {
                try
                {
                    AppBuilder.Configure<FoliumApp>()
                        .WithInterFont()
                        .UseSkia()
                        .UseHarfBuzz()
                        .UseHeadless(new AvaloniaHeadlessPlatformOptions
                        {
                            UseHeadlessDrawing = false,
                        })
                        .SetupWithoutStarting();
                }
                catch (Exception ex)
                {
                    initError = ExceptionDispatchInfo.Capture(ex);
                }
                finally
                {
                    ready.Set();
                }

                if (initError is not null)
                    return;

                foreach (var work in UiWorkQueue.GetConsumingEnumerable())
                {
                    work();
                }
            })
            {
                Name = "FoliumHeadlessUiThread",
                IsBackground = true,
            };

            _uiThread.Start();
            ready.Wait();
            initError?.Throw();
            _initialized = true;
        }
    }

    /// <summary>
    /// Executes <paramref name="action"/> synchronously on the dedicated Avalonia headless UI thread
    /// that owns <see cref="Dispatcher.UIThread"/>, preventing cross-thread ownership errors across
    /// xUnit test methods and preventing async continuations from deadlocking on an unpumped UI dispatcher.
    /// </summary>
    public static void RunOnUiThread(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        EnsureInitialized();

        if (ReferenceEquals(Thread.CurrentThread, _uiThread))
        {
            action();
            return;
        }

        using var done = new ManualResetEventSlim(false);
        ExceptionDispatchInfo? error = null;

        UiWorkQueue.Add(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                error = ExceptionDispatchInfo.Capture(ex);
            }
            finally
            {
                done.Set();
            }
        });

        done.Wait();
        error?.Throw();
    }

    public static SKBitmap RenderRetina2xToPng(
        Control content,
        int widthDips,
        int heightDips,
        ThemeVariant theme,
        string outputPngPath)
    {
        SKBitmap? result = null;
        RunOnUiThread(() =>
        {
            if (Application.Current is not null)
                Application.Current.RequestedThemeVariant = theme;

            var pixelWidth = widthDips * 2;
            var pixelHeight = heightDips * 2;

            var frameBorder = new Border
            {
                Width = widthDips,
                Height = heightDips,
                ClipToBounds = true,
                Child = content,
            };

            var hostRoot = new Viewbox
            {
                Width = pixelWidth,
                Height = pixelHeight,
                Stretch = Avalonia.Media.Stretch.Uniform,
                Child = frameBorder,
            };

            var window = new Window
            {
                Width = pixelWidth,
                Height = pixelHeight,
                RequestedThemeVariant = theme,
                Content = hostRoot,
            };

            try
            {
                window.Show();
                window.Measure(new Size(pixelWidth, pixelHeight));
                window.Arrange(new Rect(0, 0, pixelWidth, pixelHeight));
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();
                Dispatcher.UIThread.RunJobs();

                using var rtb = new RenderTargetBitmap(new PixelSize(pixelWidth, pixelHeight), new Vector(96, 96));
                rtb.Render(window);

                var dir = Path.GetDirectoryName(outputPngPath);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);

#pragma warning disable CS0618
                using (var fs = File.Create(outputPngPath))
                    rtb.Save(fs);
#pragma warning restore CS0618

                using var stream = File.OpenRead(outputPngPath);
                var decoded = SKBitmap.Decode(stream);
                Assert.NotNull(decoded);
                Assert.Equal(pixelWidth, decoded.Width);
                Assert.Equal(pixelHeight, decoded.Height);
                result = decoded;
            }
            finally
            {
                frameBorder.Child = null;
                hostRoot.Child = null;
                window.Content = null;
                window.Close();
                Dispatcher.UIThread.RunJobs();
            }
        });

        return result!;
    }
}
