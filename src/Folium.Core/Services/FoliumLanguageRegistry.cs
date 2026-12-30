// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Reflection;
using System.Text.Json;
using Folium.Core.Domain;

namespace Folium.Core.Services;

/// <summary>
/// Loads Folium's embedded India 22 Scheduled Languages + Global English pack (including RTL Urdu,
/// Kashmiri, and Sindhi) for offline multilingual portfolio overlays and accessibility shaping.
/// </summary>
public sealed class FoliumLanguageRegistry
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly ImmutableArray<FoliumLanguageDescriptor> _languages;

    public FoliumLanguageRegistry()
    {
        var asm = Assembly.GetExecutingAssembly();
        using var stream = asm.GetManifestResourceStream("Folium.Core.Packs.india-22-languages.json")
            ?? throw new InvalidOperationException("Embedded resource Folium.Core.Packs.india-22-languages.json missing.");
        using var doc = JsonDocument.Parse(stream);
        var arr = doc.RootElement.GetProperty("languages");
        var list = ImmutableArray.CreateBuilder<FoliumLanguageDescriptor>();
        foreach (var el in arr.EnumerateArray())
        {
            list.Add(new FoliumLanguageDescriptor(
                Code: el.GetProperty("code").GetString()!,
                EnglishName: el.GetProperty("englishName").GetString()!,
                NativeName: el.GetProperty("nativeName").GetString()!,
                Script: el.GetProperty("script").GetString()!,
                IsRtl: el.GetProperty("isRtl").GetBoolean(),
                Track: el.GetProperty("track").GetString()!));
        }
        _languages = list.ToImmutable();
    }

    public ImmutableArray<FoliumLanguageDescriptor> AllLanguages => _languages;

    public FoliumLanguageDescriptor FindOrDefault(string? code) =>
        _languages.FirstOrDefault(l => string.Equals(l.Code, code, StringComparison.OrdinalIgnoreCase))
        ?? _languages[0];
}
