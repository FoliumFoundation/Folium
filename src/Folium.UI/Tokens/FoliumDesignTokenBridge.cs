// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using Innvt.Framework.Abstractions.Presentation;
using Innvt.Framework.Core.Presentation;

namespace Folium.UI.Tokens;

/// <summary>
/// Canonical Sovereign Verified Teal &amp; Cryptographic Platinum Glassmorphism token registry
/// linking Folium's official Figma file (zJKfQjKSLSFVYCexu55U2U) to Innvt Framework Wave 28
/// <c>brands.folium</c> in <c>design/tokens.json</c> and <c>FoliumBrandTokens.axaml</c>.
/// </summary>
public static class FoliumDesignTokenBridge
{
    public const string ProductName = "Folium";
    public const string ApplicationId = "com.folium.app";
    public const string SnapName = "folium";
    public const string FigmaFileKey = "zJKfQjKSLSFVYCexu55U2U";
    public const string FigmaSemanticCollectionId = "VariableCollectionId:2:9";

    // Locked Sovereign Verified Teal & Cryptographic Platinum Glassmorphism Palette (2026-12-28)
    public const string DarkTealHex = "#2DD4BF";
    public const string DarkTealHighlightHex = "#5EEAD4";
    public const string DarkOnAccentHex = "#041A18";
    public const string DarkPlatinumHex = "#94A3B8";
    public const string DarkCanvasHex = "#070E0E";

    public const string LightTealHex = "#0F766E";
    public const string LightTealHoverHex = "#115E59";
    public const string LightOnAccentHex = "#FFFFFF";
    public const string LightPlatinumHex = "#334155";
    public const string LightCanvasHex = "#F8FAFA";

    public static DesignBrandOverlayProfile CreateWcagBrandOverlayProfile() => new(
        SchemaVersion: 1,
        PaletteMode: DesignTokenBrandOverlayEvaluator.BrandOverlayModeV1,
        Accent: new DesignBrandColorPair(LightTealHex, DarkTealHex),
        OnAccent: new DesignBrandColorPair(LightOnAccentHex, DarkOnAccentHex),
        Name: ProductName,
        Description: "Folium Sovereign Verified Teal & Cryptographic Platinum Glassmorphism.");

    public static DesignBrandOverlayEvaluationResult EvaluateWcagOverlay() =>
        DesignTokenBrandOverlayEvaluator.EvaluateBrandOverlay(CreateWcagBrandOverlayProfile());

    public static DesignFigmaBridgeValidationResult ValidateFigmaBridge(
        IReadOnlySet<string> canonicalColorRoles,
        string expectedTokenSourceSha256)
    {
        var entries = new DesignFigmaVariableBridgeEntry[]
        {
            new("Accent", FigmaSemanticCollectionId, $"{FigmaFileKey}:brand/teal:light", "Light", expectedTokenSourceSha256, DesignFeatureReviewTag.Pending),
            new("Accent", FigmaSemanticCollectionId, $"{FigmaFileKey}:brand/teal:dark", "Dark", expectedTokenSourceSha256, DesignFeatureReviewTag.Pending),
            new("OnAccent", FigmaSemanticCollectionId, $"{FigmaFileKey}:brand/on-accent:light", "Light", expectedTokenSourceSha256, DesignFeatureReviewTag.Pending),
            new("OnAccent", FigmaSemanticCollectionId, $"{FigmaFileKey}:brand/on-accent:dark", "Dark", expectedTokenSourceSha256, DesignFeatureReviewTag.Pending),
        };
        return DesignTokenBrandOverlayEvaluator.ValidateFigmaVariableBridge(entries, canonicalColorRoles, expectedTokenSourceSha256);
    }
}
