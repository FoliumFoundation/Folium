#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
"""
Generate macOS Folium.icns with all 11 official Apple Retina PNG-backed layers
(16px through 1024px) directly inside Standard Sandbox.

- If Human's canonical master PNG exists at Logo/Folium.png (relative to repo root),
  composites it cleanly onto an Apple HIG macOS squircle with Sovereign Verified Teal framing.
- Until Human delivers Logo/Folium.png (P0.02), deterministically renders the swappable
  Folium Logo Slot (Sovereign Verified Folio-Seal on Obsidian-Teal #070E0E with Sovereign
  Verified Teal #2DD4BF / #5EEAD4 and Cryptographic Platinum #94A3B8) so packaging works
  immediately and upgrades atomically when the final logo drops in.
"""

from __future__ import annotations

import io
import pathlib
import struct
import sys
from PIL import Image, ImageDraw, ImageFilter


def build_logo_slot_fallback(size: int = 1024) -> Image.Image:
    """Render the Folium Sovereign Verified Folio-Seal Logo Slot onto a HIG macOS squircle."""
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    pad = int(round(size * 0.09765625))  # 100px at 1024
    tile_size = size - pad * 2
    radius = int(round(tile_size * 0.225))

    # 1. Soft macOS contact elevation shadow.
    shadow_mask = Image.new("L", (size, size), 0)
    shadow_offset = int(round(size * 0.014))
    ImageDraw.Draw(shadow_mask).rounded_rectangle(
        (pad, pad + shadow_offset, size - pad, size - pad + shadow_offset),
        radius=radius,
        fill=80,
    )
    shadow_blur = shadow_mask.filter(ImageFilter.GaussianBlur(radius=size * 0.022))
    shadow_layer = Image.new("RGBA", (size, size), (3, 10, 10, 255))
    shadow_layer.putalpha(shadow_blur)
    canvas.alpha_composite(shadow_layer)

    # 2. Obsidian-Teal squircle gradient (#122C2B -> #070E0E).
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    grad_px = grad.load()
    for y in range(size):
        ty = max(0.0, min(1.0, (y - pad) / max(1, tile_size)))
        r = int(round(18 - 11 * ty))
        g = int(round(44 - 30 * ty))
        b = int(round(43 - 29 * ty))
        for x in range(size):
            grad_px[x, y] = (r, g, b, 255)

    hi_mask = Image.new("L", (size * 2, size * 2), 0)
    ImageDraw.Draw(hi_mask).rounded_rectangle(
        (pad * 2, pad * 2, (size - pad) * 2, (size - pad) * 2),
        radius=radius * 2,
        fill=255,
    )
    grad.putalpha(hi_mask.resize((size, size), Image.Resampling.LANCZOS))
    canvas.alpha_composite(grad)

    # 3. Render crisp 2x supersampled Sovereign Verified Folio-Seal geometry.
    hi = Image.new("RGBA", (size * 2, size * 2), (0, 0, 0, 0))
    d = ImageDraw.Draw(hi)
    s = 2

    # Outer Sovereign Verified Teal specular border (#2DD4BF) + inner Platinum hairline (#94A3B8)
    d.rounded_rectangle(
        (pad * s, pad * s, (size - pad) * s, (size - pad) * s),
        radius=radius * s,
        outline=(45, 212, 191, 132),
        width=12 * s,
    )
    inner_pad = pad + int(round(tile_size * 0.042))
    inner_rad = max(16, radius - int(round(tile_size * 0.036)))
    d.rounded_rectangle(
        (inner_pad * s, inner_pad * s, (size - inner_pad) * s, (size - inner_pad) * s),
        radius=inner_rad * s,
        outline=(148, 163, 184, 52),
        width=4 * s,
    )

    # Folio document geometry (scaled directly from FoliumLogoSlot 24x24 & folium-logo.svg)
    # Bounding box centered cleanly inside the squircle tile.
    folio_left = int(round((pad + tile_size * 0.255) * s))
    folio_right = int(round((pad + tile_size * 0.745) * s))
    folio_top = int(round((pad + tile_size * 0.175) * s))
    folio_bottom = int(round((pad + tile_size * 0.825) * s))
    fold_size = int(round(tile_size * 0.165 * s))

    folio_poly = [
        (folio_left, folio_top),
        (folio_right - fold_size, folio_top),
        (folio_right, folio_top + fold_size),
        (folio_right, folio_bottom),
        (folio_left, folio_bottom),
    ]

    # Frosted Teal Glass interior fill on the Folio sheet
    d.polygon(folio_poly, fill=(45, 212, 191, 28))

    # Crisp folded corner fill (Cryptographic Platinum-Teal sheen)
    fold_tri = [
        (folio_right - fold_size, folio_top),
        (folio_right, folio_top + fold_size),
        (folio_right - fold_size, folio_top + fold_size),
    ]
    d.polygon(fold_tri, fill=(94, 234, 212, 54))

    # Folio outline stroke (#2DD4BF) with rounded visual joins via overlapping circles
    stroke_w = int(round(36 * s))
    teal = (45, 212, 191, 255)
    teal_hi = (94, 234, 212, 255)
    platinum = (148, 163, 184, 175)

    # Folded dog-ear crease (#5EEAD4) drawn cleanly inside the outer diagonal miter
    crease_w = int(round(30 * s))
    inset = stroke_w // 2
    c_top = (folio_right - fold_size, folio_top + inset)
    c_mid = (folio_right - fold_size, folio_top + fold_size)
    c_right = (folio_right - inset, folio_top + fold_size)
    d.line((c_top, c_mid), fill=teal_hi, width=crease_w)
    d.line((c_mid, c_right), fill=teal_hi, width=crease_w)
    r_crease = crease_w // 2
    d.ellipse((c_mid[0] - r_crease, c_mid[1] - r_crease, c_mid[0] + r_crease, c_mid[1] + r_crease), fill=teal_hi)

    # Folio outline stroke (#2DD4BF) drawn on top with rounded joins for a crisp mitered dog-ear
    for i in range(len(folio_poly)):
        p1 = folio_poly[i]
        p2 = folio_poly[(i + 1) % len(folio_poly)]
        d.line((p1, p2), fill=teal, width=stroke_w)
    r_joint = stroke_w // 2
    for px, py in folio_poly:
        d.ellipse((px - r_joint, py - r_joint, px + r_joint, py + r_joint), fill=teal)

    # Subtle Cryptographic Platinum seal ring framing the Verified checkmark
    cx = (folio_left + folio_right) // 2
    cy = int(round((pad + tile_size * 0.565) * s))
    seal_r = int(round(tile_size * 0.145 * s))
    d.ellipse(
        (cx - seal_r, cy - seal_r, cx + seal_r, cy + seal_r),
        fill=(15, 118, 110, 68),
        outline=platinum,
        width=10 * s,
    )

    # Verified Seal Checkmark (#5EEAD4)
    chk_w = int(round(38 * s))
    chk_p1 = (cx - int(round(seal_r * 0.50)), cy + int(round(seal_r * 0.02)))
    chk_p2 = (cx - int(round(seal_r * 0.12)), cy + int(round(seal_r * 0.40)))
    chk_p3 = (cx + int(round(seal_r * 0.54)), cy - int(round(seal_r * 0.36)))
    d.line((chk_p1, chk_p2), fill=teal_hi, width=chk_w)
    d.line((chk_p2, chk_p3), fill=teal_hi, width=chk_w)
    r_chk = chk_w // 2
    for px, py in (chk_p1, chk_p2, chk_p3):
        d.ellipse((px - r_chk, py - r_chk, px + r_chk, py + r_chk), fill=teal_hi)

    canvas.alpha_composite(hi.resize((size, size), Image.Resampling.LANCZOS))
    return canvas


def build_from_canonical_png(logo_png_path: pathlib.Path, size: int = 1024) -> Image.Image:
    """Composite Human-delivered canonical Logo/Folium.png onto a HIG macOS squircle."""
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    pad = int(round(size * 0.09765625))
    tile_size = size - pad * 2
    radius = int(round(tile_size * 0.225))

    shadow_mask = Image.new("L", (size, size), 0)
    shadow_offset = int(round(size * 0.014))
    ImageDraw.Draw(shadow_mask).rounded_rectangle(
        (pad, pad + shadow_offset, size - pad, size - pad + shadow_offset),
        radius=radius,
        fill=72,
    )
    shadow_layer = Image.new("RGBA", (size, size), (7, 14, 14, 255))
    shadow_layer.putalpha(shadow_mask.filter(ImageFilter.GaussianBlur(radius=size * 0.022)))
    canvas.alpha_composite(shadow_layer)

    tile = Image.new("RGBA", (size, size), (248, 250, 250, 255))
    hi_mask = Image.new("L", (size * 2, size * 2), 0)
    ImageDraw.Draw(hi_mask).rounded_rectangle(
        (pad * 2, pad * 2, (size - pad) * 2, (size - pad) * 2),
        radius=radius * 2,
        fill=255,
    )
    tile.putalpha(hi_mask.resize((size, size), Image.Resampling.LANCZOS))
    canvas.alpha_composite(tile)

    logo = Image.open(logo_png_path).convert("RGBA")
    target_px = int(round(tile_size * 0.90))
    logo_resized = logo.resize((target_px, target_px), Image.Resampling.LANCZOS)
    offset = (size - target_px) // 2
    canvas.alpha_composite(logo_resized, (offset, offset))
    return canvas


def png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def main() -> int:
    if len(sys.argv) < 2 or len(sys.argv) > 3:
        print(f"Usage: {sys.argv[0]} <output.icns> [optional-preview-1024.png]", file=sys.stderr)
        return 2

    out_icns = pathlib.Path(sys.argv[1]).resolve()
    out_icns.parent.mkdir(parents=True, exist_ok=True)

    script_dir = pathlib.Path(__file__).resolve().parent
    repo_root = script_dir.parent.parent.parent
    canonical_logo_png = repo_root / "Logo" / "Folium.png"

    if canonical_logo_png.is_file():
        master = build_from_canonical_png(canonical_logo_png, size=1024)
        source_label = canonical_logo_png.name
    else:
        master = build_logo_slot_fallback(size=1024)
        source_label = "Folium Logo Slot (Sovereign Verified Folio-Seal fallback pending Logo/Folium.png)"

    if len(sys.argv) == 3:
        preview_path = pathlib.Path(sys.argv[2]).resolve()
        preview_path.parent.mkdir(parents=True, exist_ok=True)
        master.save(preview_path, format="PNG", optimize=True)

    icns_entries = [
        (b"icp4", 16),
        (b"icp5", 32),
        (b"ic11", 32),
        (b"icp6", 64),
        (b"ic12", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic13", 256),
        (b"ic09", 512),
        (b"ic14", 512),
        (b"ic10", 1024),
    ]

    png_cache: dict[int, bytes] = {}
    body = bytearray()
    for tag, px in icns_entries:
        if px not in png_cache:
            layer = master if px == 1024 else master.resize((px, px), Image.Resampling.LANCZOS)
            png_cache[px] = png_bytes(layer)
        payload = png_cache[px]
        body.extend(tag)
        body.extend(struct.pack(">I", len(payload) + 8))
        body.extend(payload)

    icns_bytes = b"icns" + struct.pack(">I", len(body) + 8) + bytes(body)
    out_icns.write_bytes(icns_bytes)

    print(
        f"Generated {out_icns} from {source_label} "
        f"({len(icns_bytes)} bytes, {len(icns_entries)} Retina ICNS layers)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
