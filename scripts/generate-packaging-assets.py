#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
"""
Generate Windows MSIX PNG tile assets (StoreLogo 50x50, Square44x44Logo 44x44,
Square150x150Logo 150x150) and Linux Snap icon (512x512) directly inside Standard Sandbox.

Automatically uses Human's canonical Logo/Folium.png (relative to repo root) when
present, or deterministically renders the Folium Sovereign Verified Folio-Seal Logo Slot.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
from PIL import Image


def load_icns_module(script_dir: pathlib.Path):
    spec = importlib.util.spec_from_file_location(
        "generate_macos_icns", script_dir / "generate-macos-icns.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("windows", "linux"):
        print(f"Usage: {sys.argv[0]} <windows|linux> <output-dir>", file=sys.stderr)
        return 2

    target = sys.argv[1]
    out_dir = pathlib.Path(sys.argv[2]).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    script_dir = pathlib.Path(__file__).resolve().parent
    repo_root = script_dir.parent.parent.parent
    mod = load_icns_module(script_dir)

    canonical_logo = repo_root / "Logo" / "Folium.png"
    if canonical_logo.is_file():
        master = mod.build_from_canonical_png(canonical_logo, size=1024)
        source = canonical_logo.name
    else:
        master = mod.build_logo_slot_fallback(size=1024)
        source = "Folium Logo Slot"

    if target == "windows":
        specs = [
            ("StoreLogo.png", 50),
            ("Square44x44Logo.png", 44),
            ("Square150x150Logo.png", 150),
        ]
    else:
        specs = [("folium.png", 512)]

    for filename, px in specs:
        dest = out_dir / filename
        master.resize((px, px), Image.Resampling.LANCZOS).save(dest, format="PNG", optimize=True)
        print(f"Generated {dest} ({px}x{px}) from {source}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
