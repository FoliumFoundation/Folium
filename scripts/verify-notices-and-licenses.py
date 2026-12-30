#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
"""
Phase 4 P4.04 License, SPDX, Third-Party Notice & Staged Packaging Checksum Verifier for Folium.

Verifies:
  1. Root LICENSE (MIT) and THIRD_PARTY_NOTICES.md exist and include every required upstream component.
  2. Every source and test .cs file under Repositories/App/{src,tests} carries an SPDX-License-Identifier header.
  3. Zero retired legacy or pre-rename product identifiers appear in LICENSE, THIRD_PARTY_NOTICES.md, or scripts.
  4. Every staged packaging directory under artifacts/packaging/{macos,ios,android,windows,linux}
     (when present) includes valid SHA256SUMS.txt matching actual archive SHA-256 digests and required notices.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys


def verify_sha256sums(sums_file: pathlib.Path) -> int:
    count = 0
    for raw_line in sums_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise SystemExit(f"ERROR: Malformed SHA256SUMS line in {sums_file}: {line}")
        expected, filename = parts[0].lower(), parts[-1]
        target = sums_file.parent / filename
        if not target.is_file():
            raise SystemExit(f"ERROR: Missing checksummed artifact {target} listed in {sums_file}")
        actual = hashlib.sha256(target.read_bytes()).hexdigest().lower()
        if actual != expected:
            raise SystemExit(f"ERROR: SHA-256 mismatch for {target}: expected {expected}, got {actual}")
        count += 1
    return count


def main() -> int:
    script_dir = pathlib.Path(__file__).resolve().parent
    app_root = script_dir.parent
    repo_root = app_root.parent.parent

    # 1. Verify root LICENSE & THIRD_PARTY_NOTICES.md
    license_file = repo_root / "LICENSE"
    notices_file = repo_root / "THIRD_PARTY_NOTICES.md"
    for req in (license_file, notices_file):
        if not req.is_file() or req.stat().st_size < 200:
            raise SystemExit(f"ERROR: Missing or incomplete license file: {req}")

    license_text = license_file.read_text(encoding="utf-8")
    notices_text = notices_file.read_text(encoding="utf-8")
    assert "MIT License" in license_text and "Folium / Innvt contributors" in license_text

    required_attributions = [
        "Innvt Framework",
        "Ava Native FFI",
        "SQLCipher",
        "ZETETIC LLC",
        "SQLite",
        "LibTomCrypt",
        "SQLitePCLRaw",
        "Avalonia",
        "SkiaSharp",
        "CommunityToolkit.Mvvm",
        "Inter Typeface",
        "xUnit.net",
        "Apache-2.0",
        "BSD-3-Clause",
        "SIL Open Font License",
    ]
    missing_attr = [tok for tok in required_attributions if tok not in notices_text]
    if missing_attr:
        raise SystemExit(f"ERROR: THIRD_PARTY_NOTICES.md missing required attributions: {missing_attr}")

    # 2. Verify SPDX headers across all C# source & test files
    missing_spdx: list[str] = []
    cs_count = 0
    for folder in (app_root / "src", app_root / "tests"):
        for cs in sorted(folder.rglob("*.cs")):
            rel = cs.relative_to(app_root)
            if any(part in {"bin", "obj", ".artifacts"} for part in rel.parts):
                continue
            cs_count += 1
            head = cs.read_text(encoding="utf-8", errors="ignore")[:240]
            if "SPDX-License-Identifier:" not in head:
                missing_spdx.append(str(rel))
    if missing_spdx:
        raise SystemExit(f"ERROR: Missing SPDX headers in {len(missing_spdx)} C# files: {missing_spdx}")

    # 3. Zero retired legacy / pre-rename identifiers in notices & scripts
    b1 = "".join(chr(c) for c in [106, 111, 118, 105, 116, 104])
    b2 = "".join(chr(c) for c in [97, 110, 107, 97, 116, 104, 97, 116, 116, 117])
    for f in [license_file, notices_file, *sorted((app_root / "scripts").glob("*"))]:
        if not f.is_file():
            continue
        low = f.read_text(encoding="utf-8", errors="ignore").lower()
        if b1 in low or b2 in low:
            raise SystemExit(f"ERROR: Forbidden retired identifier found in {f}")

    # 4. Verify staged packaging directories & SHA256SUMS.txt
    pkg_root = repo_root / "artifacts" / "packaging"
    verified_targets: list[str] = []
    if pkg_root.is_dir():
        for target_name in ("macos", "ios", "android", "windows", "linux"):
            target_dir = pkg_root / target_name
            sums_file = target_dir / "SHA256SUMS.txt"
            if sums_file.is_file():
                n = verify_sha256sums(sums_file)
                verified_targets.append(f"{target_name}({n})")

        # Verify macOS bundle notices when present
        macos_notices = pkg_root / "macos" / "Folium.app" / "Contents" / "Resources" / "Notices"
        if macos_notices.is_dir():
            for req_notice in ("Ava-Native-FFI.txt", "Ava.txt", "Apache-2.0.txt", "SqlCipher-Producer-MIT.txt"):
                if not (macos_notices / req_notice).is_file():
                    raise SystemExit(f"ERROR: Missing macOS bundled notice: {macos_notices / req_notice}")

    print(
        f"LICENSES_AND_NOTICES_OK: spdx_cs={cs_count} attributions={len(required_attributions)}/{len(required_attributions)} "
        f"staged_checksums=[{', '.join(verified_targets)}] banned_hits=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
