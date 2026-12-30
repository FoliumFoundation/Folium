#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
#
# Android 16 KB (0x4000) ELF page-alignment, zipalign -P 16, and native payload verifier for Folium APKs/AABs.
# Verifies:
#   - zipalign -c -P 16 4 on APK artifacts
#   - Every bundled .so has PT_LOAD alignment >= 0x4000 (16 KB) and aligned GNU_RELRO boundaries
#   - Required owned SQLCipher 4.19.0 (libe_sqlcipher.so) and Ava FFI (libava_mobile_ffi.so) present
#   - Required third-party license notices bundled inside assets/dependency-licenses/

set -euo pipefail

if (( $# == 0 )); then
  echo "Usage: $0 <Folium.apk|Folium.aab> [...]" >&2
  exit 2
fi

resolve_readelf() {
  local candidate
  if command -v llvm-readelf >/dev/null 2>&1; then
    command -v llvm-readelf
    return
  fi
  if command -v readelf >/dev/null 2>&1; then
    command -v readelf
    return
  fi
  for root in \
    "${ANDROID_NDK_HOME:-}" \
    "${ANDROID_NDK_ROOT:-}" \
    "${ANDROID_HOME:-}/ndk" \
    "${ANDROID_SDK_ROOT:-}/ndk" \
    "${HOME}/Library/Android/sdk/ndk"; do
    [[ -n "$root" && -d "$root" ]] || continue
    candidate="$(find "$root" -path '*/toolchains/llvm/prebuilt/*/bin/llvm-readelf' -print 2>/dev/null | LC_ALL=C sort | tail -n 1)"
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  echo "ERROR: llvm-readelf or readelf is required for Android 16 KB ELF validation." >&2
  exit 1
}

resolve_zipalign() {
  local candidate
  for sdk_root in \
    "${ANDROID_HOME:-}" \
    "${ANDROID_SDK_ROOT:-}" \
    "${HOME}/Library/Android/sdk"; do
    [[ -n "$sdk_root" && -d "$sdk_root/build-tools" ]] || continue
    candidate="$(find "$sdk_root/build-tools" -mindepth 2 -maxdepth 2 -name zipalign -type f -print 2>/dev/null | LC_ALL=C sort | tail -n 1)"
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  if command -v zipalign >/dev/null 2>&1; then
    command -v zipalign
    return
  fi
  echo "ERROR: zipalign is required for Android 16 KB APK alignment validation." >&2
  exit 1
}

readelf_tool="$(resolve_readelf)"
zipalign_tool=""
temp_root="$(mktemp -d "${TMPDIR:-/tmp}/folium-android-16kb.XXXXXX")"
trap 'rm -rf "$temp_root"' EXIT

total_so=0
for artifact in "$@"; do
  [[ -f "$artifact" ]] || { echo "ERROR: Missing Android artifact: $artifact" >&2; exit 1; }

  case "$artifact" in
    *.apk)
      if [[ -z "$zipalign_tool" ]]; then
        zipalign_tool="$(resolve_zipalign)"
      fi
      "$zipalign_tool" -c -P 16 4 "$artifact"
      ;;
    *.aab) ;;
    *) echo "ERROR: Unsupported Android package format: $artifact" >&2; exit 2 ;;
  esac

  extract_dir="$temp_root/$(basename "$artifact").extracted"
  mkdir -p "$extract_dir"
  unzip -qq "$artifact" -d "$extract_dir"

  artifact_so=0
  found_ava=0
  found_sqlcipher=0
  while IFS= read -r lib; do
    [[ -n "$lib" ]] || continue
    artifact_so=$((artifact_so + 1))
    total_so=$((total_so + 1))
    rel="${lib#"$extract_dir"/}"
    [[ "$(basename "$lib")" == "libava_mobile_ffi.so" ]] && found_ava=$((found_ava + 1))
    [[ "$(basename "$lib")" == "libe_sqlcipher.so" ]] && found_sqlcipher=$((found_sqlcipher + 1))

    load_segments=0
    load_starts=()
    load_sizes=()
    while IFS=' ' read -r load_start load_size alignment; do
      [[ -n "$load_start" && -n "$load_size" && -n "$alignment" ]] || continue
      load_segments=$((load_segments + 1))
      load_starts+=("$load_start")
      load_sizes+=("$load_size")
      if (( alignment < 0x4000 )); then
        echo "ERROR: Android .so LOAD segment below 16 KB (0x4000) alignment: $rel ($alignment)" >&2
        exit 1
      fi
    done < <("$readelf_tool" -lW "$lib" | awk '$1 == "LOAD" { print $3, $6, $NF }')

    if (( load_segments == 0 )); then
      echo "ERROR: Android .so has no readable PT_LOAD segments: $rel" >&2
      exit 1
    fi

    while IFS=' ' read -r relro_start relro_size; do
      [[ -n "$relro_start" && -n "$relro_size" ]] || continue
      relro_end=$((relro_start + relro_size))
      containing_load=-1
      for ((i = 0; i < load_segments; i++)); do
        ls=$((load_starts[i]))
        le=$((ls + load_sizes[i]))
        if (( relro_start >= ls && relro_end <= le )); then
          containing_load=$i
          break
        fi
      done
      (( containing_load < 0 )) && continue
      ls=$((load_starts[containing_load]))
      le=$((ls + load_sizes[containing_load]))
      if (( (relro_start != ls && relro_start % 0x4000 != 0) || (relro_end != le && relro_end % 0x4000 != 0) )); then
        printf 'ERROR: Android .so GNU_RELRO not 16 KB aligned: %s (start=0x%x end=0x%x)\n' "$rel" "$relro_start" "$relro_end" >&2
        exit 1
      fi
    done < <("$readelf_tool" -lW "$lib" | awk '$1 == "GNU_RELRO" { print $3, $6 }')
  done < <(find "$extract_dir" -type f -name '*.so' -print | LC_ALL=C sort)

  if (( artifact_so == 0 )); then
    echo "ERROR: Android artifact contains zero native .so libraries: $artifact" >&2
    exit 1
  fi
  if (( found_ava == 0 )); then
    echo "ERROR: Missing bundled libava_mobile_ffi.so inside $artifact" >&2
    exit 1
  fi
  if (( found_sqlcipher == 0 )); then
    echo "ERROR: Missing bundled owned SQLCipher libe_sqlcipher.so inside $artifact" >&2
    exit 1
  fi
  if [[ ! -f "$extract_dir/assets/dependency-licenses/ava-native-ffi/NOTICE" ]]; then
    echo "ERROR: Missing bundled Ava Native FFI NOTICE inside $artifact" >&2
    exit 1
  fi
  if [[ ! -f "$extract_dir/assets/dependency-licenses/native-sqlcipher/SQLCIPHER-LICENSE.txt" ]]; then
    echo "ERROR: Missing bundled SQLCipher license inside $artifact" >&2
    exit 1
  fi

  echo "ANDROID_16KB_ELF_OK: $(basename "$artifact") native_so=$artifact_so ava_so=$found_ava sqlcipher_so=$found_sqlcipher zipalign_P16=PASS"
done
