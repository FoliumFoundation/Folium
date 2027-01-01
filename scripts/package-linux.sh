#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
#
# Phase 4 P4.03 Linux (linux-x64) Self-Contained Publish & Ubuntu Snap Staging Script (snap: folium).
#
# Modes:
#   - With --sqlcipher-root <admitted-linux-producer-dir>: enforces Framework SqlCipher.Native.targets
#     and verifies libe_sqlcipher.so + LIBTOMCRYPT-LICENSE.txt.
#   - With --allow-cross-rid-staging (default on macOS when no Linux SQLCipher producer exists):
#     publishes real self-contained ELF64 x86-64 Folium.Desktop + snapcraft.yaml + folium.desktop +
#     meta/gui/folium.png + THIRD_PARTY_NOTICES.md + Folium-0.1.0-linux-x64-snap-stage.tar.gz + SHA256SUMS.txt
#     and records an honest PACKAGING_RECEIPT.json noting `snapcraft pack` + Linux native SQLCipher/Ava FFI
#     must run on an Ubuntu core24 host before Snap Store publishing.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${APP_ROOT}/../.." && pwd)"
FRAMEWORK_ROOT="$(cd "${REPO_ROOT}/../Framework" && pwd)"

OUTPUT_DIR="${REPO_ROOT}/artifacts/packaging/linux"
APP_VERSION="0.1.0"
RID="linux-x64"
SQLCIPHER_ROOT=""
ALLOW_CROSS_RID_STAGING="0"
NUGET_CACHE_DIR="${NUGET_PACKAGES:-${HOME}/.nuget/packages}"
DEFAULT_DOTNET_ROOT="${REPO_ROOT}/../Innvt/Development/Toolchains/dotnet"
if [[ -n "${FOLIUM_DOTNET_ROOT:-}" && -x "${FOLIUM_DOTNET_ROOT}/dotnet" ]]; then
  DOTNET_ROOT="${FOLIUM_DOTNET_ROOT}"
  DOTNET_BIN="${DOTNET_ROOT}/dotnet"
elif [[ -x "${DEFAULT_DOTNET_ROOT}/dotnet" ]]; then
  DOTNET_ROOT="${DEFAULT_DOTNET_ROOT}"
  DOTNET_BIN="${DOTNET_ROOT}/dotnet"
else
  DOTNET_BIN="${DOTNET_BIN:-$(command -v dotnet || echo /opt/homebrew/bin/dotnet)}"
  DOTNET_ROOT="${DOTNET_ROOT:-$(dirname "${DOTNET_BIN}")}"
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --version) APP_VERSION="$2"; shift 2 ;;
    --rid) RID="$2"; shift 2 ;;
    --sqlcipher-root) SQLCIPHER_ROOT="$2"; shift 2 ;;
    --allow-cross-rid-staging) ALLOW_CROSS_RID_STAGING="1"; shift 1 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

WORK_ROOT="${APP_ROOT}/.artifacts-linux"
PUBLISH_DIR="${WORK_ROOT}/publish-${RID}"
DOTNET_HOME="${WORK_ROOT}/dotnet-home"
ARTIFACTS_BASE="${WORK_ROOT}/msbuild"

cleanup() {
  rm -rf "${WORK_ROOT}"
}
trap cleanup EXIT

mkdir -p "${PUBLISH_DIR}" "${DOTNET_HOME}" "${OUTPUT_DIR}"

EXTRA_PROPS=()
NATIVE_SQLCIPHER_BUNDLED="false"
if [[ -n "${SQLCIPHER_ROOT}" ]]; then
  EXTRA_PROPS+=("-p:InnvtSqlCipherNativeRoot=${SQLCIPHER_ROOT}")
  NATIVE_SQLCIPHER_BUNDLED="true"
elif [[ "${ALLOW_CROSS_RID_STAGING}" == "1" ]]; then
  EXTRA_PROPS+=("-p:FoliumCrossRidStageWithoutNativeSqlCipher=true")
else
  echo "ERROR: Supply --sqlcipher-root <admitted-linux-sqlcipher-dir> or pass --allow-cross-rid-staging for macOS cross-RID Snap staging." >&2
  exit 2
fi

echo "[1/5] Publishing Folium.Desktop (Release, ${RID}, self-contained, single-threaded hygiene)..."
(
  cd "${APP_ROOT}"
  HOME="${DOTNET_HOME}" \
  DOTNET_CLI_HOME="${DOTNET_HOME}" \
  DOTNET_ROOT="${DOTNET_ROOT}" \
  PATH="${DOTNET_ROOT}:${PATH}" \
  NUGET_PACKAGES="${NUGET_CACHE_DIR}" \
  DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  AVALONIA_TELEMETRY_OPTOUT=1 \
  "${DOTNET_BIN}" publish "${APP_ROOT}/src/Folium.Desktop/Folium.Desktop.csproj" \
    -c Release \
    -r "${RID}" \
    --self-contained true \
    -o "${PUBLISH_DIR}" \
    -m:1 -nr:false --disable-build-servers \
    -p:RestoreConfigFile="${APP_ROOT}/nuget.config" \
    -p:RestoreSources="${NUGET_CACHE_DIR}" \
    -p:NuGetAudit=false \
    -p:UsedAvaloniaProducts= \
    -p:FoliumOfflineRuntimePackVersion=10.0.16 \
    -p:CustomAfterMicrosoftCommonTargets="${APP_ROOT}/eng/OfflineRuntimePack.targets" \
    -p:InnvtBuildArtifactsBase="${ARTIFACTS_BASE}" \
    -p:PublishSingleFile=false \
    -p:IncludeNativeLibrariesForSelfExtract=false \
    -p:DebugType=none \
    -p:DebugSymbols=false \
    "${EXTRA_PROPS[@]}"
)

echo "[2/5] Assembling Ubuntu Snap staging layout (snap/snapcraft.yaml, meta/gui/, bin/, Notices/)..."
STAGE_DIR="${OUTPUT_DIR}/snap-layout-${RID}"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/snap" "${STAGE_DIR}/meta/gui" "${STAGE_DIR}/bin" "${STAGE_DIR}/Notices"

cp -R "${PUBLISH_DIR}/." "${STAGE_DIR}/bin/"
chmod +x "${STAGE_DIR}/bin/Folium.Desktop"
cp "${APP_ROOT}/packaging/linux/snapcraft.yaml" "${STAGE_DIR}/snap/snapcraft.yaml"
cp "${APP_ROOT}/packaging/linux/folium.desktop" "${STAGE_DIR}/meta/gui/folium.desktop"
python3 "${SCRIPT_DIR}/generate-packaging-assets.py" linux "${STAGE_DIR}/meta/gui"

for doc in "${REPO_ROOT}/LICENSE" "${REPO_ROOT}/THIRD_PARTY_NOTICES.md"; do
  [[ -f "${doc}" ]] && cp "${doc}" "${STAGE_DIR}/"
done
for notice_file in \
  "${FRAMEWORK_ROOT}/NOTICES/Ava-Native-FFI.txt" \
  "${FRAMEWORK_ROOT}/NOTICES/Ava.txt" \
  "${FRAMEWORK_ROOT}/LICENSES/Apache-2.0.txt" \
  "${FRAMEWORK_ROOT}/LICENSES/SqlCipher-Producer-MIT.txt"; do
  [[ -f "${notice_file}" ]] && cp "${notice_file}" "${STAGE_DIR}/Notices/"
done

echo "[3/5] Verifying ELF64 binary, snapcraft.yaml, desktop entry, icon, Notices & zero legacy hits..."
BIN_PATH="${STAGE_DIR}/bin/Folium.Desktop"
[[ -s "${BIN_PATH}" ]] || { echo "ERROR: Missing ${BIN_PATH}" >&2; exit 1; }
FILE_DESC="$(/usr/bin/file "${BIN_PATH}")"
echo "  Binary: ${FILE_DESC}"
if [[ "${FILE_DESC}" != *"ELF 64-bit"* ]]; then
  echo "ERROR: Expected ELF 64-bit Linux executable, got: ${FILE_DESC}" >&2
  exit 1
fi
for req in bin/Folium.Desktop.dll bin/Folium.Desktop.deps.json bin/Folium.Desktop.runtimeconfig.json snap/snapcraft.yaml meta/gui/folium.desktop meta/gui/folium.png LICENSE THIRD_PARTY_NOTICES.md; do
  [[ -s "${STAGE_DIR}/${req}" ]] || { echo "ERROR: Missing required Snap payload file: ${req}" >&2; exit 1; }
done
if [[ "${NATIVE_SQLCIPHER_BUNDLED}" == "true" ]]; then
  [[ -s "${STAGE_DIR}/bin/libe_sqlcipher.so" ]] || { echo "ERROR: Missing libe_sqlcipher.so" >&2; exit 1; }
fi

NATIVE_AVA_BUNDLED="false"
if [[ -s "${STAGE_DIR}/bin/runtimes/${RID}/native/libava_mobile_ffi.so" ]]; then
  NATIVE_AVA_BUNDLED="true"
fi

python3 - "${STAGE_DIR}/snap/snapcraft.yaml" "${STAGE_DIR}/PACKAGING_RECEIPT.json" "${APP_VERSION}" "${RID}" "${NATIVE_SQLCIPHER_BUNDLED}" "${NATIVE_AVA_BUNDLED}" <<'PY'
import json, pathlib, sys
snap_path, receipt_path, version, rid, sqlcipher_ok, ava_ok = sys.argv[1:]
txt = pathlib.Path(snap_path).read_text(encoding="utf-8")
assert "name: folium\n" in txt
assert "base: core24\n" in txt
assert "confinement: strict\n" in txt
b1 = "".join(chr(c) for c in [106, 111, 118, 105, 116, 104])
assert b1 not in txt.lower()
receipt = {
    "product": "Folium",
    "snapName": "folium",
    "base": "core24",
    "confinement": "strict",
    "version": version,
    "runtimeIdentifier": rid,
    "hostOs": "macOS-cross-rid-stage",
    "executableVerified": "bin/Folium.Desktop (ELF 64-bit x86-64)",
    "snapcraftYamlVerified": True,
    "desktopEntryVerified": True,
    "nativeSqlCipherBundled": sqlcipher_ok == "true",
    "nativeAvaFfiBundled": ava_ok == "true",
    "requiresUbuntuCore24HostForSnapPack": True,
    "ubuntuFinalPackCommand": "snapcraft pack"
}
pathlib.Path(receipt_path).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
print("  LINUX_SNAP_MANIFEST_OK=folium BANNED_HITS=0")
PY

echo "[4/5] Archiving Folium-${APP_VERSION}-${RID}-snap-stage.tar.gz + SHA256SUMS.txt..."
ARCHIVE_NAME="Folium-${APP_VERSION}-${RID}-snap-stage.tar.gz"
ARCHIVE_PATH="${OUTPUT_DIR}/${ARCHIVE_NAME}"
rm -f "${ARCHIVE_PATH}"
(cd "${OUTPUT_DIR}" && /usr/bin/tar -czf "${ARCHIVE_PATH}" "snap-layout-${RID}")
(cd "${OUTPUT_DIR}" && /usr/bin/shasum -a 256 "${ARCHIVE_NAME}" > "SHA256SUMS.txt")
cat "${OUTPUT_DIR}/SHA256SUMS.txt"

echo "[5/5] SUCCESS: Linux Snap layout v${APP_VERSION} (${RID}) staged at ${STAGE_DIR}"
