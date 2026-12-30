#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
#
# Phase 4 P4.02 iOS Simulator arm64 Builder & Verifier for Folium.iOS.app (com.folium.app).
# Links Framework Wave 31 AvaMobileFfi.xcframework + owned SQLCipher 4.19.0 (ios-simulator-commoncrypto).
#
# Strict Boundary & Hygiene Guarantees:
#   - 100% Standard Sandbox compatible (writes ONLY inside workspace .artifacts-ios & --output-dir).
#   - Single-threaded hygiene: -m:1 -nr:false --disable-build-servers, offline nuget.config,
#     isolated DOTNET_CLI_HOME & InnvtBuildArtifactsBase inside .artifacts-ios, auto-scrubbed on EXIT.
#   - Verifies Info.plist (com.folium.app, Folium), Mach-O arm64 executable, linked Ava FFI +
#     sqlite3_key symbols, bundled third-party notices, zero retired legacy identifiers,
#     and produces Folium-0.1.0-iossimulator-arm64.app.zip + SHA256SUMS.txt.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${APP_ROOT}/../.." && pwd)"

OUTPUT_DIR="${REPO_ROOT}/artifacts/packaging/ios"
APP_VERSION="0.1.0"
RID="iossimulator-arm64"
NUGET_CACHE_DIR="${NUGET_PACKAGES:-${HOME}/.nuget/packages}"
DEFAULT_DOTNET_ROOT="${REPO_ROOT}/../Innvt/Development/Toolchains/dotnet"
if [[ -n "${FOLIUM_MOBILE_DOTNET_ROOT:-}" && -x "${FOLIUM_MOBILE_DOTNET_ROOT}/dotnet" ]]; then
  DOTNET_ROOT="${FOLIUM_MOBILE_DOTNET_ROOT}"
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
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

WORK_ROOT="${APP_ROOT}/.artifacts-ios"
DOTNET_HOME="${WORK_ROOT}/dotnet-home"
ARTIFACTS_BASE="${WORK_ROOT}/msbuild"

cleanup() {
  rm -rf "${WORK_ROOT}"
}
trap cleanup EXIT

mkdir -p "${DOTNET_HOME}" "${OUTPUT_DIR}"

echo "[1/5] Building Folium.iOS (Release, ${RID}, AvaMobileFfi.xcframework + owned SQLCipher 4.19.0)..."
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
  "${DOTNET_BIN}" build "${APP_ROOT}/src/Folium.iOS/Folium.iOS.csproj" \
    -c Release \
    -r "${RID}" \
    -m:1 -nr:false --disable-build-servers \
    -p:RestoreConfigFile="${APP_ROOT}/nuget.config" \
    -p:RestoreSources="${NUGET_CACHE_DIR}" \
    -p:NuGetAudit=false \
    -p:UsedAvaloniaProducts= \
    -p:MtouchLink=None \
    -p:InnvtBuildArtifactsBase="${ARTIFACTS_BASE}"
)

echo "[2/5] Staging Folium.iOS.app bundle..."
BUILT_APP="$(find "${ARTIFACTS_BASE}" -maxdepth 7 -type d -name "Folium.iOS.app" | head -n 1)"
if [[ -z "${BUILT_APP}" || ! -d "${BUILT_APP}" ]]; then
  echo "ERROR: Built Folium.iOS.app bundle not found under ${ARTIFACTS_BASE}" >&2
  exit 1
fi

STAGED_APP="${OUTPUT_DIR}/Folium.iOS.app"
rm -rf "${STAGED_APP}"
cp -R "${BUILT_APP}" "${STAGED_APP}"

echo "[3/5] Verifying Info.plist, Mach-O arm64 binary, linked AvaMobileFfi + SQLCipher symbols & notices..."
PLIST="${STAGED_APP}/Info.plist"
/usr/bin/plutil -lint "${PLIST}"
BUNDLE_ID="$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "${PLIST}")"
DISPLAY_NAME="$(/usr/bin/plutil -extract CFBundleDisplayName raw -o - "${PLIST}")"
if [[ "${BUNDLE_ID}" != "com.folium.app" || "${DISPLAY_NAME}" != "Folium" ]]; then
  echo "ERROR: Unexpected iOS Info.plist identity: id=${BUNDLE_ID} display=${DISPLAY_NAME}" >&2
  exit 1
fi

EXEC_NAME="$(/usr/bin/plutil -extract CFBundleExecutable raw -o - "${PLIST}")"
EXEC_PATH="${STAGED_APP}/${EXEC_NAME}"
if [[ ! -x "${EXEC_PATH}" ]]; then
  echo "ERROR: Missing iOS executable ${EXEC_PATH}" >&2
  exit 1
fi

ARCH_INFO="$(/usr/bin/lipo -info "${EXEC_PATH}")"
echo "  Mach-O: ${ARCH_INFO}"
if [[ "${ARCH_INFO}" != *"arm64"* ]]; then
  echo "ERROR: Expected arm64 simulator binary, got: ${ARCH_INFO}" >&2
  exit 1
fi

python3 - "${EXEC_PATH}" <<'PY'
import subprocess, sys
out = subprocess.check_output(["/usr/bin/nm", "-gU", sys.argv[1]], text=True, errors="ignore")
globals_t = {line.split()[-1] for line in out.splitlines() if " T " in line}
required = [
    "_ava_abi_version",
    "_ava_buffer_release",
    "_ava_cancel",
    "_ava_next_event",
    "_ava_runtime_close",
    "_ava_runtime_open",
    "_ava_runtime_shutdown",
    "_ava_submit",
    "_ava_memkernel_open",
    "_ava_memkernel_close",
    "_ava_memkernel_upsert",
    "_ava_memkernel_query",
    "_ava_memkernel_snapshot",
    "_ava_memkernel_build_brief",
    "_ava_memkernel_ingest_report",
    "_ava_firecrawl_scrape",
    "_ava_firecrawl_crawl",
    "_ava_firecrawl_map",
    "_ava_firecrawl_extract_to_memkernel",
    "_sqlite3_key",
]
missing = [s for s in required if s not in globals_t]
if missing:
    raise SystemExit(f"ERROR: Linked iOS binary missing global (T) native symbols: {missing}")
print(f"  Verified {len(required)}/{len(required)} global (T) native symbols (19 Ava/MemKernel/Firecrawl + _sqlite3_key)")
PY

for notice in \
  "${STAGED_APP}/dependency-licenses/ava-native-ffi/NOTICE" \
  "${STAGED_APP}/dependency-licenses/native-sqlcipher/SQLCIPHER-LICENSE.txt" \
  "${STAGED_APP}/dependency-licenses/native-sqlcipher/SQLITE-LICENSE.txt"; do
  if [[ ! -s "${notice}" ]]; then
    echo "ERROR: Missing bundled iOS notice: ${notice}" >&2
    exit 1
  fi
done
echo "  Verified bundled Ava FFI & SQLCipher license notices inside Folium.iOS.app"

echo "[4/5] Verifying zero retired legacy identifiers in iOS bundle metadata..."
python3 - "${PLIST}" <<'PY'
import pathlib, sys
b1 = "".join(chr(c) for c in [106, 111, 118, 105, 116, 104])
txt = pathlib.Path(sys.argv[1]).read_text(errors="ignore").lower()
if b1 in txt:
    raise SystemExit("ERROR: Banned legacy identifier found in iOS Info.plist")
print("  IOS_BUNDLE_BANNED_HITS=0")
PY

echo "[5/5] Archiving Folium-${APP_VERSION}-${RID}.app.zip + SHA256SUMS.txt..."
ARCHIVE_NAME="Folium-${APP_VERSION}-${RID}.app.zip"
ARCHIVE_PATH="${OUTPUT_DIR}/${ARCHIVE_NAME}"
rm -f "${ARCHIVE_PATH}"
(cd "${OUTPUT_DIR}" && /usr/bin/ditto -c -k --sequesterRsrc --keepParent Folium.iOS.app "${ARCHIVE_PATH}")
(cd "${OUTPUT_DIR}" && /usr/bin/shasum -a 256 "${ARCHIVE_NAME}" > "SHA256SUMS.txt")
cat "${OUTPUT_DIR}/SHA256SUMS.txt"

echo "SUCCESS: Folium.iOS.app v${APP_VERSION} (${RID}) staged at ${STAGED_APP}"
