#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
#
# Phase 4 P4.02 Android APK Builder & 16 KB ELF Verifier for Folium (com.folium.app).
# Bundles Framework Wave 31 libava_mobile_ffi.so (arm64-v8a + x86_64) + owned SQLCipher 4.19.0
# (android-libtomcrypt) and verifies zipalign -c -P 16 4 + 16 KB (0x4000) PT_LOAD/GNU_RELRO alignment.
#
# Strict Boundary & Hygiene Guarantees:
#   - 100% Standard Sandbox compatible (writes ONLY inside workspace .artifacts-android & --output-dir).
#   - Single-threaded hygiene: -m:1 -nr:false --disable-build-servers, offline nuget.config,
#     isolated DOTNET_CLI_HOME & InnvtBuildArtifactsBase inside .artifacts-android, auto-scrubbed on EXIT.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${APP_ROOT}/../.." && pwd)"

OUTPUT_DIR="${REPO_ROOT}/artifacts/packaging/android"
APP_VERSION="0.1.0"
ANDROID_SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Library/Android/sdk}}"
NUGET_CACHE_DIR="${NUGET_PACKAGES:-${HOME}/.nuget/packages}"
if [[ -z "${JAVA_HOME:-}" || ! -x "${JAVA_HOME}/bin/java" ]]; then
  for candidate_jdk in \
    "/Library/Java/JavaVirtualMachines/openjdk-17.jdk/Contents/Home" \
    "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home" \
    "/Applications/Android Studio.app/Contents/jbr/Contents/Home"; do
    if [[ -x "${candidate_jdk}/bin/java" ]]; then
      JAVA_HOME="${candidate_jdk}"
      break
    fi
  done
fi
if [[ -z "${JAVA_HOME:-}" || ! -x "${JAVA_HOME}/bin/java" ]]; then
  echo "ERROR: Valid JDK not found (set JAVA_HOME or install openjdk@17)." >&2
  exit 1
fi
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
    --android-sdk) ANDROID_SDK_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

WORK_ROOT="${APP_ROOT}/.artifacts-android"
DOTNET_HOME="${WORK_ROOT}/dotnet-home"
ARTIFACTS_BASE="${WORK_ROOT}/msbuild"

cleanup() {
  rm -rf "${WORK_ROOT}" "${APP_ROOT}/src/Folium.Android/Xamarin"
}
trap cleanup EXIT

mkdir -p "${DOTNET_HOME}" "${OUTPUT_DIR}"

echo "[1/4] Building Folium.Android APK (Release, arm64-v8a + x86_64, 16 KB ELF aligned)..."
(
  cd "${APP_ROOT}"
  HOME="${DOTNET_HOME}" \
  XDG_DATA_HOME="${DOTNET_HOME}/.local/share" \
  XDG_CONFIG_HOME="${DOTNET_HOME}/.config" \
  DOTNET_CLI_HOME="${DOTNET_HOME}" \
  DOTNET_ROOT="${DOTNET_ROOT}" \
  JAVA_HOME="${JAVA_HOME}" \
  PATH="${DOTNET_ROOT}:${JAVA_HOME}/bin:${PATH}" \
  NUGET_PACKAGES="${NUGET_CACHE_DIR}" \
  ANDROID_HOME="${ANDROID_SDK_DIR}" \
  ANDROID_SDK_ROOT="${ANDROID_SDK_DIR}" \
  DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  AVALONIA_TELEMETRY_OPTOUT=1 \
  "${DOTNET_BIN}" publish "${APP_ROOT}/src/Folium.Android/Folium.Android.csproj" \
    -c Release \
    -m:1 -nr:false --disable-build-servers \
    -p:RestoreConfigFile="${APP_ROOT}/nuget.config" \
    -p:RestoreSources="${NUGET_CACHE_DIR}" \
    -p:AndroidSdkDirectory="${ANDROID_SDK_DIR}" \
    -p:JavaSdkDirectory="${JAVA_HOME}" \
    -p:NuGetAudit=false \
    -p:UsedAvaloniaProducts= \
    -p:PublishTrimmed=false \
    -p:AndroidLinkMode=None \
    -p:RunAOTCompilation=false \
    -p:AndroidCreatePackagePerAbi=false \
    -p:InnvtBuildArtifactsBase="${ARTIFACTS_BASE}"
)

echo "[2/4] Staging signed APK..."
BUILT_APK="$(find "${ARTIFACTS_BASE}" -type f -name "*-Signed.apk" | head -n 1)"
if [[ -z "${BUILT_APK}" ]]; then
  BUILT_APK="$(find "${ARTIFACTS_BASE}" -type f -name "*.apk" | head -n 1)"
fi
if [[ -z "${BUILT_APK}" || ! -f "${BUILT_APK}" ]]; then
  echo "ERROR: Built Android APK not found under ${ARTIFACTS_BASE}" >&2
  exit 1
fi

STAGED_APK="${OUTPUT_DIR}/Folium-${APP_VERSION}-android.apk"
cp "${BUILT_APK}" "${STAGED_APK}"

echo "[3/4] Running 16 KB (0x4000) ELF + zipalign -P 16 + Ava FFI + SQLCipher + Notices verification..."
ANDROID_HOME="${ANDROID_SDK_DIR}" "${SCRIPT_DIR}/check-android-16kb.sh" "${STAGED_APK}"

echo "[4/4] Generating SHA256SUMS.txt..."
(cd "${OUTPUT_DIR}" && /usr/bin/shasum -a 256 "$(basename "${STAGED_APK}")" > "SHA256SUMS.txt")
cat "${OUTPUT_DIR}/SHA256SUMS.txt"

echo "SUCCESS: Folium Android APK v${APP_VERSION} staged & 16 KB verified at ${STAGED_APK}"
