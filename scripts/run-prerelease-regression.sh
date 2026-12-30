#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
#
# Phase 4 P4.04 Full Unfiltered Pre-Release Regression Sweep & License Verification for Folium.
# Runs strictly inside Standard Sandbox (-m:1 -nr:false --disable-build-servers, isolated .artifacts),
# executes ALL test suites unfiltered (Architecture + Core + UI + Website), validates SPDX/licenses/notices
# and staged checksums, scrubs all intermediate build dirs, and asserts RESIDUAL_BUILD_DIRS=0.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${APP_ROOT}/../.." && pwd)"
NUGET_CACHE_DIR="${NUGET_PACKAGES:-${HOME}/.nuget/packages}"
DOTNET_BIN="${DOTNET_BIN:-$(command -v dotnet || echo /opt/homebrew/bin/dotnet)}"

WORK_ROOT="${APP_ROOT}/.artifacts-prerelease"
DOTNET_HOME="${WORK_ROOT}/dotnet-home"
ARTIFACTS_BASE="${WORK_ROOT}/msbuild"

cleanup() {
  rm -rf "${WORK_ROOT}"
}
trap cleanup EXIT

mkdir -p "${DOTNET_HOME}" "${ARTIFACTS_BASE}"

echo "[1/5] Full unfiltered Release build of Folium.slnx (single-threaded hygiene)..."
(
  cd "${APP_ROOT}"
  HOME="${DOTNET_HOME}" \
  DOTNET_CLI_HOME="${DOTNET_HOME}" \
  NUGET_PACKAGES="${NUGET_CACHE_DIR}" \
  DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
  DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  AVALONIA_TELEMETRY_OPTOUT=1 \
  "${DOTNET_BIN}" build "${APP_ROOT}/Folium.slnx" \
    -c Release \
    -m:1 -nr:false --disable-build-servers \
    -p:RestoreConfigFile="${APP_ROOT}/nuget.config" \
    -p:RestoreSources="${NUGET_CACHE_DIR}" \
    -p:NuGetAudit=false \
    -p:UsedAvaloniaProducts= \
    -p:InnvtBuildArtifactsBase="${ARTIFACTS_BASE}"
)

echo "[2/5] Running ALL unfiltered .NET xUnit v3 suites (Architecture + Core + UI)..."
"${ARTIFACTS_BASE}/folium/bin/Folium.Architecture.Tests/Release/net10.0/Folium.Architecture.Tests"
"${ARTIFACTS_BASE}/folium/bin/Folium.Core.Tests/Release/net10.0/osx-arm64/Folium.Core.Tests"
"${ARTIFACTS_BASE}/folium/bin/Folium.UI.Tests/Release/net10.0/osx-arm64/Folium.UI.Tests"

echo "[3/5] Running Folium Website contract test suite..."
(cd "${REPO_ROOT}/Repositories/Website" && node --test tests/website-contract.test.mjs)

echo "[4/5] Running SPDX, Third-Party Notices & Staged Checksum verification..."
python3 "${SCRIPT_DIR}/verify-notices-and-licenses.py"

echo "[5/5] Verifying clean workspace build hygiene..."
rm -rf "${WORK_ROOT}"
RESIDUAL="$(find "${APP_ROOT}" -type d \( -name bin -o -name obj -o -name TestResults -o -name .artifacts -o -name .artifacts-pkg -o -name .artifacts-ios -o -name .artifacts-android -o -name .artifacts-win -o -name .artifacts-linux -o -name .artifacts-prerelease -o -name .local \) | wc -l | tr -d ' ')"
echo "RESIDUAL_BUILD_DIRS=${RESIDUAL}"
if [[ "${RESIDUAL}" != "0" ]]; then
  echo "ERROR: Found ${RESIDUAL} residual build directories under ${APP_ROOT}" >&2
  exit 1
fi

echo "PRERELEASE_REGRESSION_SWEEP_OK: ALL SUITES & LICENSES PASSED (RESIDUAL_BUILD_DIRS=0)"
