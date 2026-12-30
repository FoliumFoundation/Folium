#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Folium / Innvt contributors.
#
# Staged Non-Destructive Mobile Host Verification Script (for Project Coordinator execution).
# Zero-Prompt Engineer Boundary: Folium Engineer stages this script inside workspace and NEVER
# executes unsandboxed simctl/adb IPC directly; Project Coordinator runs it at host boundary.
#
# Strictly NON-DESTRUCTIVE (zero uninstall, zero clear, zero erase, zero delete):
#   --ios     : Installs artifacts/packaging/ios/Folium.iOS.app onto a booted iOS Simulator,
#               launches com.folium.app, verifies live process after settle window, captures PNG.
#   --android : Installs artifacts/packaging/android/Folium-0.1.0-android.apk via `adb install -r`
#               onto a connected emulator/device, launches MainActivity, checks pidof, captures PNG.
#   --both    : Runs both iOS Simulator and Android checks.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${APP_ROOT}/../.." && pwd)"

IOS_APP="${REPO_ROOT}/artifacts/packaging/ios/Folium.iOS.app"
ANDROID_APK="${REPO_ROOT}/artifacts/packaging/android/Folium-0.1.0-android.apk"
EVIDENCE_DIR="${REPO_ROOT}/artifacts/packaging/mobile-smoke"
BUNDLE_ID="com.folium.app"
SETTLE_SECONDS="${FOLIUM_MOBILE_SETTLE_SECONDS:-6}"

RUN_IOS=0
RUN_ANDROID=0
if [[ $# -eq 0 ]]; then
  RUN_IOS=1
  RUN_ANDROID=1
else
  for arg in "$@"; do
    case "$arg" in
      --ios) RUN_IOS=1 ;;
      --android) RUN_ANDROID=1 ;;
      --both) RUN_IOS=1; RUN_ANDROID=1 ;;
      *) echo "Usage: $0 [--ios] [--android] [--both]" >&2; exit 2 ;;
    esac
  done
fi

mkdir -p "${EVIDENCE_DIR}"

if [[ "${RUN_IOS}" == "1" ]]; then
  echo "=== [iOS Simulator Smoke] Non-destructive install & launch (${BUNDLE_ID}) ==="
  [[ -d "${IOS_APP}" ]] || { echo "ERROR: Missing staged ${IOS_APP}" >&2; exit 1; }
  BOOTED_UDID="$(/usr/bin/xcrun simctl list devices booted --json | python3 -c 'import json,sys; d=[x["udid"] for devs in json.load(sys.stdin)["devices"].values() for x in devs if x.get("state")=="Booted"]; print(d[0] if d else "")')"
  if [[ -z "${BOOTED_UDID}" ]]; then
    echo "ERROR: No booted iOS Simulator found. Boot a simulator first, then re-run --ios." >&2
    exit 1
  fi
  /usr/bin/xcrun simctl install "${BOOTED_UDID}" "${IOS_APP}"
  LAUNCH_OUT="$(/usr/bin/xcrun simctl launch --terminate-running-process "${BOOTED_UDID}" "${BUNDLE_ID}")"
  IOS_PID="${LAUNCH_OUT##*: }"
  sleep "${SETTLE_SECONDS}"
  if ! ps -p "${IOS_PID}" -o pid= >/dev/null 2>&1; then
    echo "ERROR: iOS app exited early (pid=${IOS_PID})" >&2
    exit 1
  fi
  /usr/bin/xcrun simctl io "${BOOTED_UDID}" screenshot "${EVIDENCE_DIR}/ios-simulator-launch.png"
  /usr/bin/xcrun simctl terminate "${BOOTED_UDID}" "${BUNDLE_ID}" || true
  echo "IOS_SIMULATOR_SMOKE_OK: udid=${BOOTED_UDID} bundle=${BUNDLE_ID} pid=${IOS_PID} screenshot=${EVIDENCE_DIR}/ios-simulator-launch.png"
fi

if [[ "${RUN_ANDROID}" == "1" ]]; then
  echo "=== [Android Emulator/Device Smoke] Non-destructive install -r & launch (${BUNDLE_ID}) ==="
  [[ -f "${ANDROID_APK}" ]] || { echo "ERROR: Missing staged ${ANDROID_APK}" >&2; exit 1; }
  ADB_BIN="$(command -v adb || echo "${HOME}/Library/Android/sdk/platform-tools/adb")"
  [[ -x "${ADB_BIN}" ]] || { echo "ERROR: adb not found" >&2; exit 1; }
  "${ADB_BIN}" install -r "${ANDROID_APK}"
  "${ADB_BIN}" shell monkey -p "${BUNDLE_ID}" -c android.intent.category.LAUNCHER 1 >/dev/null
  sleep "${SETTLE_SECONDS}"
  ANDROID_PID="$("${ADB_BIN}" shell pidof -s "${BUNDLE_ID}" | tr -d '\r\n')"
  if [[ -z "${ANDROID_PID}" ]]; then
    echo "ERROR: Android process ${BUNDLE_ID} not running after ${SETTLE_SECONDS}s" >&2
    exit 1
  fi
  "${ADB_BIN}" exec-out screencap -p > "${EVIDENCE_DIR}/android-launch.png"
  "${ADB_BIN}" shell am force-stop "${BUNDLE_ID}" || true
  echo "ANDROID_SMOKE_OK: bundle=${BUNDLE_ID} pid=${ANDROID_PID} screenshot=${EVIDENCE_DIR}/android-launch.png"
fi
