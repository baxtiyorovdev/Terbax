#!/usr/bin/env bash
# Installs the APK on a running emulator/device, launches it and fails if the
# app process dies (crash) within the observation window.
# Usage: smoke_test.sh <apk> [out_dir]
set -uo pipefail

APK="$1"
OUT="${2:-smoke-out}"
PKG="dev.terbax.mobile"
mkdir -p "${OUT}"

adb wait-for-device
adb shell 'while [ "$(getprop sys.boot_completed)" != "1" ]; do sleep 2; done'
adb shell input keyevent 82 || true
adb logcat -c || true

adb install -r -g "${APK}" || { echo "install failed"; exit 1; }
adb shell am start -W -n "${PKG}/.MainActivity"

status=0
for i in $(seq 1 30); do
    sleep 1
    if ! adb shell pidof "${PKG}" > /dev/null 2>&1; then
        echo "::error::${PKG} is not running after ${i}s (crash)"
        status=1
        break
    fi
done

adb shell screencap -p /sdcard/terbax.png && adb pull /sdcard/terbax.png "${OUT}/screen.png" || true
adb logcat -d > "${OUT}/logcat.txt" || true
adb logcat -d -b crash > "${OUT}/crash.txt" || true

echo "===== crash buffer ====="
cat "${OUT}/crash.txt"
echo "===== app / runtime log ====="
grep -E "AndroidRuntime|DEBUG|libc|terbax|Terbax|RustStdoutStderr|slint|ActivityManager.*${PKG}|F/|E/" "${OUT}/logcat.txt" | tail -n 300

if [ "${status}" -eq 0 ]; then
    echo "App is still running after 30s: OK"
fi
exit "${status}"
