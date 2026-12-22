#!/usr/bin/env bash
# Installs the APK on a running emulator/device, launches it, opens each section and
# fails if the app process dies (crash) at any point. Leaves screenshots in out_dir.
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

alive() {
    if ! adb shell pidof "${PKG}" > /dev/null 2>&1; then
        echo "::error::${PKG} died: $1"
        status=1
        return 1
    fi
}

screenshot() {
    adb exec-out screencap -p > "${OUT}/$1.png" || true
}

# Opens every section of the bottom navigation bar, then leaves the app with Back.
check_navigation() {
    local size width height density y name index=0
    size="$(adb shell wm size | tail -n 1 | tr -d '\r' | awk '{print $NF}')"
    width="${size%x*}"
    height="${size#*x}"
    density="$(adb shell wm density | tail -n 1 | tr -d '\r' | awk '{print $NF}')"
    # 68 dp from the bottom is inside the bar with both gesture and button navigation.
    y=$((height - 68 * density / 160))
    for name in hosts files terminal snippets more; do
        adb shell input tap $((width * (2 * index + 1) / 10)) "${y}"
        sleep 2
        alive "after opening ${name}" || return
        screenshot "section-${name}"
        index=$((index + 1))
    done

    # The first Back returns to the first section, the next one leaves the app running.
    for _ in 1 2 3; do
        adb shell input keyevent KEYCODE_BACK
        sleep 1
    done
    alive "after Back" || return
    screenshot "after-back"
    adb shell am start -W -n "${PKG}/.MainActivity"
    sleep 3
    alive "after returning" || return
    screenshot "returned"
}

screenshot "screen"
if [ "${status}" -eq 0 ]; then
    check_navigation
fi

adb logcat -d > "${OUT}/logcat.txt" || true
adb logcat -d -b crash > "${OUT}/crash.txt" || true

echo "===== crash buffer ====="
cat "${OUT}/crash.txt"
echo "===== app / runtime log ====="
grep -E "AndroidRuntime|DEBUG|libc|terbax|Terbax|RustStdoutStderr|slint|ActivityManager.*${PKG}|F/|E/" "${OUT}/logcat.txt" | tail -n 300

if [ "${status}" -eq 0 ]; then
    echo "App started and opened every section: OK"
fi
exit "${status}"
