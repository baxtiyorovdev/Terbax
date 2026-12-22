#!/usr/bin/env bash
# Temporary end-to-end check against an SSH server on the CI host.
set -uo pipefail
APK="$1"; OUT="$2"; PKG=dev.terbax.mobile; mkdir -p "$OUT"
R=/srv/tbx
adb wait-for-device
adb shell 'while [ "$(getprop sys.boot_completed)" != "1" ]; do sleep 2; done'
adb shell wm size 1080x1920; adb shell wm density 443; adb shell wm size
H=1920
adb shell settings put secure show_ime_with_hard_keyboard 0
sleep 5; adb shell input keyevent 82; adb logcat -c
n=0
px() { echo $(( $1 * 443 / 160 )); }
top() { adb shell input tap "$(px "$1")" "$(px $(($2 + 28)))"; sleep "${3:-1.5}"; }
bot() { adb shell input tap "$(px "$1")" "$((H - $(px $2)))"; sleep "${3:-1.5}"; }
shot() { n=$((n+1)); adb exec-out screencap -p > "$OUT/$(printf %02d $n)-$1.png"; adb shell pidof $PKG >/dev/null || echo "!! DEAD at $1"; }
ok() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fi; }
focus() { adb shell dumpsys window | grep -m1 mCurrentFocus; }
adb install -r "$APK"
adb shell am start -W -n $PKG/.MainActivity; sleep 12; shot start
echo "== update"
bot 285 52 15; shot update; focus
ok "installer opened" 'adb shell dumpsys window | grep mCurrentFocus | grep -i "packageinstaller\|settings"'
adb shell input keyevent KEYCODE_BACK; sleep 2; shot after-installer
bot 100 52 2; shot dismissed; bot 39 24 1
echo "== connect"
top 305 30; shot form
top 195 119; adb shell input text srv
top 195 202; adb shell input text 10.0.2.2
top 120 285; adb shell input text tbx
top 210 365
top 150 442; adb shell input text tbxpass1; sleep 1; shot filled
top 305 30 3; shot saved
top 90 285 5
shot hostkey
bot 285 52 5; shot permission; focus
adb shell uiautomator dump /sdcard/u.xml >/dev/null; adb shell cat /sdcard/u.xml | grep -o 'text="Allow"[^>]*bounds="[^"]*"' | head -1
B=$(adb shell cat /sdcard/u.xml | grep -o 'text="Allow"[^>]*bounds="[^"]*"' | head -1 | grep -o '\[[0-9,]*\]' | tr -d '[]' | tr '\n' ',')
if [ -n "$B" ]; then IFS=, read -r a b c d _ <<< "$B"; adb shell input tap $(((a+c)/2)) $(((b+d)/2)); sleep 2; fi
shot terminal
top 195 300; adb shell input text "touch%s$R/typedx"; adb shell input keyevent 67; adb shell input keyevent 66; sleep 2; shot typed
ls -la $R; ok "typing and backspace" "test -e $R/typed"
echo "== background"
ok "foreground service" 'adb shell dumpsys activity services dev.terbax.mobile | grep "isForeground=true"'
ok "notification" 'adb shell dumpsys notification --noredact | grep "active connection"'
adb shell input keyevent KEYCODE_HOME; sleep 2
adb shell cmd statusbar expand-notifications; sleep 2; shot notification; adb shell cmd statusbar collapse
sleep 60; ok "still connected" 'ss -tnH state established "( sport = :22 )" | grep .'
adb shell am start -W -n $PKG/.MainActivity; sleep 3; shot returned
top 195 300; adb shell input text "touch%s$R/after"; adb shell input keyevent 66; sleep 2; ok "typing after return" "test -e $R/after"
echo "== theme change"
P1=$(adb shell pidof $PKG); C1=$(adb logcat -d | grep -c "android_main started")
adb shell cmd overlay enable com.android.internal.systemui.navbar.threebutton; sleep 3
adb shell cmd overlay enable com.android.theme.font.notoserifsource; sleep 3
adb shell cmd uimode night no; sleep 3; shot theme; adb shell cmd uimode night yes; sleep 2
adb shell cmd overlay disable com.android.internal.systemui.navbar.threebutton; adb shell cmd overlay enable com.android.internal.systemui.navbar.gestural; sleep 3
C2=$(adb logcat -d | grep -c "android_main started"); echo "starts $C1 -> $C2"
ok "not recreated" '[ $C1 = $C2 ]'
top 195 300; adb shell input text "touch%s$R/themed"; adb shell input keyevent 66; sleep 2; ok "typing after theme change" "test -e $R/themed"; rm -f $R/themed
echo "== soft keyboard"
adb shell settings put secure show_ime_with_hard_keyboard 1; sleep 1; bot 28 87 3; shot ime
adb shell input keyevent KEYCODE_BACK; sleep 2; shot ime-closed; focus
bot 28 87 3; shot ime2
key() { adb shell input tap "$(px "$1")" "$(px "$2")"; sleep 0.4; }
key 55 577; key 55 577; key 91 577; key 369 421; key 355 499; sleep 2; shot ime-typed; ls -la $R
ok "soft keyboard with backspace" "test -e $R/ime"
adb shell input keyevent KEYCODE_BACK; sleep 1
bot 39 24 2; top 150 96 3; shot search-focus
key 55 577; key 91 577; key 127 577; key 200 655; key 55 577; key 55 577; shot search-typed
top 60 96 2; shot search-tapped; key 127 577; sleep 1; shot search-middle; top 75 96 2; key 55 577; key 369 421; key 91 577; sleep 1; shot search-middle2
top 60 96 1; key 91 577; key 91 577; key 355 499; sleep 1; shot search-enter
kbd() { adb shell dumpsys input_method | grep -o "mInputShown=[a-z]*" | head -1; }
echo "== compose in a form"
kbd | grep -q true && { adb shell input keyevent KEYCODE_BACK; sleep 1; }
bot 273 39 2; top 305 30 2
for scale in 0 1; do
adb shell settings put global window_animation_scale $scale; adb shell settings put global transition_animation_scale $scale; adb shell settings put global animator_duration_scale $scale; sleep 1
top 195 119 3; key 55 577; key 91 577; ok "opens $scale" "kbd | grep true"
top 195 210 3; key 55 577; shot moved-$scale; ok "next field $scale" "kbd | grep true"
top 195 119 3; key 91 577; shot moved-back-$scale; ok "previous field $scale" "kbd | grep true"
top 60 119 3; shot tap-composing-$scale; ok "tap while composing $scale" "kbd | grep true"
kbd | grep -q true && { adb shell input keyevent KEYCODE_BACK; sleep 1; }
done
top 195 119 3; key 91 577
top 305 30 3; shot snip-saved
kbd | grep -q true && { adb shell input keyevent KEYCODE_BACK; sleep 1; }
adb shell settings put secure show_ime_with_hard_keyboard 0
echo "== files"
rm -f $R/typed $R/after
top 5 5 0; bot 117 39 2; shot files; top 195 128 4; shot listing
top 368 258 2; shot sheet; bot 195 244 5; shot downloaded
ok "download" 'adb shell cat /sdcard/Download/Terbax/hello.txt | grep hi-there'
top 368 198 2; bot 195 244 5; shot folder; ok "folder download" 'adb shell cat /sdcard/Download/Terbax/a-dir/inner.txt | grep inner'
adb shell ls -laR /sdcard/Download
sudo rm -f $R/hello.txt
bot 92 92 2; bot 195 100 5; shot picker; focus
adb shell input keyevent KEYCODE_BACK; sleep 2; shot picker-cancelled
bot 92 92 2; bot 195 100 5
adb shell uiautomator dump /sdcard/u.xml >/dev/null
B=$(adb shell cat /sdcard/u.xml | grep -o 'text="hello.txt"[^>]*bounds="[^"]*"' | head -1 | grep -o '\[[0-9,]*\]' | tr -d '[]' | tr '\n' ',')
echo "bounds $B"
if [ -n "$B" ]; then IFS=, read -r a b c d _ <<< "$B"; adb shell input tap $(((a+c)/2)) $(((b+d)/2)); sleep 5; fi
shot uploaded; ls -la $R; ok "upload" "sudo grep hi-there $R/hello.txt"
echo "== back and close"
bot 195 39 2; shot terminal2
for _ in 1 2 3; do adb shell input keyevent KEYCODE_BACK; sleep 1; done; shot after-back; focus
ok "service survives back" 'adb shell dumpsys activity services dev.terbax.mobile | grep "isForeground=true"'
adb shell am start -W -n $PKG/.MainActivity; sleep 2; shot home
bot 195 39 2; top 91 26 3; shot closed
ok "service stops" '! adb shell dumpsys activity services dev.terbax.mobile | grep "isForeground=true"'
bot 351 39; top 195 326 2; shot settings
adb logcat -d > "$OUT/logcat.txt"; adb logcat -d -b crash | grep -A25 "Process: dev.terbax" | head -60
grep -E "Terbax|AndroidRuntime" "$OUT/logcat.txt" | tail -60
