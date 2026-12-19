#!/usr/bin/env bash
# Copies the NDK's libc++_shared.so into jniLibs/<abi>/ for every given ABI.
# libterbax_mobile.so links against it dynamically (see apps/mobile/build.rs),
# so it must ship inside the APK or the app crashes on launch.
#
# Usage: copy_libcxx.sh <jniLibs dir> <abi>...
set -euo pipefail

OUT_DIR="$1"
shift

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_NDK:-}}}"
if [[ -z "${NDK}" || ! -d "${NDK}" ]]; then
    echo "error: set ANDROID_NDK_HOME to the Android NDK directory" >&2
    exit 1
fi

SYSROOT_LIB="$(find "${NDK}/toolchains/llvm/prebuilt" -maxdepth 3 -type d -path '*/sysroot/usr' | head -n 1)/lib"

for abi in "$@"; do
    case "${abi}" in
        arm64-v8a) triple="aarch64-linux-android" ;;
        armeabi-v7a) triple="arm-linux-androideabi" ;;
        x86_64) triple="x86_64-linux-android" ;;
        x86) triple="i686-linux-android" ;;
        *) echo "error: unknown ABI ${abi}" >&2; exit 1 ;;
    esac
    src="${SYSROOT_LIB}/${triple}/libc++_shared.so"
    if [[ ! -f "${src}" ]]; then
        echo "error: ${src} not found" >&2
        exit 1
    fi
    mkdir -p "${OUT_DIR}/${abi}"
    cp -f "${src}" "${OUT_DIR}/${abi}/libc++_shared.so"
    echo "copied libc++_shared.so for ${abi}"
done
