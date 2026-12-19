#!/usr/bin/env bash
# Fails if any packaged native library has unresolved C++ runtime symbols.
#
# Android's linker only resolves those at load time, so a library built with a
# libc++ that lacks a symbol links fine and then crashes the app on launch with
# `UnsatisfiedLinkError: cannot locate symbol "_ZNSt6__ndk1..."`. This happens
# when the prebuilt Skia binaries (skia-bindings) were compiled with a newer NDK
# than the one used to link libterbax_mobile.so.
#
# Usage: check_native_libs.sh <jniLibs dir>
set -euo pipefail

DIR="$1"
status=0
while IFS= read -r -d '' so; do
    if readelf -d "${so}" | grep -q 'NEEDED.*libc++_shared.so'; then
        continue
    fi
    missing="$(readelf -W --dyn-syms "${so}" \
        | awk '$7 == "UND" {print $8}' \
        | sed 's/@.*//' \
        | grep -E '^(_ZNSt|_ZSt|_ZNKSt|_Znw|_Zna|_ZdlPv|_ZdaPv|__cxa_|__gxx_)' \
        | grep -v -E '^__cxa_(atexit|finalize|thread_atexit_impl)$' || true)"
    if [[ -n "${missing}" ]]; then
        echo "::error::${so} has unresolved C++ symbols (NDK/libc++ mismatch):"
        echo "${missing}" | head -n 20
        status=1
    else
        echo "ok: ${so}"
    fi
done < <(find "${DIR}" -name '*.so' -print0)
exit "${status}"
