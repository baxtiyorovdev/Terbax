#!/usr/bin/env bash
set -euo pipefail

# Build Rust shared libraries for Android ABIs via cargo-ndk and package APK/AAB with Gradle.
#
# Usage:
#   ./build_android.sh [debug|release] [abi...]
# Example:
#   ./build_android.sh debug arm64-v8a
#   ./build_android.sh release arm64-v8a armeabi-v7a x86_64

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
JNI_LIBS_DIR="${SCRIPT_DIR}/app/src/main/jniLibs"

PROFILE="${1:-debug}"
shift || true

if [[ $# -gt 0 ]]; then
    ABIS=("$@")
else
    ABIS=("arm64-v8a")
fi

CARGO_FLAGS=()
GRADLE_TASK="assembleDebug"
if [[ "${PROFILE}" == "release" ]]; then
    CARGO_FLAGS+=("--release")
    GRADLE_TASK="assembleRelease"
fi

if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "error: cargo-ndk is not installed (install with: cargo install cargo-ndk)" >&2
    exit 1
fi

NDK_ARGS=()
for abi in "${ABIS[@]}"; do
    NDK_ARGS+=("-t" "${abi}")
done

mkdir -p "${JNI_LIBS_DIR}"

if [[ -n "${ANDROID_HOME:-}" && -z "${ANDROID_JAR:-}" && -f "${ANDROID_HOME}/platforms/android-35/android.jar" ]]; then
    export ANDROID_JAR="${ANDROID_HOME}/platforms/android-35/android.jar"
fi

# Skia has no prebuilt binary for armeabi-v7a. Building it needs a libclang as new as the NDK.
NDK_LIBCLANG="${ANDROID_NDK_HOME:-}/toolchains/llvm/prebuilt/linux-x86_64/lib"
if [[ -z "${LIBCLANG_PATH:-}" && -f "${NDK_LIBCLANG}/libclang.so" ]]; then
    export LIBCLANG_PATH="${NDK_LIBCLANG}"
fi

echo "==> Building terbax-mobile (${PROFILE}) for Android ABIs: ${ABIS[*]}"
(
    cd "${REPO_ROOT}"
    cargo ndk "${NDK_ARGS[@]}" --platform 26 -o "${JNI_LIBS_DIR}" \
        build -p terbax-mobile --lib "${CARGO_FLAGS[@]}"
)

if [[ -x "${SCRIPT_DIR}/gradlew" ]]; then
    echo "==> Packaging Android APK via Gradle (${GRADLE_TASK})"
    (cd "${SCRIPT_DIR}" && ./gradlew "${GRADLE_TASK}")
elif command -v gradle >/dev/null 2>&1; then
    echo "==> Packaging Android APK via system gradle (${GRADLE_TASK})"
    (cd "${SCRIPT_DIR}" && gradle "${GRADLE_TASK}")
else
    echo "==> Native .so libraries built into ${JNI_LIBS_DIR}."
    echo "    Open ${SCRIPT_DIR} in Android Studio or run Gradle to assemble the APK."
fi
