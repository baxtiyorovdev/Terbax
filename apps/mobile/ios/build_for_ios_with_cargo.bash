#!/usr/bin/env bash
set -euo pipefail

# Xcode post-compile build script for Terbax iOS (based on Slint's official iOS template).
# Cross-compiles `apps/mobile` (`terbax-mobile`) for the selected iOS device or Simulator ABI
# and copies the resulting native executable into Xcode's app bundle.

BIN_NAME="${1:-terbax-mobile}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

export PATH="${HOME}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:${PATH}"
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"

if [[ "${PLATFORM_NAME:-iphonesimulator}" == "iphoneos" ]]; then
    RUST_TARGET="aarch64-apple-ios"
else
    if [[ "${ARCHS:-arm64}" == *"x86_64"* ]]; then
        RUST_TARGET="x86_64-apple-ios"
    else
        RUST_TARGET="aarch64-apple-ios-sim"
    fi
fi

CARGO_PROFILE_ARGS=()
PROFILE_DIR="debug"
if [[ "${CONFIGURATION:-Debug}" == "Release" ]]; then
    CARGO_PROFILE_ARGS+=("--release")
    PROFILE_DIR="release"
fi

echo "==> Building ${BIN_NAME} for ${RUST_TARGET} (${PROFILE_DIR})"
(
    cd "${REPO_ROOT}"
    cargo build -p terbax-mobile --bin "${BIN_NAME}" --target "${RUST_TARGET}" "${CARGO_PROFILE_ARGS[@]}"
)

BUILT_BIN="${REPO_ROOT}/target/${RUST_TARGET}/${PROFILE_DIR}/${BIN_NAME}"
if [[ ! -f "${BUILT_BIN}" ]]; then
    echo "error: expected Cargo output binary at ${BUILT_BIN}" >&2
    exit 1
fi

if [[ -n "${TARGET_BUILD_DIR:-}" && -n "${EXECUTABLE_PATH:-}" ]]; then
    mkdir -p "$(dirname "${TARGET_BUILD_DIR}/${EXECUTABLE_PATH}")"
    cp "${BUILT_BIN}" "${TARGET_BUILD_DIR}/${EXECUTABLE_PATH}"
    chmod +x "${TARGET_BUILD_DIR}/${EXECUTABLE_PATH}"
    echo "==> Installed iOS executable to ${TARGET_BUILD_DIR}/${EXECUTABLE_PATH}"
fi
