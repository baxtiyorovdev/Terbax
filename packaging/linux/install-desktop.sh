#!/usr/bin/env bash
set -euo pipefail

# Installs the Terbax desktop entry and hicolor icons for the current user.
# Works both from a portable .tar.gz release directory and from the repository root.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -x "${SCRIPT_DIR}/terbax" ]; then
    BIN_PATH="${SCRIPT_DIR}/terbax"
    DESKTOP_SRC="${SCRIPT_DIR}/terbax.desktop"
    ICONS_DIR="${SCRIPT_DIR}/icons"
elif [ -f "${SCRIPT_DIR}/terbax.desktop" ]; then
    REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
    BIN_PATH="$(command -v terbax || echo "${REPO_ROOT}/target/release/terbax")"
    DESKTOP_SRC="${SCRIPT_DIR}/terbax.desktop"
    ICONS_DIR="${REPO_ROOT}/apps/desktop/assets/icons"
else
    echo "Could not locate terbax.desktop next to this script." >&2
    exit 1
fi

XDG_DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
APPS_DIR="${XDG_DATA_HOME}/applications"
HICOLOR_DIR="${XDG_DATA_HOME}/icons/hicolor"

mkdir -p "${APPS_DIR}"

for sz in 16 32 48 64 128 256 512; do
    src_png="${ICONS_DIR}/terbax-${sz}.png"
    if [ -f "${src_png}" ]; then
        dst_dir="${HICOLOR_DIR}/${sz}x${sz}/apps"
        mkdir -p "${dst_dir}"
        install -m 0644 "${src_png}" "${dst_dir}/terbax.png"
    fi
done

for svg_candidate in "${ICONS_DIR}/terbax.svg" "${ICONS_DIR}/app-icon.svg"; do
    if [ -f "${svg_candidate}" ]; then
        mkdir -p "${HICOLOR_DIR}/scalable/apps"
        install -m 0644 "${svg_candidate}" "${HICOLOR_DIR}/scalable/apps/terbax.svg"
        break
    fi
done

if [ ! -f "${HICOLOR_DIR}/256x256/apps/terbax.png" ] && [ -f "${SCRIPT_DIR}/terbax.png" ]; then
    mkdir -p "${HICOLOR_DIR}/256x256/apps"
    install -m 0644 "${SCRIPT_DIR}/terbax.png" "${HICOLOR_DIR}/256x256/apps/terbax.png"
fi

sed "s|^Exec=.*|Exec=${BIN_PATH}|" "${DESKTOP_SRC}" | tr -d '\r' > "${APPS_DIR}/terbax.desktop"
chmod 0644 "${APPS_DIR}/terbax.desktop"

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "${HICOLOR_DIR}" || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "${APPS_DIR}" || true
fi

echo "Installed Terbax desktop entry (${APPS_DIR}/terbax.desktop) and icons (${HICOLOR_DIR})."
