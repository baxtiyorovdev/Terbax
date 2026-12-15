#!/usr/bin/env bash
set -euo pipefail

# Creates detached ASCII-armored GPG signatures (.asc) for one or more files.
# Reads private key from LINUX_GPG_PRIVATE_KEY (ASCII-armored or base64-encoded)
# and passphrase from LINUX_GPG_PASSPHRASE (optional if key has no passphrase).
#
# Usage:
#   sign_artifacts.sh [--export-pubkey <path>] <file1> [file2 ...]

EXPORT_PUBKEY=""
FILES=()

while [ $# -gt 0 ]; do
    case "$1" in
        --export-pubkey)
            EXPORT_PUBKEY="$2"
            shift 2
            ;;
        --)
            shift
            FILES+=("$@")
            break
            ;;
        -*)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
        *)
            FILES+=("$1")
            shift
            ;;
    esac
done

if [ "${#FILES[@]}" -eq 0 ] && [ -z "${EXPORT_PUBKEY}" ]; then
    echo "Usage: $0 [--export-pubkey <path>] <file1> [file2 ...]" >&2
    exit 2
fi

if [ -z "${LINUX_GPG_PRIVATE_KEY:-}" ]; then
    echo "LINUX_GPG_PRIVATE_KEY is not set." >&2
    exit 1
fi

GNUPGHOME="$(mktemp -d)"
chmod 700 "${GNUPGHOME}"
export GNUPGHOME
trap 'rm -rf "${GNUPGHOME}"' EXIT

KEY_FILE="${GNUPGHOME}/private.key"
if printf '%s' "${LINUX_GPG_PRIVATE_KEY}" | grep -q "BEGIN PGP PRIVATE KEY BLOCK"; then
    printf '%s\n' "${LINUX_GPG_PRIVATE_KEY}" > "${KEY_FILE}"
else
    printf '%s' "${LINUX_GPG_PRIVATE_KEY}" | base64 --decode > "${KEY_FILE}"
fi
chmod 600 "${KEY_FILE}"

PASS_ARGS=(--batch --yes --pinentry-mode loopback)
if [ -n "${LINUX_GPG_PASSPHRASE:-}" ]; then
    PASS_FILE="${GNUPGHOME}/passphrase"
    printf '%s' "${LINUX_GPG_PASSPHRASE}" > "${PASS_FILE}"
    chmod 600 "${PASS_FILE}"
    PASS_ARGS+=(--passphrase-file "${PASS_FILE}")
fi

gpg "${PASS_ARGS[@]}" --import "${KEY_FILE}" >/dev/null

FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')"
if [ -z "${FPR}" ]; then
    echo "No secret GPG key found after import." >&2
    exit 1
fi

if [ -n "${EXPORT_PUBKEY}" ]; then
    mkdir -p "$(dirname "${EXPORT_PUBKEY}")"
    gpg --armor --export "${FPR}" > "${EXPORT_PUBKEY}"
    echo "Exported GPG public key to ${EXPORT_PUBKEY} (fingerprint: ${FPR})"
fi

for target in "${FILES[@]}"; do
    if [ ! -f "${target}" ]; then
        echo "Artifact not found: ${target}" >&2
        exit 1
    fi
    sig="${target}.asc"
    rm -f "${sig}"
    gpg "${PASS_ARGS[@]}" \
        --local-user "${FPR}" \
        --digest-algo SHA512 \
        --armor \
        --detach-sign \
        --output "${sig}" \
        "${target}"
    gpg --batch --verify "${sig}" "${target}" >/dev/null 2>&1
    echo "Signed and verified: ${sig}"
done
