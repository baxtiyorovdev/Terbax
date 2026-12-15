#!/usr/bin/env bash
set -euo pipefail

# Generates a dedicated GPG release-signing key in an isolated temporary GNUPGHOME
# for signing Linux artifacts (.deb, .AppImage, .tar.gz) and SHA256SUMS.txt.

NAME="${TERBAX_GPG_NAME:-Terbax Release Signing}"
EMAIL="${TERBAX_GPG_EMAIL:-releases@terbax.dev}"
EXPIRE="${TERBAX_GPG_EXPIRE:-3y}"
OUTPUT_DIR="${1:-packaging/certs/linux}"

if ! command -v gpg >/dev/null 2>&1; then
    echo "gpg (GnuPG) is required to generate a Linux release signing key." >&2
    exit 1
fi

PASSPHRASE="${TERBAX_GPG_PASSPHRASE:-}"
if [ -z "${PASSPHRASE}" ]; then
    read -r -s -p "Enter passphrase to protect the GPG private key: " PASSPHRASE
    echo ""
    if [ -z "${PASSPHRASE}" ]; then
        echo "A non-empty passphrase is required." >&2
        exit 1
    fi
fi

mkdir -p "${OUTPUT_DIR}"
GNUPGHOME="$(mktemp -d)"
chmod 700 "${GNUPGHOME}"
export GNUPGHOME
trap 'rm -rf "${GNUPGHOME}"' EXIT

PASS_FILE="${GNUPGHOME}/passphrase"
printf '%s' "${PASSPHRASE}" > "${PASS_FILE}"
chmod 600 "${PASS_FILE}"

gpg --batch --pinentry-mode loopback --passphrase-file "${PASS_FILE}" --full-generate-key <<EOF
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: sign
Name-Real: ${NAME}
Name-Email: ${EMAIL}
Expire-Date: ${EXPIRE}
%commit
EOF

FPR="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')"
if [ -z "${FPR}" ]; then
    echo "Failed to determine generated GPG key fingerprint." >&2
    exit 1
fi

PUB_PATH="${OUTPUT_DIR}/terbax-release-public.asc"
PRIV_PATH="${OUTPUT_DIR}/terbax-release-private.asc"

gpg --armor --export "${FPR}" > "${PUB_PATH}"
gpg --batch --pinentry-mode loopback --passphrase-file "${PASS_FILE}" \
    --armor --export-secret-keys "${FPR}" > "${PRIV_PATH}"
chmod 600 "${PRIV_PATH}"

echo ""
echo "Generated Linux GPG release signing key:"
echo "  Fingerprint : ${FPR}"
echo "  Public key  : ${PUB_PATH}"
echo "  Private key : ${PRIV_PATH}"
echo ""
echo "Next steps for GitHub Actions secrets:"
echo "  Configure repository secrets in GitHub -> Settings -> Secrets and variables -> Actions:"
echo "    - LINUX_GPG_PRIVATE_KEY : (full contents of '${PRIV_PATH}')"
echo "    - LINUX_GPG_PASSPHRASE  : (your chosen passphrase)"
echo ""
echo "Optional: commit '${PUB_PATH}' or distribute it with releases so users can verify signatures:"
echo "  gpg --import terbax-release-key.asc"
echo "  gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt"
