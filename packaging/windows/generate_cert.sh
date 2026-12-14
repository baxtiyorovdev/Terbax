#!/usr/bin/env bash
set -euo pipefail

# Generates a self-signed Windows Authenticode code-signing certificate (.pfx + .cer)
# using OpenSSL on Linux or macOS.

SUBJECT="${TERBAX_WIN_CERT_SUBJECT:-/CN=Terbax/O=Terbax/C=US}"
VALID_DAYS="${TERBAX_WIN_CERT_DAYS:-1095}"
OUTPUT_DIR="${1:-packaging/certs/windows}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to generate a Windows code-signing certificate." >&2
    exit 1
fi

PFX_PASSWORD="${TERBAX_WIN_CERT_PASSWORD:-}"
if [ -z "${PFX_PASSWORD}" ]; then
    read -r -s -p "Enter password to protect terbax-codesign.pfx: " PFX_PASSWORD
    echo ""
    if [ -z "${PFX_PASSWORD}" ]; then
        echo "A non-empty password is required." >&2
        exit 1
    fi
fi

mkdir -p "${OUTPUT_DIR}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/codesign.cnf" <<EOF
[req]
default_bits = 4096
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_codesign

[dn]
CN = Terbax
O = Terbax
C = US

[v3_codesign]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

openssl req \
    -x509 \
    -newkey rsa:4096 \
    -sha256 \
    -days "${VALID_DAYS}" \
    -nodes \
    -subj "${SUBJECT}" \
    -config "${TMP_DIR}/codesign.cnf" \
    -keyout "${TMP_DIR}/codesign.key" \
    -out "${TMP_DIR}/codesign.pem"

PFX_PATH="${OUTPUT_DIR}/terbax-codesign.pfx"
CER_PATH="${OUTPUT_DIR}/terbax-codesign.cer"

openssl x509 -in "${TMP_DIR}/codesign.pem" -outform DER -out "${CER_PATH}"

export TERBAX_PFX_PASS="${PFX_PASSWORD}"
openssl pkcs12 -export \
    -inkey "${TMP_DIR}/codesign.key" \
    -in "${TMP_DIR}/codesign.pem" \
    -name "Terbax Code Signing" \
    -certpbe AES-256-CBC \
    -keypbe AES-256-CBC \
    -macalg SHA256 \
    -passout env:TERBAX_PFX_PASS \
    -out "${PFX_PATH}"
unset TERBAX_PFX_PASS

chmod 600 "${PFX_PATH}"

FINGERPRINT="$(openssl x509 -in "${TMP_DIR}/codesign.pem" -noout -fingerprint -sha256 | cut -d= -f2)"

echo ""
echo "Generated Windows self-signed Authenticode certificate:"
echo "  Private PFX : ${PFX_PATH}"
echo "  Public CER  : ${CER_PATH}"
echo "  SHA-256     : ${FINGERPRINT}"
echo ""
echo "Next steps for GitHub Actions secrets:"
echo "  1. Base64-encode the PFX (single line):"
echo "     base64 -w 0 '${PFX_PATH}'"
echo "  2. Configure GitHub repository secrets:"
echo "     - WINDOWS_CERT_PFX_BASE64 : (base64 output)"
echo "     - WINDOWS_CERT_PASSWORD   : (your chosen PFX password)"
