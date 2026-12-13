//! OpenSSH key generation, parsing, validation, SHA-256 fingerprinting,
//! and passphrase encryption/decryption built on the `ssh-key` crate.

use crate::{KeyAlgorithm, SshKeyError};
use crypto::SecretBytes;
use ssh_key::getrandom::SysRng;
use ssh_key::public::KeyData;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey, PublicKey};
use zeroize::Zeroize;

/// Minimum acceptable RSA modulus length in bits.
pub const MIN_RSA_KEY_BITS: u32 = 2048;

/// Validated metadata extracted from an OpenSSH public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPublicKey {
    /// Recognized secure SSH key algorithm.
    pub algorithm: KeyAlgorithm,
    /// Cryptographic key size in bits.
    pub key_bits: u32,
    /// Canonical OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// Canonical OpenSSH single-line public key encoding.
    pub public_key: String,
    /// Embedded OpenSSH public key comment (empty if omitted).
    pub comment: String,
}

/// Validated private key material ready for secure storage alongside its public metadata.
#[derive(Debug, Clone)]
pub struct ValidatedPrivateKey {
    /// Derived public key metadata and canonical SHA-256 fingerprint.
    pub public: ParsedPublicKey,
    /// Canonical OpenSSH PEM private key bytes (encrypted if `passphrase_protected == true`).
    pub stored_pem: SecretBytes,
    /// Whether `stored_pem` is encrypted with a user passphrase.
    pub passphrase_protected: bool,
}

/// Classifies a parsed [`PublicKey`] and rejects deprecated or weak key types.
fn classify_public_key(public: &PublicKey) -> Result<(KeyAlgorithm, u32), SshKeyError> {
    match public.key_data() {
        KeyData::Ed25519(_) => Ok((KeyAlgorithm::Ed25519, 256)),
        KeyData::Ecdsa(ecdsa) => match ecdsa.curve() {
            EcdsaCurve::NistP256 => Ok((KeyAlgorithm::EcdsaP256, 256)),
            EcdsaCurve::NistP384 => Ok((KeyAlgorithm::EcdsaP384, 384)),
            EcdsaCurve::NistP521 => Err(SshKeyError::UnsupportedKeyType(
                "ecdsa-sha2-nistp521 is not currently enabled".to_owned(),
            )),
        },
        KeyData::Rsa(rsa) => {
            let bits = rsa.key_size();
            if bits < MIN_RSA_KEY_BITS {
                return Err(SshKeyError::UnsupportedKeyType(format!(
                    "RSA key size {bits} bits is below the minimum secure size of {MIN_RSA_KEY_BITS} bits"
                )));
            }
            if bits >= 4096 {
                Ok((KeyAlgorithm::Rsa4096, bits))
            } else {
                Ok((KeyAlgorithm::Rsa2048, bits))
            }
        }
        KeyData::Dsa(_) => Err(SshKeyError::UnsupportedKeyType(
            "DSA (ssh-dss) keys are deprecated and insecure".to_owned(),
        )),
        other => Err(SshKeyError::UnsupportedKeyType(format!(
            "SSH key algorithm `{}` is not supported",
            other.algorithm()
        ))),
    }
}

/// Extracts [`ParsedPublicKey`] metadata from an already-parsed [`PublicKey`].
fn extract_public_metadata(public: &PublicKey) -> Result<ParsedPublicKey, SshKeyError> {
    let (algorithm, key_bits) = classify_public_key(public)?;
    let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();
    let encoded = public
        .to_openssh()
        .map_err(|err| SshKeyError::InvalidFormat(format!("failed to encode public key: {err}")))?;
    let comment = public.comment().to_string();

    Ok(ParsedPublicKey {
        algorithm,
        key_bits,
        fingerprint,
        public_key: encoded,
        comment,
    })
}

/// Parses and validates an OpenSSH public key line (e.g. `ssh-ed25519 AAAA... comment`).
///
/// Rejects private key PEM blocks, malformed input, and deprecated/weak key types.
pub fn parse_public_key(input: &str) -> Result<ParsedPublicKey, SshKeyError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(SshKeyError::InvalidFormat(
            "public key input is empty".to_owned(),
        ));
    }

    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") || upper.contains("-----BEGIN") {
        return Err(SshKeyError::InvalidFormat(
            "private key material was supplied where an OpenSSH public key was expected".to_owned(),
        ));
    }

    let public = PublicKey::from_openssh(trimmed).map_err(|err| {
        SshKeyError::InvalidFormat(format!("failed to parse OpenSSH public key: {err}"))
    })?;
    extract_public_metadata(&public)
}

/// Computes the canonical OpenSSH `SHA256:...` fingerprint of an OpenSSH public key string.
pub fn compute_sha256_fingerprint(openssh_public_key: &str) -> Result<String, SshKeyError> {
    Ok(parse_public_key(openssh_public_key)?.fingerprint)
}

/// Generates a new Ed25519 SSH keypair using the OS CSPRNG.
///
/// When `passphrase` is `Some` and non-empty, the returned OpenSSH private key PEM
/// is encrypted using OpenSSH's `bcrypt-pbkdf` + symmetric cipher protection.
pub fn generate_ed25519_keypair(
    comment: &str,
    passphrase: Option<&SecretBytes>,
) -> Result<ValidatedPrivateKey, SshKeyError> {
    let mut rng = UnwrapErr(SysRng);
    let mut private_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|err| {
        SshKeyError::InvalidFormat(format!("Ed25519 key generation failed: {err}"))
    })?;

    let clean_comment = comment.trim();
    if !clean_comment.is_empty() {
        private_key.set_comment(clean_comment);
    }

    let (stored_key, passphrase_protected) = match passphrase {
        Some(pass) if !pass.is_empty() => {
            let encrypted = private_key
                .encrypt(&mut rng, pass.as_slice())
                .map_err(|err| {
                    SshKeyError::InvalidFormat(format!(
                        "failed to encrypt generated private key: {err}"
                    ))
                })?;
            (encrypted, true)
        }
        _ => (private_key, false),
    };

    let public = extract_public_metadata(stored_key.public_key())?;
    let pem_zeroizing = stored_key.to_openssh(LineEnding::LF).map_err(|err| {
        SshKeyError::InvalidFormat(format!("failed to encode OpenSSH private key: {err}"))
    })?;
    let stored_pem = SecretBytes::new(pem_zeroizing.as_bytes().to_vec());

    Ok(ValidatedPrivateKey {
        public,
        stored_pem,
        passphrase_protected,
    })
}

/// Parses, validates, and verifies an existing OpenSSH private key.
///
/// # Passphrase Semantics
/// - If the imported key is **encrypted**:
///   - `passphrase = None` (or empty) returns [`SshKeyError::PassphraseRequired`].
///   - An incorrect passphrase returns [`SshKeyError::InvalidPassphrase`].
///   - A valid passphrase is verified by decrypting the keypair and validating the
///     underlying key algorithm/size; the stored PEM preserves encryption so the
///     private key remains passphrase-protected at rest.
/// - If the imported key is **unencrypted**:
///   - `passphrase = None` (or empty) stores the validated OpenSSH private key as-is
///     (`passphrase_protected = false`).
///   - `passphrase = Some(pass)` (non-empty) encrypts the imported key with `pass`
///     before storage (`passphrase_protected = true`).
pub fn parse_and_validate_private_key(
    pem: &SecretBytes,
    passphrase: Option<&SecretBytes>,
) -> Result<ValidatedPrivateKey, SshKeyError> {
    if pem.is_empty() {
        return Err(SshKeyError::InvalidFormat(
            "private key input is empty".to_owned(),
        ));
    }

    let parsed = PrivateKey::from_openssh(pem.as_slice()).map_err(|err| {
        SshKeyError::InvalidFormat(format!("invalid or corrupted OpenSSH private key: {err}"))
    })?;

    if parsed.is_encrypted() {
        let pass = match passphrase {
            Some(p) if !p.is_empty() => p,
            _ => return Err(SshKeyError::PassphraseRequired),
        };

        // Decrypt solely to verify the passphrase and validate the inner keypair integrity.
        let decrypted = parsed.decrypt(pass.as_slice()).map_err(|err| match err {
            ssh_key::Error::Crypto
            | ssh_key::Error::Encrypted
            | ssh_key::Error::FormatEncoding
            | ssh_key::Error::Encoding(_) => SshKeyError::InvalidPassphrase,
            other => SshKeyError::InvalidFormat(format!("failed to decrypt private key: {other}")),
        })?;

        let public = extract_public_metadata(decrypted.public_key())?;
        let canonical_encrypted = parsed.to_openssh(LineEnding::LF).map_err(|err| {
            SshKeyError::InvalidFormat(format!("failed to re-encode private key: {err}"))
        })?;
        let stored_pem = SecretBytes::new(canonical_encrypted.as_bytes().to_vec());

        Ok(ValidatedPrivateKey {
            public,
            stored_pem,
            passphrase_protected: true,
        })
    } else {
        let public = extract_public_metadata(parsed.public_key())?;
        let (final_key, passphrase_protected) = match passphrase {
            Some(pass) if !pass.is_empty() => {
                let mut rng = UnwrapErr(SysRng);
                let encrypted = parsed.encrypt(&mut rng, pass.as_slice()).map_err(|err| {
                    SshKeyError::InvalidFormat(format!("failed to encrypt imported key: {err}"))
                })?;
                (encrypted, true)
            }
            _ => (parsed, false),
        };

        let pem_zeroizing = final_key.to_openssh(LineEnding::LF).map_err(|err| {
            SshKeyError::InvalidFormat(format!("failed to encode OpenSSH private key: {err}"))
        })?;
        let stored_pem = SecretBytes::new(pem_zeroizing.as_bytes().to_vec());

        Ok(ValidatedPrivateKey {
            public,
            stored_pem,
            passphrase_protected,
        })
    }
}

/// Parses an OpenSSH private key PEM (passphrase-protected or not) **without decrypting it**
/// and returns its public metadata plus whether the key is passphrase-protected.
///
/// The OpenSSH container stores the public key in the clear, so this works for encrypted
/// keys without the passphrase. Used to validate private keys carried in backup archives
/// against their recorded fingerprints.
pub fn inspect_private_key_pem(pem: &SecretBytes) -> Result<(ParsedPublicKey, bool), SshKeyError> {
    if pem.is_empty() {
        return Err(SshKeyError::InvalidFormat(
            "private key input is empty".to_owned(),
        ));
    }
    let parsed = PrivateKey::from_openssh(pem.as_slice()).map_err(|err| {
        SshKeyError::InvalidFormat(format!("invalid or corrupted OpenSSH private key: {err}"))
    })?;
    let public = extract_public_metadata(parsed.public_key())?;
    Ok((public, parsed.is_encrypted()))
}

/// Unlocks a stored OpenSSH private key PEM, returning the decrypted OpenSSH PEM bytes.
pub fn unlock_private_key_pem(
    stored_pem: &SecretBytes,
    passphrase: Option<&SecretBytes>,
) -> Result<SecretBytes, SshKeyError> {
    let parsed = PrivateKey::from_openssh(stored_pem.as_slice()).map_err(|err| {
        SshKeyError::InvalidFormat(format!("stored private key is corrupted: {err}"))
    })?;

    let decrypted = if parsed.is_encrypted() {
        let pass = match passphrase {
            Some(p) if !p.is_empty() => p,
            _ => return Err(SshKeyError::PassphraseRequired),
        };
        parsed.decrypt(pass.as_slice()).map_err(|err| match err {
            ssh_key::Error::Crypto
            | ssh_key::Error::Encrypted
            | ssh_key::Error::FormatEncoding
            | ssh_key::Error::Encoding(_) => SshKeyError::InvalidPassphrase,
            other => SshKeyError::InvalidFormat(format!("failed to decrypt private key: {other}")),
        })?
    } else {
        parsed
    };

    let pem_zeroizing = decrypted.to_openssh(LineEnding::LF).map_err(|err| {
        SshKeyError::InvalidFormat(format!("failed to encode decrypted private key: {err}"))
    })?;
    let mut bytes = pem_zeroizing.as_bytes().to_vec();
    let result = SecretBytes::new(bytes.clone());
    bytes.zeroize();
    Ok(result)
}

/// Verifies `passphrase` against a stored OpenSSH private key PEM without returning key bytes.
pub fn verify_private_key_passphrase(
    stored_pem: &SecretBytes,
    passphrase: Option<&SecretBytes>,
) -> Result<(), SshKeyError> {
    let _unlocked = unlock_private_key_pem(stored_pem, passphrase)?;
    Ok(())
}

/// Re-encrypts a stored OpenSSH private key PEM with a new passphrase (or removes
/// passphrase protection when `new_passphrase` is `None`/empty).
pub fn reencrypt_private_key_pem(
    stored_pem: &SecretBytes,
    current_passphrase: Option<&SecretBytes>,
    new_passphrase: Option<&SecretBytes>,
) -> Result<(SecretBytes, bool), SshKeyError> {
    let unlocked_pem = unlock_private_key_pem(stored_pem, current_passphrase)?;
    let decrypted = PrivateKey::from_openssh(unlocked_pem.as_slice()).map_err(|err| {
        SshKeyError::InvalidFormat(format!("failed to parse unlocked private key: {err}"))
    })?;

    let (reencoded_key, protected) = match new_passphrase {
        Some(new_pass) if !new_pass.is_empty() => {
            let mut rng = UnwrapErr(SysRng);
            let encrypted = decrypted
                .encrypt(&mut rng, new_pass.as_slice())
                .map_err(|err| {
                    SshKeyError::InvalidFormat(format!("failed to encrypt private key: {err}"))
                })?;
            (encrypted, true)
        }
        _ => (decrypted, false),
    };

    let pem_zeroizing = reencoded_key.to_openssh(LineEnding::LF).map_err(|err| {
        SshKeyError::InvalidFormat(format!("failed to encode re-encrypted private key: {err}"))
    })?;
    Ok((
        SecretBytes::new(pem_zeroizing.as_bytes().to_vec()),
        protected,
    ))
}
