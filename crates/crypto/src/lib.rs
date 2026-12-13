//! Cryptographic primitives, authenticated encryption, key derivation, and
//! zeroizing secret buffers for Terbax.
//!
//! # Security Design
//! - [`SecretBytes`] zeroes its backing buffer on drop via [`zeroize::ZeroizeOnDrop`]
//!   and always redacts its [`fmt::Debug`] representation.
//! - [`Argon2idKdf`] derives symmetric keys from user passphrases using Argon2id v1.3.
//! - [`XChaCha20Poly1305Cipher`] provides AEAD encryption with 256-bit keys and
//!   192-bit OS-CSPRNG nonces.
//! - [`seal_with_passphrase`] / [`open_with_passphrase`] implement a versioned,
//!   domain-separated authenticated envelope (`TBX1`) binding all header metadata
//!   (version, cipher, KDF parameters, salt, nonce, and purpose context) as AAD.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use core::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Magic prefix identifying Terbax authenticated encrypted envelopes.
pub const ENVELOPE_MAGIC: [u8; 4] = *b"TBX1";

/// Current envelope format version.
pub const ENVELOPE_VERSION: u8 = 1;

/// Length in bytes of symmetric AEAD keys (256 bits).
pub const SYMMETRIC_KEY_LEN: usize = 32;

/// Length in bytes of XChaCha20-Poly1305 nonces (192 bits).
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Length in bytes of Argon2id salts stored in sealed envelopes (256 bits).
pub const ENVELOPE_SALT_LEN: usize = 32;

/// Minimum accepted salt length for [`KeyDerivation`].
pub const MIN_SALT_LEN: usize = 16;

/// Fixed byte length of the `TBX1` envelope header:
/// 4 (magic) + 1 (version) + 1 (cipher) + 1 (kdf) + 1 (reserved)
/// + 4 (memory_kib) + 4 (iterations) + 4 (parallelism)
/// + 32 (salt) + 24 (nonce) = 76 bytes.
const ENVELOPE_HEADER_LEN: usize = 76;

/// Poly1305 authentication tag length in bytes.
const POLY1305_TAG_LEN: usize = 16;

/// Total bytes a `TBX1` envelope adds to a plaintext (header + authentication tag).
pub const ENVELOPE_OVERHEAD: usize = ENVELOPE_HEADER_LEN + POLY1305_TAG_LEN;

/// Maximum Argon2id memory accepted when opening untrusted envelopes (1 GiB)
/// to protect against denial-of-service from crafted headers.
const MAX_UNTRUSTED_MEMORY_KIB: u32 = 1_048_576;

/// Maximum Argon2id iterations accepted when opening untrusted envelopes.
const MAX_UNTRUSTED_ITERATIONS: u32 = 100;

/// Maximum Argon2id parallelism lanes accepted when opening untrusted envelopes.
const MAX_UNTRUSTED_PARALLELISM: u32 = 16;

/// Errors produced by cryptographic operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Input key material length did not satisfy algorithm requirements.
    #[error("invalid key material length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    /// Salt length was shorter than required for safe key derivation.
    #[error("invalid salt length: expected at least {min_expected} bytes, got {actual}")]
    InvalidSaltLength { min_expected: usize, actual: usize },

    /// Cryptographic or KDF parameters were invalid or out of safe bounds.
    #[error("invalid cryptographic parameters: {0}")]
    InvalidParameters(String),

    /// Sealed envelope structure, magic, or version was malformed or unsupported.
    #[error("invalid encrypted envelope: {0}")]
    InvalidEnvelope(String),

    /// Authenticated decryption or integrity verification failed (wrong key/passphrase or tampered data).
    #[error("authentication or integrity check failed")]
    AuthenticationFailed,

    /// Operating system CSPRNG failed to supply entropy.
    #[error("system random number generator failed: {0}")]
    RngFailure(String),

    /// Requested cryptographic operation is not yet implemented.
    #[error("cryptographic operation not yet implemented: {0}")]
    NotImplemented(&'static str),
}

/// Supported symmetric encryption algorithms for local vaults and portable backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    /// XChaCha20-Poly1305 authenticated encryption (default).
    XChaCha20Poly1305,
    /// AES-256-GCM authenticated encryption.
    Aes256Gcm,
}

impl CipherSuite {
    const fn to_wire_id(self) -> u8 {
        match self {
            Self::XChaCha20Poly1305 => 1,
            Self::Aes256Gcm => 2,
        }
    }

    fn from_wire_id(id: u8) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            other => Err(CryptoError::InvalidEnvelope(format!(
                "unsupported cipher suite id: {other}"
            ))),
        }
    }
}

/// Parameters controlling Argon2id password-based key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65,536 KiB = 64 MiB).
    pub memory_kib: u32,
    /// Iteration count (default: 3).
    pub iterations: u32,
    /// Parallelism lanes (default: 1).
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    /// Interactive desktop/mobile Argon2id profile (64 MiB, 3 iterations, 1 lane).
    #[must_use]
    pub const fn interactive() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }

    /// Lightweight parameters intended ONLY for fast automated unit tests.
    ///
    /// Never use these parameters for production user secrets.
    #[must_use]
    pub const fn fast_for_tests() -> Self {
        Self {
            memory_kib: 4_096,
            iterations: 1,
            parallelism: 1,
        }
    }

    /// Validates that parameters are within Argon2id and anti-DoS bounds.
    pub fn validate(self) -> Result<(), CryptoError> {
        if self.parallelism == 0 || self.parallelism > MAX_UNTRUSTED_PARALLELISM {
            return Err(CryptoError::InvalidParameters(format!(
                "parallelism must be between 1 and {MAX_UNTRUSTED_PARALLELISM}, got {}",
                self.parallelism
            )));
        }
        let min_memory = 8 * self.parallelism;
        if self.memory_kib < min_memory || self.memory_kib > MAX_UNTRUSTED_MEMORY_KIB {
            return Err(CryptoError::InvalidParameters(format!(
                "memory_kib must be between {min_memory} and {MAX_UNTRUSTED_MEMORY_KIB}, got {}",
                self.memory_kib
            )));
        }
        if self.iterations == 0 || self.iterations > MAX_UNTRUSTED_ITERATIONS {
            return Err(CryptoError::InvalidParameters(format!(
                "iterations must be between 1 and {MAX_UNTRUSTED_ITERATIONS}, got {}",
                self.iterations
            )));
        }
        Ok(())
    }
}

/// Opaque wrapper for sensitive byte buffers whose `Debug` output is always redacted
/// and whose memory is zeroed automatically on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    bytes: Vec<u8>,
}

impl SecretBytes {
    /// Wraps raw secret bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Wraps a UTF-8 secret string, consuming it into a zeroizing buffer.
    #[must_use]
    pub fn from_string(secret: String) -> Self {
        Self {
            bytes: secret.into_bytes(),
        }
    }

    /// Returns the underlying byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Attempts to view the secret bytes as UTF-8 text.
    pub fn as_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.bytes)
    }

    /// Returns the number of secret bytes stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if no bytes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Fills a freshly allocated vector of `len` bytes using the OS CSPRNG.
pub fn random_bytes(len: usize) -> Result<Vec<u8>, CryptoError> {
    let mut buf = vec![0_u8; len];
    getrandom::fill(&mut buf).map_err(|err| CryptoError::RngFailure(err.to_string()))?;
    Ok(buf)
}

/// Interface for deriving symmetric keys from a passphrase and salt.
pub trait KeyDerivation: Send + Sync {
    /// Derives `output_len` bytes of key material from `passphrase` and `salt`.
    fn derive_key(
        &self,
        passphrase: &SecretBytes,
        salt: &[u8],
        params: KdfParams,
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError>;
}

/// Argon2id v1.3 key derivation implementation.
#[derive(Debug, Default, Clone, Copy)]
pub struct Argon2idKdf;

impl KeyDerivation for Argon2idKdf {
    fn derive_key(
        &self,
        passphrase: &SecretBytes,
        salt: &[u8],
        params: KdfParams,
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        if salt.len() < MIN_SALT_LEN {
            return Err(CryptoError::InvalidSaltLength {
                min_expected: MIN_SALT_LEN,
                actual: salt.len(),
            });
        }
        if output_len == 0 {
            return Err(CryptoError::InvalidParameters(
                "derived key output length must be non-zero".to_owned(),
            ));
        }
        params.validate()?;

        let argon_params = Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(output_len),
        )
        .map_err(|err| CryptoError::InvalidParameters(err.to_string()))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
        let mut out = vec![0_u8; output_len];
        argon2
            .hash_password_into(passphrase.as_slice(), salt, &mut out)
            .map_err(|err| CryptoError::InvalidParameters(err.to_string()))?;

        Ok(SecretBytes::new(out))
    }
}

/// Interface for authenticated encryption and decryption of arbitrary payloads.
pub trait VaultCipher: Send + Sync {
    /// Returns the cipher suite implemented by this backend.
    fn suite(&self) -> CipherSuite;

    /// Encrypts `plaintext` with optional `associated_data`.
    fn encrypt(
        &self,
        key: &SecretBytes,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// Decrypts `ciphertext` with optional `associated_data`.
    fn decrypt(
        &self,
        key: &SecretBytes,
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
}

/// Authenticated encryption using XChaCha20-Poly1305 (256-bit key, 192-bit random nonce).
///
/// Ciphertext wire format is `nonce (24 bytes) || ciphertext || poly1305_tag (16 bytes)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct XChaCha20Poly1305Cipher;

impl XChaCha20Poly1305Cipher {
    fn encrypt_with_nonce(
        key: &SecretBytes,
        nonce_bytes: &[u8; XCHACHA_NONCE_LEN],
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut key_bytes: [u8; SYMMETRIC_KEY_LEN] =
            key.as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: SYMMETRIC_KEY_LEN,
                    actual: key.len(),
                })?;
        let key_arr = Key::from(key_bytes);
        key_bytes.zeroize();
        let cipher = XChaCha20Poly1305::new(&key_arr);
        let nonce = XNonce::from(*nonce_bytes);
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    fn decrypt_with_nonce(
        key: &SecretBytes,
        nonce_bytes: &[u8; XCHACHA_NONCE_LEN],
        ciphertext_with_tag: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut key_bytes: [u8; SYMMETRIC_KEY_LEN] =
            key.as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength {
                    expected: SYMMETRIC_KEY_LEN,
                    actual: key.len(),
                })?;
        let key_arr = Key::from(key_bytes);
        key_bytes.zeroize();
        let cipher = XChaCha20Poly1305::new(&key_arr);
        let nonce = XNonce::from(*nonce_bytes);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext_with_tag,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)
    }
}

impl VaultCipher for XChaCha20Poly1305Cipher {
    fn suite(&self) -> CipherSuite {
        CipherSuite::XChaCha20Poly1305
    }

    fn encrypt(
        &self,
        key: &SecretBytes,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut nonce_bytes = [0_u8; XCHACHA_NONCE_LEN];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|err| CryptoError::RngFailure(err.to_string()))?;

        let ciphertext = Self::encrypt_with_nonce(key, &nonce_bytes, plaintext, associated_data)?;
        let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt(
        &self,
        key: &SecretBytes,
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < XCHACHA_NONCE_LEN + POLY1305_TAG_LEN {
            return Err(CryptoError::AuthenticationFailed);
        }
        let nonce_bytes: [u8; XCHACHA_NONCE_LEN] = ciphertext[..XCHACHA_NONCE_LEN]
            .try_into()
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Self::decrypt_with_nonce(
            key,
            &nonce_bytes,
            &ciphertext[XCHACHA_NONCE_LEN..],
            associated_data,
        )
    }
}

/// Encrypts `plaintext` into a self-describing, authenticated `TBX1` binary envelope
/// protected by `passphrase` using Argon2id + XChaCha20-Poly1305.
///
/// `context` provides cryptographic domain separation (for example,
/// `b"terbax.secret-vault.v1"` vs `b"terbax.ssh-key-backup.v1"`). Both the entire
/// envelope header and `context` are authenticated as AEAD associated data.
pub fn seal_with_passphrase(
    passphrase: &SecretBytes,
    plaintext: &[u8],
    context: &[u8],
    kdf_params: KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidParameters(
            "passphrase must not be empty".to_owned(),
        ));
    }
    kdf_params.validate()?;

    let mut salt = [0_u8; ENVELOPE_SALT_LEN];
    getrandom::fill(&mut salt).map_err(|err| CryptoError::RngFailure(err.to_string()))?;

    let mut nonce = [0_u8; XCHACHA_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| CryptoError::RngFailure(err.to_string()))?;

    let derived_key = Argon2idKdf.derive_key(passphrase, &salt, kdf_params, SYMMETRIC_KEY_LEN)?;

    let mut header = Vec::with_capacity(ENVELOPE_HEADER_LEN);
    header.extend_from_slice(&ENVELOPE_MAGIC);
    header.push(ENVELOPE_VERSION);
    header.push(CipherSuite::XChaCha20Poly1305.to_wire_id());
    header.push(1); // KDF ID 1 = Argon2id v1.3
    header.push(0); // reserved
    header.extend_from_slice(&kdf_params.memory_kib.to_be_bytes());
    header.extend_from_slice(&kdf_params.iterations.to_be_bytes());
    header.extend_from_slice(&kdf_params.parallelism.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), ENVELOPE_HEADER_LEN);

    let mut aad = Vec::with_capacity(header.len() + context.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(context);

    let ciphertext =
        XChaCha20Poly1305Cipher::encrypt_with_nonce(&derived_key, &nonce, plaintext, &aad)?;

    let mut envelope = Vec::with_capacity(header.len() + ciphertext.len());
    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Non-secret metadata parsed from a `TBX1` envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeInfo {
    /// Envelope format version (currently [`ENVELOPE_VERSION`]).
    pub version: u8,
    /// AEAD cipher suite used for the payload.
    pub cipher: CipherSuite,
    /// Argon2id parameters recorded in the header.
    pub kdf_params: KdfParams,
    /// Total envelope length in bytes (header + ciphertext + tag).
    pub total_len: usize,
}

/// Parses and validates a `TBX1` envelope header without deriving keys or decrypting.
///
/// Useful for checking untrusted KDF parameters against caller-specific limits
/// (for example, tighter anti-DoS bounds for imported backups) before running
/// the expensive Argon2id derivation in [`open_with_passphrase`].
pub fn inspect_envelope(envelope: &[u8]) -> Result<EnvelopeInfo, CryptoError> {
    if envelope.len() < ENVELOPE_HEADER_LEN + POLY1305_TAG_LEN {
        return Err(CryptoError::InvalidEnvelope(
            "envelope is too short to contain header and authentication tag".to_owned(),
        ));
    }
    let header = &envelope[..ENVELOPE_HEADER_LEN];
    if header[0..4] != ENVELOPE_MAGIC {
        return Err(CryptoError::InvalidEnvelope(
            "missing TBX1 envelope magic header".to_owned(),
        ));
    }
    let version = header[4];
    if version != ENVELOPE_VERSION {
        return Err(CryptoError::InvalidEnvelope(format!(
            "unsupported envelope version: {version}"
        )));
    }
    let cipher = CipherSuite::from_wire_id(header[5])?;
    if header[6] != 1 {
        return Err(CryptoError::InvalidEnvelope(format!(
            "unsupported envelope KDF id: {}",
            header[6]
        )));
    }
    if header[7] != 0 {
        return Err(CryptoError::InvalidEnvelope(
            "non-zero reserved envelope header byte".to_owned(),
        ));
    }
    let kdf_params = KdfParams {
        memory_kib: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
        iterations: u32::from_be_bytes([header[12], header[13], header[14], header[15]]),
        parallelism: u32::from_be_bytes([header[16], header[17], header[18], header[19]]),
    };
    kdf_params.validate()?;
    Ok(EnvelopeInfo {
        version,
        cipher,
        kdf_params,
        total_len: envelope.len(),
    })
}

/// Opens and authenticates a `TBX1` binary envelope created by [`seal_with_passphrase`].
///
/// Returns [`CryptoError::InvalidEnvelope`] if the header is malformed or unsupported,
/// and [`CryptoError::AuthenticationFailed`] if the passphrase is incorrect, the context
/// does not match, or any byte of the header or ciphertext was modified.
pub fn open_with_passphrase(
    passphrase: &SecretBytes,
    envelope: &[u8],
    context: &[u8],
) -> Result<SecretBytes, CryptoError> {
    if envelope.len() < ENVELOPE_HEADER_LEN + POLY1305_TAG_LEN {
        return Err(CryptoError::InvalidEnvelope(
            "envelope is too short to contain header and authentication tag".to_owned(),
        ));
    }

    let header = &envelope[..ENVELOPE_HEADER_LEN];
    if header[0..4] != ENVELOPE_MAGIC {
        return Err(CryptoError::InvalidEnvelope(
            "missing TBX1 envelope magic header".to_owned(),
        ));
    }
    let version = header[4];
    if version != ENVELOPE_VERSION {
        return Err(CryptoError::InvalidEnvelope(format!(
            "unsupported envelope version: {version}"
        )));
    }
    let cipher_suite = CipherSuite::from_wire_id(header[5])?;
    if cipher_suite != CipherSuite::XChaCha20Poly1305 {
        return Err(CryptoError::InvalidEnvelope(format!(
            "unsupported envelope cipher suite: {cipher_suite:?}"
        )));
    }
    let kdf_id = header[6];
    if kdf_id != 1 {
        return Err(CryptoError::InvalidEnvelope(format!(
            "unsupported envelope KDF id: {kdf_id}"
        )));
    }
    if header[7] != 0 {
        return Err(CryptoError::InvalidEnvelope(
            "non-zero reserved envelope header byte".to_owned(),
        ));
    }

    let memory_kib = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    let iterations = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    let parallelism = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    let kdf_params = KdfParams {
        memory_kib,
        iterations,
        parallelism,
    };
    kdf_params.validate()?;

    let salt = &header[20..52];
    let nonce: [u8; XCHACHA_NONCE_LEN] = header[52..76]
        .try_into()
        .map_err(|_| CryptoError::InvalidEnvelope("invalid nonce slice".to_owned()))?;

    let derived_key = Argon2idKdf.derive_key(passphrase, salt, kdf_params, SYMMETRIC_KEY_LEN)?;

    let mut aad = Vec::with_capacity(header.len() + context.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(context);

    let plaintext = XChaCha20Poly1305Cipher::decrypt_with_nonce(
        &derived_key,
        &nonce,
        &envelope[ENVELOPE_HEADER_LEN..],
        &aad,
    )?;
    Ok(SecretBytes::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::{
        Argon2idKdf, CryptoError, KdfParams, KeyDerivation, SYMMETRIC_KEY_LEN, SecretBytes,
        VaultCipher, XChaCha20Poly1305Cipher, open_with_passphrase, seal_with_passphrase,
    };

    #[test]
    fn secret_bytes_debug_is_redacted() {
        let secret = SecretBytes::new(b"top-secret-passphrase".to_vec());
        let formatted = format!("{secret:?}");
        assert_eq!(formatted, "SecretBytes([REDACTED])");
        assert!(!formatted.contains("top-secret"));
    }

    #[test]
    fn argon2id_derives_deterministic_keys_and_rejects_short_salt() {
        let pass = SecretBytes::from_string("correct-horse-battery-staple".to_owned());
        let salt = b"0123456789abcdef";
        let params = KdfParams::fast_for_tests();

        let k1 = Argon2idKdf
            .derive_key(&pass, salt, params, SYMMETRIC_KEY_LEN)
            .expect("kdf succeeds");
        let k2 = Argon2idKdf
            .derive_key(&pass, salt, params, SYMMETRIC_KEY_LEN)
            .expect("kdf deterministic");
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), SYMMETRIC_KEY_LEN);

        let err = Argon2idKdf
            .derive_key(&pass, b"short", params, SYMMETRIC_KEY_LEN)
            .expect_err("short salt rejected");
        assert!(matches!(err, CryptoError::InvalidSaltLength { .. }));
    }

    #[test]
    fn xchacha20_poly1305_encrypt_decrypt_and_tamper_detection() {
        let key = SecretBytes::new(vec![0x42; SYMMETRIC_KEY_LEN]);
        let cipher = XChaCha20Poly1305Cipher;
        let plaintext = b"openssh private key payload";
        let aad = b"context-v1";

        let ct = cipher
            .encrypt(&key, plaintext, aad)
            .expect("encryption succeeds");
        assert_ne!(&ct[24..], plaintext);

        let pt = cipher.decrypt(&key, &ct, aad).expect("decryption succeeds");
        assert_eq!(pt, plaintext);

        // Wrong AAD fails authentication
        assert_eq!(
            cipher.decrypt(&key, &ct, b"wrong-context"),
            Err(CryptoError::AuthenticationFailed)
        );

        // Tampered ciphertext fails authentication
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            cipher.decrypt(&key, &tampered, aad),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong key length fails
        let bad_key = SecretBytes::new(vec![1, 2, 3]);
        assert!(matches!(
            cipher.encrypt(&bad_key, plaintext, aad),
            Err(CryptoError::InvalidKeyLength { .. })
        ));
    }

    #[test]
    fn sealed_envelope_roundtrip_wrong_passphrase_and_header_tamper() {
        let pass = SecretBytes::from_string("my-vault-passphrase".to_owned());
        let wrong_pass = SecretBytes::from_string("wrong-passphrase".to_owned());
        let ctx = b"terbax.test.envelope";
        let payload = b"sensitive-ssh-key-material";

        let envelope = seal_with_passphrase(&pass, payload, ctx, KdfParams::fast_for_tests())
            .expect("seal succeeds");

        let opened = open_with_passphrase(&pass, &envelope, ctx).expect("open succeeds");
        assert_eq!(opened.as_slice(), payload);

        // Wrong passphrase fails with AuthenticationFailed
        assert_eq!(
            open_with_passphrase(&wrong_pass, &envelope, ctx),
            Err(CryptoError::AuthenticationFailed)
        );

        // Wrong domain-separation context fails
        assert_eq!(
            open_with_passphrase(&pass, &envelope, b"different.context"),
            Err(CryptoError::AuthenticationFailed)
        );

        // Corrupted magic fails with InvalidEnvelope
        let mut bad_magic = envelope.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            open_with_passphrase(&pass, &bad_magic, ctx),
            Err(CryptoError::InvalidEnvelope(_))
        ));

        // Header inspection exposes only non-secret metadata.
        let info = super::inspect_envelope(&envelope).expect("inspect succeeds");
        assert_eq!(info.kdf_params, KdfParams::fast_for_tests());
        assert_eq!(info.cipher, super::CipherSuite::XChaCha20Poly1305);
        assert!(super::inspect_envelope(&bad_magic).is_err());

        // Tampered nonce inside header fails authentication (header is bound as AAD)
        let mut tampered_header = envelope.clone();
        tampered_header[60] ^= 0xFF;
        assert_eq!(
            open_with_passphrase(&pass, &tampered_header, ctx),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
