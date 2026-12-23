//! Portable authenticated encrypted SSH key backup format.
//!
//! Backups are sealed with Argon2id + XChaCha20-Poly1305 (`TBX1` envelope with
//! domain separation `terbax.ssh-key-backup.v1`) and ASCII-armored as a PEM-like
//! text block (`TERBAX ENCRYPTED SSH KEY BACKUP`) so they can be stored safely
//! offline on removable media or synced without exposing plaintext private keys.

use crate::SshKeyError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use crypto::{CryptoError, KdfParams, SecretBytes, open_with_passphrase, seal_with_passphrase};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Domain-separation context bound into AEAD associated data for portable key backups.
const KEY_BACKUP_CONTEXT: &[u8] = b"terbax.ssh-key-backup.v1";

/// Armor header for portable encrypted SSH key backups.
pub const BACKUP_ARMOR_BEGIN: &str = "-----BEGIN TERBAX ENCRYPTED SSH KEY BACKUP-----";

/// Armor footer for portable encrypted SSH key backups.
pub const BACKUP_ARMOR_END: &str = "-----END TERBAX ENCRYPTED SSH KEY BACKUP-----";

/// Current backup payload schema version.
const BACKUP_PAYLOAD_VERSION: u32 = 1;

/// Plaintext payload serialized inside the authenticated encrypted backup envelope.
#[derive(Serialize, Deserialize)]
pub(crate) struct KeyBackupPayload {
    pub version: u32,
    pub label: String,
    pub public_key: String,
    pub private_key_pem: Option<String>,
    pub passphrase_protected: bool,
}

impl Drop for KeyBackupPayload {
    fn drop(&mut self) {
        if let Some(ref mut pem) = self.private_key_pem {
            pem.zeroize();
        }
    }
}

/// Seals a [`KeyBackupPayload`] into an ASCII-armored authenticated encrypted backup string.
pub(crate) fn seal_key_backup(
    payload: &KeyBackupPayload,
    backup_passphrase: &SecretBytes,
    kdf_params: KdfParams,
) -> Result<String, SshKeyError> {
    if backup_passphrase.is_empty() {
        return Err(SshKeyError::PassphraseRequired);
    }

    // Reserved up front: growing the buffer would leave copies of the key in memory.
    // An escaped character takes at most six bytes.
    let pem_len = payload.private_key_pem.as_ref().map_or(0, String::len);
    let size = (payload.label.len() + payload.public_key.len() + pem_len) * 6 + 256;
    let mut json = Zeroizing::new(Vec::with_capacity(size));
    serde_json::to_writer(&mut *json, payload).map_err(|err| {
        SshKeyError::InvalidFormat(format!("failed to serialize key backup payload: {err}"))
    })?;
    let sealed = seal_with_passphrase(backup_passphrase, &json, KEY_BACKUP_CONTEXT, kdf_params);

    let envelope = sealed?;
    let encoded = BASE64_STANDARD.encode(&envelope);

    let mut armored = String::with_capacity(
        BACKUP_ARMOR_BEGIN.len() + BACKUP_ARMOR_END.len() + encoded.len() + encoded.len() / 64 + 8,
    );
    armored.push_str(BACKUP_ARMOR_BEGIN);
    armored.push('\n');
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            armored.push_str(line);
            armored.push('\n');
        }
    }
    armored.push_str(BACKUP_ARMOR_END);
    armored.push('\n');

    Ok(armored)
}

/// Opens and authenticates an ASCII-armored portable SSH key backup.
pub(crate) fn open_key_backup(
    armored: &str,
    backup_passphrase: &SecretBytes,
) -> Result<KeyBackupPayload, SshKeyError> {
    if backup_passphrase.is_empty() {
        return Err(SshKeyError::PassphraseRequired);
    }

    let trimmed = armored.trim();
    let without_begin = trimmed.strip_prefix(BACKUP_ARMOR_BEGIN).ok_or_else(|| {
        SshKeyError::InvalidFormat("missing Terbax encrypted SSH key backup header".to_owned())
    })?;
    let body = without_begin
        .trim_end()
        .strip_suffix(BACKUP_ARMOR_END)
        .ok_or_else(|| {
            SshKeyError::InvalidFormat("missing Terbax encrypted SSH key backup footer".to_owned())
        })?;

    let compact_b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    if compact_b64.is_empty() {
        return Err(SshKeyError::InvalidFormat(
            "encrypted key backup body is empty".to_owned(),
        ));
    }

    let envelope = BASE64_STANDARD.decode(&compact_b64).map_err(|err| {
        SshKeyError::InvalidFormat(format!("corrupted base64 in encrypted key backup: {err}"))
    })?;

    let plaintext = open_with_passphrase(backup_passphrase, &envelope, KEY_BACKUP_CONTEXT)
        .map_err(|err| match err {
            CryptoError::AuthenticationFailed => SshKeyError::InvalidPassphrase,
            CryptoError::InvalidEnvelope(msg) => SshKeyError::InvalidFormat(msg),
            other => SshKeyError::Crypto(other),
        })?;

    let payload: KeyBackupPayload =
        serde_json::from_slice(plaintext.as_slice()).map_err(|err| {
            SshKeyError::InvalidFormat(format!(
                "corrupted encrypted key backup JSON payload: {err}"
            ))
        })?;

    if payload.version != BACKUP_PAYLOAD_VERSION {
        return Err(SshKeyError::InvalidFormat(format!(
            "unsupported encrypted key backup version: {}",
            payload.version
        )));
    }

    Ok(payload)
}
