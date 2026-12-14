//! `.sshx` format constants, manifest schema, resource limits, and entry-path validation.
//!
//! See `docs/BACKUP_FORMAT.md` for the normative description of the format.

use crate::BackupError;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Required file extension (without the dot) for Terbax backups.
pub const BACKUP_FILE_EXTENSION: &str = "sshx";

/// `format` identifier stored in every manifest.
pub const FORMAT_ID: &str = "terbax-sshx";

/// Content of the mandatory first `mimetype` entry.
pub const MIMETYPE: &str = "application/vnd.terbax.sshx";

/// Name of the mandatory first (stored, uncompressed) archive entry.
pub const MIMETYPE_ENTRY: &str = "mimetype";

/// Name of the manifest entry.
pub const MANIFEST_ENTRY: &str = "manifest.json";

/// Name of the encrypted payload entry inside encrypted archives.
pub const PAYLOAD_ENTRY: &str = "payload.enc";

/// Saved hosts entry.
pub const HOSTS_ENTRY: &str = "hosts.json";
/// Host groups entry.
pub const GROUPS_ENTRY: &str = "groups.json";
/// Application preferences entry.
pub const PREFERENCES_ENTRY: &str = "preferences.json";
/// SSH key metadata index entry.
pub const KEYS_INDEX_ENTRY: &str = "keys/index.json";
/// Directory prefix holding exported private keys.
pub const PRIVATE_KEYS_DIR: &str = "keys/private/";
/// Trusted known-host fingerprints entry.
pub const KNOWN_HOSTS_ENTRY: &str = "metadata/known_hosts.json";
/// Per-host connection profiles extension entry (forward-compatible with v1 readers).
pub const PROFILES_ENTRY: &str = "extensions/profiles.json";
/// Reusable command snippets extension entry (forward-compatible with v1 readers).
pub const SNIPPETS_ENTRY: &str = "extensions/snippets.json";
/// Prefix reserved for forward-compatible optional extensions (ignored by this reader).
pub const EXTENSIONS_DIR: &str = "extensions/";

/// Format version written by this build.
pub const FORMAT_VERSION: u32 = 1;

/// Highest `min_reader_version` this build can read.
pub const READER_VERSION: u32 = 1;

/// Schema version of each JSON data entry written by this build.
pub const ENTRY_SCHEMA_VERSION: u32 = 1;

/// Version of the encryption scheme described in [`EncryptionInfo`].
pub const ENCRYPTION_SCHEME_VERSION: u32 = 1;

/// Domain-separation prefix bound into the AEAD associated data of encrypted payloads.
pub(crate) const PAYLOAD_AAD_CONTEXT: &[u8] = b"terbax.sshx.payload.v1\0";

/// Minimum length (in characters) of a backup password.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// The ZIP local file header signature every `.sshx` file starts with.
pub(crate) const ZIP_LOCAL_HEADER_MAGIC: [u8; 4] = *b"PK\x03\x04";

/// Resource limits applied when reading untrusted backup archives.
///
/// All limits are enforced while reading (not only from declared header sizes), so
/// archives that lie about their sizes are rejected as soon as a limit is crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum size of the `.sshx` file itself.
    pub max_archive_bytes: u64,
    /// Maximum total decompressed size of all entries (per container layer).
    pub max_total_uncompressed_bytes: u64,
    /// Maximum decompressed size of any single entry.
    pub max_entry_bytes: u64,
    /// Maximum decompressed size of a single private key file.
    pub max_private_key_bytes: u64,
    /// Maximum decompressed size of `manifest.json`.
    pub max_manifest_bytes: u64,
    /// Maximum number of entries in an archive.
    pub max_entries: usize,
    /// Maximum Argon2id memory (KiB) accepted from an encrypted archive header.
    pub max_kdf_memory_kib: u32,
    /// Maximum Argon2id iterations accepted from an encrypted archive header.
    pub max_kdf_iterations: u32,
    /// Maximum Argon2id lanes accepted from an encrypted archive header.
    pub max_kdf_parallelism: u32,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 64 * 1024 * 1024,
            max_total_uncompressed_bytes: 128 * 1024 * 1024,
            max_entry_bytes: 32 * 1024 * 1024,
            max_private_key_bytes: 64 * 1024,
            max_manifest_bytes: 1024 * 1024,
            max_entries: 4096,
            max_kdf_memory_kib: 256 * 1024,
            max_kdf_iterations: 16,
            max_kdf_parallelism: 8,
        }
    }
}

/// What kind of export produced an archive (informational; drives preview wording).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    /// Everything: servers, groups, keys, settings, known hosts.
    Full,
    /// All saved servers (with referenced groups and key metadata).
    AllServers,
    /// A user-selected subset of servers.
    SelectedServers,
    /// Server groups (optionally with their member servers).
    Groups,
    /// SSH key metadata (optionally with private keys).
    SshKeys,
    /// Application settings only.
    Settings,
    /// Reusable command snippets only.
    Snippets,
    /// Any other combination.
    Custom,
    /// Written by a newer version with a kind this build does not know.
    #[serde(other)]
    Unknown,
}

impl ExportKind {
    /// Human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "Full backup",
            Self::AllServers => "All servers",
            Self::SelectedServers => "Selected servers",
            Self::Groups => "Server groups",
            Self::SshKeys => "SSH keys",
            Self::Settings => "Settings",
            Self::Snippets => "Command snippets",
            Self::Custom => "Custom export",
            Self::Unknown => "Backup",
        }
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Record counts and categories contained in a (decrypted) archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentsSummary {
    /// Export kind that produced the archive.
    pub kind: ExportKind,
    /// Number of saved hosts.
    pub hosts: usize,
    /// Number of host groups.
    pub groups: usize,
    /// Number of SSH key metadata records.
    pub keys: usize,
    /// Number of private keys included.
    pub private_keys: usize,
    /// Number of trusted known-host fingerprints.
    pub known_hosts: usize,
    /// Whether application preferences are included.
    pub preferences: bool,
    /// Number of per-host connection profiles included.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub profiles: usize,
    /// Number of reusable command snippets included.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub snippets: usize,
}

/// Descriptor of the encryption applied to `payload.enc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionInfo {
    /// Encryption scheme version ([`ENCRYPTION_SCHEME_VERSION`]).
    pub scheme_version: u32,
    /// Binary envelope format of the payload (`"TBX1"`).
    pub envelope: String,
    /// AEAD cipher (`"xchacha20-poly1305"`).
    pub cipher: String,
    /// Password KDF (`"argon2id"`).
    pub kdf: String,
    /// Argon2 version (`19` = v1.3).
    pub kdf_version: u32,
    /// Argon2id memory cost in KiB.
    pub kdf_memory_kib: u32,
    /// Argon2id iterations.
    pub kdf_iterations: u32,
    /// Argon2id lanes.
    pub kdf_parallelism: u32,
    /// Salt length in bytes (stored in the envelope header).
    pub salt_len: u32,
    /// Nonce length in bytes (stored in the envelope header).
    pub nonce_len: u32,
    /// Name of the encrypted payload entry.
    pub payload: String,
}

/// One data entry listed in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Archive-relative path.
    pub path: String,
    /// Uncompressed size in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256 digest of the uncompressed bytes (absent for `payload.enc`,
    /// which is authenticated by its AEAD tag instead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// `manifest.json`: identifies the format and describes every other entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Always [`FORMAT_ID`].
    pub format: String,
    /// Version of the writer's format.
    pub format_version: u32,
    /// Lowest reader version able to read this archive.
    pub min_reader_version: u32,
    /// Creation time (UTC Unix seconds).
    pub created_at: i64,
    /// Application that wrote the archive (e.g. `Terbax 0.1.0`).
    pub generator: String,
    /// Whether the data lives in an encrypted `payload.enc`.
    pub encrypted: bool,
    /// Encryption descriptor (present iff `encrypted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionInfo>,
    /// Contents summary (absent on the outer manifest of encrypted archives so that
    /// nothing about the contents is revealed without the password).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contents: Option<ContentsSummary>,
    /// Every entry except `mimetype` and `manifest.json`.
    pub entries: Vec<ManifestEntry>,
}

/// Validates that `path` names a `.sshx` file (case-insensitive extension check).
pub fn validate_backup_file_name(path: &Path) -> Result<(), BackupError> {
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(BACKUP_FILE_EXTENSION));
    let has_stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| !s.trim().is_empty());
    if ext_ok && has_stem {
        Ok(())
    } else {
        Err(BackupError::InvalidFileName(format!(
            "`{}` must be a file with the .{BACKUP_FILE_EXTENSION} extension",
            path.display()
        )))
    }
}

/// Validates an archive entry name: relative, `/`-separated, no `.`/`..` components,
/// no backslashes, drive letters, NUL or control characters, conservative charset.
pub(crate) fn validate_entry_path(name: &str) -> Result<(), BackupError> {
    let unsafe_entry = |why: &str| {
        Err(BackupError::UnsafeEntry(format!(
            "`{}`: {why}",
            name.escape_default()
        )))
    };
    if name.is_empty() {
        return unsafe_entry("empty entry name");
    }
    if name.len() > 200 {
        return unsafe_entry("entry name too long");
    }
    if name.starts_with('/') {
        return unsafe_entry("absolute path");
    }
    if name.contains('\\') {
        return unsafe_entry("backslash path separator");
    }
    if name.contains(':') {
        return unsafe_entry("drive letter or stream separator");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return unsafe_entry("disallowed characters");
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    for component in trimmed.split('/') {
        match component {
            "" => return unsafe_entry("empty path component"),
            "." | ".." => return unsafe_entry("path traversal component"),
            _ => {}
        }
    }
    Ok(())
}

/// Returns `true` if `path` is a well-formed private key entry name
/// (`keys/private/<digits>.key`).
pub(crate) fn is_private_key_entry(path: &str) -> bool {
    path.strip_prefix(PRIVATE_KEYS_DIR)
        .and_then(|rest| rest.strip_suffix(".key"))
        .is_some_and(|stem| {
            (1..=6).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_digit())
        })
}

/// Classification of a data entry path inside a plaintext (or decrypted) archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Hosts,
    Groups,
    Preferences,
    KeysIndex,
    PrivateKey,
    KnownHosts,
    Profiles,
    Snippets,
    Extension,
}

pub(crate) fn classify_data_entry(path: &str) -> Option<EntryKind> {
    match path {
        HOSTS_ENTRY => Some(EntryKind::Hosts),
        GROUPS_ENTRY => Some(EntryKind::Groups),
        PREFERENCES_ENTRY => Some(EntryKind::Preferences),
        KEYS_INDEX_ENTRY => Some(EntryKind::KeysIndex),
        KNOWN_HOSTS_ENTRY => Some(EntryKind::KnownHosts),
        PROFILES_ENTRY => Some(EntryKind::Profiles),
        SNIPPETS_ENTRY => Some(EntryKind::Snippets),
        p if is_private_key_entry(p) => Some(EntryKind::PrivateKey),
        p if p.starts_with(EXTENSIONS_DIR) && p.len() > EXTENSIONS_DIR.len() => {
            Some(EntryKind::Extension)
        }
        _ => None,
    }
}

/// Lower-case hex SHA-256 digest.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_paths_reject_traversal_and_absolute_names() {
        for bad in [
            "../evil",
            "keys/../../evil",
            "/etc/passwd",
            "C:/Windows/evil",
            "keys\\evil",
            "a//b",
            "./hosts.json",
            "hosts.json\0",
            "évil.json",
            "",
        ] {
            assert!(
                matches!(validate_entry_path(bad), Err(BackupError::UnsafeEntry(_))),
                "{bad:?} should be rejected"
            );
        }
        for good in [
            "hosts.json",
            "keys/index.json",
            "keys/private/0001.key",
            "keys/",
        ] {
            validate_entry_path(good).expect(good);
        }
    }

    #[test]
    fn private_key_entry_names_are_strict() {
        assert!(is_private_key_entry("keys/private/0001.key"));
        assert!(!is_private_key_entry("keys/private/../0001.key"));
        assert!(!is_private_key_entry("keys/private/abc.key"));
        assert!(!is_private_key_entry("keys/private/0001.pem"));
        assert!(!is_private_key_entry("keys/private/1234567.key"));
    }

    #[test]
    fn file_extension_is_validated() {
        validate_backup_file_name(Path::new("/tmp/backup.sshx")).expect("valid");
        validate_backup_file_name(Path::new("/tmp/BACKUP.SSHX")).expect("case-insensitive");
        for bad in [
            "/tmp/backup.zip",
            "/tmp/backup",
            "/tmp/.sshx",
            "/tmp/backup.sshx.zip",
        ] {
            assert!(validate_backup_file_name(Path::new(bad)).is_err(), "{bad}");
        }
    }
}
