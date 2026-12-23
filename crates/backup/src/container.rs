//! Hardened ZIP container reader/writer for `.sshx` archives.
//!
//! The reader never extracts anything to disk: entries are read into memory after
//! validating their names, types, compression methods, and sizes against
//! [`ArchiveLimits`]. Limits are enforced on the bytes actually decompressed, so
//! archives with forged size headers (zip bombs) are rejected early.

use crate::BackupError;
use crate::format::{
    ArchiveLimits, FORMAT_ID, MANIFEST_ENTRY, MIMETYPE, MIMETYPE_ENTRY, Manifest, READER_VERSION,
    ZIP_LOCAL_HEADER_MAGIC, is_private_key_entry, sha256_hex, validate_entry_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

/// A validated, fully-read archive layer.
#[derive(Debug)]
pub(crate) struct Container {
    /// Parsed manifest.
    pub manifest: Manifest,
    /// Exact manifest bytes (bound into AEAD associated data for encrypted archives).
    pub manifest_bytes: Vec<u8>,
    /// Data entries (everything except `mimetype`, `manifest.json`, and directories).
    pub entries: BTreeMap<String, Vec<u8>>,
}

/// Data entry to be written into a container.
pub(crate) struct OutEntry {
    pub path: String,
    pub bytes: Vec<u8>,
    pub compress: bool,
}

impl Drop for OutEntry {
    fn drop(&mut self) {
        // Entries may hold private key PEM bytes or plaintext payloads.
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

fn zip_options(compress: bool) -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(if compress {
            CompressionMethod::Deflated
        } else {
            CompressionMethod::Stored
        })
        // Fixed timestamps keep archives free of incidental metadata.
        .last_modified_time(DateTime::DEFAULT)
        .unix_permissions(0o600)
}

fn zip_write_err(err: impl std::fmt::Display) -> BackupError {
    BackupError::InvalidArchive(format!("failed to write archive: {err}"))
}

/// Serializes a container: `mimetype` (stored), `manifest.json`, then `entries` in order.
pub(crate) fn write_container(
    manifest_bytes: &[u8],
    entries: &[OutEntry],
) -> Result<Vec<u8>, BackupError> {
    // Reserved up front: growing the buffer would leave copies of private keys in memory.
    // Headers take under 256 bytes per entry besides its path, which is stored twice.
    let size: usize = entries
        .iter()
        .map(|entry| entry.bytes.len() + entry.path.len() * 2 + 256)
        .sum();
    let buffer = Vec::with_capacity(size + manifest_bytes.len() + 1024);
    let mut zip = ZipWriter::new(Cursor::new(buffer));
    zip.start_file(MIMETYPE_ENTRY, zip_options(false))
        .map_err(zip_write_err)?;
    zip.write_all(MIMETYPE.as_bytes()).map_err(zip_write_err)?;
    zip.start_file(MANIFEST_ENTRY, zip_options(true))
        .map_err(zip_write_err)?;
    zip.write_all(manifest_bytes).map_err(zip_write_err)?;
    for entry in entries {
        validate_entry_path(&entry.path)?;
        zip.start_file(entry.path.as_str(), zip_options(entry.compress))
            .map_err(zip_write_err)?;
        zip.write_all(&entry.bytes).map_err(zip_write_err)?;
    }
    let cursor = zip.finish().map_err(zip_write_err)?;
    Ok(cursor.into_inner())
}

/// Reads and validates one container layer from untrusted bytes.
pub(crate) fn read_container(
    bytes: &[u8],
    limits: &ArchiveLimits,
) -> Result<Container, BackupError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limits.max_archive_bytes {
        return Err(BackupError::LimitExceeded(format!(
            "archive is {} bytes; the maximum is {} bytes",
            bytes.len(),
            limits.max_archive_bytes
        )));
    }
    if bytes.len() < 4 || bytes[..4] != ZIP_LOCAL_HEADER_MAGIC {
        return Err(BackupError::NotABackup(
            "missing .sshx container signature".to_owned(),
        ));
    }

    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| BackupError::InvalidArchive(format!("unreadable container: {err}")))?;
    if archive.is_empty() {
        return Err(BackupError::NotABackup("archive is empty".to_owned()));
    }
    if archive.len() > limits.max_entries {
        return Err(BackupError::LimitExceeded(format!(
            "archive has {} entries; the maximum is {}",
            archive.len(),
            limits.max_entries
        )));
    }

    let mut total: u64 = 0;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for index in 0..archive.len() {
        let mut file = archive.by_index(index).map_err(|err| {
            BackupError::InvalidArchive(format!("unreadable entry #{index}: {err}"))
        })?;
        let name = file
            .name()
            .map_err(|_| BackupError::UnsafeEntry(format!("entry #{index} has a non-UTF-8 name")))?
            .into_owned();
        validate_entry_path(&name)?;
        if !seen.insert(name.clone()) {
            return Err(BackupError::InvalidArchive(format!(
                "duplicate entry `{name}`"
            )));
        }
        if file.encrypted() {
            return Err(BackupError::UnsafeEntry(format!(
                "`{name}` uses ZIP-level encryption, which .sshx never uses"
            )));
        }
        if file.is_symlink() {
            return Err(BackupError::UnsafeEntry(format!(
                "`{name}` is a symbolic link"
            )));
        }
        if !matches!(
            file.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) {
            return Err(BackupError::InvalidArchive(format!(
                "`{name}` uses an unsupported compression method"
            )));
        }

        if index == 0 && name != MIMETYPE_ENTRY {
            return Err(BackupError::NotABackup(
                "first entry must be `mimetype`".to_owned(),
            ));
        }

        if file.is_dir() {
            if !name.ends_with('/') || file.size() != 0 {
                return Err(BackupError::UnsafeEntry(format!(
                    "`{name}` is a malformed directory entry"
                )));
            }
            continue;
        }
        if name.ends_with('/') {
            return Err(BackupError::UnsafeEntry(format!(
                "`{name}` is a file with a directory name"
            )));
        }

        let limit = if name == MIMETYPE_ENTRY {
            64
        } else if name == MANIFEST_ENTRY {
            limits.max_manifest_bytes
        } else if is_private_key_entry(&name) {
            limits.max_private_key_bytes
        } else {
            limits.max_entry_bytes
        };
        if file.size() > limit {
            return Err(BackupError::LimitExceeded(format!(
                "`{name}` declares {} bytes; the maximum is {limit} bytes",
                file.size()
            )));
        }

        let mut data = Vec::new();
        (&mut file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|err| BackupError::InvalidArchive(format!("`{name}` is corrupted: {err}")))?;
        let read_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if read_len > limit {
            return Err(BackupError::LimitExceeded(format!(
                "`{name}` decompresses beyond {limit} bytes"
            )));
        }
        if read_len != file.size() {
            return Err(BackupError::InvalidArchive(format!(
                "`{name}` size does not match its header"
            )));
        }
        total = total.saturating_add(read_len);
        if total > limits.max_total_uncompressed_bytes {
            return Err(BackupError::LimitExceeded(format!(
                "archive decompresses beyond {} bytes",
                limits.max_total_uncompressed_bytes
            )));
        }

        if name == MIMETYPE_ENTRY {
            if index != 0
                || file.compression() != CompressionMethod::Stored
                || data != MIMETYPE.as_bytes()
            {
                return Err(BackupError::NotABackup(
                    "invalid `mimetype` entry".to_owned(),
                ));
            }
            continue;
        }
        files.insert(name, data);
    }

    let manifest_bytes = files
        .remove(MANIFEST_ENTRY)
        .ok_or_else(|| BackupError::InvalidArchive("missing manifest.json".to_owned()))?;
    let manifest = parse_manifest(&manifest_bytes)?;
    verify_entries_against_manifest(&manifest, &files)?;

    Ok(Container {
        manifest,
        manifest_bytes,
        entries: files,
    })
}

fn parse_manifest(bytes: &[u8]) -> Result<Manifest, BackupError> {
    // Check the format identifier first so non-Terbax JSON gets a clear error.
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|err| BackupError::InvalidJson {
            entry: MANIFEST_ENTRY.to_owned(),
            reason: err.to_string(),
        })?;
    if value.get("format").and_then(serde_json::Value::as_str) != Some(FORMAT_ID) {
        return Err(BackupError::NotABackup(format!(
            "manifest format is not `{FORMAT_ID}`"
        )));
    }
    if let Some(min_reader) = value
        .get("min_reader_version")
        .and_then(serde_json::Value::as_u64)
        && min_reader > u64::from(READER_VERSION)
    {
        return Err(BackupError::UnsupportedVersion {
            found: u32::try_from(min_reader).unwrap_or(u32::MAX),
            supported: READER_VERSION,
        });
    }
    let manifest: Manifest =
        serde_json::from_value(value).map_err(|err| BackupError::InvalidJson {
            entry: MANIFEST_ENTRY.to_owned(),
            reason: err.to_string(),
        })?;
    if manifest.format_version == 0
        || manifest.min_reader_version == 0
        || manifest.min_reader_version > manifest.format_version
    {
        return Err(BackupError::InvalidArchive(format!(
            "inconsistent manifest versions (format {}, min reader {})",
            manifest.format_version, manifest.min_reader_version
        )));
    }
    if manifest.encrypted != manifest.encryption.is_some() {
        return Err(BackupError::InvalidArchive(
            "manifest encryption flag and descriptor disagree".to_owned(),
        ));
    }
    if manifest.created_at < 0 {
        return Err(BackupError::InvalidArchive(
            "manifest creation time is negative".to_owned(),
        ));
    }
    Ok(manifest)
}

fn verify_entries_against_manifest(
    manifest: &Manifest,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), BackupError> {
    let mut listed = BTreeSet::new();
    for entry in &manifest.entries {
        validate_entry_path(&entry.path)?;
        if entry.path == MANIFEST_ENTRY || entry.path == MIMETYPE_ENTRY {
            return Err(BackupError::InvalidArchive(format!(
                "manifest must not list `{}`",
                entry.path
            )));
        }
        if !listed.insert(entry.path.as_str()) {
            return Err(BackupError::InvalidArchive(format!(
                "manifest lists `{}` twice",
                entry.path
            )));
        }
        let data = files.get(&entry.path).ok_or_else(|| {
            BackupError::InvalidArchive(format!(
                "`{}` is listed in the manifest but missing",
                entry.path
            ))
        })?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) != entry.size {
            return Err(BackupError::IntegrityCheckFailed(format!(
                "`{}` size differs from the manifest",
                entry.path
            )));
        }
        if let Some(expected) = &entry.sha256 {
            if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BackupError::InvalidArchive(format!(
                    "`{}` has a malformed SHA-256 digest",
                    entry.path
                )));
            }
            if !sha256_hex(data).eq_ignore_ascii_case(expected) {
                return Err(BackupError::IntegrityCheckFailed(format!(
                    "`{}` SHA-256 digest mismatch",
                    entry.path
                )));
            }
        }
    }
    if let Some(unlisted) = files.keys().find(|p| !listed.contains(p.as_str())) {
        return Err(BackupError::InvalidArchive(format!(
            "entry `{unlisted}` is not listed in the manifest"
        )));
    }
    Ok(())
}
