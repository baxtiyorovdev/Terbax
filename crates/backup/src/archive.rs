//! Opening, decrypting, and fully validating `.sshx` archives.

use crate::BackupError;
use crate::container::{Container, read_container};
use crate::format::{
    ArchiveLimits, ContentsSummary, ENCRYPTION_SCHEME_VERSION, EncryptionInfo, EntryKind,
    GROUPS_ENTRY, HOSTS_ENTRY, KEYS_INDEX_ENTRY, KNOWN_HOSTS_ENTRY, Manifest, PAYLOAD_AAD_CONTEXT,
    PAYLOAD_ENTRY, PREFERENCES_ENTRY, PROFILES_ENTRY, SNIPPETS_ENTRY, classify_data_entry,
    is_private_key_entry,
};
use crate::model::{
    GroupsFile, HostsFile, KeysFile, KnownHostsFile, PreferencesFile, ProfilesFile, SnippetsFile,
    parse_entry,
};
use crypto::{CipherSuite, CryptoError, SecretBytes, inspect_envelope, open_with_passphrase};
use std::collections::{BTreeMap, BTreeSet};
use storage::{
    AppSettings, ConnectionProfile, KnownHostRecord, Snippet, SshGroup, SshHost, SshKeyMetadata,
};

/// Non-secret archive information readable without a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveInfo {
    /// Format version of the writer.
    pub format_version: u32,
    /// Minimum reader version required.
    pub min_reader_version: u32,
    /// Creation time (UTC Unix seconds).
    pub created_at: i64,
    /// Writing application.
    pub generator: String,
    /// Whether the archive is password-protected.
    pub encrypted: bool,
    /// Encryption descriptor, if encrypted.
    pub encryption: Option<EncryptionInfo>,
    /// Contents summary (`None` for encrypted archives until decrypted).
    pub contents: Option<ContentsSummary>,
}

impl ArchiveInfo {
    fn from_manifest(manifest: &Manifest) -> Self {
        Self {
            format_version: manifest.format_version,
            min_reader_version: manifest.min_reader_version,
            created_at: manifest.created_at,
            generator: manifest.generator.clone(),
            encrypted: manifest.encrypted,
            encryption: manifest.encryption.clone(),
            contents: if manifest.encrypted {
                None
            } else {
                manifest.contents
            },
        }
    }
}

/// SSH key carried in an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedKey {
    /// Key metadata. `has_private_key` is `true` only when the private key is included.
    pub metadata: SshKeyMetadata,
    /// Private key PEM (as stored on the exporting device), when included.
    pub private_key: Option<SecretBytes>,
    /// Whether the exporting device had the private key (it may not be included).
    pub source_had_private_key: bool,
}

/// A fully validated, decrypted backup ready for preview and restore.
///
/// Holding a `BackupArchive` never modifies local data; secrets inside are zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupArchive {
    /// Archive information (with `contents` populated).
    pub info: ArchiveInfo,
    /// Saved hosts.
    pub hosts: Vec<SshHost>,
    /// Host groups.
    pub groups: Vec<SshGroup>,
    /// SSH keys.
    pub keys: Vec<ArchivedKey>,
    /// Trusted known-host fingerprints.
    pub known_hosts: Vec<KnownHostRecord>,
    /// Application settings, if included.
    pub settings: Option<AppSettings>,
    /// Per-host connection profiles, if included.
    pub profiles: Vec<ConnectionProfile>,
    /// Saved command snippets, if included.
    pub snippets: Vec<Snippet>,
    /// Non-fatal observations made while reading.
    pub warnings: Vec<String>,
}

impl BackupArchive {
    /// Contents summary of the archive.
    #[must_use]
    pub fn contents(&self) -> ContentsSummary {
        self.info.contents.unwrap_or(ContentsSummary {
            kind: crate::ExportKind::Unknown,
            hosts: self.hosts.len(),
            groups: self.groups.len(),
            keys: self.keys.len(),
            private_keys: self.keys.iter().filter(|k| k.private_key.is_some()).count(),
            known_hosts: self.known_hosts.len(),
            preferences: self.settings.is_some(),
            profiles: self.profiles.len(),
            snippets: self.snippets.len(),
        })
    }
}

/// Reads only the outer manifest (no password needed, nothing decrypted).
pub(crate) fn inspect_archive(
    bytes: &[u8],
    limits: &ArchiveLimits,
) -> Result<ArchiveInfo, BackupError> {
    let outer = read_container(bytes, limits)?;
    if outer.manifest.encrypted {
        validate_encrypted_layout(&outer)?;
    } else if outer.manifest.contents.is_none() {
        return Err(BackupError::InvalidArchive(
            "manifest is missing the contents summary".to_owned(),
        ));
    }
    Ok(ArchiveInfo::from_manifest(&outer.manifest))
}

/// Opens, decrypts (if needed), and validates every entry of an archive.
pub(crate) fn open_archive(
    bytes: &[u8],
    password: Option<&SecretBytes>,
    limits: &ArchiveLimits,
) -> Result<BackupArchive, BackupError> {
    let outer = read_container(bytes, limits)?;
    let mut info = ArchiveInfo::from_manifest(&outer.manifest);
    if !outer.manifest.encrypted {
        return decode_contents(&outer, info);
    }

    let encryption = validate_encrypted_layout(&outer)?;
    let password = match password {
        Some(p) if !p.is_empty() => p,
        _ => return Err(BackupError::PasswordRequired),
    };
    let payload = outer
        .entries
        .get(PAYLOAD_ENTRY)
        .ok_or_else(|| BackupError::InvalidArchive("missing payload.enc".to_owned()))?;

    let envelope = inspect_envelope(payload).map_err(|err| {
        BackupError::InvalidArchive(format!("encrypted payload header is invalid: {err}"))
    })?;
    if envelope.cipher != CipherSuite::XChaCha20Poly1305
        || envelope.kdf_params.memory_kib != encryption.kdf_memory_kib
        || envelope.kdf_params.iterations != encryption.kdf_iterations
        || envelope.kdf_params.parallelism != encryption.kdf_parallelism
    {
        return Err(BackupError::InvalidArchive(
            "encryption metadata does not match the encrypted payload".to_owned(),
        ));
    }
    if envelope.kdf_params.memory_kib > limits.max_kdf_memory_kib
        || envelope.kdf_params.iterations > limits.max_kdf_iterations
        || envelope.kdf_params.parallelism > limits.max_kdf_parallelism
    {
        return Err(BackupError::LimitExceeded(
            "key-derivation cost of this backup exceeds the allowed maximum".to_owned(),
        ));
    }

    let mut aad = Vec::with_capacity(PAYLOAD_AAD_CONTEXT.len() + outer.manifest_bytes.len());
    aad.extend_from_slice(PAYLOAD_AAD_CONTEXT);
    aad.extend_from_slice(&outer.manifest_bytes);
    let plaintext = open_with_passphrase(password, payload, &aad).map_err(|err| match err {
        CryptoError::AuthenticationFailed => BackupError::WrongPassword,
        CryptoError::InvalidEnvelope(msg) | CryptoError::InvalidParameters(msg) => {
            BackupError::InvalidArchive(format!("encrypted payload is invalid: {msg}"))
        }
        other => BackupError::Crypto(other),
    })?;

    let inner = read_container(plaintext.as_slice(), limits)?;
    if inner.manifest.encrypted {
        return Err(BackupError::InvalidArchive(
            "nested encrypted payloads are not allowed".to_owned(),
        ));
    }
    info.contents = inner.manifest.contents;
    decode_contents(&inner, info)
}

fn validate_encrypted_layout(outer: &Container) -> Result<&EncryptionInfo, BackupError> {
    let enc =
        outer.manifest.encryption.as_ref().ok_or_else(|| {
            BackupError::InvalidArchive("missing encryption descriptor".to_owned())
        })?;
    if enc.scheme_version != ENCRYPTION_SCHEME_VERSION {
        return Err(BackupError::UnsupportedVersion {
            found: enc.scheme_version,
            supported: ENCRYPTION_SCHEME_VERSION,
        });
    }
    let supported = enc.envelope == "TBX1"
        && enc.cipher == "xchacha20-poly1305"
        && enc.kdf == "argon2id"
        && enc.kdf_version == 0x13
        && enc.salt_len == u32::try_from(crypto::ENVELOPE_SALT_LEN).unwrap_or(0)
        && enc.nonce_len == u32::try_from(crypto::XCHACHA_NONCE_LEN).unwrap_or(0)
        && enc.payload == PAYLOAD_ENTRY;
    if !supported {
        return Err(BackupError::InvalidArchive(format!(
            "unsupported encryption parameters ({}/{}/{})",
            enc.envelope, enc.cipher, enc.kdf
        )));
    }
    if outer.entries.len() != 1 || !outer.entries.contains_key(PAYLOAD_ENTRY) {
        return Err(BackupError::InvalidArchive(
            "encrypted archives must contain only payload.enc besides the manifest".to_owned(),
        ));
    }
    Ok(enc)
}

fn decode_contents(container: &Container, info: ArchiveInfo) -> Result<BackupArchive, BackupError> {
    let summary = container.manifest.contents.ok_or_else(|| {
        BackupError::InvalidArchive("manifest is missing the contents summary".to_owned())
    })?;
    let mut warnings = Vec::new();
    if container.manifest.format_version > crate::format::FORMAT_VERSION {
        warnings.push(format!(
            "Backup was written by a newer format version ({}); unknown additions are ignored.",
            container.manifest.format_version
        ));
    }

    let mut private_files: BTreeMap<&str, &Vec<u8>> = BTreeMap::new();
    for (path, data) in &container.entries {
        match classify_data_entry(path) {
            Some(EntryKind::PrivateKey) => {
                private_files.insert(path.as_str(), data);
            }
            Some(EntryKind::Extension) => warnings.push(format!(
                "Ignored optional extension entry `{path}` (not supported by this version)."
            )),
            Some(_) => {}
            None => {
                return Err(BackupError::InvalidArchive(format!(
                    "unexpected entry `{path}`"
                )));
            }
        }
    }

    let hosts = match container.entries.get(HOSTS_ENTRY) {
        Some(bytes) => decode_hosts(bytes)?,
        None => Vec::new(),
    };
    let groups = match container.entries.get(GROUPS_ENTRY) {
        Some(bytes) => decode_groups(bytes)?,
        None => Vec::new(),
    };
    let keys = match container.entries.get(KEYS_INDEX_ENTRY) {
        Some(bytes) => decode_keys(bytes, &mut private_files)?,
        None => Vec::new(),
    };
    if let Some(orphan) = private_files.keys().next() {
        return Err(BackupError::InvalidArchive(format!(
            "private key file `{orphan}` is not referenced by keys/index.json"
        )));
    }
    let known_hosts = match container.entries.get(KNOWN_HOSTS_ENTRY) {
        Some(bytes) => decode_known_hosts(bytes)?,
        None => Vec::new(),
    };
    let settings = match container.entries.get(PREFERENCES_ENTRY) {
        Some(bytes) => {
            let file: PreferencesFile = parse_entry(PREFERENCES_ENTRY, bytes)?;
            Some(file.settings.into_domain(PREFERENCES_ENTRY)?)
        }
        None => None,
    };
    let profiles = match container.entries.get(PROFILES_ENTRY) {
        Some(bytes) => decode_profiles(bytes)?,
        None => Vec::new(),
    };
    let snippets = match container.entries.get(SNIPPETS_ENTRY) {
        Some(bytes) => decode_snippets(bytes)?,
        None => Vec::new(),
    };

    let private_count = keys.iter().filter(|k| k.private_key.is_some()).count();
    if summary.hosts != hosts.len()
        || summary.groups != groups.len()
        || summary.keys != keys.len()
        || summary.private_keys != private_count
        || summary.known_hosts != known_hosts.len()
        || summary.preferences != settings.is_some()
        || summary.profiles != profiles.len()
        || summary.snippets != snippets.len()
    {
        return Err(BackupError::InvalidArchive(
            "manifest contents summary does not match the archive entries".to_owned(),
        ));
    }

    Ok(BackupArchive {
        info,
        hosts,
        groups,
        keys,
        known_hosts,
        settings,
        profiles,
        snippets,
        warnings,
    })
}

fn decode_hosts(bytes: &[u8]) -> Result<Vec<SshHost>, BackupError> {
    let file: HostsFile = parse_entry(HOSTS_ENTRY, bytes)?;
    let mut ids = BTreeSet::new();
    let mut out = Vec::with_capacity(file.hosts.len());
    for record in file.hosts {
        let host = record.into_domain(HOSTS_ENTRY)?;
        if !ids.insert(host.id.0.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "host",
                id: host.id.0,
            });
        }
        out.push(host);
    }
    Ok(out)
}

fn decode_groups(bytes: &[u8]) -> Result<Vec<SshGroup>, BackupError> {
    let file: GroupsFile = parse_entry(GROUPS_ENTRY, bytes)?;
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut out = Vec::with_capacity(file.groups.len());
    for record in file.groups {
        let group = record.into_domain(GROUPS_ENTRY)?;
        if !ids.insert(group.id.0.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "group",
                id: group.id.0,
            });
        }
        if !names.insert(group.name.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "group name",
                id: group.name,
            });
        }
        out.push(group);
    }
    Ok(out)
}

fn key_err(entry: &str, reason: impl Into<String>) -> BackupError {
    BackupError::InvalidKeyFile {
        entry: entry.to_owned(),
        reason: reason.into(),
    }
}

fn decode_keys(
    bytes: &[u8],
    private_files: &mut BTreeMap<&str, &Vec<u8>>,
) -> Result<Vec<ArchivedKey>, BackupError> {
    let file: KeysFile = parse_entry(KEYS_INDEX_ENTRY, bytes)?;
    let mut ids = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();
    let mut out = Vec::with_capacity(file.keys.len());
    for record in file.keys {
        let mut metadata = record.to_domain(KEYS_INDEX_ENTRY)?;
        if !ids.insert(metadata.id.0.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "ssh_key",
                id: metadata.id.0,
            });
        }
        if !fingerprints.insert(metadata.fingerprint.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "ssh_key fingerprint",
                id: metadata.fingerprint,
            });
        }

        // The public key must parse and hash to the recorded fingerprint.
        let parsed = ssh_keys::parse_public_key(&metadata.public_key)
            .map_err(|err| key_err(KEYS_INDEX_ENTRY, format!("`{}`: {err}", metadata.name)))?;
        if parsed.fingerprint != metadata.fingerprint {
            return Err(key_err(
                KEYS_INDEX_ENTRY,
                format!(
                    "`{}`: fingerprint does not match its public key",
                    metadata.name
                ),
            ));
        }

        let source_had_private_key = metadata.has_private_key;
        let private_key = match &record.private_key_file {
            Some(path) => {
                if !is_private_key_entry(path) {
                    return Err(BackupError::UnsafeEntry(format!(
                        "invalid private key path `{}`",
                        path.escape_default()
                    )));
                }
                if !source_had_private_key {
                    return Err(key_err(
                        path,
                        "private key supplied for a key marked public-only",
                    ));
                }
                let data = private_files.remove(path.as_str()).ok_or_else(|| {
                    BackupError::InvalidArchive(format!(
                        "private key file `{path}` is missing or referenced twice"
                    ))
                })?;
                let pem = SecretBytes::new(data.clone());
                let (public, encrypted) = ssh_keys::inspect_private_key_pem(&pem)
                    .map_err(|err| key_err(path, err.to_string()))?;
                if public.fingerprint != metadata.fingerprint {
                    return Err(key_err(
                        path,
                        "private key does not match the recorded fingerprint",
                    ));
                }
                if encrypted != metadata.passphrase_protected {
                    return Err(key_err(
                        path,
                        "passphrase protection flag does not match the private key",
                    ));
                }
                Some(pem)
            }
            None => None,
        };

        // Without the private key in this archive the restored key is public-only.
        metadata.has_private_key = private_key.is_some();
        if private_key.is_none() {
            metadata.passphrase_protected = false;
        }
        out.push(ArchivedKey {
            metadata,
            private_key,
            source_had_private_key,
        });
    }
    Ok(out)
}

fn decode_known_hosts(bytes: &[u8]) -> Result<Vec<KnownHostRecord>, BackupError> {
    let file: KnownHostsFile = parse_entry(KNOWN_HOSTS_ENTRY, bytes)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(file.known_hosts.len());
    for record in file.known_hosts {
        let rec = record.into_domain(KNOWN_HOSTS_ENTRY)?;
        if !seen.insert((rec.host_pattern.clone(), rec.algorithm.clone())) {
            return Err(BackupError::DuplicateId {
                entity: "known_host",
                id: format!("{} {}", rec.host_pattern, rec.algorithm),
            });
        }
        out.push(rec);
    }
    Ok(out)
}

fn decode_profiles(bytes: &[u8]) -> Result<Vec<ConnectionProfile>, BackupError> {
    let file: ProfilesFile = parse_entry(PROFILES_ENTRY, bytes)?;
    let mut host_ids = BTreeSet::new();
    let mut out = Vec::with_capacity(file.profiles.len());
    for record in file.profiles {
        let profile = record.into_domain(PROFILES_ENTRY)?;
        if !host_ids.insert(profile.host_id.0.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "connection_profile",
                id: profile.host_id.0,
            });
        }
        out.push(profile);
    }
    Ok(out)
}

fn decode_snippets(bytes: &[u8]) -> Result<Vec<Snippet>, BackupError> {
    let file: SnippetsFile = parse_entry(SNIPPETS_ENTRY, bytes)?;
    let mut ids = BTreeSet::new();
    let mut out = Vec::with_capacity(file.snippets.len());
    for record in file.snippets {
        let snippet = record.into_domain(SNIPPETS_ENTRY)?;
        if !ids.insert(snippet.id.0.clone()) {
            return Err(BackupError::DuplicateId {
                entity: "snippet",
                id: snippet.id.0,
            });
        }
        out.push(snippet);
    }
    Ok(out)
}
