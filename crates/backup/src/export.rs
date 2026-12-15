//! Building `.sshx` archives from local state.

use crate::BackupError;
use crate::container::{OutEntry, write_container};
use crate::format::{
    ContentsSummary, ENCRYPTION_SCHEME_VERSION, ENTRY_SCHEMA_VERSION, EncryptionInfo, ExportKind,
    FORMAT_ID, FORMAT_VERSION, GROUPS_ENTRY, HOSTS_ENTRY, KEYS_INDEX_ENTRY, KNOWN_HOSTS_ENTRY,
    MIN_PASSWORD_CHARS, Manifest, ManifestEntry, PAYLOAD_AAD_CONTEXT, PAYLOAD_ENTRY,
    PREFERENCES_ENTRY, PRIVATE_KEYS_DIR, PROFILES_ENTRY, SNIPPETS_ENTRY, sha256_hex,
};
use crate::model::{
    GroupRecord, GroupsFile, HostRecord, HostsFile, KeyRecord, KeysFile, KnownHostEntry,
    KnownHostsFile, PreferencesFile, ProfileRecord, ProfilesFile, SettingsRecord, SnippetRecord,
    SnippetsFile, to_json,
};
use crate::store::LocalState;
use crypto::{ENVELOPE_OVERHEAD, KdfParams, SecretBytes, seal_with_passphrase};
use platform::SecureSecretStore;
use ssh_keys::{PrivateKeyExportConfirmation, SSH_KEY_SECRET_SERVICE, private_key_secret_account};
use std::collections::BTreeSet;
use std::fmt;
use storage::{
    AuthenticationMethod, ConnectionProfile, GroupId, HostId, KnownHostRecord, Snippet, SshGroup,
    SshHost, SshKeyMetadata, now_unix_timestamp,
};
use zeroize::Zeroize;

/// Which saved servers to export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostScope {
    /// No servers.
    None,
    /// Every saved server.
    All,
    /// Only the listed servers (must exist).
    Selected(Vec<HostId>),
}

/// Which server groups to export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupScope {
    /// No groups.
    None,
    /// Every group.
    All,
    /// Only the listed groups (must exist; empty means every group).
    Selected(Vec<GroupId>),
    /// Groups referenced by the exported servers.
    Referenced,
}

/// Which SSH key metadata records to export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyScope {
    /// No key metadata.
    None,
    /// All key metadata.
    All,
    /// Keys referenced by the exported servers.
    Referenced,
}

/// Which trusted known-host fingerprints to export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownHostScope {
    /// None.
    None,
    /// All trusted fingerprints.
    All,
    /// Fingerprints whose pattern matches an exported server.
    MatchingHosts,
}

/// Which per-host connection profiles to export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileScope {
    /// No connection profiles.
    None,
    /// Every saved connection profile.
    All,
    /// Connection profiles belonging to the exported servers.
    MatchingHosts,
}

/// Which reusable command snippets to export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnippetScope {
    /// No command snippets.
    None,
    /// Every saved command snippet.
    All,
}

/// Private key handling. Private keys are excluded unless explicitly included **and**
/// explicitly confirmed by the user, and only into password-protected backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateKeyPolicy {
    /// Never include private keys (default).
    Exclude,
    /// Include private keys of exported keys; requires explicit confirmation.
    Include(PrivateKeyExportConfirmation),
}

/// A confirmed backup password. Can only be constructed when the password and its
/// confirmation match and the password meets the minimum length.
#[derive(Clone)]
pub struct BackupPassword(SecretBytes);

impl fmt::Debug for BackupPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupPassword([REDACTED])")
    }
}

impl BackupPassword {
    /// Validates `password` against `confirmation` and minimum strength requirements.
    pub fn new(password: SecretBytes, confirmation: &SecretBytes) -> Result<Self, BackupError> {
        if !constant_time_eq(password.as_slice(), confirmation.as_slice()) {
            return Err(BackupError::PasswordMismatch);
        }
        let text = password
            .as_str()
            .map_err(|_| BackupError::WeakPassword("password must be valid UTF-8".to_owned()))?;
        if text.trim().is_empty() {
            return Err(BackupError::WeakPassword(
                "password must not be empty".to_owned(),
            ));
        }
        if text.chars().count() < MIN_PASSWORD_CHARS {
            return Err(BackupError::WeakPassword(format!(
                "use at least {MIN_PASSWORD_CHARS} characters"
            )));
        }
        Ok(Self(password))
    }

    pub(crate) fn secret(&self) -> &SecretBytes {
        &self.0
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Complete description of what to export.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Informational export kind recorded in the manifest.
    pub kind: ExportKind,
    /// Servers to export.
    pub hosts: HostScope,
    /// Groups to export.
    pub groups: GroupScope,
    /// With [`GroupScope::Selected`]/[`GroupScope::All`]: also export member servers.
    pub include_group_members: bool,
    /// Key metadata to export.
    pub keys: KeyScope,
    /// Private key policy.
    pub private_keys: PrivateKeyPolicy,
    /// Export application settings.
    pub include_settings: bool,
    /// Known-host fingerprints to export.
    pub known_hosts: KnownHostScope,
    /// Per-host connection profiles to export.
    pub profiles: ProfileScope,
    /// Reusable command snippets to export.
    pub snippets: SnippetScope,
    /// Password for an encrypted backup (`None` = unencrypted).
    pub password: Option<BackupPassword>,
    /// Argon2id parameters for encrypted backups.
    pub kdf_params: KdfParams,
}

impl ExportOptions {
    fn base(kind: ExportKind) -> Self {
        Self {
            kind,
            hosts: HostScope::None,
            groups: GroupScope::None,
            include_group_members: false,
            keys: KeyScope::None,
            private_keys: PrivateKeyPolicy::Exclude,
            include_settings: false,
            known_hosts: KnownHostScope::None,
            profiles: ProfileScope::None,
            snippets: SnippetScope::None,
            password: None,
            kdf_params: KdfParams::interactive(),
        }
    }

    /// Full backup: all servers, groups, key metadata, profiles, snippets, settings, and known hosts.
    #[must_use]
    pub fn full() -> Self {
        Self {
            hosts: HostScope::All,
            groups: GroupScope::All,
            keys: KeyScope::All,
            include_settings: true,
            known_hosts: KnownHostScope::All,
            profiles: ProfileScope::All,
            snippets: SnippetScope::All,
            ..Self::base(ExportKind::Full)
        }
    }

    /// All settings (application preferences only).
    #[must_use]
    pub fn settings() -> Self {
        Self {
            include_settings: true,
            ..Self::base(ExportKind::Settings)
        }
    }

    /// All saved command snippets.
    #[must_use]
    pub fn snippets() -> Self {
        Self {
            snippets: SnippetScope::All,
            ..Self::base(ExportKind::Snippets)
        }
    }

    /// All servers with their groups, key metadata, connection profiles, and known-host fingerprints.
    #[must_use]
    pub fn all_servers() -> Self {
        Self {
            hosts: HostScope::All,
            groups: GroupScope::Referenced,
            keys: KeyScope::Referenced,
            known_hosts: KnownHostScope::MatchingHosts,
            profiles: ProfileScope::MatchingHosts,
            ..Self::base(ExportKind::AllServers)
        }
    }

    /// Selected servers with their groups, key metadata, connection profiles, and known-host fingerprints.
    #[must_use]
    pub fn selected_servers(ids: Vec<HostId>) -> Self {
        Self {
            hosts: HostScope::Selected(ids),
            groups: GroupScope::Referenced,
            keys: KeyScope::Referenced,
            known_hosts: KnownHostScope::MatchingHosts,
            profiles: ProfileScope::MatchingHosts,
            ..Self::base(ExportKind::SelectedServers)
        }
    }

    /// Server groups (empty = all) with their member servers and connection profiles.
    #[must_use]
    pub fn groups(ids: Vec<GroupId>) -> Self {
        Self {
            groups: GroupScope::Selected(ids),
            include_group_members: true,
            keys: KeyScope::Referenced,
            known_hosts: KnownHostScope::MatchingHosts,
            profiles: ProfileScope::MatchingHosts,
            ..Self::base(ExportKind::Groups)
        }
    }

    /// SSH key metadata (public keys and fingerprints only unless private keys are added).
    #[must_use]
    pub fn ssh_keys() -> Self {
        Self {
            keys: KeyScope::All,
            ..Self::base(ExportKind::SshKeys)
        }
    }

    /// Includes private keys of the exported keys (requires explicit confirmation and a password).
    #[must_use]
    pub fn with_private_keys(mut self, confirmation: PrivateKeyExportConfirmation) -> Self {
        self.private_keys = PrivateKeyPolicy::Include(confirmation);
        self
    }

    /// Encrypts the backup with `password`.
    #[must_use]
    pub fn encrypted(mut self, password: BackupPassword) -> Self {
        self.password = Some(password);
        self
    }

    /// Overrides Argon2id parameters (primarily for fast tests).
    #[must_use]
    pub fn with_kdf_params(mut self, params: KdfParams) -> Self {
        self.kdf_params = params;
        self
    }
}

/// Result of an export.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportedBackup {
    /// `.sshx` file bytes.
    pub bytes: Vec<u8>,
    /// What the archive contains.
    pub summary: ContentsSummary,
    /// Whether the archive is password-protected.
    pub encrypted: bool,
    /// Non-fatal notes for the user.
    pub warnings: Vec<String>,
}

impl fmt::Debug for ExportedBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedBackup")
            .field("len", &self.bytes.len())
            .field("summary", &self.summary)
            .field("encrypted", &self.encrypted)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Canonical OpenSSH `known_hosts` pattern for `(hostname, port)`.
pub(crate) fn host_pattern(hostname: &str, port: u16) -> String {
    let trimmed = hostname.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.to_ascii_lowercase();
    if port == 22 {
        normalized
    } else {
        format!("[{normalized}]:{port}")
    }
}

struct Selection {
    hosts: Vec<SshHost>,
    groups: Vec<SshGroup>,
    keys: Vec<SshKeyMetadata>,
    known_hosts: Vec<KnownHostRecord>,
    profiles: Vec<ConnectionProfile>,
    snippets: Vec<Snippet>,
}

fn select(state: &LocalState, options: &ExportOptions) -> Result<Selection, BackupError> {
    let mut host_ids: BTreeSet<&str> = BTreeSet::new();
    match &options.hosts {
        HostScope::None => {}
        HostScope::All => host_ids.extend(state.hosts.iter().map(|h| h.id.0.as_str())),
        HostScope::Selected(ids) => {
            if ids.is_empty() {
                return Err(BackupError::InvalidSelection(
                    "no servers were selected".to_owned(),
                ));
            }
            for id in ids {
                let host = state.hosts.iter().find(|h| &h.id == id).ok_or_else(|| {
                    BackupError::InvalidSelection(format!("server `{}` does not exist", id.0))
                })?;
                host_ids.insert(host.id.0.as_str());
            }
        }
    }

    let mut group_ids: BTreeSet<&str> = BTreeSet::new();
    match &options.groups {
        GroupScope::None | GroupScope::Referenced => {}
        GroupScope::All => group_ids.extend(state.groups.iter().map(|g| g.id.0.as_str())),
        GroupScope::Selected(ids) if ids.is_empty() => {
            group_ids.extend(state.groups.iter().map(|g| g.id.0.as_str()));
        }
        GroupScope::Selected(ids) => {
            for id in ids {
                let group = state.groups.iter().find(|g| &g.id == id).ok_or_else(|| {
                    BackupError::InvalidSelection(format!("group `{}` does not exist", id.0))
                })?;
                group_ids.insert(group.id.0.as_str());
            }
        }
    }
    if options.include_group_members {
        host_ids.extend(
            state
                .hosts
                .iter()
                .filter(|h| {
                    h.group_id
                        .as_ref()
                        .is_some_and(|g| group_ids.contains(g.0.as_str()))
                })
                .map(|h| h.id.0.as_str()),
        );
    }

    let hosts: Vec<SshHost> = state
        .hosts
        .iter()
        .filter(|h| host_ids.contains(h.id.0.as_str()))
        .cloned()
        .collect();

    if options.groups == GroupScope::Referenced {
        group_ids.extend(
            hosts
                .iter()
                .filter_map(|h| h.group_id.as_ref().map(|g| g.0.as_str())),
        );
    }
    let groups: Vec<SshGroup> = state
        .groups
        .iter()
        .filter(|g| group_ids.contains(g.id.0.as_str()))
        .cloned()
        .collect();

    let keys: Vec<SshKeyMetadata> = match options.keys {
        KeyScope::None => Vec::new(),
        KeyScope::All => state.keys.clone(),
        KeyScope::Referenced => {
            let referenced: BTreeSet<&str> = hosts
                .iter()
                .filter_map(|h| h.key_id.as_ref().map(|k| k.0.as_str()))
                .collect();
            state
                .keys
                .iter()
                .filter(|k| referenced.contains(k.id.0.as_str()))
                .cloned()
                .collect()
        }
    };

    let known_hosts: Vec<KnownHostRecord> = match options.known_hosts {
        KnownHostScope::None => Vec::new(),
        KnownHostScope::All => state.known_hosts.clone(),
        KnownHostScope::MatchingHosts => {
            let patterns: BTreeSet<String> = hosts
                .iter()
                .map(|h| host_pattern(&h.hostname, h.port))
                .collect();
            state
                .known_hosts
                .iter()
                .filter(|k| patterns.contains(&k.host_pattern))
                .cloned()
                .collect()
        }
    };

    let profiles: Vec<ConnectionProfile> = match options.profiles {
        ProfileScope::None => Vec::new(),
        ProfileScope::All => state.profiles.clone(),
        ProfileScope::MatchingHosts => {
            let exported_hosts: BTreeSet<&str> = hosts.iter().map(|h| h.id.0.as_str()).collect();
            state
                .profiles
                .iter()
                .filter(|p| exported_hosts.contains(p.host_id.0.as_str()))
                .cloned()
                .collect()
        }
    };

    let snippets: Vec<Snippet> = match options.snippets {
        SnippetScope::None => Vec::new(),
        SnippetScope::All => state.snippets.clone(),
    };

    Ok(Selection {
        hosts,
        groups,
        keys,
        known_hosts,
        profiles,
        snippets,
    })
}

fn push_json(entries: &mut Vec<OutEntry>, path: &str, bytes: Vec<u8>) {
    entries.push(OutEntry {
        path: path.to_owned(),
        bytes,
        compress: true,
    });
}

/// Builds a `.sshx` archive from `state` according to `options`.
pub(crate) fn build_export(
    state: &LocalState,
    secret_store: Option<&dyn SecureSecretStore>,
    options: &ExportOptions,
    generator: &str,
) -> Result<ExportedBackup, BackupError> {
    let include_private = match options.private_keys {
        PrivateKeyPolicy::Exclude => false,
        PrivateKeyPolicy::Include(PrivateKeyExportConfirmation::NotConfirmed) => {
            return Err(BackupError::PrivateKeyConsentRequired);
        }
        PrivateKeyPolicy::Include(PrivateKeyExportConfirmation::ExplicitlyConfirmed) => true,
    };
    if include_private && options.password.is_none() {
        return Err(BackupError::PrivateKeysRequireEncryption);
    }

    let sel = select(state, options)?;
    let hosts_requested = options.hosts != HostScope::None || options.include_group_members;
    let groups_requested = options.groups != GroupScope::None;
    let keys_requested = options.keys != KeyScope::None;
    let known_requested = options.known_hosts != KnownHostScope::None;
    let profiles_requested = options.profiles != ProfileScope::None;
    let snippets_requested = options.snippets != SnippetScope::None;
    if !hosts_requested
        && !groups_requested
        && !keys_requested
        && !known_requested
        && !profiles_requested
        && !snippets_requested
        && !options.include_settings
    {
        return Err(BackupError::InvalidSelection(
            "nothing was selected for export".to_owned(),
        ));
    }

    let mut warnings = Vec::new();
    if sel
        .hosts
        .iter()
        .any(|h| h.authentication_method == AuthenticationMethod::Password)
    {
        warnings.push(
            "Saved server passwords are never exported; you will be asked for them after restore."
                .to_owned(),
        );
    }
    let exported_key_ids: BTreeSet<&str> = sel.keys.iter().map(|k| k.id.0.as_str()).collect();
    let missing_keys = sel
        .hosts
        .iter()
        .filter(|h| {
            h.key_id
                .as_ref()
                .is_some_and(|k| !exported_key_ids.contains(k.0.as_str()))
        })
        .count();
    if missing_keys > 0 {
        warnings.push(format!(
            "{missing_keys} server(s) reference SSH keys that are not part of this export."
        ));
    }
    let exported_host_ids: BTreeSet<&str> = sel.hosts.iter().map(|h| h.id.0.as_str()).collect();
    let missing_jumps = sel
        .profiles
        .iter()
        .filter(|p| {
            p.jump_host_ids
                .iter()
                .any(|jid| !exported_host_ids.contains(jid.0.as_str()))
        })
        .count();
    if missing_jumps > 0 {
        warnings.push(format!(
            "{missing_jumps} connection profile(s) reference jump hosts that are not part of this export."
        ));
    }

    // Collect private keys first so failures happen before anything is serialized.
    let mut entries: Vec<OutEntry> = Vec::new();
    let mut key_records = Vec::with_capacity(sel.keys.len());
    let mut private_count = 0_usize;
    for key in &sel.keys {
        let mut private_key_file = None;
        if include_private && key.has_private_key {
            let store = secret_store.ok_or_else(|| {
                BackupError::SecretStoreUnavailable(
                    "no secure key storage is configured".to_owned(),
                )
            })?;
            if !store.is_available() {
                return Err(BackupError::SecretStoreUnavailable(
                    "secure key storage is locked; unlock it first".to_owned(),
                ));
            }
            let account = private_key_secret_account(&ssh_keys::KeyId(key.id.0.clone()));
            let pem = store
                .get_secret(SSH_KEY_SECRET_SERVICE, &account)?
                .ok_or_else(|| {
                    BackupError::SecretStoreUnavailable(format!(
                        "private key for `{}` is missing from secure storage",
                        key.name
                    ))
                })?;
            let (public, _) = ssh_keys::inspect_private_key_pem(&pem).map_err(|err| {
                BackupError::InvalidKeyFile {
                    entry: key.name.clone(),
                    reason: err.to_string(),
                }
            })?;
            if public.fingerprint != key.fingerprint {
                return Err(BackupError::InvalidKeyFile {
                    entry: key.name.clone(),
                    reason: "stored private key does not match its fingerprint".to_owned(),
                });
            }
            private_count += 1;
            let path = format!("{PRIVATE_KEYS_DIR}{private_count:04}.key");
            entries.push(OutEntry {
                path: path.clone(),
                bytes: pem.as_slice().to_vec(),
                compress: false,
            });
            private_key_file = Some(path);
        }
        key_records.push(KeyRecord::from_metadata(key, private_key_file));
    }

    if hosts_requested {
        let file = HostsFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            hosts: sel.hosts.iter().map(HostRecord::from).collect(),
        };
        push_json(&mut entries, HOSTS_ENTRY, to_json(&file)?);
    }
    if groups_requested {
        let file = GroupsFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            groups: sel.groups.iter().map(GroupRecord::from).collect(),
        };
        push_json(&mut entries, GROUPS_ENTRY, to_json(&file)?);
    }
    if keys_requested {
        let file = KeysFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            keys: key_records,
        };
        push_json(&mut entries, KEYS_INDEX_ENTRY, to_json(&file)?);
    }
    if known_requested {
        let file = KnownHostsFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            known_hosts: sel.known_hosts.iter().map(KnownHostEntry::from).collect(),
        };
        push_json(&mut entries, KNOWN_HOSTS_ENTRY, to_json(&file)?);
    }
    if options.include_settings {
        let file = PreferencesFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            settings: SettingsRecord::from(&state.settings),
        };
        push_json(&mut entries, PREFERENCES_ENTRY, to_json(&file)?);
    }
    if profiles_requested && !sel.profiles.is_empty() {
        let file = ProfilesFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            profiles: sel.profiles.iter().map(ProfileRecord::from).collect(),
        };
        push_json(&mut entries, PROFILES_ENTRY, to_json(&file)?);
    }
    if snippets_requested && !sel.snippets.is_empty() {
        let file = SnippetsFile {
            schema_version: ENTRY_SCHEMA_VERSION,
            snippets: sel.snippets.iter().map(SnippetRecord::from).collect(),
        };
        push_json(&mut entries, SNIPPETS_ENTRY, to_json(&file)?);
    }

    let summary = ContentsSummary {
        kind: options.kind,
        hosts: sel.hosts.len(),
        groups: sel.groups.len(),
        keys: sel.keys.len(),
        private_keys: private_count,
        known_hosts: sel.known_hosts.len(),
        preferences: options.include_settings,
        profiles: sel.profiles.len(),
        snippets: sel.snippets.len(),
    };
    let created_at = now_unix_timestamp();
    let manifest = Manifest {
        format: FORMAT_ID.to_owned(),
        format_version: FORMAT_VERSION,
        min_reader_version: 1,
        created_at,
        generator: generator.to_owned(),
        encrypted: false,
        encryption: None,
        contents: Some(summary),
        entries: entries
            .iter()
            .map(|e| ManifestEntry {
                path: e.path.clone(),
                size: e.bytes.len() as u64,
                sha256: Some(sha256_hex(&e.bytes)),
            })
            .collect(),
    };
    let manifest_bytes = to_json(&manifest)?;
    let mut plain = write_container(&manifest_bytes, &entries)?;
    drop(entries);

    let Some(password) = &options.password else {
        return Ok(ExportedBackup {
            bytes: plain,
            summary,
            encrypted: false,
            warnings,
        });
    };

    let result = seal_archive(&plain, password, options.kdf_params, created_at, generator);
    plain.zeroize();
    let bytes = result?;
    Ok(ExportedBackup {
        bytes,
        summary,
        encrypted: true,
        warnings,
    })
}

fn seal_archive(
    plain: &[u8],
    password: &BackupPassword,
    kdf_params: KdfParams,
    created_at: i64,
    generator: &str,
) -> Result<Vec<u8>, BackupError> {
    kdf_params.validate()?;
    let payload_len = plain.len() + ENVELOPE_OVERHEAD;
    let outer = Manifest {
        format: FORMAT_ID.to_owned(),
        format_version: FORMAT_VERSION,
        min_reader_version: 1,
        created_at,
        generator: generator.to_owned(),
        encrypted: true,
        encryption: Some(EncryptionInfo {
            scheme_version: ENCRYPTION_SCHEME_VERSION,
            envelope: "TBX1".to_owned(),
            cipher: "xchacha20-poly1305".to_owned(),
            kdf: "argon2id".to_owned(),
            kdf_version: 0x13,
            kdf_memory_kib: kdf_params.memory_kib,
            kdf_iterations: kdf_params.iterations,
            kdf_parallelism: kdf_params.parallelism,
            salt_len: u32::try_from(crypto::ENVELOPE_SALT_LEN).unwrap_or(32),
            nonce_len: u32::try_from(crypto::XCHACHA_NONCE_LEN).unwrap_or(24),
            payload: PAYLOAD_ENTRY.to_owned(),
        }),
        contents: None,
        entries: vec![ManifestEntry {
            path: PAYLOAD_ENTRY.to_owned(),
            size: payload_len as u64,
            sha256: None,
        }],
    };
    let manifest_bytes = to_json(&outer)?;
    let mut aad = Vec::with_capacity(PAYLOAD_AAD_CONTEXT.len() + manifest_bytes.len());
    aad.extend_from_slice(PAYLOAD_AAD_CONTEXT);
    aad.extend_from_slice(&manifest_bytes);

    // Fresh random salt and nonce are generated by `seal_with_passphrase` for every call.
    let sealed = seal_with_passphrase(password.secret(), plain, &aad, kdf_params)?;
    if sealed.len() != payload_len {
        return Err(BackupError::InvalidArchive(
            "unexpected encrypted payload length".to_owned(),
        ));
    }
    write_container(
        &manifest_bytes,
        &[OutEntry {
            path: PAYLOAD_ENTRY.to_owned(),
            bytes: sealed,
            compress: false,
        }],
    )
}
