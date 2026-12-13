//! Import preview, conflict detection/resolution, and atomic restore.
//!
//! Restores are planned against a fresh snapshot of local state, then executed as:
//! 1. private keys written to the secure secret store (previous values remembered),
//! 2. all database changes applied in **one** SQLite transaction,
//! 3. on any failure or cancellation: the transaction rolls back and every secret
//!    written in step 1 is restored to its previous value (or deleted).
//!
//! Existing data is never overwritten unless the caller chose an overwrite
//! resolution **and** set [`RestoreSelection::overwrite_confirmed`].

use crate::BackupError;
use crate::archive::{ArchivedKey, BackupArchive};
use crate::store::{LocalState, RestoreOp, RestoreStore};
use crypto::SecretBytes;
use platform::SecureSecretStore;
use ssh_keys::{SSH_KEY_SECRET_SERVICE, private_key_secret_account};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use storage::{
    AppSettings, GroupId, HostId, KeyId, KnownHostRecord, SshGroup, SshHost, SshKeyMetadata,
    now_unix_timestamp,
};

/// How to resolve a conflict between an imported record and existing local data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictResolution {
    /// Keep the local record; do not import this one (default).
    #[default]
    Skip,
    /// Replace the local record with the imported one (requires confirmation).
    Overwrite,
    /// Import as an additional record with a fresh identifier (and unique name for groups).
    KeepBoth,
}

/// Conflict between an imported server and a local one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostConflict {
    /// A local server has the same identifier.
    SameId {
        /// The local server.
        existing: SshHost,
        /// Whether all connection fields are identical.
        identical: bool,
    },
    /// A local server with a different identifier has the same `user@host:port`.
    SameConfiguration {
        /// The local server.
        existing: SshHost,
    },
}

/// Conflict between an imported group and a local one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupConflict {
    /// A local group has the same identifier.
    SameId {
        /// The local group.
        existing: SshGroup,
        /// Whether name and description are identical.
        identical: bool,
    },
    /// A local group with a different identifier has the same name.
    SameName {
        /// The local group.
        existing: SshGroup,
    },
}

/// Conflict between an imported SSH key and a local one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyConflict {
    /// The same key (same fingerprint) already exists locally.
    SameFingerprint {
        /// The local key.
        existing: SshKeyMetadata,
    },
    /// A different key uses the same identifier locally.
    SameIdDifferentKey {
        /// The local key.
        existing: SshKeyMetadata,
    },
}

/// Preview of one imported server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPreview {
    /// The server as stored in the backup.
    pub host: SshHost,
    /// Name of its group (from the backup or local data), if any.
    pub group_name: Option<String>,
    /// Name of its SSH key (from the backup or local data), if any.
    pub key_name: Option<String>,
    /// Conflict with local data, if any.
    pub conflict: Option<HostConflict>,
}

/// Preview of one imported group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPreview {
    /// The group as stored in the backup.
    pub group: SshGroup,
    /// Number of servers in the backup assigned to this group.
    pub member_count: usize,
    /// Conflict with local data, if any.
    pub conflict: Option<GroupConflict>,
}

/// Preview of one imported SSH key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPreview {
    /// Key metadata as it would be restored.
    pub key: SshKeyMetadata,
    /// Whether the backup contains the private key.
    pub includes_private_key: bool,
    /// Whether the exporting device had a private key that was not exported.
    pub private_key_omitted: bool,
    /// Conflict with local data, if any.
    pub conflict: Option<KeyConflict>,
}

/// Preview of one imported known-host fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownHostPreview {
    /// The record from the backup.
    pub record: KnownHostRecord,
    /// The locally trusted (different) fingerprint for the same host and algorithm.
    pub conflicting_fingerprint: Option<String>,
    /// Already trusted locally with the same fingerprint.
    pub already_trusted: bool,
}

/// Preview of imported settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsPreview {
    /// Settings from the backup.
    pub incoming: AppSettings,
    /// Whether they differ from the current local settings.
    pub differs: bool,
}

/// Everything a restore would touch, with conflicts, computed without modifying anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportPreview {
    /// Servers.
    pub hosts: Vec<HostPreview>,
    /// Groups.
    pub groups: Vec<GroupPreview>,
    /// SSH keys.
    pub keys: Vec<KeyPreview>,
    /// Known-host fingerprints.
    pub known_hosts: Vec<KnownHostPreview>,
    /// Settings, if included.
    pub settings: Option<SettingsPreview>,
    /// Non-fatal observations.
    pub warnings: Vec<String>,
}

impl ImportPreview {
    /// Number of records that conflict with local data (identical duplicates excluded).
    #[must_use]
    pub fn conflict_count(&self) -> usize {
        self.hosts
            .iter()
            .filter(|h| {
                !matches!(
                    h.conflict,
                    None | Some(HostConflict::SameId {
                        identical: true,
                        ..
                    })
                )
            })
            .count()
            + self
                .groups
                .iter()
                .filter(|g| {
                    !matches!(
                        g.conflict,
                        None | Some(GroupConflict::SameId {
                            identical: true,
                            ..
                        })
                    )
                })
                .count()
            + self.keys.iter().filter(|k| k.conflict.is_some()).count()
            + self
                .known_hosts
                .iter()
                .filter(|k| k.conflicting_fingerprint.is_some())
                .count()
    }
}

/// What to restore and how to resolve conflicts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreSelection {
    /// Backup server ids to import.
    pub hosts: BTreeSet<HostId>,
    /// Backup group ids to import.
    pub groups: BTreeSet<GroupId>,
    /// Backup key ids to import.
    pub keys: BTreeSet<KeyId>,
    /// Restore private keys contained in the backup for imported keys.
    pub import_private_keys: bool,
    /// Import known-host fingerprints.
    pub known_hosts: bool,
    /// Replace local settings with the backup's settings (an overwrite).
    pub settings: bool,
    /// Per-server conflict resolutions (keyed by backup id).
    pub host_resolutions: BTreeMap<HostId, ConflictResolution>,
    /// Per-group conflict resolutions (keyed by backup id).
    pub group_resolutions: BTreeMap<GroupId, ConflictResolution>,
    /// Per-key conflict resolutions (keyed by backup id).
    pub key_resolutions: BTreeMap<KeyId, ConflictResolution>,
    /// Resolution for known-host fingerprints that differ locally (`Skip` or `Overwrite`).
    pub known_host_resolution: ConflictResolution,
    /// Resolution used for conflicts without an explicit entry.
    pub default_resolution: ConflictResolution,
    /// Explicit user confirmation that existing data may be overwritten.
    pub overwrite_confirmed: bool,
}

impl RestoreSelection {
    /// Selects everything in `archive`, skipping all conflicts and without overwriting
    /// settings. Private keys contained in the archive are selected.
    #[must_use]
    pub fn all(archive: &BackupArchive) -> Self {
        Self {
            hosts: archive.hosts.iter().map(|h| h.id.clone()).collect(),
            groups: archive.groups.iter().map(|g| g.id.clone()).collect(),
            keys: archive.keys.iter().map(|k| k.metadata.id.clone()).collect(),
            import_private_keys: true,
            known_hosts: !archive.known_hosts.is_empty(),
            settings: false,
            ..Self::default()
        }
    }

    fn host_resolution(&self, id: &HostId) -> ConflictResolution {
        self.host_resolutions
            .get(id)
            .copied()
            .unwrap_or(self.default_resolution)
    }

    fn group_resolution(&self, id: &GroupId) -> ConflictResolution {
        self.group_resolutions
            .get(id)
            .copied()
            .unwrap_or(self.default_resolution)
    }

    fn key_resolution(&self, id: &KeyId) -> ConflictResolution {
        self.key_resolutions
            .get(id)
            .copied()
            .unwrap_or(self.default_resolution)
    }
}

/// Progress of a running restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreProgress {
    /// Completed steps.
    pub completed: usize,
    /// Total steps.
    pub total: usize,
}

/// Outcome of a committed restore.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreReport {
    /// Groups created.
    pub groups_created: usize,
    /// Groups overwritten.
    pub groups_updated: usize,
    /// Groups skipped (kept local / identical / unselected).
    pub groups_skipped: usize,
    /// Keys created.
    pub keys_created: usize,
    /// Keys overwritten.
    pub keys_updated: usize,
    /// Keys skipped.
    pub keys_skipped: usize,
    /// Private keys written to secure storage.
    pub private_keys_restored: usize,
    /// Servers created.
    pub hosts_created: usize,
    /// Servers overwritten.
    pub hosts_updated: usize,
    /// Servers skipped.
    pub hosts_skipped: usize,
    /// Known-host fingerprints added.
    pub known_hosts_added: usize,
    /// Known-host fingerprints replaced.
    pub known_hosts_updated: usize,
    /// Whether settings were replaced.
    pub settings_restored: bool,
    /// Non-fatal notes.
    pub warnings: Vec<String>,
}

impl RestoreReport {
    /// One-line human-readable summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        let mut push = |n: usize, label: &str| {
            if n > 0 {
                parts.push(format!("{n} {label}"));
            }
        };
        push(self.hosts_created, "server(s) added");
        push(self.hosts_updated, "server(s) replaced");
        push(self.groups_created, "group(s) added");
        push(self.groups_updated, "group(s) replaced");
        push(self.keys_created, "key(s) added");
        push(self.keys_updated, "key(s) updated");
        push(self.private_keys_restored, "private key(s) restored");
        push(
            self.known_hosts_added + self.known_hosts_updated,
            "known host(s) trusted",
        );
        if self.settings_restored {
            parts.push("settings restored".to_owned());
        }
        if parts.is_empty() {
            "Nothing to restore: everything was skipped or already present".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

fn same_configuration(a: &SshHost, b: &SshHost) -> bool {
    a.hostname.trim().eq_ignore_ascii_case(b.hostname.trim())
        && a.port == b.port
        && a.username == b.username
}

fn hosts_identical(a: &SshHost, b: &SshHost) -> bool {
    a.name == b.name
        && same_configuration(a, b)
        && a.authentication_method == b.authentication_method
        && a.key_id == b.key_id
        && a.group_id == b.group_id
        && a.notes == b.notes
        && {
            let mut ta = a.tags.clone();
            let mut tb = b.tags.clone();
            ta.sort();
            tb.sort();
            ta == tb
        }
}

fn host_conflict(local: &LocalState, host: &SshHost) -> Option<HostConflict> {
    if let Some(existing) = local.hosts.iter().find(|h| h.id == host.id) {
        return Some(HostConflict::SameId {
            identical: hosts_identical(existing, host),
            existing: existing.clone(),
        });
    }
    local
        .hosts
        .iter()
        .find(|h| same_configuration(h, host))
        .map(|existing| HostConflict::SameConfiguration {
            existing: existing.clone(),
        })
}

fn group_conflict(local: &LocalState, group: &SshGroup) -> Option<GroupConflict> {
    if let Some(existing) = local.groups.iter().find(|g| g.id == group.id) {
        return Some(GroupConflict::SameId {
            identical: existing.name == group.name && existing.description == group.description,
            existing: existing.clone(),
        });
    }
    local
        .groups
        .iter()
        .find(|g| g.name == group.name)
        .map(|existing| GroupConflict::SameName {
            existing: existing.clone(),
        })
}

fn key_conflict(local: &LocalState, key: &SshKeyMetadata) -> Option<KeyConflict> {
    if let Some(existing) = local.keys.iter().find(|k| k.fingerprint == key.fingerprint) {
        return Some(KeyConflict::SameFingerprint {
            existing: existing.clone(),
        });
    }
    local
        .keys
        .iter()
        .find(|k| k.id == key.id)
        .map(|existing| KeyConflict::SameIdDifferentKey {
            existing: existing.clone(),
        })
}

/// Computes the import preview of `archive` against `local`.
pub(crate) fn build_preview(archive: &BackupArchive, local: &LocalState) -> ImportPreview {
    let group_name = |id: &GroupId| {
        archive
            .groups
            .iter()
            .find(|g| &g.id == id)
            .or_else(|| local.groups.iter().find(|g| &g.id == id))
            .map(|g| g.name.clone())
    };
    let key_name = |id: &KeyId| {
        archive
            .keys
            .iter()
            .map(|k| &k.metadata)
            .find(|k| &k.id == id)
            .or_else(|| local.keys.iter().find(|k| &k.id == id))
            .map(|k| k.name.clone())
    };

    let hosts = archive
        .hosts
        .iter()
        .map(|h| HostPreview {
            host: h.clone(),
            group_name: h.group_id.as_ref().and_then(group_name),
            key_name: h.key_id.as_ref().and_then(key_name),
            conflict: host_conflict(local, h),
        })
        .collect();
    let groups = archive
        .groups
        .iter()
        .map(|g| GroupPreview {
            group: g.clone(),
            member_count: archive
                .hosts
                .iter()
                .filter(|h| h.group_id.as_ref() == Some(&g.id))
                .count(),
            conflict: group_conflict(local, g),
        })
        .collect();
    let keys = archive
        .keys
        .iter()
        .map(|k| KeyPreview {
            key: k.metadata.clone(),
            includes_private_key: k.private_key.is_some(),
            private_key_omitted: k.source_had_private_key && k.private_key.is_none(),
            conflict: key_conflict(local, &k.metadata),
        })
        .collect();
    let known_hosts = archive
        .known_hosts
        .iter()
        .map(|r| {
            let existing = local
                .known_hosts
                .iter()
                .find(|l| l.host_pattern == r.host_pattern && l.algorithm == r.algorithm);
            KnownHostPreview {
                record: r.clone(),
                conflicting_fingerprint: existing
                    .filter(|l| l.fingerprint != r.fingerprint)
                    .map(|l| l.fingerprint.clone()),
                already_trusted: existing.is_some_and(|l| l.fingerprint == r.fingerprint),
            }
        })
        .collect();
    let settings = archive.settings.as_ref().map(|s| SettingsPreview {
        incoming: s.clone(),
        differs: s != &local.settings,
    });

    let mut warnings = archive.warnings.clone();
    let omitted = archive
        .keys
        .iter()
        .filter(|k| k.source_had_private_key && k.private_key.is_none())
        .count();
    if omitted > 0 {
        warnings.push(format!(
            "{omitted} SSH key(s) were exported without their private keys and will be restored as public-only."
        ));
    }

    ImportPreview {
        hosts,
        groups,
        keys,
        known_hosts,
        settings,
        warnings,
    }
}

/// Secret write planned for a restore.
struct SecretWrite {
    account: String,
    pem: SecretBytes,
}

/// Fully resolved restore plan.
struct RestorePlan {
    ops: Vec<RestoreOp>,
    secrets: Vec<SecretWrite>,
    overwrites: Vec<String>,
    report: RestoreReport,
}

fn new_id(prefix: &str) -> Result<String, BackupError> {
    use std::fmt::Write as _;
    let bytes = crypto::random_bytes(8)?;
    let mut out = format!("{prefix}-");
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn unique_name(base: &str, taken: &BTreeSet<String>) -> String {
    let first = format!("{base} (imported)");
    if !taken.contains(&first) {
        return first;
    }
    (2..)
        .map(|n| format!("{base} (imported {n})"))
        .find(|candidate| !taken.contains(candidate))
        .unwrap_or(first)
}

fn bad_resolution(what: &str, name: &str, resolution: ConflictResolution) -> BackupError {
    BackupError::InvalidResolution(format!(
        "{resolution:?} is not applicable to {what} `{name}`"
    ))
}

#[allow(clippy::too_many_lines)]
fn plan_restore(
    archive: &BackupArchive,
    local: &LocalState,
    selection: &RestoreSelection,
) -> Result<RestorePlan, BackupError> {
    // Validate that the selection only references records in the archive.
    for id in &selection.hosts {
        if !archive.hosts.iter().any(|h| &h.id == id) {
            return Err(BackupError::InvalidSelection(format!(
                "server `{}` is not in the backup",
                id.0
            )));
        }
    }
    for id in &selection.groups {
        if !archive.groups.iter().any(|g| &g.id == id) {
            return Err(BackupError::InvalidSelection(format!(
                "group `{}` is not in the backup",
                id.0
            )));
        }
    }
    for id in &selection.keys {
        if !archive.keys.iter().any(|k| &k.metadata.id == id) {
            return Err(BackupError::InvalidSelection(format!(
                "SSH key `{}` is not in the backup",
                id.0
            )));
        }
    }
    if selection.settings && archive.settings.is_none() {
        return Err(BackupError::InvalidSelection(
            "the backup does not contain settings".to_owned(),
        ));
    }
    if matches!(
        selection.known_host_resolution,
        ConflictResolution::KeepBoth
    ) {
        return Err(BackupError::InvalidResolution(
            "known hosts can only be skipped or overwritten".to_owned(),
        ));
    }

    let now = now_unix_timestamp();
    let mut ops = Vec::new();
    let mut secrets = Vec::new();
    let mut overwrites = Vec::new();
    let mut report = RestoreReport::default();

    // ---- Groups -------------------------------------------------------------------
    let mut group_map: BTreeMap<GroupId, Option<GroupId>> = BTreeMap::new();
    let mut taken_names: BTreeSet<String> = local.groups.iter().map(|g| g.name.clone()).collect();
    let mut overwritten_groups: BTreeSet<GroupId> = BTreeSet::new();
    for group in &archive.groups {
        if !selection.groups.contains(&group.id) {
            let local_same = local.groups.iter().find(|g| g.id == group.id);
            group_map.insert(group.id.clone(), local_same.map(|g| g.id.clone()));
            report.groups_skipped += 1;
            continue;
        }
        let resolution = selection.group_resolution(&group.id);
        match group_conflict(local, group) {
            None => {
                taken_names.insert(group.name.clone());
                ops.push(RestoreOp::InsertGroup(group.clone()));
                group_map.insert(group.id.clone(), Some(group.id.clone()));
                report.groups_created += 1;
            }
            Some(GroupConflict::SameId {
                existing,
                identical,
            }) => match resolution {
                _ if identical => {
                    group_map.insert(group.id.clone(), Some(existing.id.clone()));
                    report.groups_skipped += 1;
                }
                ConflictResolution::Skip => {
                    group_map.insert(group.id.clone(), Some(existing.id.clone()));
                    report.groups_skipped += 1;
                }
                ConflictResolution::Overwrite => {
                    if group.name != existing.name && taken_names.contains(&group.name) {
                        return Err(BackupError::InvalidResolution(format!(
                            "cannot rename group `{}` to `{}`: that name is already used",
                            existing.name, group.name
                        )));
                    }
                    if !overwritten_groups.insert(existing.id.clone()) {
                        return Err(BackupError::InvalidResolution(format!(
                            "group `{}` would be overwritten twice",
                            existing.name
                        )));
                    }
                    taken_names.insert(group.name.clone());
                    ops.push(RestoreOp::UpdateGroup(SshGroup {
                        id: existing.id.clone(),
                        name: group.name.clone(),
                        description: group.description.clone(),
                        created_at: existing.created_at,
                    }));
                    overwrites.push(format!("group `{}`", existing.name));
                    group_map.insert(group.id.clone(), Some(existing.id.clone()));
                    report.groups_updated += 1;
                }
                ConflictResolution::KeepBoth => {
                    let id = GroupId(new_id("grp")?);
                    let name = if taken_names.contains(&group.name) {
                        unique_name(&group.name, &taken_names)
                    } else {
                        group.name.clone()
                    };
                    taken_names.insert(name.clone());
                    ops.push(RestoreOp::InsertGroup(SshGroup {
                        id: id.clone(),
                        name,
                        description: group.description.clone(),
                        created_at: group.created_at,
                    }));
                    group_map.insert(group.id.clone(), Some(id));
                    report.groups_created += 1;
                }
            },
            Some(GroupConflict::SameName { existing }) => match resolution {
                ConflictResolution::Skip => {
                    group_map.insert(group.id.clone(), Some(existing.id.clone()));
                    report.groups_skipped += 1;
                }
                ConflictResolution::Overwrite => {
                    if !overwritten_groups.insert(existing.id.clone()) {
                        return Err(BackupError::InvalidResolution(format!(
                            "group `{}` would be overwritten twice",
                            existing.name
                        )));
                    }
                    if existing.description != group.description {
                        ops.push(RestoreOp::UpdateGroup(SshGroup {
                            description: group.description.clone(),
                            ..existing.clone()
                        }));
                        overwrites.push(format!("group `{}`", existing.name));
                        report.groups_updated += 1;
                    } else {
                        report.groups_skipped += 1;
                    }
                    group_map.insert(group.id.clone(), Some(existing.id.clone()));
                }
                ConflictResolution::KeepBoth => {
                    let name = unique_name(&group.name, &taken_names);
                    taken_names.insert(name.clone());
                    ops.push(RestoreOp::InsertGroup(SshGroup {
                        name,
                        ..group.clone()
                    }));
                    group_map.insert(group.id.clone(), Some(group.id.clone()));
                    report.groups_created += 1;
                }
            },
        }
    }

    // ---- Keys ---------------------------------------------------------------------
    let mut key_map: BTreeMap<KeyId, Option<KeyId>> = BTreeMap::new();
    let mut planned_key_ids: BTreeSet<KeyId> = local.keys.iter().map(|k| k.id.clone()).collect();
    for ArchivedKey {
        metadata,
        private_key,
        ..
    } in &archive.keys
    {
        let same_fp = local
            .keys
            .iter()
            .find(|k| k.fingerprint == metadata.fingerprint);
        if !selection.keys.contains(&metadata.id) {
            key_map.insert(metadata.id.clone(), same_fp.map(|k| k.id.clone()));
            report.keys_skipped += 1;
            continue;
        }
        let resolution = selection.key_resolution(&metadata.id);
        let restore_private = selection.import_private_keys && private_key.is_some();
        match key_conflict(local, metadata) {
            None => {
                let mut record = metadata.clone();
                if restore_private {
                    if let Some(pem) = private_key {
                        secrets.push(SecretWrite {
                            account: private_key_secret_account(&ssh_keys::KeyId(
                                record.id.0.clone(),
                            )),
                            pem: pem.clone(),
                        });
                        report.private_keys_restored += 1;
                    }
                } else {
                    record.has_private_key = false;
                    record.passphrase_protected = false;
                }
                planned_key_ids.insert(record.id.clone());
                key_map.insert(metadata.id.clone(), Some(record.id.clone()));
                ops.push(RestoreOp::InsertKey(record));
                report.keys_created += 1;
            }
            Some(KeyConflict::SameFingerprint { existing }) => match resolution {
                ConflictResolution::Skip => {
                    key_map.insert(metadata.id.clone(), Some(existing.id.clone()));
                    report.keys_skipped += 1;
                }
                ConflictResolution::Overwrite => {
                    let mut updated = SshKeyMetadata {
                        name: metadata.name.clone(),
                        comment: metadata.comment.clone(),
                        ..existing.clone()
                    };
                    // Only add a private key where none exists; never replace local key material.
                    if restore_private
                        && !existing.has_private_key
                        && let Some(pem) = private_key
                    {
                        secrets.push(SecretWrite {
                            account: private_key_secret_account(&ssh_keys::KeyId(
                                existing.id.0.clone(),
                            )),
                            pem: pem.clone(),
                        });
                        updated.has_private_key = true;
                        updated.passphrase_protected = metadata.passphrase_protected;
                        report.private_keys_restored += 1;
                    }
                    if updated != existing {
                        overwrites.push(format!("SSH key `{}`", existing.name));
                        ops.push(RestoreOp::UpdateKey(updated));
                        report.keys_updated += 1;
                    } else {
                        report.keys_skipped += 1;
                    }
                    key_map.insert(metadata.id.clone(), Some(existing.id.clone()));
                }
                ConflictResolution::KeepBoth => {
                    return Err(bad_resolution(
                        "SSH key (already present with the same fingerprint)",
                        &metadata.name,
                        resolution,
                    ));
                }
            },
            Some(KeyConflict::SameIdDifferentKey { .. }) => match resolution {
                ConflictResolution::Skip => {
                    key_map.insert(metadata.id.clone(), None);
                    report.keys_skipped += 1;
                }
                ConflictResolution::KeepBoth => {
                    let mut record = metadata.clone();
                    record.id = KeyId(new_id("key")?);
                    if restore_private {
                        if let Some(pem) = private_key {
                            secrets.push(SecretWrite {
                                account: private_key_secret_account(&ssh_keys::KeyId(
                                    record.id.0.clone(),
                                )),
                                pem: pem.clone(),
                            });
                            report.private_keys_restored += 1;
                        }
                    } else {
                        record.has_private_key = false;
                        record.passphrase_protected = false;
                    }
                    planned_key_ids.insert(record.id.clone());
                    key_map.insert(metadata.id.clone(), Some(record.id.clone()));
                    ops.push(RestoreOp::InsertKey(record));
                    report.keys_created += 1;
                }
                ConflictResolution::Overwrite => {
                    return Err(bad_resolution(
                        "SSH key (a different local key uses the same id)",
                        &metadata.name,
                        resolution,
                    ));
                }
            },
        }
    }

    // ---- Hosts --------------------------------------------------------------------
    let local_group_ids: BTreeSet<&GroupId> = local.groups.iter().map(|g| &g.id).collect();
    let mut dropped_refs = 0_usize;
    let mut overwritten_hosts: BTreeSet<HostId> = BTreeSet::new();
    for host in &archive.hosts {
        if !selection.hosts.contains(&host.id) {
            report.hosts_skipped += 1;
            continue;
        }
        let mut incoming = host.clone();
        incoming.group_id = match &host.group_id {
            None => None,
            Some(gid) => match group_map.get(gid) {
                Some(mapped) => mapped.clone(),
                None if local_group_ids.contains(gid) => Some(gid.clone()),
                None => None,
            },
        };
        incoming.key_id = match &host.key_id {
            None => None,
            Some(kid) => match key_map.get(kid) {
                Some(mapped) => mapped.clone(),
                None if planned_key_ids.contains(kid) => Some(kid.clone()),
                None => None,
            },
        };
        if (host.group_id.is_some() && incoming.group_id.is_none())
            || (host.key_id.is_some() && incoming.key_id.is_none())
        {
            dropped_refs += 1;
        }

        let resolution = selection.host_resolution(&host.id);
        match host_conflict(local, host) {
            None => {
                ops.push(RestoreOp::InsertHost(incoming));
                report.hosts_created += 1;
            }
            Some(HostConflict::SameId {
                existing,
                identical,
            }) => {
                if identical && resolution != ConflictResolution::KeepBoth {
                    report.hosts_skipped += 1;
                    continue;
                }
                match resolution {
                    ConflictResolution::Skip => report.hosts_skipped += 1,
                    ConflictResolution::Overwrite => {
                        if !overwritten_hosts.insert(existing.id.clone()) {
                            return Err(BackupError::InvalidResolution(format!(
                                "server `{}` would be overwritten twice",
                                existing.name
                            )));
                        }
                        overwrites.push(format!("server `{}`", existing.name));
                        ops.push(RestoreOp::UpdateHost(SshHost {
                            id: existing.id.clone(),
                            created_at: existing.created_at,
                            updated_at: now,
                            ..incoming
                        }));
                        report.hosts_updated += 1;
                    }
                    ConflictResolution::KeepBoth => {
                        ops.push(RestoreOp::InsertHost(SshHost {
                            id: HostId(new_id("host")?),
                            ..incoming
                        }));
                        report.hosts_created += 1;
                    }
                }
            }
            Some(HostConflict::SameConfiguration { existing }) => match resolution {
                ConflictResolution::Skip => report.hosts_skipped += 1,
                ConflictResolution::Overwrite => {
                    if !overwritten_hosts.insert(existing.id.clone()) {
                        return Err(BackupError::InvalidResolution(format!(
                            "server `{}` would be overwritten twice",
                            existing.name
                        )));
                    }
                    overwrites.push(format!("server `{}`", existing.name));
                    ops.push(RestoreOp::UpdateHost(SshHost {
                        id: existing.id.clone(),
                        created_at: existing.created_at,
                        updated_at: now,
                        ..incoming
                    }));
                    report.hosts_updated += 1;
                }
                ConflictResolution::KeepBoth => {
                    ops.push(RestoreOp::InsertHost(incoming));
                    report.hosts_created += 1;
                }
            },
        }
    }
    if dropped_refs > 0 {
        report.warnings.push(format!(
            "{dropped_refs} server(s) reference groups or SSH keys that were not restored; those links were cleared."
        ));
    }

    // ---- Known hosts --------------------------------------------------------------
    if selection.known_hosts {
        for record in &archive.known_hosts {
            match local
                .known_hosts
                .iter()
                .find(|l| l.host_pattern == record.host_pattern && l.algorithm == record.algorithm)
            {
                None => {
                    ops.push(RestoreOp::TrustHost(record.clone()));
                    report.known_hosts_added += 1;
                }
                Some(l) if l.fingerprint == record.fingerprint => {}
                Some(_) => {
                    if selection.known_host_resolution == ConflictResolution::Overwrite {
                        overwrites.push(format!(
                            "trusted host key for `{}` ({})",
                            record.host_pattern, record.algorithm
                        ));
                        ops.push(RestoreOp::TrustHost(record.clone()));
                        report.known_hosts_updated += 1;
                    }
                }
            }
        }
    }

    // ---- Settings -----------------------------------------------------------------
    if selection.settings
        && let Some(settings) = &archive.settings
        && settings != &local.settings
    {
        overwrites.push("application settings".to_owned());
        ops.push(RestoreOp::SaveSettings(settings.clone()));
        report.settings_restored = true;
    }

    Ok(RestorePlan {
        ops,
        secrets,
        overwrites,
        report,
    })
}

struct WrittenSecret {
    account: String,
    previous: Option<SecretBytes>,
}

fn rollback_secrets(store: &dyn SecureSecretStore, written: &[WrittenSecret]) {
    for w in written.iter().rev() {
        let _ = match &w.previous {
            Some(prev) => store.set_secret(SSH_KEY_SECRET_SERVICE, &w.account, prev),
            None => store.delete_secret(SSH_KEY_SECRET_SERVICE, &w.account),
        };
    }
}

/// Plans and executes a restore atomically.
pub(crate) fn execute_restore(
    archive: &BackupArchive,
    selection: &RestoreSelection,
    store: &dyn RestoreStore,
    secret_store: Option<&dyn SecureSecretStore>,
    progress: &mut dyn FnMut(RestoreProgress) -> ControlFlow<()>,
) -> Result<RestoreReport, BackupError> {
    let local = store.load_state()?;
    let plan = plan_restore(archive, &local, selection)?;

    if !plan.overwrites.is_empty() && !selection.overwrite_confirmed {
        let mut listed = plan.overwrites.iter().take(5).cloned().collect::<Vec<_>>();
        if plan.overwrites.len() > 5 {
            listed.push(format!("and {} more", plan.overwrites.len() - 5));
        }
        return Err(BackupError::ConfirmationRequired(listed.join(", ")));
    }

    let total = plan.secrets.len() + plan.ops.len();
    let mut report = plan.report;
    if total == 0 {
        return Ok(report);
    }

    let mut written: Vec<WrittenSecret> = Vec::new();
    let secret_store = if plan.secrets.is_empty() {
        None
    } else {
        let s = secret_store.ok_or_else(|| {
            BackupError::SecretStoreUnavailable(
                "no secure key storage is configured for private keys".to_owned(),
            )
        })?;
        if !s.is_available() {
            return Err(BackupError::SecretStoreUnavailable(
                "secure key storage is locked; unlock it before restoring private keys".to_owned(),
            ));
        }
        Some(s)
    };

    // Step 1: private keys (remember previous values for compensation).
    if let Some(s) = secret_store {
        for (index, secret) in plan.secrets.iter().enumerate() {
            let step = (|| -> Result<(), BackupError> {
                let previous = s.get_secret(SSH_KEY_SECRET_SERVICE, &secret.account)?;
                written.push(WrittenSecret {
                    account: secret.account.clone(),
                    previous,
                });
                s.set_secret(SSH_KEY_SECRET_SERVICE, &secret.account, &secret.pem)?;
                if progress(RestoreProgress {
                    completed: index + 1,
                    total,
                })
                .is_break()
                {
                    return Err(BackupError::Cancelled);
                }
                Ok(())
            })();
            if let Err(err) = step {
                rollback_secrets(s, &written);
                return Err(err);
            }
        }
    }

    // Step 2: one database transaction for every record.
    let offset = plan.secrets.len();
    let result = store.apply_atomically(&plan.ops, &mut |done| {
        if progress(RestoreProgress {
            completed: offset + done,
            total,
        })
        .is_break()
        {
            Err(BackupError::Cancelled)
        } else {
            Ok(())
        }
    });
    if let Err(err) = result {
        if let Some(s) = secret_store {
            rollback_secrets(s, &written);
        }
        return Err(err);
    }

    report.warnings.extend(archive.warnings.iter().cloned());
    Ok(report)
}
