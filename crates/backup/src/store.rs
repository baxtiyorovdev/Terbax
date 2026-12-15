//! Storage abstraction used by export (snapshot reads) and restore (atomic writes).

use crate::BackupError;
use storage::{
    AppSettings, ConnectionProfile, ConnectionProfileRepository, GroupRepository, HostRepository,
    HostSort, KeyMetadataRepository, KnownHostRecord, KnownHostsRepository, SettingsRepository,
    Snippet, SnippetRepository, SqliteStorage, SqliteTransaction, SshGroup, SshHost,
    SshKeyMetadata, StorageError,
};

/// Point-in-time snapshot of all locally stored configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalState {
    /// Saved hosts.
    pub hosts: Vec<SshHost>,
    /// Host groups.
    pub groups: Vec<SshGroup>,
    /// SSH key metadata.
    pub keys: Vec<SshKeyMetadata>,
    /// Trusted known-host fingerprints.
    pub known_hosts: Vec<KnownHostRecord>,
    /// Application settings.
    pub settings: AppSettings,
    /// Per-host connection profiles.
    pub profiles: Vec<ConnectionProfile>,
    /// Saved command snippets.
    pub snippets: Vec<Snippet>,
}

/// One database mutation performed during a restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOp {
    /// Insert a new group.
    InsertGroup(SshGroup),
    /// Overwrite an existing group (matched by id).
    UpdateGroup(SshGroup),
    /// Insert new key metadata.
    InsertKey(SshKeyMetadata),
    /// Overwrite existing key metadata (matched by id).
    UpdateKey(SshKeyMetadata),
    /// Insert a new host.
    InsertHost(SshHost),
    /// Overwrite an existing host (matched by id).
    UpdateHost(SshHost),
    /// Insert or replace a per-host connection profile.
    SaveProfile(ConnectionProfile),
    /// Insert a new command snippet.
    InsertSnippet(Snippet),
    /// Overwrite an existing command snippet (matched by id).
    UpdateSnippet(Snippet),
    /// Add or replace a trusted known-host fingerprint.
    TrustHost(KnownHostRecord),
    /// Replace application settings.
    SaveSettings(AppSettings),
}

/// Storage backend able to snapshot state and apply a restore atomically.
pub trait RestoreStore: Send + Sync {
    /// Reads the current local configuration.
    fn load_state(&self) -> Result<LocalState, StorageError>;

    /// Applies `ops` in order inside one transaction.
    ///
    /// `on_step(n)` is called after the `n`-th operation succeeded; returning an error
    /// aborts and rolls back the whole transaction. Either every operation is
    /// committed or none is.
    fn apply_atomically(
        &self,
        ops: &[RestoreOp],
        on_step: &mut dyn FnMut(usize) -> Result<(), BackupError>,
    ) -> Result<(), BackupError>;
}

/// Applies a single [`RestoreOp`] inside an open [`SqliteTransaction`].
pub fn apply_op(tx: &mut SqliteTransaction<'_>, op: &RestoreOp) -> Result<(), StorageError> {
    match op {
        RestoreOp::InsertGroup(g) => tx.create_group(g.clone()).map(drop),
        RestoreOp::UpdateGroup(g) => tx.update_group(g.clone()).map(drop),
        RestoreOp::InsertKey(k) => tx.create_key(k.clone()).map(drop),
        RestoreOp::UpdateKey(k) => tx.update_key(k.clone()).map(drop),
        RestoreOp::InsertHost(h) => tx.create_host(h.clone()).map(drop),
        RestoreOp::UpdateHost(h) => tx.update_host(h.clone()).map(drop),
        RestoreOp::SaveProfile(p) => tx.save_connection_profile(p.clone()).map(drop),
        RestoreOp::InsertSnippet(s) => tx.create_snippet(s.clone()).map(drop),
        RestoreOp::UpdateSnippet(s) => tx.update_snippet(s.clone()).map(drop),
        RestoreOp::TrustHost(r) => tx.trust_host(r),
        RestoreOp::SaveSettings(s) => tx.save_settings(s),
    }
}

impl RestoreStore for SqliteStorage {
    fn load_state(&self) -> Result<LocalState, StorageError> {
        Ok(LocalState {
            hosts: self.list_hosts(HostSort::default())?,
            groups: self.list_groups()?,
            keys: KeyMetadataRepository::list_keys(self)?,
            known_hosts: self.list_known_hosts()?,
            settings: self.load_settings()?,
            profiles: self.list_connection_profiles()?,
            snippets: self.list_snippets()?,
        })
    }

    fn apply_atomically(
        &self,
        ops: &[RestoreOp],
        on_step: &mut dyn FnMut(usize) -> Result<(), BackupError>,
    ) -> Result<(), BackupError> {
        let mut aborted: Option<BackupError> = None;
        let result = self.with_transaction(|tx| {
            for (index, op) in ops.iter().enumerate() {
                apply_op(tx, op)?;
                if let Err(err) = on_step(index + 1) {
                    aborted = Some(err);
                    // Returning an error drops the transaction, rolling everything back.
                    return Err(StorageError::TransactionFailed(
                        "restore aborted; rolled back".to_owned(),
                    ));
                }
            }
            Ok(())
        });
        match result {
            Ok(()) => Ok(()),
            Err(err) => Err(aborted.unwrap_or(BackupError::Storage(err))),
        }
    }
}
