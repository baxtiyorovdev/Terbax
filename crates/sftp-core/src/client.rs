//! SFTP client bound to a single SFTP subsystem channel multiplexed over an existing,
//! authenticated [`SshSession`] transport.

use crate::error::SftpError;
use crate::model::{EntryKind, RemoteEntry, sort_entries_dirs_first};
use crate::path::RemotePath;
use russh_sftp::client::{Config as RawConfig, SftpSession};
use russh_sftp::protocol::FileAttributes;
use ssh_core::{SessionId, SshSession};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::timeout;

/// Tunable limits for SFTP operations and transfers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpConfig {
    /// Timeout for opening the SFTP subsystem channel and protocol handshake.
    pub open_timeout: Duration,
    /// Per-request reply timeout enforced by the SFTP protocol layer.
    pub request_timeout: Duration,
    /// Size of the bounded buffer used for each streaming transfer read/write step.
    pub chunk_size: usize,
    /// Maximum in-flight pipelined SFTP read or write requests per open file.
    pub max_in_flight_requests: usize,
    /// Maximum number of symlinks resolved (one extra `stat` each) per directory listing.
    pub symlink_resolve_limit: usize,
    /// Maximum directory depth visited by recursive deletion.
    pub max_recursive_depth: usize,
    /// Maximum number of entries removed by a single recursive deletion.
    pub max_recursive_entries: usize,
    /// Maximum concurrently running transfers per [`crate::SftpManager`].
    pub max_concurrent_transfers: usize,
    /// Minimum interval between UI progress notifications for a single transfer.
    pub progress_notify_interval: Duration,
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            open_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(30),
            chunk_size: 64 * 1024,
            max_in_flight_requests: 16,
            symlink_resolve_limit: 512,
            max_recursive_depth: 64,
            max_recursive_entries: 50_000,
            max_concurrent_transfers: 3,
            progress_notify_interval: Duration::from_millis(100),
        }
    }
}

/// Summary of a completed (possibly recursive) deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RemoveSummary {
    /// Number of files and symlinks removed.
    pub files_removed: usize,
    /// Number of directories removed.
    pub dirs_removed: usize,
}

/// Live SFTP client over one subsystem channel of an existing SSH session.
///
/// All methods take `&self`; requests are multiplexed (by request ID) over the single
/// channel, so one client can serve browsing and concurrent transfers simultaneously.
pub struct SftpClient {
    session: SftpSession,
    session_id: SessionId,
    generation: u64,
    closed: AtomicBool,
    config: SftpConfig,
}

impl SftpClient {
    /// Opens an `sftp` subsystem channel on the already-connected `ssh` session (no new
    /// TCP connection or authentication) and performs the SFTP version handshake.
    pub async fn open(ssh: &SshSession, config: SftpConfig) -> Result<Self, SftpError> {
        if !ssh.is_connected() {
            return Err(SftpError::SessionUnavailable(format!(
                "SSH session {} is not connected",
                ssh.id().0
            )));
        }
        let generation = ssh.connection_generation();
        let stream = ssh
            .open_subsystem_stream("sftp", Some(config.open_timeout))
            .await?;
        let in_flight = config.max_in_flight_requests.max(1);
        let raw_config = RawConfig {
            max_concurrent_reads: in_flight,
            max_concurrent_writes: in_flight,
            request_timeout_secs: config.request_timeout.as_secs().max(1),
            ..RawConfig::default()
        };
        let session = timeout(
            config.open_timeout,
            SftpSession::new_with_config(stream, raw_config),
        )
        .await
        .map_err(|_| SftpError::Timeout("SFTP protocol handshake".to_owned()))?
        .map_err(|e| SftpError::from_client(e, "SFTP protocol handshake"))?;

        Ok(Self {
            session,
            session_id: ssh.id().clone(),
            generation,
            closed: AtomicBool::new(false),
            config,
        })
    }

    /// SSH session this client is multiplexed over.
    #[must_use]
    pub const fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    /// SSH transport generation this channel was opened on.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Active configuration.
    #[must_use]
    pub const fn config(&self) -> &SftpConfig {
        &self.config
    }

    /// Returns `true` once the channel has been closed or observed as lost.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Closes the SFTP channel (the SSH session itself stays connected).
    pub async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.session.close().await;
    }

    pub(crate) const fn raw(&self) -> &SftpSession {
        &self.session
    }

    /// Records connection loss so the owning manager reopens the channel next time.
    pub(crate) fn track<T>(&self, result: Result<T, SftpError>) -> Result<T, SftpError> {
        if let Err(err) = &result
            && err.is_connection_loss()
        {
            self.closed.store(true, Ordering::Release);
        }
        result
    }

    fn ensure_open(&self) -> Result<(), SftpError> {
        if self.is_closed() {
            Err(SftpError::SessionUnavailable(
                "SFTP channel is closed".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    /// Asks the server to canonicalize `path` (resolving symlinks) and validates the reply.
    pub async fn canonicalize(&self, path: &RemotePath) -> Result<RemotePath, SftpError> {
        self.canonicalize_raw(path.as_str()).await
    }

    async fn canonicalize_raw(&self, raw: &str) -> Result<RemotePath, SftpError> {
        self.ensure_open()?;
        let result = self
            .session
            .canonicalize(raw)
            .await
            .map_err(|e| SftpError::from_client(e, raw))
            .and_then(|resolved| RemotePath::parse(&resolved));
        self.track(result)
    }

    /// Resolves the remote login (home) directory.
    pub async fn home_dir(&self) -> Result<RemotePath, SftpError> {
        self.canonicalize_raw(".").await
    }

    fn entry_name(path: &RemotePath) -> String {
        path.file_name().unwrap_or("/").to_owned()
    }

    /// Returns metadata for `path` without following a final symlink.
    pub async fn lstat(&self, path: &RemotePath) -> Result<RemoteEntry, SftpError> {
        self.ensure_open()?;
        let result = self
            .session
            .symlink_metadata(path.as_str())
            .await
            .map_err(|e| SftpError::from_client(e, path.as_str()))
            .map(|attrs| RemoteEntry::from_attrs(Self::entry_name(path), path.clone(), &attrs));
        self.track(result)
    }

    /// Returns metadata for `path`, following symlinks.
    pub async fn stat(&self, path: &RemotePath) -> Result<RemoteEntry, SftpError> {
        self.ensure_open()?;
        let result = self
            .session
            .metadata(path.as_str())
            .await
            .map_err(|e| SftpError::from_client(e, path.as_str()))
            .map(|attrs| RemoteEntry::from_attrs(Self::entry_name(path), path.clone(), &attrs));
        self.track(result)
    }

    /// Like [`Self::lstat`] but returns `Ok(None)` when the path does not exist.
    pub async fn try_lstat(&self, path: &RemotePath) -> Result<Option<RemoteEntry>, SftpError> {
        match self.lstat(path).await {
            Ok(entry) => Ok(Some(entry)),
            Err(SftpError::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Resolves a navigation target to a real directory.
    ///
    /// Symlinks are resolved explicitly through the server's `realpath`, so the browser
    /// always shows (and operates in) the link's true location rather than silently
    /// operating "through" the link.
    pub async fn resolve_directory(&self, path: &RemotePath) -> Result<RemotePath, SftpError> {
        let real = self.canonicalize(path).await?;
        let entry = self.stat(&real).await?;
        if entry.kind == EntryKind::Directory {
            Ok(real)
        } else {
            Err(SftpError::NotADirectory(real.to_string()))
        }
    }

    /// Lists `dir`, returning entries sorted directories-first.
    ///
    /// Entries carry `lstat` semantics (symlinks are reported as links); up to
    /// [`SftpConfig::symlink_resolve_limit`] link targets are classified with an extra
    /// `stat` so the UI can tell whether a link points at a directory. Entries with names
    /// that could cause path traversal (`..`, separators, NUL) are dropped.
    pub async fn list_dir(&self, dir: &RemotePath) -> Result<Vec<RemoteEntry>, SftpError> {
        let mut entries = self.list_dir_raw(dir).await?;
        for entry in entries
            .iter_mut()
            .filter(|e| e.kind == EntryKind::Symlink)
            .take(self.config.symlink_resolve_limit)
        {
            entry.link_target_kind = match self.stat(&entry.path).await {
                Ok(target) => Some(target.kind),
                Err(err) if err.is_connection_loss() => return Err(err),
                Err(_) => None, // dangling or inaccessible link
            };
        }
        sort_entries_dirs_first(&mut entries, RemoteEntry::is_navigable_dir, |e| {
            e.name.as_str()
        });
        Ok(entries)
    }

    pub(crate) async fn list_dir_raw(&self, dir: &RemotePath) -> Result<Vec<RemoteEntry>, SftpError> {
        self.ensure_open()?;
        let read = self
            .session
            .read_dir(dir.as_str())
            .await
            .map_err(|e| SftpError::from_client(e, dir.as_str()));
        let read = self.track(read)?;
        Ok(read
            .filter_map(|item| {
                let name = item.file_name();
                let path = dir.join_listed(&name).ok()?;
                Some(RemoteEntry::from_attrs(name, path, &item.metadata()))
            })
            .collect())
    }

    /// Creates directory `name` inside `parent` (never replacing an existing entry).
    pub async fn create_dir(
        &self,
        parent: &RemotePath,
        name: &str,
    ) -> Result<RemotePath, SftpError> {
        let target = parent.join(name)?;
        if self.try_lstat(&target).await?.is_some() {
            return Err(SftpError::AlreadyExists(target.to_string()));
        }
        let result = self
            .session
            .create_dir(target.as_str())
            .await
            .map_err(|e| SftpError::from_client(e, target.as_str()));
        self.track(result)?;
        Ok(target)
    }

    /// Renames `from` to `new_name` within the same parent directory.
    ///
    /// Never overwrites: fails with [`SftpError::AlreadyExists`] when the target exists.
    pub async fn rename_entry(
        &self,
        from: &RemotePath,
        new_name: &str,
    ) -> Result<RemotePath, SftpError> {
        let parent = from
            .parent()
            .ok_or_else(|| SftpError::InvalidPath("cannot rename the root directory".to_owned()))?;
        let to = parent.join(new_name)?;
        if &to == from {
            return Ok(to);
        }
        self.move_entry(from, &to).await?;
        Ok(to)
    }

    /// Moves `from` to `to` without overwriting an existing destination.
    pub async fn move_entry(&self, from: &RemotePath, to: &RemotePath) -> Result<(), SftpError> {
        if from.is_root() {
            return Err(SftpError::InvalidPath(
                "cannot move the root directory".to_owned(),
            ));
        }
        if from.contains(to) && from != to {
            return Err(SftpError::InvalidPath(format!(
                "cannot move {from} into itself"
            )));
        }
        // Source must exist (do not follow a final symlink: the link itself is moved).
        self.lstat(from).await?;
        if self.try_lstat(to).await?.is_some() {
            return Err(SftpError::AlreadyExists(to.to_string()));
        }
        let result = self
            .session
            .rename(from.as_str(), to.as_str())
            .await
            .map_err(|e| SftpError::from_client(e, from.as_str()));
        self.track(result)
    }

    /// Removes a file, symlink (the link itself, never its target), or directory.
    ///
    /// Non-empty directories require `recursive = true`. Recursive deletion never follows
    /// symlinks, is bounded by depth/entry limits that are checked *before* anything is
    /// deleted, and refuses to delete `/`.
    pub async fn remove(
        &self,
        path: &RemotePath,
        recursive: bool,
    ) -> Result<RemoveSummary, SftpError> {
        if path.is_root() {
            return Err(SftpError::InvalidPath(
                "refusing to delete the root directory".to_owned(),
            ));
        }
        let entry = self.lstat(path).await?;
        match entry.kind {
            EntryKind::Directory if recursive => self.remove_tree(path).await,
            EntryKind::Directory => {
                let result = self
                    .session
                    .remove_dir(path.as_str())
                    .await
                    .map_err(|e| SftpError::from_client(e, path.as_str()));
                self.track(result)?;
                Ok(RemoveSummary {
                    files_removed: 0,
                    dirs_removed: 1,
                })
            }
            EntryKind::File | EntryKind::Symlink | EntryKind::Other => {
                self.remove_file_raw(path).await?;
                Ok(RemoveSummary {
                    files_removed: 1,
                    dirs_removed: 0,
                })
            }
        }
    }

    pub(crate) async fn remove_file_raw(&self, path: &RemotePath) -> Result<(), SftpError> {
        self.ensure_open()?;
        let result = self
            .session
            .remove_file(path.as_str())
            .await
            .map_err(|e| SftpError::from_client(e, path.as_str()));
        self.track(result)
    }

    async fn remove_tree(&self, root: &RemotePath) -> Result<RemoveSummary, SftpError> {
        // Phase 1: enumerate the whole tree (bounded) without deleting anything.
        let base_depth = root.components().count();
        let mut dirs = vec![root.clone()];
        let mut files = Vec::new();
        let mut cursor = 0;
        while cursor < dirs.len() {
            let dir = dirs[cursor].clone();
            cursor += 1;
            if dir.components().count() - base_depth > self.config.max_recursive_depth {
                return Err(SftpError::LimitExceeded(format!(
                    "{root}: deeper than {} levels",
                    self.config.max_recursive_depth
                )));
            }
            for entry in self.list_dir_raw(&dir).await? {
                // Only real directories are descended into; symlinks are removed as links.
                if entry.kind == EntryKind::Directory {
                    dirs.push(entry.path);
                } else {
                    files.push(entry.path);
                }
                if dirs.len() + files.len() > self.config.max_recursive_entries {
                    return Err(SftpError::LimitExceeded(format!(
                        "{root}: more than {} entries",
                        self.config.max_recursive_entries
                    )));
                }
            }
        }

        // Phase 2: delete files, then directories deepest-first.
        let mut summary = RemoveSummary::default();
        for file in &files {
            self.remove_file_raw(file).await?;
            summary.files_removed += 1;
        }
        for dir in dirs.iter().rev() {
            let result = self
                .session
                .remove_dir(dir.as_str())
                .await
                .map_err(|e| SftpError::from_client(e, dir.as_str()));
            self.track(result)?;
            summary.dirs_removed += 1;
        }
        Ok(summary)
    }

    /// Changes permission bits (`mode & 0o7777`) of `path`.
    ///
    /// Refuses symlinks because `SETSTAT` would silently change the link target.
    pub async fn set_permissions(&self, path: &RemotePath, mode: u32) -> Result<(), SftpError> {
        let entry = self.lstat(path).await?;
        if entry.kind == EntryKind::Symlink {
            return Err(SftpError::SymlinkRefused(path.to_string()));
        }
        self.set_permissions_unchecked(path, mode).await
    }

    pub(crate) async fn set_permissions_unchecked(
        &self,
        path: &RemotePath,
        mode: u32,
    ) -> Result<(), SftpError> {
        self.ensure_open()?;
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..FileAttributes::empty()
        };
        let result = self
            .session
            .set_metadata(path.as_str(), attrs)
            .await
            .map_err(|e| SftpError::from_client(e, path.as_str()));
        self.track(result)
    }
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpClient")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}
