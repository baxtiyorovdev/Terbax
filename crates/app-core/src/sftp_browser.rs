//! UI-independent SFTP file manager orchestration.
//!
//! [`SftpBrowserContext`] binds an [`SftpManager`] to one connected [`SshSession`] and
//! exposes the file-manager operations (navigation, listing, mkdir, rename, delete,
//! chmod, upload/download with conflict detection). All methods are `Send` and can run
//! on the shared Tokio runtime; UI adapters only translate results into view models.
//!
//! Session reuse: [`crate::AppController::sftp_target_for_host`] prefers an already
//! connected SSH session for the host (for example one backing a terminal tab) so the
//! SFTP channel is multiplexed over it instead of opening another TCP connection.

use sftp_core::{
    Breadcrumb, EntryKind, OverwritePolicy, RemoteEntry, RemotePath, RemoveSummary, SftpError,
    SftpManager, TransferHandle, TransferNotifyFn, TransferProgress, TransferState, format_size,
    safe_local_child, validate_file_name,
};
use ssh_core::{SessionId, SshSession};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use storage::{HostId, SshHost};

/// A directory listing ready for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpListing {
    /// Canonical directory path that was listed.
    pub path: RemotePath,
    /// Breadcrumb segments from `/` to [`Self::path`].
    pub breadcrumbs: Vec<Breadcrumb>,
    /// Entries sorted directories-first.
    pub entries: Vec<RemoteEntry>,
}

/// Connected SSH session the SFTP browser can attach to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpSessionChoice {
    /// SSH session identifier.
    pub session_id: SessionId,
    /// Saved host identifier, if the session belongs to a saved host.
    pub host_id: Option<HostId>,
    /// Display label (`user@host:port`).
    pub label: String,
}

/// Result of resolving how to open SFTP for a saved host.
#[derive(Debug)]
pub enum SftpHostTarget {
    /// A connected SSH session for this host already exists and will be reused.
    Reuse(SftpBrowserContext),
    /// No reusable session: this new (not yet connected) session must be connected first.
    Connect {
        /// Newly created, disconnected session registered in the SSH manager.
        session: Arc<SshSession>,
        /// Saved host profile.
        host: SshHost,
    },
    /// Interactive credentials (or a vault unlock) are required before connecting.
    NeedsCredentials {
        /// Saved host profile.
        host: SshHost,
        /// Why input is required.
        reason: crate::CredentialPromptReason,
    },
}

/// Formats a `user@host:port` label for a session.
#[must_use]
pub fn session_label(session: &SshSession) -> String {
    let cfg = session.config();
    format!("{}@{}:{}", cfg.username, cfg.hostname, cfg.port)
}

/// SFTP file-manager operations bound to one SSH session.
#[derive(Clone)]
pub struct SftpBrowserContext {
    manager: Arc<SftpManager>,
    session: Arc<SshSession>,
    label: String,
}

impl SftpBrowserContext {
    /// Binds `manager` to `session` with display `label`.
    #[must_use]
    pub fn new(manager: Arc<SftpManager>, session: Arc<SshSession>, label: String) -> Self {
        Self {
            manager,
            session,
            label,
        }
    }

    /// Display label for the bound session.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Bound SSH session.
    #[must_use]
    pub const fn session(&self) -> &Arc<SshSession> {
        &self.session
    }

    /// Shared SFTP manager.
    #[must_use]
    pub const fn manager(&self) -> &Arc<SftpManager> {
        &self.manager
    }

    /// Returns `true` while the bound SSH session is connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.session.is_connected()
    }

    async fn listing(&self, path: RemotePath) -> Result<SftpListing, SftpError> {
        let client = self.manager.client(&self.session).await?;
        let real = client.resolve_directory(&path).await?;
        let entries = client.list_dir(&real).await?;
        Ok(SftpListing {
            breadcrumbs: real.breadcrumbs(),
            path: real,
            entries,
        })
    }

    /// Lists the remote login (home) directory.
    pub async fn open_home(&self) -> Result<SftpListing, SftpError> {
        let client = self.manager.client(&self.session).await?;
        let home = client.home_dir().await?;
        self.listing(home).await
    }

    /// Lists `path` (symlinks are resolved to their real directory first).
    pub async fn list(&self, path: RemotePath) -> Result<SftpListing, SftpError> {
        self.listing(path).await
    }

    /// Resolves user-entered `input` relative to `current` and lists it.
    pub async fn navigate(
        &self,
        current: &RemotePath,
        input: &str,
    ) -> Result<SftpListing, SftpError> {
        let target = current.resolve(input.trim())?;
        self.listing(target).await
    }

    /// Opens a directory entry (or a symlink resolving to a directory).
    pub async fn enter(&self, entry: &RemoteEntry) -> Result<SftpListing, SftpError> {
        match entry.kind {
            EntryKind::Directory | EntryKind::Symlink => self.listing(entry.path.clone()).await,
            _ => Err(SftpError::NotADirectory(entry.path.to_string())),
        }
    }

    /// Creates folder `name` in `dir`.
    pub async fn create_dir(&self, dir: &RemotePath, name: &str) -> Result<RemotePath, SftpError> {
        let client = self.manager.client(&self.session).await?;
        client.create_dir(dir, name.trim()).await
    }

    /// Renames `path` to `new_name` in the same directory (never overwrites).
    pub async fn rename(&self, path: &RemotePath, new_name: &str) -> Result<RemotePath, SftpError> {
        let client = self.manager.client(&self.session).await?;
        client.rename_entry(path, new_name.trim()).await
    }

    /// Deletes `path`; directories with content require `recursive`.
    pub async fn delete(
        &self,
        path: &RemotePath,
        recursive: bool,
    ) -> Result<RemoveSummary, SftpError> {
        let client = self.manager.client(&self.session).await?;
        client.remove(path, recursive).await
    }

    /// Changes permission bits of `path`.
    pub async fn set_permissions(&self, path: &RemotePath, mode: u32) -> Result<(), SftpError> {
        let client = self.manager.client(&self.session).await?;
        client.set_permissions(path, mode).await
    }

    /// Computes the remote upload destination for `local_path` inside `remote_dir`.
    pub fn upload_target(
        local_path: &Path,
        remote_dir: &RemotePath,
    ) -> Result<RemotePath, SftpError> {
        let name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                SftpError::InvalidPath(format!(
                    "local file name is not valid UTF-8: {}",
                    local_path.display()
                ))
            })?;
        validate_file_name(name)?;
        remote_dir.join(name)
    }

    /// Returns the existing remote entry an upload would replace, if any.
    pub async fn upload_conflict(
        &self,
        local_path: &Path,
        remote_dir: &RemotePath,
    ) -> Result<Option<RemoteEntry>, SftpError> {
        let target = Self::upload_target(local_path, remote_dir)?;
        let client = self.manager.client(&self.session).await?;
        client.try_lstat(&target).await
    }

    /// Starts uploading `local_path` into `remote_dir`.
    pub fn start_upload(
        &self,
        local_path: PathBuf,
        remote_dir: &RemotePath,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> Result<TransferHandle, SftpError> {
        let target = Self::upload_target(&local_path, remote_dir)?;
        Ok(self.manager.start_upload(
            Arc::clone(&self.session),
            local_path,
            target,
            overwrite,
            notify,
        ))
    }

    /// Starts recursively uploading local folder `local_dir` into `remote_dir`.
    pub fn start_upload_dir(
        &self,
        local_dir: PathBuf,
        remote_dir: &RemotePath,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> Result<TransferHandle, SftpError> {
        let target = Self::upload_target(&local_dir, remote_dir)?;
        Ok(self.manager.start_upload_dir(
            Arc::clone(&self.session),
            local_dir,
            target,
            overwrite,
            notify,
        ))
    }

    /// Computes the traversal-safe local download destination for `remote` in `local_dir`.
    pub fn download_target(remote: &RemotePath, local_dir: &Path) -> Result<PathBuf, SftpError> {
        let name = remote
            .file_name()
            .ok_or_else(|| SftpError::InvalidPath("cannot download /".to_owned()))?;
        safe_local_child(local_dir, name)
    }

    /// Returns `true` if the local download destination already exists (including as a
    /// symlink, which the transfer will refuse).
    pub fn download_conflict(remote: &RemotePath, local_dir: &Path) -> Result<bool, SftpError> {
        let target = Self::download_target(remote, local_dir)?;
        Ok(std::fs::symlink_metadata(target).is_ok())
    }

    /// Returns the kind of the existing local download destination, if any.
    pub fn download_conflict_kind(
        remote: &RemotePath,
        local_dir: &Path,
    ) -> Result<Option<EntryKind>, SftpError> {
        let target = Self::download_target(remote, local_dir)?;
        match std::fs::symlink_metadata(&target) {
            Ok(meta) => {
                let ft = meta.file_type();
                let kind = if ft.is_symlink() {
                    EntryKind::Symlink
                } else if ft.is_dir() {
                    EntryKind::Directory
                } else if ft.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                };
                Ok(Some(kind))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SftpError::from_local_io(&err, &target)),
        }
    }

    /// Starts downloading `remote` into `local_dir`.
    pub fn start_download(
        &self,
        remote: &RemotePath,
        local_dir: &Path,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> Result<TransferHandle, SftpError> {
        let target = Self::download_target(remote, local_dir)?;
        Ok(self.manager.start_download(
            Arc::clone(&self.session),
            remote.clone(),
            target,
            overwrite,
            notify,
        ))
    }

    /// Starts recursively downloading remote folder `remote` into `local_dir`.
    pub fn start_download_dir(
        &self,
        remote: &RemotePath,
        local_dir: &Path,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> Result<TransferHandle, SftpError> {
        let target = Self::download_target(remote, local_dir)?;
        Ok(self.manager.start_download_dir(
            Arc::clone(&self.session),
            remote.clone(),
            target,
            overwrite,
            notify,
        ))
    }
}

impl fmt::Debug for SftpBrowserContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpBrowserContext")
            .field("session_id", self.session.id())
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

/// One-line progress of a transfer: files, bytes and, while it runs, the speed.
#[must_use]
pub fn transfer_progress_text(p: &TransferProgress) -> String {
    let total = p.total_bytes.map(format_size);
    let done = format_size(p.bytes_transferred);
    if p.is_dir {
        match (&p.state, p.total_files, total) {
            (TransferState::Running, Some(tf), Some(total)) => format!(
                "{}/{tf} files · {done} / {total} · {}/s",
                p.files_transferred,
                format_size(p.bytes_per_second)
            ),
            (TransferState::Running, Some(tf), None) => {
                format!("{}/{tf} files · {done}", p.files_transferred)
            }
            (TransferState::Running, None, _) => "Scanning folder…".to_owned(),
            (TransferState::Completed, Some(tf), Some(total)) => {
                let noun = if tf == 1 { "file" } else { "files" };
                format!("{tf} {noun} · {total}")
            }
            (TransferState::Completed, Some(tf), None) => {
                let noun = if tf == 1 { "file" } else { "files" };
                format!("{tf} {noun} · {done}")
            }
            (_, Some(tf), Some(total)) => {
                format!("{}/{tf} files · {done} / {total}", p.files_transferred)
            }
            (_, Some(tf), None) => format!("{}/{tf} files · {done}", p.files_transferred),
            (_, None, Some(total)) => format!("{done} / {total}"),
            (_, None, None) => done,
        }
    } else {
        match (&p.state, total) {
            (TransferState::Running, Some(total)) => {
                format!("{done} / {total} · {}/s", format_size(p.bytes_per_second))
            }
            (TransferState::Completed, Some(total)) => total,
            (_, Some(total)) => format!("{done} / {total}"),
            (_, None) => done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_and_download_targets_are_validated() {
        let dir = RemotePath::parse("/srv/app").unwrap();
        assert_eq!(
            SftpBrowserContext::upload_target(Path::new("/tmp/build.tar.gz"), &dir)
                .unwrap()
                .as_str(),
            "/srv/app/build.tar.gz"
        );
        assert!(SftpBrowserContext::upload_target(Path::new("/"), &dir).is_err());
        let local = Path::new("/home/me/Downloads");
        assert_eq!(
            SftpBrowserContext::download_target(&dir.join("x.log").unwrap(), local).unwrap(),
            local.join("x.log")
        );
        assert!(SftpBrowserContext::download_target(&RemotePath::root(), local).is_err());
        // Names that are fine remotely but would traverse locally are refused.
        let hostile = dir.join_listed("..\\..\\evil").unwrap();
        assert!(SftpBrowserContext::download_target(&hostile, local).is_err());
    }
}
