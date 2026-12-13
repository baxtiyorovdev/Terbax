//! SFTP subsystem interfaces and file transfer domain types.
//!
//! Concrete SFTP channel execution will be implemented atop `ssh-core` in a
//! later phase.

use ssh_core::SessionId;
use std::path::Path;
use thiserror::Error;

/// Errors returned by SFTP operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SftpError {
    /// Target SSH session is missing or disconnected.
    #[error("SFTP session unavailable: {0}")]
    SessionUnavailable(String),

    /// Remote file or directory could not be found.
    #[error("remote path not found: {0}")]
    NotFound(String),

    /// Remote server denied permission for the requested action.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// SFTP functionality is intentionally deferred beyond Phase 1.
    #[error("SFTP operation not yet implemented: {0}")]
    NotImplemented(&'static str),
}

/// Canonical UTF-8 POSIX path on a remote SFTP host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemotePath(pub String);

/// Kind of remote filesystem entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteEntryKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Other special entry (FIFO, socket, device).
    Other,
}

/// Metadata for a single remote directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    /// Entry file name (basename).
    pub name: String,
    /// Full remote path.
    pub path: RemotePath,
    /// Entry classification.
    pub kind: RemoteEntryKind,
    /// File size in bytes when available.
    pub size_bytes: Option<u64>,
}

/// Direction of an active file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    /// Local filesystem to remote host.
    Upload,
    /// Remote host to local filesystem.
    Download,
}

/// Progress snapshot for a single SFTP file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProgress {
    /// Transfer direction.
    pub direction: TransferDirection,
    /// Remote path involved in the transfer.
    pub remote_path: RemotePath,
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Total expected bytes, if known.
    pub total_bytes: Option<u64>,
}

/// Service interface for remote SFTP operations bound to an SSH session.
pub trait SftpService: Send + Sync {
    /// Lists entries inside `remote_dir`.
    fn list_dir(
        &self,
        session_id: &SessionId,
        remote_dir: &RemotePath,
    ) -> Result<Vec<RemoteEntry>, SftpError>;

    /// Uploads `local_path` to `remote_path`.
    fn upload(
        &self,
        session_id: &SessionId,
        local_path: &Path,
        remote_path: &RemotePath,
    ) -> Result<TransferProgress, SftpError>;

    /// Downloads `remote_path` to `local_path`.
    fn download(
        &self,
        session_id: &SessionId,
        remote_path: &RemotePath,
        local_path: &Path,
    ) -> Result<TransferProgress, SftpError>;
}
