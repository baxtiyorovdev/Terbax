//! Streaming upload/download engine with bounded buffers, progress reporting,
//! cooperative cancellation, explicit overwrite policy, and safe temporary files.
//!
//! # Safety guarantees
//! - Files are never loaded fully into memory: data flows through one fixed-size buffer
//!   per transfer (plus a bounded number of pipelined SFTP requests).
//! - Destinations are never written in place. Data is streamed into a uniquely named
//!   temporary file in the destination directory (created exclusively, so nothing is
//!   clobbered) and atomically renamed over the final name only after a complete,
//!   successful transfer. Failed or cancelled transfers remove their temporary file.
//! - Existing destinations are only replaced with [`OverwritePolicy::Overwrite`], which
//!   callers set after explicit user confirmation. Symlinked or directory destinations
//!   are always refused.

use crate::client::SftpClient;
use crate::error::SftpError;
use crate::local::{safe_local_child, validate_local_file_name};
use crate::model::EntryKind;
use crate::path::{MAX_FILE_NAME_LEN, RemotePath};
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use ssh_core::CancellationToken;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

/// Unique identifier of a transfer within a [`crate::SftpManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransferId(pub u64);

/// Direction of a file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    /// Local filesystem to remote host.
    Upload,
    /// Remote host to local filesystem.
    Download,
}

/// What to do when the destination already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverwritePolicy {
    /// Fail with [`SftpError::AlreadyExists`] (the default — never overwrite silently).
    #[default]
    Fail,
    /// Atomically replace an existing regular file (requires explicit user confirmation).
    Overwrite,
}

/// Lifecycle state of a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferState {
    /// Waiting for a free transfer slot.
    Queued,
    /// Streaming data.
    Running,
    /// Data fully streamed; flushing and moving the temporary file into place.
    Finalizing,
    /// Completed successfully.
    Completed,
    /// Failed with an error (destination left untouched).
    Failed(SftpError),
    /// Cancelled by the user (destination left untouched).
    Cancelled,
}

impl TransferState {
    /// Returns `true` once the transfer can no longer change state.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        matches!(self, Self::Completed | Self::Failed(_) | Self::Cancelled)
    }

    /// Short user-facing label.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Queued => "Queued".to_owned(),
            Self::Running => "Transferring".to_owned(),
            Self::Finalizing => "Finalizing".to_owned(),
            Self::Completed => "Done".to_owned(),
            Self::Failed(err) => format!("Failed: {}", err.category()),
            Self::Cancelled => "Cancelled".to_owned(),
        }
    }
}

/// Progress snapshot for a single file or folder transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProgress {
    /// Transfer identifier.
    pub id: TransferId,
    /// Transfer direction.
    pub direction: TransferDirection,
    /// `true` when transferring a directory tree recursively.
    pub is_dir: bool,
    /// Display file or folder name.
    pub file_name: String,
    /// Local file or folder path.
    pub local_path: PathBuf,
    /// Remote file or folder path.
    pub remote_path: RemotePath,
    /// Bytes transferred so far.
    pub bytes_transferred: u64,
    /// Total expected bytes, if known.
    pub total_bytes: Option<u64>,
    /// Number of files completed so far (for directory transfers).
    pub files_transferred: usize,
    /// Total number of files in the directory transfer once enumerated.
    pub total_files: Option<usize>,
    /// Average throughput in bytes per second.
    pub bytes_per_second: u64,
    /// Current lifecycle state.
    pub state: TransferState,
}

impl TransferProgress {
    /// Creates a queued progress record for a single file transfer.
    #[must_use]
    pub fn new(
        id: TransferId,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: RemotePath,
    ) -> Self {
        Self::new_with_kind(id, direction, false, local_path, remote_path)
    }

    /// Creates a queued progress record for a recursive directory transfer.
    #[must_use]
    pub fn new_dir(
        id: TransferId,
        direction: TransferDirection,
        local_path: PathBuf,
        remote_path: RemotePath,
    ) -> Self {
        Self::new_with_kind(id, direction, true, local_path, remote_path)
    }

    fn new_with_kind(
        id: TransferId,
        direction: TransferDirection,
        is_dir: bool,
        local_path: PathBuf,
        remote_path: RemotePath,
    ) -> Self {
        let file_name = match direction {
            TransferDirection::Upload => local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            TransferDirection::Download => remote_path.file_name().unwrap_or_default().to_owned(),
        };
        Self {
            id,
            direction,
            is_dir,
            file_name,
            local_path,
            remote_path,
            bytes_transferred: 0,
            total_bytes: None,
            files_transferred: 0,
            total_files: None,
            bytes_per_second: 0,
            state: TransferState::Queued,
        }
    }

    /// Completion ratio in `0.0..=1.0` when the total size (or file count) is known.
    #[must_use]
    pub fn fraction(&self) -> Option<f32> {
        match self.total_bytes {
            Some(0) => {
                if self.state == TransferState::Completed {
                    Some(1.0)
                } else if let Some(total_files) = self.total_files
                    && total_files > 0
                {
                    #[allow(clippy::cast_precision_loss)]
                    Some((self.files_transferred as f64 / total_files as f64).clamp(0.0, 1.0) as f32)
                } else {
                    Some(0.0)
                }
            }
            #[allow(clippy::cast_precision_loss)]
            Some(total) => {
                Some((self.bytes_transferred as f64 / total as f64).clamp(0.0, 1.0) as f32)
            }
            None => self.total_files.filter(|&n| n > 0).map(|total_files| {
                #[allow(clippy::cast_precision_loss)]
                ((self.files_transferred as f64 / total_files as f64).clamp(0.0, 1.0) as f32)
            }),
        }
    }
}

/// Callback invoked (from Tokio worker threads) when transfer progress changes.
pub type TransferNotifyFn = Arc<dyn Fn(&TransferProgress) + Send + Sync>;

/// Shared control block for one running transfer: cancellation, progress publication,
/// and throttled UI notifications.
pub struct TransferControl {
    cancel: CancellationToken,
    progress: watch::Sender<TransferProgress>,
    notify: Option<TransferNotifyFn>,
    started: StdMutex<Option<Instant>>,
    last_notify: StdMutex<Option<Instant>>,
    notify_interval: Duration,
}

impl TransferControl {
    /// Creates a control block publishing to `progress`.
    #[must_use]
    pub fn new(
        initial: TransferProgress,
        notify: Option<TransferNotifyFn>,
        notify_interval: Duration,
    ) -> (Self, watch::Receiver<TransferProgress>) {
        let (tx, rx) = watch::channel(initial);
        (
            Self {
                cancel: CancellationToken::new(),
                progress: tx,
                notify,
                started: StdMutex::new(None),
                last_notify: StdMutex::new(None),
                notify_interval,
            },
            rx,
        )
    }

    /// Cancellation token observed by the transfer.
    #[must_use]
    pub const fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// Returns the latest progress snapshot.
    #[must_use]
    pub fn snapshot(&self) -> TransferProgress {
        self.progress.borrow().clone()
    }

    /// Updates state (always notifies).
    pub fn set_state(&self, state: TransferState) {
        if state == TransferState::Running
            && let Ok(mut started) = self.started.lock()
            && started.is_none()
        {
            *started = Some(Instant::now());
        }
        self.progress.send_modify(|p| p.state = state);
        self.emit(true);
    }

    fn set_total(&self, total: Option<u64>) {
        self.progress.send_modify(|p| p.total_bytes = total);
        self.emit(true);
    }

    fn set_dir_totals(&self, total_bytes: Option<u64>, total_files: Option<usize>) {
        self.progress.send_modify(|p| {
            p.is_dir = true;
            p.total_bytes = total_bytes;
            p.total_files = total_files;
        });
        self.emit(true);
    }

    fn inc_files(&self) {
        self.progress.send_modify(|p| {
            p.files_transferred = p.files_transferred.saturating_add(1);
        });
        self.emit(true);
    }

    fn add_bytes(&self, n: u64) {
        let elapsed = self
            .started
            .lock()
            .ok()
            .and_then(|s| s.map(|t| t.elapsed()))
            .unwrap_or_default();
        self.progress.send_modify(|p| {
            p.bytes_transferred = p.bytes_transferred.saturating_add(n);
            let millis = elapsed.as_millis().max(1);
            p.bytes_per_second =
                u64::try_from(u128::from(p.bytes_transferred) * 1000 / millis).unwrap_or(u64::MAX);
        });
        self.emit(false);
    }

    fn emit(&self, force: bool) {
        let Some(notify) = &self.notify else { return };
        if !force {
            let Ok(mut last) = self.last_notify.lock() else {
                return;
            };
            let now = Instant::now();
            if last.is_some_and(|t| now.duration_since(t) < self.notify_interval) {
                return;
            }
            *last = Some(now);
        }
        let snapshot = self.snapshot();
        notify(&snapshot);
    }

    async fn guarded<T>(
        &self,
        fut: impl Future<Output = Result<T, SftpError>>,
    ) -> Result<T, SftpError> {
        if self.cancel.is_cancelled() {
            return Err(SftpError::Cancelled);
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(SftpError::Cancelled),
            res = fut => res,
        }
    }
}

impl fmt::Debug for TransferControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferControl")
            .field("progress", &*self.progress.borrow())
            .field("cancelled", &self.cancel.is_cancelled())
            .finish_non_exhaustive()
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Builds a unique hidden temporary sibling name such as `.report.pdf.terbax-1a2b3c.part`
/// that always fits within [`MAX_FILE_NAME_LEN`].
fn remote_temp_name(final_name: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ^ (u64::from(nanos) << 16)
        ^ u64::from(std::process::id());
    let suffix = format!(".terbax-{unique:x}.part");
    let budget = MAX_FILE_NAME_LEN - suffix.len() - 1;
    let mut stem = final_name;
    if stem.len() > budget {
        let mut end = budget;
        while !stem.is_char_boundary(end) {
            end -= 1;
        }
        stem = &stem[..end];
    }
    format!(".{stem}{suffix}")
}

#[cfg(unix)]
fn local_mode(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.mode() & 0o777)
}

#[cfg(not(unix))]
fn local_mode(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

/// Streams local file `local_path` to `remote_path`.
///
/// The remote parent directory must exist. Data goes to an exclusive temporary sibling
/// which is renamed into place only after the full stream has been acknowledged.
/// Returns the number of bytes uploaded.
pub async fn upload_file(
    client: &SftpClient,
    local_path: &Path,
    remote_path: &RemotePath,
    overwrite: OverwritePolicy,
    control: &TransferControl,
) -> Result<u64, SftpError> {
    upload_single_file(client, local_path, remote_path, overwrite, control, true).await
}

async fn upload_single_file(
    client: &SftpClient,
    local_path: &Path,
    remote_path: &RemotePath,
    overwrite: OverwritePolicy,
    control: &TransferControl,
    manage_lifecycle: bool,
) -> Result<u64, SftpError> {
    let final_name = remote_path
        .file_name()
        .ok_or_else(|| SftpError::InvalidPath("upload target cannot be /".to_owned()))?
        .to_owned();
    crate::path::validate_file_name(&final_name)?;
    let parent = remote_path
        .parent()
        .ok_or_else(|| SftpError::InvalidPath("upload target has no parent".to_owned()))?;

    // Open the local source first and validate the *opened handle* (no TOCTOU between
    // the type check and the read).
    let mut local = control
        .guarded(async {
            tokio::fs::File::open(local_path)
                .await
                .map_err(|e| SftpError::from_local_io(&e, local_path))
        })
        .await?;
    let local_meta = local
        .metadata()
        .await
        .map_err(|e| SftpError::from_local_io(&e, local_path))?;
    if !local_meta.is_file() {
        return Err(SftpError::NotAFile(format!(
            "local {}",
            local_path.display()
        )));
    }
    if manage_lifecycle {
        control.set_total(Some(local_meta.len()));
    }

    // Remote destination checks.
    let parent_entry = control.guarded(client.stat(&parent)).await?;
    if parent_entry.kind != EntryKind::Directory {
        return Err(SftpError::NotADirectory(parent.to_string()));
    }
    let existing = control.guarded(client.try_lstat(remote_path)).await?;
    let existing_mode = match &existing {
        None => None,
        Some(entry) => match entry.kind {
            EntryKind::Symlink => return Err(SftpError::SymlinkRefused(remote_path.to_string())),
            EntryKind::Directory | EntryKind::Other => {
                return Err(SftpError::NotAFile(remote_path.to_string()));
            }
            EntryKind::File => {
                if overwrite == OverwritePolicy::Fail {
                    return Err(SftpError::AlreadyExists(remote_path.to_string()));
                }
                entry.mode
            }
        },
    };

    let temp_path = parent.join_listed(&remote_temp_name(&final_name))?;
    let result =
        upload_into_temp(client, &mut local, &temp_path, control, manage_lifecycle).await;
    let written = match result {
        Ok(n) => n,
        Err(err) => {
            cleanup_remote_temp(client, &temp_path).await;
            return Err(err);
        }
    };

    if manage_lifecycle {
        control.set_state(TransferState::Finalizing);
    }
    let finalize = async {
        let target_mode = existing_mode
            .map(|m| m & 0o7777)
            .or_else(|| local_mode(&local_meta))
            .unwrap_or(0o644);
        // Best effort: some servers do not support SETSTAT.
        let _ = client
            .set_permissions_unchecked(&temp_path, target_mode)
            .await;

        let uploaded = client.lstat(&temp_path).await?;
        if uploaded.size.is_some_and(|size| size != written) {
            return Err(SftpError::Remote(format!(
                "{remote_path}: size mismatch after upload ({written} bytes sent)"
            )));
        }
        commit_remote_temp(client, &temp_path, remote_path, overwrite).await
    };
    match control.guarded(finalize).await {
        Ok(()) => Ok(written),
        Err(err) => {
            cleanup_remote_temp(client, &temp_path).await;
            Err(err)
        }
    }
}

async fn upload_into_temp(
    client: &SftpClient,
    local: &mut tokio::fs::File,
    temp_path: &RemotePath,
    control: &TransferControl,
    manage_lifecycle: bool,
) -> Result<u64, SftpError> {
    let open = async {
        let result = client
            .raw()
            .open_with_flags_and_attributes(
                temp_path.as_str(),
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
                FileAttributes {
                    permissions: Some(0o600),
                    ..FileAttributes::empty()
                },
            )
            .await
            .map_err(|e| SftpError::from_client(e, temp_path.as_str()));
        client.track(result)
    };
    let mut remote = control.guarded(open).await?;

    if manage_lifecycle {
        control.set_state(TransferState::Running);
    }
    let mut buf = vec![0u8; client.config().chunk_size.max(4096)];
    let mut written: u64 = 0;
    loop {
        let n = control
            .guarded(async {
                local.read(&mut buf).await.map_err(|e| SftpError::LocalIo {
                    path: "upload source".to_owned(),
                    message: e.to_string(),
                })
            })
            .await?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        control
            .guarded(async {
                client.track(
                    remote
                        .write_all(chunk)
                        .await
                        .map_err(|e| SftpError::from_remote_io(&e, temp_path.as_str())),
                )
            })
            .await?;
        written += n as u64;
        control.add_bytes(n as u64);
    }
    // Wait for every pipelined write to be acknowledged and close the handle.
    control
        .guarded(async {
            client.track(
                remote
                    .shutdown()
                    .await
                    .map_err(|e| SftpError::from_remote_io(&e, temp_path.as_str())),
            )
        })
        .await?;
    Ok(written)
}

async fn commit_remote_temp(
    client: &SftpClient,
    temp_path: &RemotePath,
    remote_path: &RemotePath,
    overwrite: OverwritePolicy,
) -> Result<(), SftpError> {
    // Re-check right before committing: refuse anything that appeared in the meantime
    // unless overwrite was confirmed, and never replace a symlink or directory.
    match client.try_lstat(remote_path).await? {
        None => {}
        Some(entry) if entry.kind == EntryKind::Symlink => {
            return Err(SftpError::SymlinkRefused(remote_path.to_string()));
        }
        Some(entry) if entry.kind != EntryKind::File => {
            return Err(SftpError::NotAFile(remote_path.to_string()));
        }
        Some(_) if overwrite == OverwritePolicy::Fail => {
            return Err(SftpError::AlreadyExists(remote_path.to_string()));
        }
        Some(_) => {
            // Prefer the atomic `posix-rename@openssh.com` replacement.
            let posix = client
                .raw()
                .posix_rename(temp_path.as_str(), remote_path.as_str())
                .await
                .map_err(|e| SftpError::from_client(e, remote_path.as_str()));
            if client.track(posix)? {
                return Ok(());
            }
            client.remove_file_raw(remote_path).await?;
        }
    }
    let renamed = client
        .raw()
        .rename(temp_path.as_str(), remote_path.as_str())
        .await
        .map_err(|e| SftpError::from_client(e, remote_path.as_str()));
    match client.track(renamed) {
        Ok(()) => Ok(()),
        Err(err) => {
            if !err.is_connection_loss() && client.try_lstat(remote_path).await?.is_some() {
                Err(SftpError::AlreadyExists(remote_path.to_string()))
            } else {
                Err(err)
            }
        }
    }
}

async fn cleanup_remote_temp(client: &SftpClient, temp_path: &RemotePath) {
    if client.is_closed() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), client.remove_file_raw(temp_path)).await;
}

/// Streams remote file `remote_path` into local file `local_path`.
///
/// `local_path` must be a direct child of an existing local directory with a safe file
/// name (see [`crate::safe_local_child`]). Data is written to an exclusive temporary
/// file in the same directory, fsynced, and atomically persisted (no-clobber unless
/// [`OverwritePolicy::Overwrite`]). Returns the number of bytes downloaded.
pub async fn download_file(
    client: &SftpClient,
    remote_path: &RemotePath,
    local_path: &Path,
    overwrite: OverwritePolicy,
    control: &TransferControl,
) -> Result<u64, SftpError> {
    download_single_file(client, remote_path, local_path, overwrite, control, true).await
}

async fn download_single_file(
    client: &SftpClient,
    remote_path: &RemotePath,
    local_path: &Path,
    overwrite: OverwritePolicy,
    control: &TransferControl,
    manage_lifecycle: bool,
) -> Result<u64, SftpError> {
    // Local destination validation (prevents traversal and writes through symlinks).
    let local_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            SftpError::InvalidPath(format!("invalid local target {}", local_path.display()))
        })?
        .to_owned();
    validate_local_file_name(&local_name)?;
    let local_dir = local_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| SftpError::InvalidPath("local target has no parent directory".to_owned()))?
        .to_path_buf();
    let dir_meta =
        std::fs::metadata(&local_dir).map_err(|e| SftpError::from_local_io(&e, &local_dir))?;
    if !dir_meta.is_dir() {
        return Err(SftpError::NotADirectory(format!(
            "local {}",
            local_dir.display()
        )));
    }
    check_local_destination(local_path, overwrite)?;

    // Remote source: follow a symlink for reading only if it resolves to a regular file.
    let mut source = control.guarded(client.lstat(remote_path)).await?;
    if source.kind == EntryKind::Symlink {
        source = control.guarded(client.stat(remote_path)).await?;
    }
    if source.kind != EntryKind::File {
        return Err(SftpError::NotAFile(remote_path.to_string()));
    }
    if manage_lifecycle {
        control.set_total(source.size);
    }

    let prefix = format!(".{}.", truncate_for_temp(&local_name));
    let dir_for_temp = local_dir.clone();
    let temp = tokio::task::spawn_blocking(move || {
        tempfile::Builder::new()
            .prefix(&prefix)
            .suffix(".terbax-part")
            .tempfile_in(&dir_for_temp)
            .map_err(|e| SftpError::from_local_io(&e, &dir_for_temp))
    })
    .await
    .map_err(|e| SftpError::LocalIo {
        path: local_dir.display().to_string(),
        message: e.to_string(),
    })??;
    // `temp` is deleted automatically on drop (error, cancellation, or panic).

    let std_file = temp
        .as_file()
        .try_clone()
        .map_err(|e| SftpError::from_local_io(&e, temp.path()))?;
    let mut local = tokio::fs::File::from_std(std_file);

    let open = async {
        let result = client
            .raw()
            .open_with_flags(remote_path.as_str(), OpenFlags::READ)
            .await
            .map_err(|e| SftpError::from_client(e, remote_path.as_str()));
        client.track(result)
    };
    let mut remote = control.guarded(open).await?;

    if manage_lifecycle {
        control.set_state(TransferState::Running);
    }
    let mut buf = vec![0u8; client.config().chunk_size.max(4096)];
    let mut received: u64 = 0;
    loop {
        let n = control
            .guarded(async {
                client.track(
                    remote
                        .read(&mut buf)
                        .await
                        .map_err(|e| SftpError::from_remote_io(&e, remote_path.as_str())),
                )
            })
            .await?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        control
            .guarded(async {
                local
                    .write_all(chunk)
                    .await
                    .map_err(|e| SftpError::from_local_io(&e, temp.path()))
            })
            .await?;
        received += n as u64;
        control.add_bytes(n as u64);
    }
    drop(remote);

    if manage_lifecycle {
        control.set_state(TransferState::Finalizing);
    }
    local
        .flush()
        .await
        .map_err(|e| SftpError::from_local_io(&e, temp.path()))?;
    local
        .sync_all()
        .await
        .map_err(|e| SftpError::from_local_io(&e, temp.path()))?;
    drop(local);

    if control.cancel_token().is_cancelled() {
        return Err(SftpError::Cancelled);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = source.mode.map_or(0o644, |m| (m & 0o755) | 0o600);
        let _ = temp
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode));
    }

    let target = local_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        // Final re-check immediately before the atomic persist.
        check_local_destination(&target, overwrite)?;
        let persisted = match overwrite {
            OverwritePolicy::Fail => temp.persist_noclobber(&target),
            OverwritePolicy::Overwrite => temp.persist(&target),
        };
        persisted
            .map(|_| ())
            .map_err(|e| SftpError::from_local_io(&e.error, &target))
    })
    .await
    .map_err(|e| SftpError::LocalIo {
        path: local_path.display().to_string(),
        message: e.to_string(),
    })??;
    Ok(received)
}

struct LocalTree {
    remote_dirs: Vec<RemotePath>,
    files: Vec<(PathBuf, RemotePath, u64)>,
    total_bytes: u64,
}

fn collect_local_tree(
    local_root: &Path,
    remote_root: &RemotePath,
    max_depth: usize,
    max_entries: usize,
    cancel: &CancellationToken,
) -> Result<LocalTree, SftpError> {
    let root_meta =
        std::fs::metadata(local_root).map_err(|e| SftpError::from_local_io(&e, local_root))?;
    if !root_meta.is_dir() {
        return Err(SftpError::NotADirectory(format!(
            "local {}",
            local_root.display()
        )));
    }

    let mut remote_dirs = vec![remote_root.clone()];
    let mut files = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut queue = VecDeque::new();
    queue.push_back((local_root.to_path_buf(), remote_root.clone(), 0usize));

    while let Some((cur_local, cur_remote, depth)) = queue.pop_front() {
        if cancel.is_cancelled() {
            return Err(SftpError::Cancelled);
        }
        let reader =
            std::fs::read_dir(&cur_local).map_err(|e| SftpError::from_local_io(&e, &cur_local))?;
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for item in reader {
            let item = item.map_err(|e| SftpError::from_local_io(&e, &cur_local))?;
            let name = item
                .file_name()
                .to_str()
                .ok_or_else(|| {
                    SftpError::InvalidPath(format!(
                        "local file name is not valid UTF-8: {}",
                        item.path().display()
                    ))
                })?
                .to_owned();
            children.push((name, item.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, child_local) in children {
            if cancel.is_cancelled() {
                return Err(SftpError::Cancelled);
            }
            let lmeta = std::fs::symlink_metadata(&child_local)
                .map_err(|e| SftpError::from_local_io(&e, &child_local))?;
            let ftype = lmeta.file_type();
            // Never follow symlinks or transfer special files inside a directory tree.
            if ftype.is_symlink() || (!ftype.is_dir() && !ftype.is_file()) {
                continue;
            }
            let child_remote = cur_remote.join(&name)?;
            if ftype.is_dir() {
                if depth + 1 > max_depth {
                    return Err(SftpError::LimitExceeded(format!(
                        "{}: deeper than {max_depth} levels",
                        local_root.display()
                    )));
                }
                remote_dirs.push(child_remote.clone());
                queue.push_back((child_local, child_remote, depth + 1));
            } else {
                let len = lmeta.len();
                total_bytes = total_bytes.saturating_add(len);
                files.push((child_local, child_remote, len));
            }
            if remote_dirs.len() + files.len() > max_entries {
                return Err(SftpError::LimitExceeded(format!(
                    "{}: more than {max_entries} entries",
                    local_root.display()
                )));
            }
        }
    }

    Ok(LocalTree {
        remote_dirs,
        files,
        total_bytes,
    })
}

async fn ensure_remote_dir(
    client: &SftpClient,
    dir: &RemotePath,
    allow_existing: bool,
    control: &TransferControl,
) -> Result<(), SftpError> {
    match control.guarded(client.try_lstat(dir)).await? {
        None => {
            let create = async {
                let res = client
                    .raw()
                    .create_dir(dir.as_str())
                    .await
                    .map_err(|e| SftpError::from_client(e, dir.as_str()));
                client.track(res)
            };
            control.guarded(create).await
        }
        Some(entry) if entry.kind == EntryKind::Symlink => {
            Err(SftpError::SymlinkRefused(dir.to_string()))
        }
        Some(entry) if entry.kind != EntryKind::Directory => {
            Err(SftpError::NotADirectory(dir.to_string()))
        }
        Some(_) if !allow_existing => Err(SftpError::AlreadyExists(dir.to_string())),
        Some(_) => Ok(()),
    }
}

/// Recursively uploads local directory `local_dir` to `remote_dir`.
///
/// The remote parent directory must exist. Symbolic links and special files inside the
/// directory tree are skipped (never followed). Individual files are streamed via
/// exclusive temporary files and committed atomically. Returns total bytes uploaded.
pub async fn upload_dir(
    client: &SftpClient,
    local_dir: &Path,
    remote_dir: &RemotePath,
    overwrite: OverwritePolicy,
    control: &TransferControl,
) -> Result<u64, SftpError> {
    let final_name = remote_dir
        .file_name()
        .ok_or_else(|| SftpError::InvalidPath("upload target cannot be /".to_owned()))?
        .to_owned();
    crate::path::validate_file_name(&final_name)?;
    let parent = remote_dir
        .parent()
        .ok_or_else(|| SftpError::InvalidPath("upload target has no parent".to_owned()))?;

    // Check remote parent and root target before walking the local tree.
    let parent_entry = control.guarded(client.stat(&parent)).await?;
    if parent_entry.kind != EntryKind::Directory {
        return Err(SftpError::NotADirectory(parent.to_string()));
    }
    match control.guarded(client.try_lstat(remote_dir)).await? {
        None => {}
        Some(entry) if entry.kind == EntryKind::Symlink => {
            return Err(SftpError::SymlinkRefused(remote_dir.to_string()));
        }
        Some(entry) if entry.kind != EntryKind::Directory => {
            return Err(SftpError::NotADirectory(remote_dir.to_string()));
        }
        Some(_) if overwrite == OverwritePolicy::Fail => {
            return Err(SftpError::AlreadyExists(remote_dir.to_string()));
        }
        Some(_) => {}
    }

    let local_root = local_dir.to_path_buf();
    let remote_root = remote_dir.clone();
    let max_depth = client.config().max_recursive_depth;
    let max_entries = client.config().max_recursive_entries;
    let cancel = control.cancel_token().clone();
    let tree = tokio::task::spawn_blocking(move || {
        collect_local_tree(&local_root, &remote_root, max_depth, max_entries, &cancel)
    })
    .await
    .map_err(|e| SftpError::LocalIo {
        path: local_dir.display().to_string(),
        message: e.to_string(),
    })??;

    control.set_dir_totals(Some(tree.total_bytes), Some(tree.files.len()));
    control.set_state(TransferState::Running);

    for (idx, dir) in tree.remote_dirs.iter().enumerate() {
        let allow_existing = overwrite == OverwritePolicy::Overwrite || idx > 0;
        ensure_remote_dir(client, dir, allow_existing, control).await?;
    }

    let mut total_written: u64 = 0;
    for (local_file, remote_file, _len) in &tree.files {
        let n =
            upload_single_file(client, local_file, remote_file, overwrite, control, false).await?;
        total_written = total_written.saturating_add(n);
        control.inc_files();
    }

    control.set_state(TransferState::Finalizing);
    Ok(total_written)
}

fn check_local_dir_destination(
    path: &Path,
    overwrite: OverwritePolicy,
) -> Result<(), SftpError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SftpError::SymlinkRefused(format!(
            "local {}",
            path.display()
        ))),
        Ok(meta) if !meta.is_dir() => Err(SftpError::NotADirectory(format!(
            "local {}",
            path.display()
        ))),
        Ok(_) if overwrite == OverwritePolicy::Fail => Err(SftpError::AlreadyExists(format!(
            "local {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SftpError::from_local_io(&e, path)),
    }
}

/// Recursively downloads remote directory `remote_dir` into local directory `local_dir`.
///
/// `local_dir` must be a direct child of an existing local directory with a safe file
/// name. Every remote child name is validated with [`safe_local_child`] to prevent local
/// path traversal. Symbolic links inside the remote directory tree are skipped.
/// Returns total bytes downloaded.
pub async fn download_dir(
    client: &SftpClient,
    remote_dir: &RemotePath,
    local_dir: &Path,
    overwrite: OverwritePolicy,
    control: &TransferControl,
) -> Result<u64, SftpError> {
    let local_name = local_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            SftpError::InvalidPath(format!("invalid local target {}", local_dir.display()))
        })?
        .to_owned();
    validate_local_file_name(&local_name)?;
    let local_parent = local_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| SftpError::InvalidPath("local target has no parent directory".to_owned()))?
        .to_path_buf();
    let parent_meta = std::fs::metadata(&local_parent)
        .map_err(|e| SftpError::from_local_io(&e, &local_parent))?;
    if !parent_meta.is_dir() {
        return Err(SftpError::NotADirectory(format!(
            "local {}",
            local_parent.display()
        )));
    }
    check_local_dir_destination(local_dir, overwrite)?;

    // Remote source: follow a top-level symlink only if it resolves to a directory.
    let mut source = control.guarded(client.lstat(remote_dir)).await?;
    if source.kind == EntryKind::Symlink {
        source = control.guarded(client.stat(remote_dir)).await?;
    }
    if source.kind != EntryKind::Directory {
        return Err(SftpError::NotADirectory(remote_dir.to_string()));
    }

    // Phase 1: Enumerate remote tree (BFS, bounded, never following nested symlinks).
    let max_depth = client.config().max_recursive_depth;
    let max_entries = client.config().max_recursive_entries;
    let mut local_dirs = vec![local_dir.to_path_buf()];
    let mut files: Vec<(RemotePath, PathBuf, Option<u64>)> = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back((remote_dir.clone(), local_dir.to_path_buf(), 0usize));

    while let Some((cur_remote, cur_local, depth)) = queue.pop_front() {
        if control.cancel_token().is_cancelled() {
            return Err(SftpError::Cancelled);
        }
        let mut entries = control.guarded(client.list_dir_raw(&cur_remote)).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            match entry.kind {
                EntryKind::Directory => {
                    if depth + 1 > max_depth {
                        return Err(SftpError::LimitExceeded(format!(
                            "{remote_dir}: deeper than {max_depth} levels"
                        )));
                    }
                    let child_local = safe_local_child(&cur_local, &entry.name)?;
                    local_dirs.push(child_local.clone());
                    queue.push_back((entry.path, child_local, depth + 1));
                }
                EntryKind::File => {
                    let child_local = safe_local_child(&cur_local, &entry.name)?;
                    files.push((entry.path, child_local, entry.size));
                }
                EntryKind::Symlink | EntryKind::Other => continue,
            }
            if local_dirs.len() + files.len() > max_entries {
                return Err(SftpError::LimitExceeded(format!(
                    "{remote_dir}: more than {max_entries} entries"
                )));
            }
        }
    }

    let total_bytes = files
        .iter()
        .try_fold(0u64, |acc, (_, _, sz)| sz.map(|n| acc.saturating_add(n)));
    control.set_dir_totals(total_bytes, Some(files.len()));
    control.set_state(TransferState::Running);

    // Phase 2: Create local directory hierarchy top-down.
    let dirs_to_create = local_dirs;
    tokio::task::spawn_blocking(move || -> Result<(), SftpError> {
        for (idx, dir) in dirs_to_create.iter().enumerate() {
            let policy = if idx == 0 {
                overwrite
            } else {
                OverwritePolicy::Overwrite
            };
            check_local_dir_destination(dir, policy)?;
            match std::fs::create_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    check_local_dir_destination(dir, policy)?;
                }
                Err(e) => return Err(SftpError::from_local_io(&e, dir)),
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| SftpError::LocalIo {
        path: local_dir.display().to_string(),
        message: e.to_string(),
    })??;

    // Phase 3: Download each file atomically.
    let mut total_received: u64 = 0;
    for (remote_file, local_file, _sz) in &files {
        let n =
            download_single_file(client, remote_file, local_file, overwrite, control, false)
                .await?;
        total_received = total_received.saturating_add(n);
        control.inc_files();
    }

    control.set_state(TransferState::Finalizing);
    Ok(total_received)
}

fn truncate_for_temp(name: &str) -> &str {
    const BUDGET: usize = 200;
    if name.len() <= BUDGET {
        return name;
    }
    let mut end = BUDGET;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

fn check_local_destination(path: &Path, overwrite: OverwritePolicy) -> Result<(), SftpError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SftpError::SymlinkRefused(format!(
            "local {}",
            path.display()
        ))),
        Ok(meta) if !meta.is_file() => {
            Err(SftpError::NotAFile(format!("local {}", path.display())))
        }
        Ok(_) if overwrite == OverwritePolicy::Fail => Err(SftpError::AlreadyExists(format!(
            "local {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SftpError::from_local_io(&e, path)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_names_are_hidden_unique_and_bounded() {
        let a = remote_temp_name("report.pdf");
        let b = remote_temp_name("report.pdf");
        assert!(a.starts_with(".report.pdf.terbax-") && a.ends_with(".part"));
        assert_ne!(a, b);
        let long = "é".repeat(200);
        let t = remote_temp_name(&long);
        assert!(t.len() <= MAX_FILE_NAME_LEN);
        assert!(crate::path::validate_file_name(&t).is_ok());
    }

    #[test]
    fn local_destination_checks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        assert!(check_local_destination(&file, OverwritePolicy::Fail).is_ok());
        std::fs::write(&file, b"x").unwrap();
        assert!(matches!(
            check_local_destination(&file, OverwritePolicy::Fail),
            Err(SftpError::AlreadyExists(_))
        ));
        assert!(check_local_destination(&file, OverwritePolicy::Overwrite).is_ok());
        assert!(matches!(
            check_local_destination(dir.path(), OverwritePolicy::Overwrite),
            Err(SftpError::NotAFile(_))
        ));
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(matches!(
                check_local_destination(&link, OverwritePolicy::Overwrite),
                Err(SftpError::SymlinkRefused(_))
            ));
        }
    }

    #[test]
    fn progress_fraction() {
        let mut p = TransferProgress::new(
            TransferId(1),
            TransferDirection::Download,
            PathBuf::from("/tmp/x"),
            RemotePath::parse("/srv/x.bin").unwrap(),
        );
        assert_eq!(p.file_name, "x.bin");
        assert_eq!(p.fraction(), None);
        p.total_bytes = Some(200);
        p.bytes_transferred = 50;
        assert_eq!(p.fraction(), Some(0.25));
    }
}
