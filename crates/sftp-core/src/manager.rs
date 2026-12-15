//! Multi-session SFTP coordinator: caches one SFTP channel per SSH session (reusing the
//! live transport instead of opening new connections) and runs a bounded transfer queue.

use crate::client::{SftpClient, SftpConfig};
use crate::error::SftpError;
use crate::path::RemotePath;
use crate::transfer::{
    OverwritePolicy, TransferControl, TransferDirection, TransferId, TransferNotifyFn,
    TransferProgress, TransferState, download_dir, download_file, upload_dir, upload_file,
};
use ssh_core::{CancellationToken, SessionId, SharedRuntime, SshSession};
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};
use tokio::task::JoinHandle;

/// Maximum finished transfers retained for display before the oldest are pruned.
const MAX_RETAINED_FINISHED_TRANSFERS: usize = 100;

struct TransferRecord {
    id: TransferId,
    progress: watch::Receiver<TransferProgress>,
    cancel: CancellationToken,
}

/// Handle to a transfer started via [`SftpManager`].
pub struct TransferHandle {
    id: TransferId,
    progress: watch::Receiver<TransferProgress>,
    cancel: CancellationToken,
    join: JoinHandle<Result<u64, SftpError>>,
}

impl TransferHandle {
    /// Transfer identifier.
    #[must_use]
    pub const fn id(&self) -> TransferId {
        self.id
    }

    /// Latest progress snapshot.
    #[must_use]
    pub fn progress(&self) -> TransferProgress {
        self.progress.borrow().clone()
    }

    /// Subscribes to live progress updates.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<TransferProgress> {
        self.progress.clone()
    }

    /// Requests cooperative cancellation.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Waits for completion, returning bytes transferred.
    pub async fn wait(self) -> Result<u64, SftpError> {
        self.join
            .await
            .unwrap_or_else(|err| Err(SftpError::Protocol(format!("transfer task failed: {err}"))))
    }
}

impl fmt::Debug for TransferHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferHandle")
            .field("id", &self.id)
            .field("progress", &*self.progress.borrow())
            .finish_non_exhaustive()
    }
}

/// Per-session SFTP channel cache shared between the manager and its transfer tasks.
struct ClientCache {
    config: SftpConfig,
    clients: AsyncMutex<HashMap<SessionId, Arc<SftpClient>>>,
    channels_opened: AtomicU64,
}

impl ClientCache {
    async fn client(&self, ssh: &Arc<SshSession>) -> Result<Arc<SftpClient>, SftpError> {
        let mut clients = self.clients.lock().await;
        if !ssh.is_connected() {
            if let Some(stale) = clients.remove(ssh.id()) {
                stale.close().await;
            }
            return Err(SftpError::SessionUnavailable(format!(
                "SSH session {} is not connected",
                ssh.id().0
            )));
        }
        if let Some(cached) = clients.get(ssh.id()) {
            if !cached.is_closed() && cached.generation() == ssh.connection_generation() {
                return Ok(Arc::clone(cached));
            }
            if let Some(stale) = clients.remove(ssh.id()) {
                stale.close().await;
            }
        }
        let client = Arc::new(SftpClient::open(ssh, self.config.clone()).await?);
        self.channels_opened.fetch_add(1, Ordering::Relaxed);
        clients.insert(ssh.id().clone(), Arc::clone(&client));
        Ok(client)
    }
}

/// Coordinates SFTP channels and transfers across all SSH sessions on the shared runtime.
pub struct SftpManager {
    runtime: SharedRuntime,
    cache: Arc<ClientCache>,
    transfers: StdMutex<Vec<TransferRecord>>,
    next_transfer_id: AtomicU64,
    transfer_slots: Arc<Semaphore>,
}

impl SftpManager {
    /// Creates a manager that spawns transfers on `runtime`.
    #[must_use]
    pub fn new(runtime: SharedRuntime, config: SftpConfig) -> Self {
        let slots = config.max_concurrent_transfers.max(1);
        Self {
            runtime,
            cache: Arc::new(ClientCache {
                config,
                clients: AsyncMutex::new(HashMap::new()),
                channels_opened: AtomicU64::new(0),
            }),
            transfers: StdMutex::new(Vec::new()),
            next_transfer_id: AtomicU64::new(1),
            transfer_slots: Arc::new(Semaphore::new(slots)),
        }
    }

    /// Shared runtime used for transfers.
    #[must_use]
    pub const fn runtime(&self) -> &SharedRuntime {
        &self.runtime
    }

    /// Active configuration.
    #[must_use]
    pub fn config(&self) -> &SftpConfig {
        &self.cache.config
    }

    /// Total number of SFTP subsystem channels opened so far (diagnostics/tests).
    #[must_use]
    pub fn channels_opened(&self) -> u64 {
        self.cache.channels_opened.load(Ordering::Relaxed)
    }

    /// Returns the cached SFTP client for `ssh`, opening a channel on its existing
    /// transport only when none is cached, the cached one was lost, or the SSH session
    /// reconnected since it was opened. Never creates a new SSH connection.
    pub async fn client(&self, ssh: &Arc<SshSession>) -> Result<Arc<SftpClient>, SftpError> {
        self.cache.client(ssh).await
    }

    /// Closes and forgets the cached SFTP channel for `session_id` (if any).
    pub async fn close_session(&self, session_id: &SessionId) {
        let removed = self.cache.clients.lock().await.remove(session_id);
        if let Some(client) = removed {
            client.close().await;
        }
    }

    /// Number of currently cached SFTP channels.
    pub async fn cached_channel_count(&self) -> usize {
        self.cache.clients.lock().await.len()
    }

    /// Starts an upload of `local_path` to `remote_path` on the shared runtime.
    pub fn start_upload(
        &self,
        ssh: Arc<SshSession>,
        local_path: PathBuf,
        remote_path: RemotePath,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> TransferHandle {
        self.start_transfer(
            TransferDirection::Upload,
            false,
            ssh,
            local_path,
            remote_path,
            overwrite,
            notify,
        )
    }

    /// Starts a recursive folder upload of `local_dir` to `remote_dir` on the shared runtime.
    pub fn start_upload_dir(
        &self,
        ssh: Arc<SshSession>,
        local_dir: PathBuf,
        remote_dir: RemotePath,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> TransferHandle {
        self.start_transfer(
            TransferDirection::Upload,
            true,
            ssh,
            local_dir,
            remote_dir,
            overwrite,
            notify,
        )
    }

    /// Starts a download of `remote_path` to `local_path` on the shared runtime.
    pub fn start_download(
        &self,
        ssh: Arc<SshSession>,
        remote_path: RemotePath,
        local_path: PathBuf,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> TransferHandle {
        self.start_transfer(
            TransferDirection::Download,
            false,
            ssh,
            local_path,
            remote_path,
            overwrite,
            notify,
        )
    }

    /// Starts a recursive folder download of `remote_dir` to `local_dir` on the shared runtime.
    pub fn start_download_dir(
        &self,
        ssh: Arc<SshSession>,
        remote_dir: RemotePath,
        local_dir: PathBuf,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> TransferHandle {
        self.start_transfer(
            TransferDirection::Download,
            true,
            ssh,
            local_dir,
            remote_dir,
            overwrite,
            notify,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_transfer(
        &self,
        direction: TransferDirection,
        is_dir: bool,
        ssh: Arc<SshSession>,
        local_path: PathBuf,
        remote_path: RemotePath,
        overwrite: OverwritePolicy,
        notify: Option<TransferNotifyFn>,
    ) -> TransferHandle {
        let id = TransferId(self.next_transfer_id.fetch_add(1, Ordering::Relaxed));
        let initial = if is_dir {
            TransferProgress::new_dir(id, direction, local_path.clone(), remote_path.clone())
        } else {
            TransferProgress::new(id, direction, local_path.clone(), remote_path.clone())
        };
        let (control, progress_rx) =
            TransferControl::new(initial, notify, self.config().progress_notify_interval);
        let cancel = control.cancel_token().clone();
        self.register(TransferRecord {
            id,
            progress: progress_rx.clone(),
            cancel: cancel.clone(),
        });

        let slots = Arc::clone(&self.transfer_slots);
        let cache = Arc::clone(&self.cache);
        let join = self.runtime.spawn(async move {
            let result = async {
                let _permit = tokio::select! {
                    biased;
                    () = control.cancel_token().cancelled() => return Err(SftpError::Cancelled),
                    permit = slots.acquire_owned() => permit.map_err(|_| {
                        SftpError::SessionUnavailable("transfer queue closed".to_owned())
                    })?,
                };
                let client = cache.client(&ssh).await?;
                match (direction, is_dir) {
                    (TransferDirection::Upload, false) => {
                        upload_file(&client, &local_path, &remote_path, overwrite, &control).await
                    }
                    (TransferDirection::Upload, true) => {
                        upload_dir(&client, &local_path, &remote_path, overwrite, &control).await
                    }
                    (TransferDirection::Download, false) => {
                        download_file(&client, &remote_path, &local_path, overwrite, &control).await
                    }
                    (TransferDirection::Download, true) => {
                        download_dir(&client, &remote_path, &local_path, overwrite, &control).await
                    }
                }
            }
            .await;
            control.set_state(match &result {
                Ok(_) => TransferState::Completed,
                Err(SftpError::Cancelled) => TransferState::Cancelled,
                Err(err) => TransferState::Failed(err.clone()),
            });
            result
        });

        TransferHandle {
            id,
            progress: progress_rx,
            cancel,
            join,
        }
    }

    fn register(&self, record: TransferRecord) {
        let Ok(mut transfers) = self.transfers.lock() else {
            return;
        };
        transfers.push(record);
        let finished = transfers
            .iter()
            .filter(|t| t.progress.borrow().state.is_finished())
            .count();
        if finished > MAX_RETAINED_FINISHED_TRANSFERS {
            let mut to_drop = finished - MAX_RETAINED_FINISHED_TRANSFERS;
            transfers.retain(|t| {
                if to_drop > 0 && t.progress.borrow().state.is_finished() {
                    to_drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }

    /// Snapshot of all tracked transfers in start order.
    #[must_use]
    pub fn transfers(&self) -> Vec<TransferProgress> {
        self.transfers
            .lock()
            .map(|t| t.iter().map(|r| r.progress.borrow().clone()).collect())
            .unwrap_or_default()
    }

    /// Cancels a queued or running transfer. Returns `false` if it is unknown or finished.
    pub fn cancel_transfer(&self, id: TransferId) -> bool {
        let Ok(transfers) = self.transfers.lock() else {
            return false;
        };
        transfers.iter().find(|r| r.id == id).is_some_and(|r| {
            if r.progress.borrow().state.is_finished() {
                false
            } else {
                r.cancel.cancel();
                true
            }
        })
    }

    /// Cancels every unfinished transfer.
    pub fn cancel_all_transfers(&self) {
        if let Ok(transfers) = self.transfers.lock() {
            for record in transfers.iter() {
                record.cancel.cancel();
            }
        }
    }

    /// Removes finished transfers from the list.
    pub fn clear_finished_transfers(&self) {
        if let Ok(mut transfers) = self.transfers.lock() {
            transfers.retain(|r| !r.progress.borrow().state.is_finished());
        }
    }

    /// Removes a single finished transfer from the list.
    pub fn dismiss_transfer(&self, id: TransferId) {
        if let Ok(mut transfers) = self.transfers.lock() {
            transfers.retain(|r| r.id != id || !r.progress.borrow().state.is_finished());
        }
    }
}

impl fmt::Debug for SftpManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpManager")
            .field("runtime", &self.runtime)
            .field("channels_opened", &self.channels_opened())
            .field(
                "tracked_transfers",
                &self.transfers.lock().map(|t| t.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}
