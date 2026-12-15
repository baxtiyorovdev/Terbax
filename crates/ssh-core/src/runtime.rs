//! Shared Tokio runtime wrapper so all SSH sessions reuse a single async runtime.
//!
//! Never spawns a Tokio runtime per SSH connection and never blocks UI event loops.

use crate::SshError;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinHandle;

/// Shared multi-threaded Tokio runtime handle used across all SSH connections.
///
/// Cloning [`SharedRuntime`] is cheap (`Arc` / `Handle` clone) and shares the
/// exact same underlying Tokio runtime without allocating additional threads.
#[derive(Clone)]
pub struct SharedRuntime {
    inner: RuntimeInner,
}

#[derive(Clone)]
enum RuntimeInner {
    Owned(Arc<Runtime>),
    Borrowed(Handle),
}

impl SharedRuntime {
    /// Creates a new shared multi-threaded Tokio runtime dedicated to SSH networking.
    ///
    /// Call this once during application startup and pass clones to any subsystems
    /// that require async execution.
    pub fn new() -> Result<Self, SshError> {
        let (min_workers, max_workers) = if cfg!(any(target_os = "android", target_os = "ios")) {
            // Keep background thread footprint minimal on mobile devices.
            (1, 2)
        } else {
            (2, 4)
        };
        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(min_workers, max_workers))
            .unwrap_or(min_workers);
        let runtime = Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("terbax-ssh-io")
            .enable_all()
            .build()
            .map_err(|err| {
                SshError::RuntimeError(format!("failed to start shared Tokio runtime: {err}"))
            })?;
        Ok(Self {
            inner: RuntimeInner::Owned(Arc::new(runtime)),
        })
    }

    /// Wraps an existing Tokio runtime [`Handle`] without creating a new runtime.
    #[must_use]
    pub const fn from_handle(handle: Handle) -> Self {
        Self {
            inner: RuntimeInner::Borrowed(handle),
        }
    }

    /// Reuses the ambient Tokio runtime if currently executing inside one, otherwise
    /// creates a new shared multi-threaded Tokio runtime.
    pub fn current_or_new() -> Result<Self, SshError> {
        if let Ok(handle) = Handle::try_current() {
            Ok(Self::from_handle(handle))
        } else {
            Self::new()
        }
    }

    /// Returns a [`Handle`] to the shared Tokio runtime.
    #[must_use]
    pub fn handle(&self) -> Handle {
        match &self.inner {
            RuntimeInner::Owned(rt) => rt.handle().clone(),
            RuntimeInner::Borrowed(handle) => handle.clone(),
        }
    }

    /// Spawns a future onto the shared Tokio runtime without blocking the caller.
    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle().spawn(future)
    }

    /// Returns `true` if this handle owns an underlying `Arc<Runtime>`.
    #[must_use]
    pub const fn is_owned(&self) -> bool {
        matches!(self.inner, RuntimeInner::Owned(_))
    }
}

impl fmt::Debug for SharedRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedRuntime")
            .field("owned", &self.is_owned())
            .finish()
    }
}
