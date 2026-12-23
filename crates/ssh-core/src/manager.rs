//! Multi-session SSH connection manager backed by a single shared Tokio runtime.

use crate::auth::{AuthCredentials, AuthenticationProvider};
use crate::error::SshError;
use crate::forwarding::LocalBindRegistry;
use crate::interactive::{InteractiveAuthHandler, RejectInteractiveAuth};
use crate::known_hosts::{HostKeyPromptHandler, HostKeyVerifier};
use crate::runtime::SharedRuntime;
use crate::session::{
    CommandOutput, ConnectionConfig, ConnectionState, DEFAULT_CHANNEL_BUFFER_SIZE,
    InteractiveShell, PtyConfig, SessionEvent, SessionInfo, SshSession, SubsystemStream,
};
use crate::{AuthMethod, ConnectionRequest, SessionId, SshEngine};
use ssh_keys::KeyStore;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;
use storage::{KnownHostRecord, KnownHostsRepository};
use tokio::sync::broadcast;

/// Central manager coordinating multiple simultaneous [`SshSession`] instances on a
/// single shared Tokio runtime.
///
/// # Performance & UI Safety
/// - Uses one [`SharedRuntime`] for all connections (never creates a runtime per connection).
/// - Uses bounded channels for session events and SSH channel buffers.
/// - Exposes non-blocking methods (`start_connect`, `start_reconnect`, `cancel_session`,
///   `SshEngine::disconnect`) so UI frameworks such as Slint are never blocked.
pub struct SshConnectionManager {
    runtime: SharedRuntime,
    verifier: Arc<HostKeyVerifier>,
    key_store: Option<Arc<dyn KeyStore>>,
    sessions: Arc<StdRwLock<HashMap<SessionId, Arc<SshSession>>>>,
    events_tx: broadcast::Sender<SessionEvent>,
    next_session_seq: AtomicU64,
    interactive_auth: Arc<dyn InteractiveAuthHandler>,
    local_binds: LocalBindRegistry,
}

impl SshConnectionManager {
    /// Creates a new [`SshConnectionManager`] with a shared Tokio runtime (reusing the
    /// ambient runtime when already inside Tokio, or starting one shared multi-thread runtime).
    pub fn new(
        known_hosts: Arc<dyn KnownHostsRepository>,
        prompt_handler: Arc<dyn HostKeyPromptHandler>,
    ) -> Result<Self, SshError> {
        let runtime = SharedRuntime::current_or_new()?;
        let verifier = Arc::new(HostKeyVerifier::new(known_hosts, prompt_handler));
        Ok(Self::with_runtime(runtime, verifier, None))
    }

    /// Creates a new [`SshConnectionManager`] with an explicit [`SharedRuntime`],
    /// [`HostKeyVerifier`], and optional managed [`KeyStore`].
    #[must_use]
    pub fn with_runtime(
        runtime: SharedRuntime,
        verifier: Arc<HostKeyVerifier>,
        key_store: Option<Arc<dyn KeyStore>>,
    ) -> Self {
        let (events_tx, _rx) = broadcast::channel(DEFAULT_CHANNEL_BUFFER_SIZE);
        Self {
            runtime,
            verifier,
            key_store,
            sessions: Arc::new(StdRwLock::new(HashMap::new())),
            events_tx,
            next_session_seq: AtomicU64::new(1),
            interactive_auth: Arc::new(RejectInteractiveAuth),
            local_binds: LocalBindRegistry::default(),
        }
    }

    /// Attaches a managed [`KeyStore`] used to resolve [`AuthCredentials::ManagedKey`].
    #[must_use]
    pub fn with_key_store(mut self, key_store: Arc<dyn KeyStore>) -> Self {
        self.key_store = Some(key_store);
        self
    }

    /// Sets who answers the questions of servers during keyboard-interactive login.
    #[must_use]
    pub fn with_interactive_auth_handler(
        mut self,
        handler: Arc<dyn InteractiveAuthHandler>,
    ) -> Self {
        self.interactive_auth = handler;
        self
    }

    /// Returns the handler for keyboard-interactive login.
    #[must_use]
    pub const fn interactive_auth_handler(&self) -> &Arc<dyn InteractiveAuthHandler> {
        &self.interactive_auth
    }

    /// Returns a reference to the shared Tokio runtime used by all connections.
    #[must_use]
    pub const fn runtime(&self) -> &SharedRuntime {
        &self.runtime
    }

    /// Returns the shared [`HostKeyVerifier`] managing local `known_hosts` verification.
    #[must_use]
    pub const fn verifier(&self) -> &Arc<HostKeyVerifier> {
        &self.verifier
    }

    /// Subscribes to bounded [`SessionEvent`] updates (state changes and host-key warnings).
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<SessionEvent> {
        self.events_tx.subscribe()
    }

    fn allocate_session_id(&self) -> SessionId {
        let seq = self.next_session_seq.fetch_add(1, Ordering::Relaxed);
        let entropy = crypto::random_bytes(8).unwrap_or_else(|_| vec![0; 8]);
        let mut id = String::with_capacity(32);
        use std::fmt::Write as _;
        let _ = write!(&mut id, "ssh-{seq}-");
        for byte in entropy {
            let _ = write!(&mut id, "{byte:02x}");
        }
        SessionId(id)
    }

    /// Registers a new [`SshSession`] in [`ConnectionState::Disconnected`] without connecting yet.
    pub fn create_session(
        &self,
        config: ConnectionConfig,
        auth_provider: Arc<dyn AuthenticationProvider>,
    ) -> Result<Arc<SshSession>, SshError> {
        self.create_session_via_jumps(config, auth_provider, Vec::new())
    }

    /// Registers a new session that reaches its target through `config.jump_hosts`.
    ///
    /// `jump_auth` must contain one provider per jump host, in the same order.
    pub fn create_session_via_jumps(
        &self,
        config: ConnectionConfig,
        auth_provider: Arc<dyn AuthenticationProvider>,
        jump_auth: Vec<Arc<dyn AuthenticationProvider>>,
    ) -> Result<Arc<SshSession>, SshError> {
        config.validate()?;
        if jump_auth.len() != config.jump_hosts.len() {
            return Err(SshError::InvalidTarget(format!(
                "{} jump hosts configured but {} jump credentials supplied",
                config.jump_hosts.len(),
                jump_auth.len()
            )));
        }
        let session_id = self.allocate_session_id();
        let session = SshSession::new(
            session_id.clone(),
            config,
            auth_provider,
            Arc::clone(&self.verifier),
            self.events_tx.clone(),
            jump_auth,
            self.local_binds.clone(),
        )
        .with_interactive_auth(Arc::clone(&self.interactive_auth));
        let session = Arc::new(session);

        let mut guard = self
            .sessions
            .write()
            .map_err(|_| SshError::RuntimeError("session registry lock poisoned".to_owned()))?;
        guard.insert(session_id, Arc::clone(&session));
        Ok(session)
    }

    /// Creates, registers, and connects a new SSH session asynchronously.
    ///
    /// On failure, the session remains inspectable in [`ConnectionState::Failed`] with its
    /// structured error recorded (call [`Self::remove_session`] to remove it when no longer needed).
    pub async fn connect_async(
        &self,
        config: ConnectionConfig,
        auth_provider: Arc<dyn AuthenticationProvider>,
    ) -> Result<Arc<SshSession>, SshError> {
        let session = self.create_session(config, auth_provider)?;
        session.connect().await?;
        Ok(session)
    }

    /// Creates, registers, and connects a new SSH session using [`AuthCredentials`].
    pub async fn connect_with_credentials(
        &self,
        config: ConnectionConfig,
        credentials: AuthCredentials,
    ) -> Result<Arc<SshSession>, SshError> {
        let provider = credentials.into_provider(self.key_store.clone())?;
        self.connect_async(config, provider).await
    }

    /// Creates, registers, and connects a session through its ProxyJump chain using one
    /// [`AuthCredentials`] per jump host plus the target credentials.
    ///
    /// Failures are reported as [`SshError::HopFailed`] naming the failing hop.
    pub async fn connect_with_jump_credentials(
        &self,
        config: ConnectionConfig,
        credentials: AuthCredentials,
        jump_credentials: Vec<AuthCredentials>,
    ) -> Result<Arc<SshSession>, SshError> {
        let session =
            self.create_session_with_jump_credentials(config, credentials, jump_credentials)?;
        session.connect().await?;
        Ok(session)
    }

    /// Registers (without connecting) a session using per-hop [`AuthCredentials`].
    pub fn create_session_with_jump_credentials(
        &self,
        config: ConnectionConfig,
        credentials: AuthCredentials,
        jump_credentials: Vec<AuthCredentials>,
    ) -> Result<Arc<SshSession>, SshError> {
        let provider = credentials.into_provider(self.key_store.clone())?;
        let jump_auth = jump_credentials
            .into_iter()
            .map(|c| c.into_provider(self.key_store.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        self.create_session_via_jumps(config, provider, jump_auth)
    }

    /// Starts a new SSH connection asynchronously on the shared Tokio runtime and returns
    /// the [`Arc<SshSession>`] immediately without blocking the caller (safe for Slint UI).
    pub fn start_connect(
        &self,
        config: ConnectionConfig,
        auth_provider: Arc<dyn AuthenticationProvider>,
    ) -> Result<Arc<SshSession>, SshError> {
        let session = self.create_session(config, auth_provider)?;
        let session_bg = Arc::clone(&session);
        self.runtime.spawn(async move {
            let _ = session_bg.connect().await;
        });
        Ok(session)
    }

    /// Starts a new SSH connection using [`AuthCredentials`] without blocking the caller.
    pub fn start_connect_with_credentials(
        &self,
        config: ConnectionConfig,
        credentials: AuthCredentials,
    ) -> Result<Arc<SshSession>, SshError> {
        let provider = credentials.into_provider(self.key_store.clone())?;
        self.start_connect(config, provider)
    }

    /// Looks up a tracked session by [`SessionId`].
    #[must_use]
    pub fn get_session(&self, session_id: &SessionId) -> Option<Arc<SshSession>> {
        self.sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(session_id).cloned())
    }

    /// Lists snapshots of all tracked sessions sorted deterministically by session ID.
    #[must_use]
    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let mut sessions: Vec<SessionInfo> = self
            .sessions
            .read()
            .map(|guard| guard.values().map(|s| s.info()).collect())
            .unwrap_or_default();
        sessions.sort_by(|a, b| a.id.0.cmp(&b.id.0));
        sessions
    }

    /// Counts sessions that are currently connecting, authenticating, verifying, or connected.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .read()
            .map(|guard| {
                guard
                    .values()
                    .filter(|session| session.state().is_active())
                    .count()
            })
            .unwrap_or(0)
    }

    /// Cancels an in-flight connection or active operation on `session_id` without blocking.
    pub fn cancel_session(&self, session_id: &SessionId) -> Result<(), SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.cancel();
        Ok(())
    }

    /// Reconnects an existing session asynchronously after connection loss.
    pub async fn reconnect_session(&self, session_id: &SessionId) -> Result<(), SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.reconnect().await
    }

    /// Triggers reconnection on the shared Tokio runtime without blocking the caller.
    pub fn start_reconnect(&self, session_id: &SessionId) -> Result<(), SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        self.runtime.spawn(async move {
            let _ = session.reconnect().await;
        });
        Ok(())
    }

    /// Gracefully disconnects `session_id` and releases all transport resources.
    pub async fn disconnect_session(&self, session_id: &SessionId) -> Result<(), SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.disconnect().await
    }

    /// Gracefully disconnects `session_id`, releases all resources, and removes it from tracking.
    pub async fn disconnect_and_remove_session(
        &self,
        session_id: &SessionId,
    ) -> Result<(), SshError> {
        let session = {
            let mut guard = self
                .sessions
                .write()
                .map_err(|_| SshError::RuntimeError("session registry lock poisoned".to_owned()))?;
            guard
                .remove(session_id)
                .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?
        };
        session.disconnect().await
    }

    /// Removes a disconnected or failed session from the registry without blocking.
    ///
    /// If the session is still active, triggers cancellation and spawns graceful disconnect
    /// on the shared runtime.
    pub fn remove_session(&self, session_id: &SessionId) -> Result<(), SshError> {
        let session = {
            let mut guard = self
                .sessions
                .write()
                .map_err(|_| SshError::RuntimeError("session registry lock poisoned".to_owned()))?;
            guard
                .remove(session_id)
                .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?
        };
        if session.state() != ConnectionState::Disconnected {
            session.cancel();
            self.runtime.spawn(async move {
                let _ = session.disconnect().await;
            });
        }
        Ok(())
    }

    /// Gracefully disconnects all tracked sessions and clears the session registry.
    pub async fn disconnect_all(&self) {
        let sessions: Vec<Arc<SshSession>> = {
            let Ok(mut guard) = self.sessions.write() else {
                return;
            };
            guard.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            let _ = session.disconnect().await;
        }
    }

    /// Executes a remote command on a connected session.
    pub async fn exec_command(
        &self,
        session_id: &SessionId,
        command: &str,
        command_timeout: Option<Duration>,
    ) -> Result<CommandOutput, SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.exec_command(command, command_timeout).await
    }

    /// Opens an interactive shell with a remote PTY on a connected session.
    pub async fn open_interactive_shell(
        &self,
        session_id: &SessionId,
        pty_config: PtyConfig,
    ) -> Result<InteractiveShell, SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.open_interactive_shell(pty_config).await
    }

    /// Opens an SSH subsystem channel (for example `"sftp"`) multiplexed over the existing
    /// connected transport of `session_id` without creating a new connection.
    pub async fn open_subsystem_stream(
        &self,
        session_id: &SessionId,
        subsystem: &str,
        open_timeout: Option<Duration>,
    ) -> Result<SubsystemStream, SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.open_subsystem_stream(subsystem, open_timeout).await
    }

    // ---- Known-hosts management ----

    /// Lists all locally trusted SSH host keys.
    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, SshError> {
        self.verifier.list_known_hosts()
    }

    /// Explicitly removes a previously trusted host key entry by canonical `host_pattern`.
    pub fn remove_known_host(&self, host_pattern: &str) -> Result<(), SshError> {
        self.verifier.remove_host(host_pattern)
    }

    /// Explicitly removes a previously trusted host key entry by `(hostname, port)`.
    pub fn remove_known_host_endpoint(&self, hostname: &str, port: u16) -> Result<(), SshError> {
        self.verifier.remove_host_endpoint(hostname, port)
    }
}

impl SshEngine for SshConnectionManager {
    fn list_sessions(&self) -> Vec<SessionInfo> {
        Self::list_sessions(self)
    }

    fn connect(&self, request: ConnectionRequest) -> Result<SessionId, SshError> {
        let mut config = ConnectionConfig::new(request.hostname, request.port, request.username)
            .with_terminal_size(request.initial_terminal_size);
        if let Some(host_id) = request.host_id {
            config = config.with_host_id(host_id);
        }
        if let Some(timeout) = request.connect_timeout {
            config = config.with_connect_timeout(timeout);
        }
        if request.proxy_command.is_some() {
            config = config.with_proxy_command(request.proxy_command);
        }

        let credentials = match request.auth {
            AuthMethod::PublicKey { key_id, passphrase } => {
                AuthCredentials::ManagedKey { key_id, passphrase }
            }
            AuthMethod::Password(password) => AuthCredentials::Password(password),
            AuthMethod::PasswordPrompt => {
                return Err(SshError::AuthenticationFailed(
                    "password is required for password authentication".to_owned(),
                ));
            }
            AuthMethod::Agent => AuthCredentials::Agent,
        };

        let session = self.start_connect_with_credentials(config, credentials)?;
        Ok(session.id().clone())
    }

    fn disconnect(&self, session_id: &SessionId) -> Result<(), SshError> {
        let session = self
            .get_session(session_id)
            .ok_or_else(|| SshError::SessionNotFound(session_id.0.clone()))?;
        session.cancel();
        self.runtime.spawn(async move {
            let _ = session.disconnect().await;
        });
        Ok(())
    }
}

impl fmt::Debug for SshConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.sessions.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SshConnectionManager")
            .field("runtime", &self.runtime)
            .field("verifier", &self.verifier)
            .field("key_store_configured", &self.key_store.is_some())
            .field("tracked_sessions", &count)
            .finish()
    }
}
