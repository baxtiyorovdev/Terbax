//! SSH port forwarding: local (`-L`), remote (`-R`), and dynamic SOCKS5 (`-D`).
//!
//! # Design
//! - Forwards are **opt-in only**: nothing listens until [`crate::SshSession::start_forward`]
//!   is called, and every listener stops on [`crate::SshSession::stop_forward`] or disconnect.
//! - **Loopback by default:** local listeners bind `127.0.0.1` and remote listeners request
//!   `127.0.0.1` on the server. Binding any other interface requires
//!   [`ForwardSpec::allow_non_loopback`], because it exposes the tunnel to other machines.
//! - **Port conflicts** are detected before binding (against every forward owned by the same
//!   [`crate::SshConnectionManager`]) and again by the OS (`AddrInUse`), surfacing as
//!   [`SshError::PortConflict`].
//! - **Bounded resources:** each forward accepts at most [`MAX_CONNECTIONS_PER_FORWARD`]
//!   concurrent tunnelled connections; SOCKS5 handshakes time out after
//!   [`SOCKS5_HANDSHAKE_TIMEOUT`]. No task runs unless a forward is active.

use crate::SshError;
use crate::cancel::CancellationToken;
use crate::session::TransportCell;
use russh::Channel;
use russh::client::Msg;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Maximum concurrent tunnelled connections accepted by a single forward.
pub const MAX_CONNECTIONS_PER_FORWARD: usize = 128;

/// Maximum time a SOCKS5 client may take to complete its greeting and CONNECT request.
pub const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for opening the local TCP connection behind a remote forward.
const REMOTE_TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Time allowed for a stopped listener task to release its socket.
const LISTENER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Default loopback bind address for new forwards.
pub const DEFAULT_FORWARD_BIND_ADDRESS: &str = "127.0.0.1";

/// Port forwarding direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardKind {
    /// Local (`ssh -L`): listen locally, tunnel connections to `target` via the server.
    Local,
    /// Remote (`ssh -R`): server listens, tunnels connections back to a local `target`.
    Remote,
    /// Dynamic (`ssh -D`): local SOCKS5 proxy tunnelling each CONNECT via the server.
    Dynamic,
}

impl ForwardKind {
    /// Stable lowercase identifier (`local`, `remote`, `dynamic`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
            Self::Dynamic => "dynamic",
        }
    }

    /// Parses a stable identifier produced by [`Self::as_str`].
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "local" | "l" => Some(Self::Local),
            "remote" | "r" => Some(Self::Remote),
            "dynamic" | "d" | "socks" | "socks5" => Some(Self::Dynamic),
            _ => None,
        }
    }
}

/// Validated description of a single port forward.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ForwardSpec {
    /// Forward direction.
    pub kind: ForwardKind,
    /// Listening address: local for [`ForwardKind::Local`]/[`ForwardKind::Dynamic`],
    /// on the server for [`ForwardKind::Remote`]. Must be an IP literal or `localhost`.
    pub bind_address: String,
    /// Listening port (`0` = ephemeral port chosen by the OS / server).
    pub bind_port: u16,
    /// Destination host (reached from the server for local forwards, from this machine
    /// for remote forwards; unused for dynamic forwards).
    pub target_host: String,
    /// Destination port (unused for dynamic forwards).
    pub target_port: u16,
    /// Explicit opt-in to bind a non-loopback interface (exposes the forward to the network).
    pub allow_non_loopback: bool,
}

impl ForwardSpec {
    /// Local forward `127.0.0.1:bind_port -> target_host:target_port` (via the server).
    #[must_use]
    pub fn local(bind_port: u16, target_host: impl Into<String>, target_port: u16) -> Self {
        Self {
            kind: ForwardKind::Local,
            bind_address: DEFAULT_FORWARD_BIND_ADDRESS.to_owned(),
            bind_port,
            target_host: target_host.into(),
            target_port,
            allow_non_loopback: false,
        }
    }

    /// Remote forward `server:127.0.0.1:bind_port -> target_host:target_port` (from here).
    #[must_use]
    pub fn remote(bind_port: u16, target_host: impl Into<String>, target_port: u16) -> Self {
        Self {
            kind: ForwardKind::Remote,
            bind_address: DEFAULT_FORWARD_BIND_ADDRESS.to_owned(),
            bind_port,
            target_host: target_host.into(),
            target_port,
            allow_non_loopback: false,
        }
    }

    /// Dynamic SOCKS5 forward listening on `127.0.0.1:bind_port`.
    #[must_use]
    pub fn dynamic(bind_port: u16) -> Self {
        Self {
            kind: ForwardKind::Dynamic,
            bind_address: DEFAULT_FORWARD_BIND_ADDRESS.to_owned(),
            bind_port,
            target_host: String::new(),
            target_port: 0,
            allow_non_loopback: false,
        }
    }

    /// Overrides the bind address (still subject to the loopback policy in [`Self::validate`]).
    #[must_use]
    pub fn with_bind_address(mut self, address: impl Into<String>) -> Self {
        self.bind_address = address.into();
        self
    }

    /// Explicitly permits binding a non-loopback interface.
    #[must_use]
    pub const fn allow_non_loopback(mut self, allow: bool) -> Self {
        self.allow_non_loopback = allow;
        self
    }

    /// Validates ports, addresses, and the loopback exposure policy.
    pub fn validate(&self) -> Result<(), SshError> {
        let bind = self.bind_address.trim();
        if bind.is_empty() {
            return Err(SshError::InvalidForward(
                "bind address must not be empty".to_owned(),
            ));
        }
        let Some(bind_ip) = parse_bind_address(bind) else {
            return Err(SshError::InvalidForward(format!(
                "bind address `{bind}` must be an IP address or `localhost`"
            )));
        };
        if !bind_ip.is_loopback() && !self.allow_non_loopback {
            return Err(SshError::InvalidForward(format!(
                "binding to `{bind}` would expose the forward beyond this machine; \
                 enable non-loopback binding explicitly to allow it"
            )));
        }

        match self.kind {
            ForwardKind::Local | ForwardKind::Remote => {
                validate_host_token(&self.target_host, "target host")?;
                if self.target_port == 0 {
                    return Err(SshError::InvalidForward(
                        "target port must be between 1 and 65535".to_owned(),
                    ));
                }
            }
            ForwardKind::Dynamic => {
                if !self.target_host.trim().is_empty() || self.target_port != 0 {
                    return Err(SshError::InvalidForward(
                        "dynamic SOCKS5 forwards do not take a fixed target".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Short `ssh`-style description, e.g. `L 127.0.0.1:8080 → db:5432`.
    #[must_use]
    pub fn describe(&self) -> String {
        let bind = format_endpoint(&self.bind_address, self.bind_port);
        match self.kind {
            ForwardKind::Local => format!(
                "L {bind} → {}",
                format_endpoint(&self.target_host, self.target_port)
            ),
            ForwardKind::Remote => format!(
                "R {bind} → {}",
                format_endpoint(&self.target_host, self.target_port)
            ),
            ForwardKind::Dynamic => format!("D {bind} (SOCKS5)"),
        }
    }
}

/// Unique identifier of a running or stopped forward on one session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForwardId(pub String);

impl fmt::Display for ForwardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state of a forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardState {
    /// Listening and tunnelling connections.
    Active,
    /// Stopped by the user or because the session disconnected.
    Stopped,
    /// Listener/tunnel failed and is no longer accepting connections.
    Failed(String),
}

impl ForwardState {
    /// Returns `true` when the forward is listening.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Immutable status snapshot of a forward for UI display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardStatus {
    /// Forward identifier.
    pub id: ForwardId,
    /// Requested specification.
    pub spec: ForwardSpec,
    /// Current state.
    pub state: ForwardState,
    /// Actual listening port (resolves `bind_port = 0`).
    pub bound_port: u16,
    /// Connections currently being tunnelled.
    pub active_connections: usize,
    /// Connections accepted since start.
    pub total_connections: u64,
    /// Connections refused (limit reached, tunnel open failure, bad SOCKS request).
    pub rejected_connections: u64,
    /// Bytes sent from the listening side towards the target (completed connections).
    pub bytes_sent: u64,
    /// Bytes received from the target (completed connections).
    pub bytes_received: u64,
    /// Most recent per-connection error, if any.
    pub last_error: Option<String>,
}

impl ForwardStatus {
    /// Description using the actual bound port.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut spec = self.spec.clone();
        if self.bound_port != 0 {
            spec.bind_port = self.bound_port;
        }
        spec.describe()
    }
}

/// Checks whether `address:port` can currently be bound locally (binds then releases).
///
/// Useful for UI pre-validation; the real start still re-checks atomically.
pub async fn check_local_port_available(address: &str, port: u16) -> Result<(), SshError> {
    let ip = parse_bind_address(address.trim()).ok_or_else(|| {
        SshError::InvalidForward(format!(
            "bind address `{address}` must be an IP address or `localhost`"
        ))
    })?;
    TcpListener::bind(SocketAddr::new(ip, port))
        .await
        .map(drop)
        .map_err(|err| map_bind_error(&err, address, port))
}

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

/// Local listening sockets owned by all sessions of one connection manager, used for
/// conflict detection before the OS bind.
#[derive(Debug, Clone, Default)]
pub(crate) struct LocalBindRegistry {
    inner: Arc<StdMutex<HashMap<SocketAddr, ForwardId>>>,
}

impl LocalBindRegistry {
    fn find_conflict(&self, wanted: SocketAddr) -> Option<ForwardId> {
        if wanted.port() == 0 {
            return None;
        }
        let guard = self.inner.lock().ok()?;
        guard.iter().find_map(|(addr, id)| {
            let same_port = addr.port() == wanted.port();
            let overlapping_ip = addr.ip() == wanted.ip()
                || addr.ip().is_unspecified()
                || wanted.ip().is_unspecified();
            (same_port && overlapping_ip).then(|| id.clone())
        })
    }

    fn insert(&self, addr: SocketAddr, id: ForwardId) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(addr, id);
        }
    }

    fn remove(&self, addr: &SocketAddr) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.remove(addr);
        }
    }
}

#[derive(Debug, Default)]
struct ForwardStats {
    active: AtomicUsize,
    total: AtomicU64,
    rejected: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
    last_error: StdMutex<Option<String>>,
}

impl ForwardStats {
    fn record_error(&self, message: String) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = Some(message);
        }
    }

    fn reject(&self, message: String) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
        self.record_error(message);
    }

    /// Reserves a connection slot or returns `None` when the limit is reached.
    fn try_acquire(self: &Arc<Self>) -> Option<ConnectionSlot> {
        let previous = self.active.fetch_add(1, Ordering::AcqRel);
        if previous >= MAX_CONNECTIONS_PER_FORWARD {
            self.active.fetch_sub(1, Ordering::AcqRel);
            self.reject(format!(
                "connection limit of {MAX_CONNECTIONS_PER_FORWARD} reached"
            ));
            return None;
        }
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(ConnectionSlot(Arc::clone(self)))
    }
}

struct ConnectionSlot(Arc<ForwardStats>);

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Routing entry for a remote forward, consulted when the server opens a
/// `forwarded-tcpip` channel.
#[derive(Debug, Clone)]
struct RemoteRoute {
    target_host: String,
    target_port: u16,
    cancel: CancellationToken,
    stats: Arc<ForwardStats>,
}

/// Remote-forward routing table keyed by the server-side listening port.
#[derive(Debug, Clone, Default)]
pub(crate) struct RemoteRoutes {
    inner: Arc<StdRwLock<HashMap<u32, RemoteRoute>>>,
}

impl RemoteRoutes {
    fn insert(&self, port: u32, route: RemoteRoute) {
        if let Ok(mut guard) = self.inner.write() {
            guard.insert(port, route);
        }
    }

    fn remove(&self, port: u32) {
        if let Ok(mut guard) = self.inner.write() {
            guard.remove(&port);
        }
    }

    fn get(&self, port: u32) -> Option<RemoteRoute> {
        self.inner.read().ok().and_then(|g| g.get(&port).cloned())
    }

    /// Handles a server-initiated `forwarded-tcpip` channel: connects to the local target
    /// registered for `connected_port` and pipes data, or closes unknown channels.
    pub(crate) fn dispatch(&self, channel: Channel<Msg>, connected_port: u32) {
        let Some(route) = self.get(connected_port) else {
            tokio::spawn(async move {
                let _ = channel.close().await;
            });
            return;
        };
        if route.cancel.is_cancelled() {
            tokio::spawn(async move {
                let _ = channel.close().await;
            });
            return;
        }
        let Some(slot) = route.stats.try_acquire() else {
            tokio::spawn(async move {
                let _ = channel.close().await;
            });
            return;
        };
        tokio::spawn(async move {
            let _slot = slot;
            let target = (route.target_host.as_str(), route.target_port);
            let connect = tokio::select! {
                biased;
                () = route.cancel.cancelled() => None,
                res = timeout(REMOTE_TARGET_CONNECT_TIMEOUT, TcpStream::connect(target)) => Some(res),
            };
            let tcp = match connect {
                Some(Ok(Ok(stream))) => stream,
                Some(Ok(Err(err))) => {
                    route.stats.reject(format!(
                        "could not connect to {}: {err}",
                        format_endpoint(&route.target_host, route.target_port)
                    ));
                    let _ = channel.close().await;
                    return;
                }
                Some(Err(_)) => {
                    route.stats.reject(format!(
                        "timed out connecting to {}",
                        format_endpoint(&route.target_host, route.target_port)
                    ));
                    let _ = channel.close().await;
                    return;
                }
                None => {
                    let _ = channel.close().await;
                    return;
                }
            };
            let _ = tcp.set_nodelay(true);
            pipe(tcp, channel.into_stream(), &route.cancel, &route.stats).await;
        });
    }
}

struct ForwardEntry {
    spec: ForwardSpec,
    state: ForwardState,
    bound_port: u16,
    cancel: CancellationToken,
    stats: Arc<ForwardStats>,
    task: Option<JoinHandle<()>>,
    local_bind: Option<SocketAddr>,
    remote_port: Option<u32>,
}

impl ForwardEntry {
    fn status(&self, id: &ForwardId) -> ForwardStatus {
        ForwardStatus {
            id: id.clone(),
            spec: self.spec.clone(),
            state: self.state.clone(),
            bound_port: self.bound_port,
            active_connections: self.stats.active.load(Ordering::Acquire),
            total_connections: self.stats.total.load(Ordering::Relaxed),
            rejected_connections: self.stats.rejected.load(Ordering::Relaxed),
            bytes_sent: self.stats.sent.load(Ordering::Relaxed),
            bytes_received: self.stats.received.load(Ordering::Relaxed),
            last_error: self.stats.last_error.lock().ok().and_then(|g| g.clone()),
        }
    }
}

/// Per-session forward bookkeeping.
pub(crate) struct SessionForwards {
    entries: StdMutex<BTreeMap<ForwardId, ForwardEntry>>,
    remote_routes: RemoteRoutes,
    local_registry: LocalBindRegistry,
    next_seq: AtomicU64,
    /// Serializes start/stop so conflict checks and binds are atomic per session.
    op_lock: tokio::sync::Mutex<()>,
}

impl fmt::Debug for SessionForwards {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SessionForwards")
            .field("forwards", &count)
            .finish_non_exhaustive()
    }
}

impl SessionForwards {
    pub(crate) fn new(local_registry: LocalBindRegistry) -> Self {
        Self {
            entries: StdMutex::new(BTreeMap::new()),
            remote_routes: RemoteRoutes::default(),
            local_registry,
            next_seq: AtomicU64::new(1),
            op_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub(crate) fn remote_routes(&self) -> RemoteRoutes {
        self.remote_routes.clone()
    }

    fn allocate_id(&self, kind: ForwardKind) -> ForwardId {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        ForwardId(format!("fwd-{}-{seq}", kind.as_str()))
    }

    pub(crate) fn list(&self) -> Vec<ForwardStatus> {
        self.entries
            .lock()
            .map(|g| g.iter().map(|(id, e)| e.status(id)).collect())
            .unwrap_or_default()
    }

    pub(crate) fn status(&self, id: &ForwardId) -> Option<ForwardStatus> {
        self.entries
            .lock()
            .ok()
            .and_then(|g| g.get(id).map(|e| e.status(id)))
    }

    pub(crate) async fn start(
        &self,
        transport: &TransportCell,
        spec: ForwardSpec,
    ) -> Result<ForwardStatus, SshError> {
        spec.validate()?;
        let _op = self.op_lock.lock().await;
        // Fail fast while disconnected so the user is not left with a dead listener.
        transport.ensure_connected().await?;
        match spec.kind {
            ForwardKind::Local | ForwardKind::Dynamic => self.start_listener(transport, spec).await,
            ForwardKind::Remote => self.start_remote(transport, spec).await,
        }
    }

    async fn start_listener(
        &self,
        transport: &TransportCell,
        spec: ForwardSpec,
    ) -> Result<ForwardStatus, SshError> {
        let ip = parse_bind_address(spec.bind_address.trim()).ok_or_else(|| {
            SshError::InvalidForward(format!(
                "bind address `{}` must be an IP address or `localhost`",
                spec.bind_address
            ))
        })?;
        let wanted = SocketAddr::new(ip, spec.bind_port);
        if let Some(existing) = self.local_registry.find_conflict(wanted) {
            return Err(SshError::PortConflict {
                bind_address: spec.bind_address.clone(),
                port: spec.bind_port,
                reason: format!("already used by Terbax forward {existing}"),
            });
        }
        let listener = TcpListener::bind(wanted)
            .await
            .map_err(|err| map_bind_error(&err, &spec.bind_address, spec.bind_port))?;
        let bound = listener.local_addr().map_err(|err| {
            SshError::ForwardingFailed(format!("could not read listener address: {err}"))
        })?;

        let id = self.allocate_id(spec.kind);
        self.local_registry.insert(bound, id.clone());
        let cancel = CancellationToken::new();
        let stats = Arc::new(ForwardStats::default());
        let task = tokio::spawn(accept_loop(
            listener,
            spec.clone(),
            transport.clone(),
            cancel.clone(),
            Arc::clone(&stats),
        ));

        let entry = ForwardEntry {
            spec,
            state: ForwardState::Active,
            bound_port: bound.port(),
            cancel,
            stats,
            task: Some(task),
            local_bind: Some(bound),
            remote_port: None,
        };
        let status = entry.status(&id);
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(id, entry);
        }
        Ok(status)
    }

    async fn start_remote(
        &self,
        transport: &TransportCell,
        spec: ForwardSpec,
    ) -> Result<ForwardStatus, SshError> {
        if spec.bind_port != 0 {
            let duplicate = self.entries.lock().ok().and_then(|g| {
                g.iter().find_map(|(id, e)| {
                    (e.spec.kind == ForwardKind::Remote
                        && e.state.is_active()
                        && e.bound_port == spec.bind_port)
                        .then(|| id.clone())
                })
            });
            if let Some(existing) = duplicate {
                return Err(SshError::PortConflict {
                    bind_address: spec.bind_address.clone(),
                    port: spec.bind_port,
                    reason: format!("already forwarded by {existing} on this session"),
                });
            }
        }

        let bind_address = spec.bind_address.trim().to_owned();
        let assigned = transport
            .tcpip_forward(&bind_address, u32::from(spec.bind_port))
            .await
            .map_err(|err| match err {
                SshError::ChannelFailed(_) => SshError::PortConflict {
                    bind_address: bind_address.clone(),
                    port: spec.bind_port,
                    reason: "server refused the remote forward (port in use, privileged, \
                             or remote forwarding disabled)"
                        .to_owned(),
                },
                other => other,
            })?;
        let remote_port = if assigned == 0 {
            u32::from(spec.bind_port)
        } else {
            assigned
        };
        let bound_port = u16::try_from(remote_port).map_err(|_| {
            SshError::ForwardingFailed(format!("server assigned invalid port {remote_port}"))
        })?;

        let id = self.allocate_id(ForwardKind::Remote);
        let cancel = CancellationToken::new();
        let stats = Arc::new(ForwardStats::default());
        self.remote_routes.insert(
            remote_port,
            RemoteRoute {
                target_host: spec.target_host.trim().to_owned(),
                target_port: spec.target_port,
                cancel: cancel.clone(),
                stats: Arc::clone(&stats),
            },
        );
        let entry = ForwardEntry {
            spec,
            state: ForwardState::Active,
            bound_port,
            cancel,
            stats,
            task: None,
            local_bind: None,
            remote_port: Some(remote_port),
        };
        let status = entry.status(&id);
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(id, entry);
        }
        Ok(status)
    }

    /// Stops a forward and releases its listener (local) or server binding (remote).
    pub(crate) async fn stop(
        &self,
        transport: &TransportCell,
        id: &ForwardId,
    ) -> Result<ForwardStatus, SshError> {
        let _op = self.op_lock.lock().await;
        let (task, remote, spec) = {
            let mut guard = self
                .entries
                .lock()
                .map_err(|_| SshError::RuntimeError("forward registry lock poisoned".to_owned()))?;
            let entry = guard
                .get_mut(id)
                .ok_or_else(|| SshError::ForwardNotFound(id.0.clone()))?;
            if !entry.state.is_active() {
                return Ok(entry.status(id));
            }
            entry.cancel.cancel();
            entry.state = ForwardState::Stopped;
            (
                entry.task.take(),
                entry.remote_port.take(),
                entry.spec.clone(),
            )
        };

        if let Some(task) = task {
            // Wait until the listener socket is dropped so the port is immediately reusable.
            let _ = timeout(LISTENER_SHUTDOWN_TIMEOUT, task).await;
        }
        self.release_local_bind(id);
        if let Some(port) = remote {
            self.remote_routes.remove(port);
            // Best effort: the server forgets the binding when the transport closes anyway.
            let _ = transport
                .cancel_tcpip_forward(spec.bind_address.trim(), port)
                .await;
        }
        self.status(id)
            .ok_or_else(|| SshError::ForwardNotFound(id.0.clone()))
    }

    fn release_local_bind(&self, id: &ForwardId) {
        let bind = self
            .entries
            .lock()
            .ok()
            .and_then(|mut g| g.get_mut(id).and_then(|e| e.local_bind.take()));
        if let Some(addr) = bind {
            self.local_registry.remove(&addr);
        }
    }

    /// Stops every active forward (used on disconnect).
    pub(crate) async fn stop_all(&self, transport: &TransportCell) {
        let ids: Vec<ForwardId> = self
            .entries
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|(_, e)| e.state.is_active())
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        for id in ids {
            let _ = self.stop(transport, &id).await;
        }
    }

    /// Marks remote forwards failed after the transport they were bound on is replaced.
    ///
    /// Local and dynamic listeners keep running: each new connection is tunnelled over
    /// whatever transport is live at that moment.
    pub(crate) fn invalidate_remote(&self, reason: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            for entry in guard.values_mut() {
                if entry.spec.kind == ForwardKind::Remote && entry.state.is_active() {
                    entry.cancel.cancel();
                    entry.state = ForwardState::Failed(reason.to_owned());
                    if let Some(port) = entry.remote_port.take() {
                        self.remote_routes.remove(port);
                    }
                }
            }
        }
    }

    /// Removes non-active entries from the status list.
    pub(crate) fn clear_inactive(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.retain(|_, e| e.state.is_active());
        }
    }
}

impl Drop for SessionForwards {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.entries.lock() {
            for entry in guard.values_mut() {
                entry.cancel.cancel();
                if let Some(addr) = entry.local_bind.take() {
                    self.local_registry.remove(&addr);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Listener and tunnel tasks
// ---------------------------------------------------------------------------

async fn accept_loop(
    listener: TcpListener,
    spec: ForwardSpec,
    transport: TransportCell,
    cancel: CancellationToken,
    stats: Arc<ForwardStats>,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                stats.record_error(format!("accept failed: {err}"));
                // Transient accept errors (e.g. EMFILE): back off briefly instead of spinning.
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(100)) => continue,
                }
            }
        };
        let Some(slot) = stats.try_acquire() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let transport = transport.clone();
        let cancel = cancel.clone();
        let stats = Arc::clone(&stats);
        let spec = spec.clone();
        tokio::spawn(async move {
            let _slot = slot;
            match spec.kind {
                ForwardKind::Local => {
                    handle_local_connection(stream, peer, &spec, &transport, &cancel, &stats).await;
                }
                ForwardKind::Dynamic => {
                    handle_socks_connection(stream, peer, &transport, &cancel, &stats).await;
                }
                ForwardKind::Remote => {}
            }
        });
    }
    drop(listener);
}

async fn handle_local_connection(
    stream: TcpStream,
    peer: SocketAddr,
    spec: &ForwardSpec,
    transport: &TransportCell,
    cancel: &CancellationToken,
    stats: &ForwardStats,
) {
    let open = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        res = transport.open_direct_tcpip(spec.target_host.trim(), spec.target_port, peer) => res,
    };
    match open {
        Ok(channel) => pipe(stream, channel, cancel, stats).await,
        Err(err) => stats.reject(format!(
            "tunnel to {} failed: {err}",
            format_endpoint(&spec.target_host, spec.target_port)
        )),
    }
}

async fn handle_socks_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    transport: &TransportCell,
    cancel: &CancellationToken,
    stats: &ForwardStats,
) {
    let handshake = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        res = timeout(SOCKS5_HANDSHAKE_TIMEOUT, socks5::accept_request(&mut stream)) => res,
    };
    let (host, port) = match handshake {
        Ok(Ok(target)) => target,
        Ok(Err(err)) => {
            stats.reject(format!("SOCKS5 request rejected: {err}"));
            return;
        }
        Err(_) => {
            stats.reject("SOCKS5 handshake timed out".to_owned());
            return;
        }
    };
    let open = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        res = transport.open_direct_tcpip(&host, port, peer) => res,
    };
    match open {
        Ok(channel) => {
            if socks5::send_reply(&mut stream, socks5::REPLY_SUCCEEDED)
                .await
                .is_err()
            {
                return;
            }
            pipe(stream, channel, cancel, stats).await;
        }
        Err(err) => {
            let code = match err.root_cause() {
                SshError::ChannelFailed(_) => socks5::REPLY_CONNECTION_REFUSED,
                _ => socks5::REPLY_GENERAL_FAILURE,
            };
            let _ = socks5::send_reply(&mut stream, code).await;
            stats.reject(format!(
                "SOCKS5 tunnel to {} failed: {err}",
                format_endpoint(&host, port)
            ));
        }
    }
}

async fn pipe<A, B>(mut a: A, mut b: B, cancel: &CancellationToken, stats: &ForwardStats)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        res = copy_bidirectional(&mut a, &mut b) => {
            match res {
                Ok((sent, received)) => {
                    stats.sent.fetch_add(sent, Ordering::Relaxed);
                    stats.received.fetch_add(received, Ordering::Relaxed);
                }
                Err(err) => stats.record_error(format!("tunnel I/O error: {err}")),
            }
        }
    }
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parses a forward bind address (`localhost`, IPv4, IPv6, optionally bracketed).
#[must_use]
pub fn parse_bind_address(value: &str) -> Option<IpAddr> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed == "::1" {
        return Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
    }
    unbracketed.parse::<IpAddr>().ok()
}

/// Validates a hostname or IP literal used as a forwarding/jump destination.
pub(crate) fn validate_host_token(value: &str, what: &str) -> Result<(), SshError> {
    let host = value.trim();
    if host.is_empty() {
        return Err(SshError::InvalidForward(format!(
            "{what} must not be empty"
        )));
    }
    if host.len() > 253 {
        return Err(SshError::InvalidForward(format!(
            "{what} is longer than 253 characters"
        )));
    }
    let valid = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']' | '%'));
    if !valid {
        return Err(SshError::InvalidForward(format!(
            "{what} `{host}` contains invalid characters"
        )));
    }
    Ok(())
}

fn format_endpoint(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn map_bind_error(err: &std::io::Error, address: &str, port: u16) -> SshError {
    match err.kind() {
        std::io::ErrorKind::AddrInUse => SshError::PortConflict {
            bind_address: address.to_owned(),
            port,
            reason: "address already in use by another program".to_owned(),
        },
        std::io::ErrorKind::PermissionDenied => SshError::ForwardingFailed(format!(
            "permission denied binding {} (ports below 1024 usually need elevated privileges)",
            format_endpoint(address, port)
        )),
        std::io::ErrorKind::AddrNotAvailable => SshError::InvalidForward(format!(
            "address `{address}` is not available on this machine"
        )),
        _ => SshError::ForwardingFailed(format!(
            "could not bind {}: {err}",
            format_endpoint(address, port)
        )),
    }
}

/// Minimal RFC 1928 SOCKS5 server side: no-auth method, `CONNECT` command only.
pub(crate) mod socks5 {
    use super::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use std::fmt;
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub(crate) const REPLY_SUCCEEDED: u8 = 0x00;
    pub(crate) const REPLY_GENERAL_FAILURE: u8 = 0x01;
    pub(crate) const REPLY_CONNECTION_REFUSED: u8 = 0x05;
    const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;
    const REPLY_ADDRESS_NOT_SUPPORTED: u8 = 0x08;

    const VERSION: u8 = 0x05;
    const METHOD_NO_AUTH: u8 = 0x00;
    const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
    const CMD_CONNECT: u8 = 0x01;
    const ATYP_IPV4: u8 = 0x01;
    const ATYP_DOMAIN: u8 = 0x03;
    const ATYP_IPV6: u8 = 0x04;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Socks5Error {
        Io(String),
        UnsupportedVersion(u8),
        NoAcceptableMethod,
        UnsupportedCommand(u8),
        UnsupportedAddressType(u8),
        InvalidDomain,
        InvalidPort,
    }

    impl fmt::Display for Socks5Error {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Io(e) => write!(f, "I/O error: {e}"),
                Self::UnsupportedVersion(v) => write!(f, "unsupported SOCKS version {v}"),
                Self::NoAcceptableMethod => f.write_str("client offered no supported auth method"),
                Self::UnsupportedCommand(c) => write!(f, "unsupported SOCKS command {c}"),
                Self::UnsupportedAddressType(a) => write!(f, "unsupported address type {a}"),
                Self::InvalidDomain => f.write_str("invalid destination domain"),
                Self::InvalidPort => f.write_str("destination port 0 is invalid"),
            }
        }
    }

    fn io(err: &std::io::Error) -> Socks5Error {
        Socks5Error::Io(err.to_string())
    }

    /// Performs the greeting and reads a CONNECT request, returning `(host, port)`.
    /// On protocol errors an appropriate failure reply is sent before returning.
    pub(crate) async fn accept_request<S>(stream: &mut S) -> Result<(String, u16), Socks5Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await.map_err(|e| io(&e))?;
        if header[0] != VERSION {
            return Err(Socks5Error::UnsupportedVersion(header[0]));
        }
        let mut methods = vec![0u8; usize::from(header[1])];
        stream.read_exact(&mut methods).await.map_err(|e| io(&e))?;
        if !methods.contains(&METHOD_NO_AUTH) {
            let _ = stream.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await;
            return Err(Socks5Error::NoAcceptableMethod);
        }
        stream
            .write_all(&[VERSION, METHOD_NO_AUTH])
            .await
            .map_err(|e| io(&e))?;

        let mut request = [0u8; 4];
        stream.read_exact(&mut request).await.map_err(|e| io(&e))?;
        if request[0] != VERSION {
            return Err(Socks5Error::UnsupportedVersion(request[0]));
        }
        if request[1] != CMD_CONNECT {
            let _ = send_reply(stream, REPLY_COMMAND_NOT_SUPPORTED).await;
            return Err(Socks5Error::UnsupportedCommand(request[1]));
        }
        let host = match request[3] {
            ATYP_IPV4 => {
                let mut octets = [0u8; 4];
                stream.read_exact(&mut octets).await.map_err(|e| io(&e))?;
                Ipv4Addr::from(octets).to_string()
            }
            ATYP_IPV6 => {
                let mut octets = [0u8; 16];
                stream.read_exact(&mut octets).await.map_err(|e| io(&e))?;
                Ipv6Addr::from(octets).to_string()
            }
            ATYP_DOMAIN => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.map_err(|e| io(&e))?;
                let mut name = vec![0u8; usize::from(len[0])];
                stream.read_exact(&mut name).await.map_err(|e| io(&e))?;
                let name = String::from_utf8(name).map_err(|_| Socks5Error::InvalidDomain)?;
                if super::validate_host_token(&name, "SOCKS destination").is_err() {
                    let _ = send_reply(stream, REPLY_GENERAL_FAILURE).await;
                    return Err(Socks5Error::InvalidDomain);
                }
                name
            }
            other => {
                let _ = send_reply(stream, REPLY_ADDRESS_NOT_SUPPORTED).await;
                return Err(Socks5Error::UnsupportedAddressType(other));
            }
        };
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await.map_err(|e| io(&e))?;
        let port = u16::from_be_bytes(port);
        if port == 0 {
            let _ = send_reply(stream, REPLY_GENERAL_FAILURE).await;
            return Err(Socks5Error::InvalidPort);
        }
        Ok((host, port))
    }

    /// Sends a SOCKS5 reply with a zeroed IPv4 bound address.
    pub(crate) async fn send_reply<S>(stream: &mut S, code: u8) -> Result<(), Socks5Error>
    where
        S: AsyncWrite + Unpin,
    {
        stream
            .write_all(&[VERSION, code, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|e| io(&e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn default_specs_are_loopback_and_valid() {
        assert!(
            ForwardSpec::local(8080, "db.internal", 5432)
                .validate()
                .is_ok()
        );
        assert!(
            ForwardSpec::remote(9000, "localhost", 3000)
                .validate()
                .is_ok()
        );
        assert!(ForwardSpec::dynamic(1080).validate().is_ok());
        assert_eq!(ForwardSpec::dynamic(1080).bind_address, "127.0.0.1");
    }

    #[test]
    fn public_bind_requires_explicit_opt_in() {
        let spec = ForwardSpec::local(8080, "db", 5432).with_bind_address("0.0.0.0");
        assert!(matches!(spec.validate(), Err(SshError::InvalidForward(_))));
        assert!(spec.allow_non_loopback(true).validate().is_ok());

        let remote = ForwardSpec::remote(8080, "localhost", 80).with_bind_address("10.0.0.5");
        assert!(matches!(
            remote.validate(),
            Err(SshError::InvalidForward(_))
        ));
        assert!(
            ForwardSpec::local(1, "db", 5)
                .with_bind_address("::1")
                .validate()
                .is_ok()
        );
        assert!(
            ForwardSpec::local(1, "db", 5)
                .with_bind_address("localhost")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn invalid_ports_and_addresses_are_rejected() {
        assert!(ForwardSpec::local(8080, "db", 0).validate().is_err());
        assert!(ForwardSpec::local(8080, "", 22).validate().is_err());
        assert!(ForwardSpec::local(8080, "bad host", 22).validate().is_err());
        assert!(ForwardSpec::local(8080, "db;rm", 22).validate().is_err());
        assert!(
            ForwardSpec::local(8080, "db", 22)
                .with_bind_address("example.com")
                .validate()
                .is_err()
        );
        assert!(
            ForwardSpec::local(8080, "db", 22)
                .with_bind_address("")
                .validate()
                .is_err()
        );
        let mut dynamic = ForwardSpec::dynamic(1080);
        dynamic.target_host = "x".to_owned();
        assert!(dynamic.validate().is_err());
    }

    #[test]
    fn describe_matches_ssh_notation() {
        assert_eq!(
            ForwardSpec::local(8080, "db", 5432).describe(),
            "L 127.0.0.1:8080 → db:5432"
        );
        assert_eq!(
            ForwardSpec::remote(9000, "::1", 3000).describe(),
            "R 127.0.0.1:9000 → [::1]:3000"
        );
        assert_eq!(
            ForwardSpec::dynamic(1080).describe(),
            "D 127.0.0.1:1080 (SOCKS5)"
        );
        assert_eq!(ForwardKind::parse("socks"), Some(ForwardKind::Dynamic));
        assert_eq!(ForwardKind::parse("nope"), None);
    }

    #[test]
    fn registry_detects_overlapping_binds() {
        let reg = LocalBindRegistry::default();
        let id = ForwardId("fwd-1".to_owned());
        reg.insert("127.0.0.1:8080".parse().unwrap(), id.clone());
        assert_eq!(
            reg.find_conflict("127.0.0.1:8080".parse().unwrap()),
            Some(id.clone())
        );
        assert_eq!(reg.find_conflict("0.0.0.0:8080".parse().unwrap()), Some(id));
        assert_eq!(reg.find_conflict("127.0.0.1:8081".parse().unwrap()), None);
        assert_eq!(reg.find_conflict("127.0.0.1:0".parse().unwrap()), None);
        reg.remove(&"127.0.0.1:8080".parse().unwrap());
        assert_eq!(reg.find_conflict("127.0.0.1:8080".parse().unwrap()), None);
    }

    #[tokio::test]
    async fn socks5_parses_domain_ipv4_and_ipv6_connect() {
        for (atyp_payload, expected) in [
            (
                [&[0x03, 11][..], b"example.org"].concat(),
                "example.org".to_owned(),
            ),
            (vec![0x01, 10, 0, 0, 7], "10.0.0.7".to_owned()),
            (
                [&[0x04][..], &Ipv6Addr::LOCALHOST.octets()[..]].concat(),
                "::1".to_owned(),
            ),
        ] {
            let (mut client, mut server) = duplex(256);
            let mut msg = vec![5, 1, 0, 5, 1, 0];
            msg.extend_from_slice(&atyp_payload);
            msg.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&msg).await.unwrap();
            let (host, port) = socks5::accept_request(&mut server).await.unwrap();
            assert_eq!(host, expected);
            assert_eq!(port, 443);
            let mut greeting_reply = [0u8; 2];
            client.read_exact(&mut greeting_reply).await.unwrap();
            assert_eq!(greeting_reply, [5, 0]);
        }
    }

    #[tokio::test]
    async fn socks5_rejects_bad_versions_methods_and_commands() {
        let (mut client, mut server) = duplex(64);
        client.write_all(&[4, 1, 0]).await.unwrap();
        assert_eq!(
            socks5::accept_request(&mut server).await,
            Err(socks5::Socks5Error::UnsupportedVersion(4))
        );

        let (mut client, mut server) = duplex(64);
        client.write_all(&[5, 1, 2]).await.unwrap();
        assert_eq!(
            socks5::accept_request(&mut server).await,
            Err(socks5::Socks5Error::NoAcceptableMethod)
        );
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0xFF]);

        // BIND command (0x02) is not supported.
        let (mut client, mut server) = duplex(64);
        client
            .write_all(&[5, 1, 0, 5, 2, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        assert_eq!(
            socks5::accept_request(&mut server).await,
            Err(socks5::Socks5Error::UnsupportedCommand(2))
        );
        let mut replies = [0u8; 12];
        client.read_exact(&mut replies).await.unwrap();
        assert_eq!(replies[3], 0x07);

        // Port 0 rejected.
        let (mut client, mut server) = duplex(64);
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        assert_eq!(
            socks5::accept_request(&mut server).await,
            Err(socks5::Socks5Error::InvalidPort)
        );
    }

    #[tokio::test]
    async fn check_local_port_available_detects_conflicts() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = held.local_addr().unwrap().port();
        let err = check_local_port_available("127.0.0.1", port)
            .await
            .unwrap_err();
        assert!(matches!(err, SshError::PortConflict { .. }), "{err:?}");
        drop(held);
        assert!(check_local_port_available("localhost", 0).await.is_ok());
        assert!(check_local_port_available("nope", 0).await.is_err());
    }
}
