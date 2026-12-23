//! Concrete SSH session lifecycle, transport handshake, authentication, remote
//! command execution, PTY allocation, interactive shell, graceful disconnect,
//! and reconnection.

use crate::SessionId;
use crate::auth::{AuthTarget, AuthenticationProvider, ResolvedAuth};
use crate::cancel::CancellationToken;
use crate::error::{IoPhase, SshError};
use crate::forwarding::{
    ForwardId, ForwardSpec, ForwardStatus, LocalBindRegistry, RemoteRoutes, SessionForwards,
};
use crate::jump::{JumpHost, hop_label, validate_chain};
use crate::known_hosts::{HostKeyInfo, HostKeySecurityWarning, HostKeyVerifier};
use crate::proxy::{normalize_proxy_command, spawn_proxy_command, validate_proxy_command};
use russh::client::{self, AuthResult, DisconnectReason, Handle, Msg};
use russh::keys::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::{Algorithm, PublicKey};
use russh::{
    Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, MethodKind, Pty, Sig,
};
use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;
use storage::HostId;
use terminal_core::TerminalSize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock, broadcast, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};

/// Default bounded channel buffer size for SSH channel traffic and session events.
pub const DEFAULT_CHANNEL_BUFFER_SIZE: usize = 128;

/// Default timeout for establishing TCP + SSH handshake + authentication.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default SSH keepalive interval.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default maximum missed keepalives before declaring connection loss.
pub const DEFAULT_KEEPALIVE_MAX: usize = 3;

/// Graceful disconnect send timeout before forcefully dropping transport handles.
const GRACEFUL_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Timeout for opening a `direct-tcpip` channel (port forwards and jump-host tunnels).
const DIRECT_TCPIP_OPEN_TIMEOUT: Duration = Duration::from_secs(15);

/// Default terminal type requested for interactive PTYs.
pub const DEFAULT_TERMINAL_TYPE: &str = "xterm-256color";

/// Maximum number of environment variables sent per interactive shell.
pub const MAX_ENVIRONMENT_VARIABLES: usize = 32;

/// SSH transport compression preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CompressionPreference {
    /// No compression (default: best for fast links and lowest CPU use).
    #[default]
    Disabled,
    /// Offer `zlib@openssh.com` / `zlib`, falling back to none if the server declines.
    Enabled,
}

impl CompressionPreference {
    fn algorithms(self) -> Cow<'static, [russh::compression::Name]> {
        match self {
            Self::Disabled => Cow::Borrowed(&[russh::compression::NONE]),
            Self::Enabled => Cow::Borrowed(&[
                russh::compression::ZLIB_LEGACY,
                russh::compression::ZLIB,
                russh::compression::NONE,
            ]),
        }
    }
}

/// Reconnection retry policy for recovering after connection loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Maximum number of reconnection attempts (`>= 1`).
    pub max_attempts: u32,
    /// Delay before the second attempt (exponentially doubled up to `max_backoff`).
    pub initial_backoff: Duration,
    /// Upper bound on delay between reconnection attempts.
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(5),
        }
    }
}

/// Lifecycle state of an SSH connection/session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    /// Not connected (initial state or after graceful disconnect).
    Disconnected,
    /// Performing DNS lookup, TCP connect, and SSH protocol handshake.
    Connecting,
    /// Awaiting host key verification or explicit user confirmation.
    VerifyingHostKey(HostKeySecurityWarning),
    /// Performing SSH user authentication.
    Authenticating,
    /// Authenticated and ready for command execution, interactive shells, or SFTP.
    Connected,
    /// Attempting to recover from a lost connection.
    Reconnecting {
        /// 1-based reconnection attempt number.
        attempt: u32,
    },
    /// Gracefully disconnecting and releasing transport resources.
    Disconnecting,
    /// Connection failed or dropped unexpectedly with a structured error.
    Failed(SshError),
}

impl ConnectionState {
    /// Returns `true` when the session is authenticated and ready for channel operations.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    /// Returns `true` when the session is connecting, authenticating, verifying, or connected.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Connecting
                | Self::VerifyingHostKey(_)
                | Self::Authenticating
                | Self::Connected
                | Self::Reconnecting { .. }
        )
    }
}

/// Backwards-compatible alias for [`ConnectionState`].
pub type SessionState = ConnectionState;

/// Connection target and transport configuration for an [`SshSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionConfig {
    /// Optional saved host ID from `storage`.
    pub host_id: Option<HostId>,
    /// Target DNS hostname or IP address.
    pub hostname: String,
    /// Target TCP port (`1..=65535`).
    pub port: u16,
    /// Remote SSH username.
    pub username: String,
    /// Timeout covering DNS lookup, TCP connect, SSH handshake, and authentication.
    pub connect_timeout: Duration,
    /// Optional SSH keepalive probe interval (`None` disables keepalive).
    pub keepalive_interval: Option<Duration>,
    /// Maximum unanswered keepalives before treating the connection as lost.
    pub keepalive_max: usize,
    /// Optional inactivity timeout (`None` disables inactivity timeout).
    pub inactivity_timeout: Option<Duration>,
    /// Bounded internal channel buffer size per SSH channel.
    pub channel_buffer_size: usize,
    /// Initial terminal dimensions for interactive PTY sessions.
    pub initial_terminal_size: TerminalSize,
    /// Reconnection backoff policy after connection loss.
    pub reconnect_policy: ReconnectPolicy,
    /// ProxyJump chain traversed in order before reaching the target (empty = direct).
    pub jump_hosts: Vec<JumpHost>,
    /// Optional OpenSSH-style `ProxyCommand` whose stdin/stdout serve as the SSH transport
    /// instead of a direct TCP socket. Supports `%h`, `%p`, `%r`, and `%%` tokens.
    pub proxy_command: Option<String>,
    /// Transport compression preference (applies to every hop).
    pub compression: CompressionPreference,
    /// Terminal type (`TERM`) requested for interactive PTYs.
    pub terminal_type: String,
    /// Environment variables requested for interactive shells (subject to server `AcceptEnv`).
    pub environment: Vec<(String, String)>,
}

impl ConnectionConfig {
    /// Builds a [`ConnectionConfig`] with sensible defaults for `(hostname, port, username)`.
    #[must_use]
    pub fn new(hostname: impl Into<String>, port: u16, username: impl Into<String>) -> Self {
        Self {
            host_id: None,
            hostname: hostname.into(),
            port,
            username: username.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_max: DEFAULT_KEEPALIVE_MAX,
            inactivity_timeout: None,
            channel_buffer_size: DEFAULT_CHANNEL_BUFFER_SIZE,
            initial_terminal_size: TerminalSize::default(),
            reconnect_policy: ReconnectPolicy::default(),
            jump_hosts: Vec::new(),
            proxy_command: None,
            compression: CompressionPreference::default(),
            terminal_type: DEFAULT_TERMINAL_TYPE.to_owned(),
            environment: Vec::new(),
        }
    }

    /// Routes the connection through the given ProxyJump chain (first element dialled first).
    #[must_use]
    pub fn with_jump_hosts(mut self, jump_hosts: Vec<JumpHost>) -> Self {
        self.jump_hosts = jump_hosts;
        self
    }

    /// Routes the connection through an OpenSSH-style `ProxyCommand` (`None` or empty = direct TCP).
    #[must_use]
    pub fn with_proxy_command(mut self, proxy_command: Option<String>) -> Self {
        self.proxy_command = normalize_proxy_command(proxy_command);
        self
    }

    /// Overrides the transport compression preference.
    #[must_use]
    pub const fn with_compression(mut self, compression: CompressionPreference) -> Self {
        self.compression = compression;
        self
    }

    /// Overrides the PTY terminal type (`TERM`).
    #[must_use]
    pub fn with_terminal_type(mut self, terminal_type: impl Into<String>) -> Self {
        self.terminal_type = terminal_type.into();
        self
    }

    /// Sets environment variables requested for interactive shells.
    #[must_use]
    pub fn with_environment(mut self, environment: Vec<(String, String)>) -> Self {
        self.environment = environment;
        self
    }

    /// Associates a persisted [`HostId`] with this connection configuration.
    #[must_use]
    pub fn with_host_id(mut self, host_id: HostId) -> Self {
        self.host_id = Some(host_id);
        self
    }

    /// Overrides the connection timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Overrides the keepalive interval (`None` disables keepalives).
    #[must_use]
    pub const fn with_keepalive(mut self, interval: Option<Duration>, max_missed: usize) -> Self {
        self.keepalive_interval = interval;
        self.keepalive_max = max_missed;
        self
    }

    /// Overrides the initial PTY terminal size.
    #[must_use]
    pub const fn with_terminal_size(mut self, size: TerminalSize) -> Self {
        self.initial_terminal_size = size;
        self
    }

    /// Overrides the reconnection policy.
    #[must_use]
    pub const fn with_reconnect_policy(mut self, policy: ReconnectPolicy) -> Self {
        self.reconnect_policy = policy;
        self
    }

    /// Validates all endpoint and transport configuration parameters.
    pub fn validate(&self) -> Result<(), SshError> {
        let host = self.hostname.trim();
        if host.is_empty() {
            return Err(SshError::InvalidTarget(
                "hostname must not be empty".to_owned(),
            ));
        }
        if host.chars().any(char::is_whitespace) {
            return Err(SshError::InvalidTarget(
                "hostname must not contain whitespace".to_owned(),
            ));
        }
        if self.port == 0 {
            return Err(SshError::InvalidTarget(
                "port must be between 1 and 65535".to_owned(),
            ));
        }
        if self.username.trim().is_empty() {
            return Err(SshError::InvalidTarget(
                "username must not be empty".to_owned(),
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(SshError::InvalidTarget(
                "connect_timeout must be greater than zero".to_owned(),
            ));
        }
        if self.channel_buffer_size == 0 {
            return Err(SshError::InvalidTarget(
                "channel_buffer_size must be greater than zero".to_owned(),
            ));
        }
        validate_terminal_type(&self.terminal_type)?;
        validate_environment(&self.environment)?;
        if let Some(cmd) = &self.proxy_command {
            validate_proxy_command(cmd)?;
            if !self.jump_hosts.is_empty() {
                return Err(SshError::InvalidTarget(
                    "proxy_command cannot be combined with jump_hosts on the same host; configure proxy_command on the first jump host instead".to_owned(),
                ));
            }
        }
        validate_chain(&self.jump_hosts, &self.hostname, self.port)?;
        Ok(())
    }
}

/// Validates a PTY terminal type such as `xterm-256color`.
pub fn validate_terminal_type(term: &str) -> Result<(), SshError> {
    if term.is_empty()
        || term.len() > 64
        || !term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return Err(SshError::InvalidTarget(format!(
            "invalid terminal type {term:?} (use letters, digits, `-`, `_`, `.`, `+`)"
        )));
    }
    Ok(())
}

/// Validates environment variable names/values sent to the server.
///
/// Names must be POSIX identifiers; values must not contain control characters.
pub fn validate_environment(env: &[(String, String)]) -> Result<(), SshError> {
    if env.len() > MAX_ENVIRONMENT_VARIABLES {
        return Err(SshError::InvalidTarget(format!(
            "at most {MAX_ENVIRONMENT_VARIABLES} environment variables are supported"
        )));
    }
    for (name, value) in env {
        let mut bytes = name.bytes();
        let valid_name = name.len() <= 128
            && bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_name {
            return Err(SshError::InvalidTarget(format!(
                "invalid environment variable name {name:?}"
            )));
        }
        if value.len() > 4096 || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(SshError::InvalidTarget(format!(
                "environment variable {name} has an invalid value"
            )));
        }
    }
    Ok(())
}

/// Snapshot metadata describing an SSH session's identity, state, and last error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Unique session identifier.
    pub id: SessionId,
    /// Associated saved host ID, if connected from a saved profile.
    pub host_id: Option<HostId>,
    /// Remote hostname or IP address.
    pub hostname: String,
    /// Remote TCP port.
    pub port: u16,
    /// Remote username.
    pub username: String,
    /// Current lifecycle state.
    pub state: ConnectionState,
    /// Most recent error recorded on this session, if any.
    pub last_error: Option<SshError>,
    /// Verified server host key metadata once handshake verification succeeds.
    pub server_host_key: Option<HostKeyInfo>,
    /// ProxyJump chain used to reach this host (empty for direct connections).
    pub jump_hosts: Vec<JumpHost>,
    /// Configured `ProxyCommand` for this session, if any.
    pub proxy_command: Option<String>,
    /// Number of currently active port forwards.
    pub active_forwards: usize,
}

/// Events emitted over the manager's bounded broadcast channel for non-blocking UI updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Session connection state changed.
    StateChanged {
        /// Session whose state changed.
        session_id: SessionId,
        /// Associated saved host ID, if any.
        host_id: Option<HostId>,
        /// New connection state.
        state: ConnectionState,
    },
    /// Host key security warning raised during verification.
    HostKeyWarning {
        /// Session that encountered the warning.
        session_id: SessionId,
        /// Structured security warning.
        warning: HostKeySecurityWarning,
    },
}

/// Output captured from a single remote command execution (`exec` channel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Raw stdout bytes received from the remote command.
    pub stdout: Vec<u8>,
    /// Raw stderr bytes received from the remote command (SSH extended data stream 1).
    pub stderr: Vec<u8>,
    /// Remote process exit code, if reported by the server.
    pub exit_status: Option<u32>,
    /// Remote termination signal name, if terminated by a signal.
    pub exit_signal: Option<String>,
}

impl CommandOutput {
    /// Decodes stdout bytes as UTF-8 (lossy).
    #[must_use]
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Decodes stderr bytes as UTF-8 (lossy).
    #[must_use]
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Configuration for allocating a remote PTY and opening an interactive shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyConfig {
    /// Terminal type (`TERM` environment variable, e.g. `"xterm-256color"`).
    pub term: String,
    /// Initial terminal dimensions in columns and rows.
    pub size: TerminalSize,
    /// Optional viewport width in pixels (`0` if unspecified).
    pub pixel_width: u32,
    /// Optional viewport height in pixels (`0` if unspecified).
    pub pixel_height: u32,
    /// Optional RFC 4254 PTY mode pairs.
    pub modes: Vec<(Pty, u32)>,
    /// Optional environment variables sent before shell startup.
    pub env: Vec<(String, String)>,
}

impl Default for PtyConfig {
    fn default() -> Self {
        Self {
            term: "xterm-256color".to_owned(),
            size: TerminalSize::default(),
            pixel_width: 0,
            pixel_height: 0,
            modes: Vec::new(),
            env: Vec::new(),
        }
    }
}

impl PtyConfig {
    /// Creates a [`PtyConfig`] using `"xterm-256color"` and the given [`TerminalSize`].
    #[must_use]
    pub fn with_size(size: TerminalSize) -> Self {
        Self {
            size,
            ..Self::default()
        }
    }

    /// Creates a [`PtyConfig`] honoring the terminal type and environment of `config`.
    #[must_use]
    pub fn for_connection(config: &ConnectionConfig, size: TerminalSize) -> Self {
        Self {
            term: config.terminal_type.clone(),
            size,
            env: config.environment.clone(),
            ..Self::default()
        }
    }
}

/// Events produced by an [`InteractiveShell`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    /// Standard output bytes from the remote shell / PTY.
    Stdout(Vec<u8>),
    /// Extended stderr bytes (stream 1), if sent separately.
    Stderr(Vec<u8>),
    /// Remote shell exited with status code.
    ExitStatus(u32),
    /// Remote shell terminated due to a signal.
    ExitSignal {
        /// Signal name (e.g. `TERM`, `KILL`).
        signal: String,
        /// Optional server error message.
        error_message: String,
    },
    /// Remote end sent EOF on the shell channel.
    Eof,
    /// Shell channel closed.
    Closed,
}

/// Write half of an [`InteractiveShell`] for sending user input, resize requests, signals, and close.
pub struct ShellWriter {
    write_half: ChannelWriteHalf<Msg>,
    cancel: CancellationToken,
}

impl ShellWriter {
    /// Writes raw input bytes to the remote interactive shell.
    pub async fn write(&self, data: &[u8]) -> Result<(), SshError> {
        if self.cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(SshError::Cancelled),
            res = self.write_half.data(data) => {
                res.map_err(|err| SshError::ChannelFailed(format!("failed to write to shell: {err}")))
            }
        }
    }

    /// Notifies the remote PTY of a terminal resize (`window-change` request).
    pub async fn resize(&self, size: TerminalSize) -> Result<(), SshError> {
        if self.cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }
        if size.cols == 0 || size.rows == 0 {
            return Err(SshError::InvalidTarget(format!(
                "invalid PTY size {}x{}",
                size.cols, size.rows
            )));
        }
        self.write_half
            .window_change(u32::from(size.cols), u32::from(size.rows), 0, 0)
            .await
            .map_err(|err| SshError::ChannelFailed(format!("PTY resize failed: {err}")))
    }

    /// Sends EOF to the remote shell's stdin.
    pub async fn send_eof(&self) -> Result<(), SshError> {
        self.write_half
            .eof()
            .await
            .map_err(|err| SshError::ChannelFailed(format!("failed to send shell EOF: {err}")))
    }

    /// Sends a POSIX signal (e.g. `SIGINT` / `SIGTERM`) to the remote shell process.
    pub async fn send_signal(&self, signal: Sig) -> Result<(), SshError> {
        self.write_half
            .signal(signal)
            .await
            .map_err(|err| SshError::ChannelFailed(format!("failed to send signal: {err}")))
    }

    /// Gracefully closes the interactive shell channel.
    pub async fn close(&self) -> Result<(), SshError> {
        self.write_half
            .close()
            .await
            .map_err(|err| SshError::ChannelFailed(format!("failed to close shell channel: {err}")))
    }
}

impl fmt::Debug for ShellWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellWriter")
            .field("channel_id", &self.write_half.id())
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

/// Read half of an [`InteractiveShell`] receiving output and lifecycle events over
/// `russh`'s bounded channel buffer (no extra background task required).
pub struct ShellReader {
    read_half: ChannelReadHalf,
    cancel: CancellationToken,
}

impl ShellReader {
    /// Waits for the next [`ShellEvent`] or returns `None` when the channel closes or cancels.
    pub async fn recv(&mut self) -> Option<ShellEvent> {
        loop {
            let msg = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Some(ShellEvent::Closed),
                msg = self.read_half.wait() => msg,
            };
            match msg {
                None => return None,
                Some(ChannelMsg::Data { data }) => return Some(ShellEvent::Stdout(data.to_vec())),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    return Some(ShellEvent::Stderr(data.to_vec()));
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    return Some(ShellEvent::ExitStatus(exit_status));
                }
                Some(ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                }) => {
                    return Some(ShellEvent::ExitSignal {
                        signal: format!("{signal_name:?}"),
                        error_message,
                    });
                }
                Some(ChannelMsg::Eof) => return Some(ShellEvent::Eof),
                Some(ChannelMsg::Close) => return Some(ShellEvent::Closed),
                Some(_) => {
                    // Ignore non-payload protocol control messages (e.g. WindowAdjusted, Success).
                }
            }
        }
    }
}

impl fmt::Debug for ShellReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellReader")
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

/// Active interactive SSH shell backed by a remote PTY.
///
/// Directly wraps the bounded `russh` channel halves with zero extra background tasks.
pub struct InteractiveShell {
    reader: ShellReader,
    writer: ShellWriter,
    pty_config: PtyConfig,
}

impl InteractiveShell {
    /// Splits the interactive shell into independent [`ShellReader`] and [`ShellWriter`] halves
    /// for concurrent full-duplex I/O.
    #[must_use]
    pub fn split(self) -> (ShellReader, ShellWriter) {
        (self.reader, self.writer)
    }

    /// Returns the initial [`PtyConfig`] used to allocate this shell's remote PTY.
    #[must_use]
    pub const fn pty_config(&self) -> &PtyConfig {
        &self.pty_config
    }

    /// Writes bytes to remote shell stdin.
    pub async fn write(&self, data: &[u8]) -> Result<(), SshError> {
        self.writer.write(data).await
    }

    /// Resizes the remote PTY.
    pub async fn resize(&self, size: TerminalSize) -> Result<(), SshError> {
        self.writer.resize(size).await
    }

    /// Sends EOF to remote shell stdin.
    pub async fn send_eof(&self) -> Result<(), SshError> {
        self.writer.send_eof().await
    }

    /// Sends a signal to the remote shell process.
    pub async fn send_signal(&self, signal: Sig) -> Result<(), SshError> {
        self.writer.send_signal(signal).await
    }

    /// Receives the next [`ShellEvent`].
    pub async fn recv(&mut self) -> Option<ShellEvent> {
        self.reader.recv().await
    }

    /// Gracefully closes the shell channel.
    pub async fn close(&self) -> Result<(), SshError> {
        self.writer.close().await
    }
}

impl fmt::Debug for InteractiveShell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InteractiveShell")
            .field("writer", &self.writer)
            .field("pty_term", &self.pty_config.term)
            .field("pty_size", &self.pty_config.size)
            .finish()
    }
}

/// Internal error type for [`SshClientHandler`] so exact [`SshError`] variants
/// (such as [`SshError::HostKeyChanged`] or [`SshError::UnknownHostKey`]) survive
/// across `russh`'s `Handler::check_server_key` boundary without loss of fidelity.
#[derive(Debug)]
enum ClientHandlerError {
    Russh(russh::Error),
    Ssh(SshError),
}

impl From<russh::Error> for ClientHandlerError {
    fn from(value: russh::Error) -> Self {
        Self::Russh(value)
    }
}

impl ClientHandlerError {
    fn into_ssh_error(self, host: &str, port: u16, timeout_secs: u64) -> SshError {
        match self {
            Self::Ssh(err) => err,
            Self::Russh(err) => SshError::from_russh_error(err, host, port, timeout_secs),
        }
    }
}

/// Measures how long one handshake waits for the user to answer a host key prompt.
///
/// Comparing a fingerprint takes longer than a handshake, so that time does not count
/// towards the connection timeout.
#[derive(Debug, Default)]
struct PromptTimer {
    /// When the prompt opened and, once answered, how long it took.
    prompt: StdRwLock<Option<(Instant, Option<Duration>)>>,
}

impl PromptTimer {
    /// How long to sleep at least before checking an open prompt again.
    const POLL: Duration = Duration::from_millis(250);

    fn open(&self) {
        if let Ok(mut prompt) = self.prompt.write() {
            *prompt = Some((Instant::now(), None));
        }
    }

    fn close(&self) {
        if let Ok(mut prompt) = self.prompt.write()
            && let Some((opened, waited @ None)) = prompt.as_mut()
        {
            *waited = Some(opened.elapsed());
        }
    }

    /// Time spent waiting so far, and whether the prompt is still open.
    fn waited(&self) -> (Duration, bool) {
        match self.prompt.read().ok().and_then(|prompt| *prompt) {
            Some((_, Some(waited))) => (waited, false),
            Some((opened, None)) => (opened.elapsed(), true),
            None => (Duration::ZERO, false),
        }
    }

    /// Runs `future` until `deadline`, which moves by the time spent on the prompt.
    async fn timeout_at<F: Future>(&self, deadline: Instant, future: F) -> Option<F::Output> {
        let mut future = std::pin::pin!(future);
        loop {
            let (waited, open) = self.waited();
            let mut until = deadline + waited;
            if open {
                until = until.max(Instant::now() + Self::POLL);
            }
            if let Ok(output) = timeout_at(until, &mut future).await {
                return Some(output);
            }
            let (waited, open) = self.waited();
            if !open && Instant::now() >= deadline + waited {
                return None;
            }
        }
    }
}

struct SshClientHandler {
    prompt_timer: Arc<PromptTimer>,
    session_id: SessionId,
    host_id: Option<HostId>,
    hostname: String,
    port: u16,
    timeout_secs: u64,
    verifier: Arc<HostKeyVerifier>,
    cancel: CancellationToken,
    state_tx: watch::Sender<ConnectionState>,
    last_error: Arc<StdRwLock<Option<SshError>>>,
    verified_host_key: Arc<StdRwLock<Option<HostKeyInfo>>>,
    transport_alive: Arc<StdRwLock<bool>>,
    events_tx: broadcast::Sender<SessionEvent>,
    /// `true` for intermediate ProxyJump hops: they never publish session state on
    /// disconnect (the final target transport notices the broken tunnel itself).
    is_jump: bool,
    /// Remote-forward routing table (target hop only).
    remote_routes: Option<RemoteRoutes>,
}

impl SshClientHandler {
    fn publish_state(&self, new_state: ConnectionState) {
        self.state_tx.send_replace(new_state.clone());
        let _ = self.events_tx.send(SessionEvent::StateChanged {
            session_id: self.session_id.clone(),
            host_id: self.host_id.clone(),
            state: new_state,
        });
    }
}

impl client::Handler for SshClientHandler {
    type Error = ClientHandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let session_id = self.session_id.clone();
        let events_tx = self.events_tx.clone();
        let state_tx = self.state_tx.clone();
        let host_id = self.host_id.clone();
        let prompt_timer = Arc::clone(&self.prompt_timer);

        let result = self
            .verifier
            .verify(
                &self.session_id,
                &self.hostname,
                self.port,
                server_public_key,
                &self.cancel,
                |warning| {
                    prompt_timer.open();
                    let _ = events_tx.send(SessionEvent::HostKeyWarning {
                        session_id: session_id.clone(),
                        warning: warning.clone(),
                    });
                    let verifying_state = ConnectionState::VerifyingHostKey(warning);
                    state_tx.send_replace(verifying_state.clone());
                    let _ = events_tx.send(SessionEvent::StateChanged {
                        session_id: session_id.clone(),
                        host_id: host_id.clone(),
                        state: verifying_state,
                    });
                },
            )
            .await;
        self.prompt_timer.close();
        let outcome = result.map_err(ClientHandlerError::Ssh)?;

        if let Ok(mut guard) = self.verified_host_key.write() {
            *guard = Some(outcome.host_info().clone());
        }
        Ok(true)
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        if let Ok(mut alive) = self.transport_alive.write() {
            *alive = false;
        }
        if self.is_jump {
            return Ok(());
        }

        // Only transition to Failed/ServerDisconnected if we were not already
        // intentionally disconnecting, disconnected, or cancelled.
        let current = self.state_tx.borrow().clone();
        if matches!(
            current,
            ConnectionState::Disconnecting | ConnectionState::Disconnected
        ) || self.cancel.is_cancelled()
        {
            return Ok(());
        }

        let err = match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                let desc = info.message.trim();
                let reason_text = if desc.is_empty() {
                    format!("{:?}", info.reason_code)
                } else {
                    format!("{:?}: {desc}", info.reason_code)
                };
                SshError::ServerDisconnected {
                    reason: reason_text,
                }
            }
            DisconnectReason::Error(handler_err) => {
                handler_err.into_ssh_error(&self.hostname, self.port, self.timeout_secs)
            }
        };

        if let Ok(mut slot) = self.last_error.write() {
            *slot = Some(err.clone());
        }
        self.publish_state(ConnectionState::Failed(err));
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        match &self.remote_routes {
            Some(routes) => routes.dispatch(channel, connected_port),
            None => {
                // Never accept server-initiated tunnels we did not request.
                tokio::spawn(async move {
                    let _ = channel.close().await;
                });
            }
        }
        Ok(())
    }
}

type ClientHandle = Handle<SshClientHandler>;
type SharedHandle = Arc<AsyncRwLock<ClientHandle>>;

/// Shared, cloneable access to a session's live transport.
///
/// The `russh` handle sits behind an async `RwLock`: channel opens take a shared lock,
/// while `tcpip-forward` requests (which require `&mut Handle`) take it exclusively.
/// Forward listener tasks hold a clone so each new tunnel uses whatever transport is live.
#[derive(Clone)]
pub(crate) struct TransportCell {
    slot: Arc<AsyncRwLock<Option<SharedHandle>>>,
    alive: Arc<StdRwLock<bool>>,
    last_error: Arc<StdRwLock<Option<SshError>>>,
    hostname: Arc<str>,
    port: u16,
}

impl TransportCell {
    fn new(hostname: &str, port: u16, last_error: Arc<StdRwLock<Option<SshError>>>) -> Self {
        Self {
            slot: Arc::new(AsyncRwLock::new(None)),
            alive: Arc::new(StdRwLock::new(false)),
            last_error,
            hostname: Arc::from(hostname),
            port,
        }
    }

    fn is_alive(&self) -> bool {
        self.alive.read().map(|g| *g).unwrap_or(false)
    }

    fn set_alive(&self, value: bool) {
        if let Ok(mut alive) = self.alive.write() {
            *alive = value;
        }
    }

    async fn install(&self, handle: ClientHandle) {
        *self.slot.write().await = Some(Arc::new(AsyncRwLock::new(handle)));
        self.set_alive(true);
    }

    async fn take(&self) -> Option<SharedHandle> {
        self.set_alive(false);
        self.slot.write().await.take()
    }

    fn map_err(&self, err: russh::Error) -> SshError {
        SshError::from_russh_error(err, &self.hostname, self.port, 0)
    }

    /// Fails with the reason the transport is unavailable, if it is.
    pub(crate) async fn ensure_connected(&self) -> Result<(), SshError> {
        self.active().await.map(drop)
    }

    /// Returns the live transport handle or the reason it is unavailable.
    async fn active(&self) -> Result<SharedHandle, SshError> {
        let alive = self.is_alive();
        let guard = self.slot.read().await;
        let Some(handle) = guard.as_ref() else {
            return Err(SshError::NotConnected);
        };
        if !alive || handle.read().await.is_closed() {
            return Err(self
                .last_error
                .read()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or(SshError::NotConnected));
        }
        Ok(Arc::clone(handle))
    }

    async fn open_session_channel(&self) -> Result<Channel<Msg>, SshError> {
        let handle = self.active().await?;
        let guard = handle.read().await;
        guard
            .channel_open_session()
            .await
            .map_err(|err| self.map_err(err))
    }

    /// Opens a `direct-tcpip` tunnel from the server to `host:port`.
    pub(crate) async fn open_direct_tcpip(
        &self,
        host: &str,
        port: u16,
        originator: SocketAddr,
    ) -> Result<SubsystemStream, SshError> {
        let handle = self.active().await?;
        let open = async {
            let guard = handle.read().await;
            guard
                .channel_open_direct_tcpip(
                    host,
                    u32::from(port),
                    originator.ip().to_string(),
                    u32::from(originator.port()),
                )
                .await
        };
        let channel = timeout(DIRECT_TCPIP_OPEN_TIMEOUT, open)
            .await
            .map_err(|_| SshError::Timeout {
                operation: "direct-tcpip channel open",
                timeout_secs: DIRECT_TCPIP_OPEN_TIMEOUT.as_secs(),
            })?
            .map_err(|err| self.map_err(err))?;
        Ok(channel.into_stream())
    }

    /// Requests a server-side listener (`tcpip-forward`), returning the assigned port
    /// (`0` when the requested non-zero port was granted as-is).
    pub(crate) async fn tcpip_forward(&self, address: &str, port: u32) -> Result<u32, SshError> {
        let handle = self.active().await?;
        let mut guard = handle.write().await;
        timeout(
            DIRECT_TCPIP_OPEN_TIMEOUT,
            guard.tcpip_forward(address, port),
        )
        .await
        .map_err(|_| SshError::Timeout {
            operation: "remote forward request",
            timeout_secs: DIRECT_TCPIP_OPEN_TIMEOUT.as_secs(),
        })?
        .map_err(|err| self.map_err(err))
    }

    /// Cancels a server-side listener previously requested with [`Self::tcpip_forward`].
    pub(crate) async fn cancel_tcpip_forward(
        &self,
        address: &str,
        port: u32,
    ) -> Result<(), SshError> {
        let handle = self.active().await?;
        let guard = handle.read().await;
        timeout(
            GRACEFUL_DISCONNECT_TIMEOUT,
            guard.cancel_tcpip_forward(address, port),
        )
        .await
        .map_err(|_| SshError::Timeout {
            operation: "remote forward cancel",
            timeout_secs: GRACEFUL_DISCONNECT_TIMEOUT.as_secs(),
        })?
        .map_err(|err| self.map_err(err))
    }
}

/// One hop of a connection (jump host or final target) with its credentials.
struct HopEndpoint {
    index: usize,
    jump_count: usize,
    host_id: Option<HostId>,
    hostname: String,
    port: u16,
    username: String,
    auth: Arc<dyn AuthenticationProvider>,
}

impl HopEndpoint {
    const fn is_jump(&self) -> bool {
        self.index < self.jump_count
    }

    fn label(&self) -> String {
        hop_label(self.index, self.jump_count)
    }

    fn auth_target(&self) -> AuthTarget {
        AuthTarget {
            host_id: self.host_id.clone(),
            hostname: self.hostname.clone(),
            port: self.port,
            username: self.username.clone(),
        }
    }

    fn wrap(&self, err: SshError) -> SshError {
        if self.jump_count == 0 {
            err
        } else {
            err.at_hop(self.index, self.label(), &self.hostname, self.port)
        }
    }
}

/// Active or reconnectable SSH session owned and tracked by [`crate::SshConnectionManager`].
///
/// Each session carries:
/// - A unique [`SessionId`]
/// - An optional associated [`HostId`]
/// - Observable [`ConnectionState`] via lock-free [`watch`] channel
/// - Structured last [`SshError`] state
/// - A cooperative [`CancellationToken`] that immediately aborts in-flight or active operations
pub struct SshSession {
    id: SessionId,
    config: ConnectionConfig,
    auth_provider: Arc<dyn AuthenticationProvider>,
    verifier: Arc<HostKeyVerifier>,
    state_tx: watch::Sender<ConnectionState>,
    last_error: Arc<StdRwLock<Option<SshError>>>,
    verified_host_key: Arc<StdRwLock<Option<HostKeyInfo>>>,
    cancel: Arc<StdRwLock<CancellationToken>>,
    transport: TransportCell,
    /// Live jump-host transports carrying the target tunnel (kept alive with the session).
    jump_transports: AsyncMutex<Vec<ClientHandle>>,
    /// Per-hop authentication providers, parallel to `config.jump_hosts`.
    jump_auth: Vec<Arc<dyn AuthenticationProvider>>,
    forwards: SessionForwards,
    lifecycle_lock: AsyncMutex<()>,
    events_tx: broadcast::Sender<SessionEvent>,
    connection_generation: AtomicU64,
}

/// Bidirectional byte stream over an SSH subsystem channel (for example `sftp`).
///
/// Implements [`tokio::io::AsyncRead`] and [`tokio::io::AsyncWrite`], so protocol crates
/// (such as an SFTP client) can drive it without depending on `russh` channel internals.
pub type SubsystemStream = russh::ChannelStream<Msg>;

impl SshSession {
    pub(crate) fn new(
        id: SessionId,
        config: ConnectionConfig,
        auth_provider: Arc<dyn AuthenticationProvider>,
        verifier: Arc<HostKeyVerifier>,
        events_tx: broadcast::Sender<SessionEvent>,
        jump_auth: Vec<Arc<dyn AuthenticationProvider>>,
        local_registry: LocalBindRegistry,
    ) -> Self {
        let (state_tx, _rx) = watch::channel(ConnectionState::Disconnected);
        let last_error = Arc::new(StdRwLock::new(None));
        let transport = TransportCell::new(&config.hostname, config.port, Arc::clone(&last_error));
        Self {
            id,
            config,
            auth_provider,
            verifier,
            state_tx,
            last_error,
            verified_host_key: Arc::new(StdRwLock::new(None)),
            cancel: Arc::new(StdRwLock::new(CancellationToken::new())),
            transport,
            jump_transports: AsyncMutex::new(Vec::new()),
            jump_auth,
            forwards: SessionForwards::new(local_registry),
            lifecycle_lock: AsyncMutex::new(()),
            events_tx,
            connection_generation: AtomicU64::new(0),
        }
    }

    /// Returns this session's unique [`SessionId`].
    #[must_use]
    pub const fn id(&self) -> &SessionId {
        &self.id
    }

    /// Returns the associated saved [`HostId`], if any.
    #[must_use]
    pub const fn host_id(&self) -> Option<&HostId> {
        self.config.host_id.as_ref()
    }

    /// Returns this session's [`ConnectionConfig`].
    #[must_use]
    pub const fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// Returns the current [`ConnectionState`].
    #[must_use]
    pub fn state(&self) -> ConnectionState {
        self.state_tx.borrow().clone()
    }

    /// Subscribes to live [`ConnectionState`] transitions via a [`watch::Receiver`].
    #[must_use]
    pub fn subscribe_state(&self) -> watch::Receiver<ConnectionState> {
        self.state_tx.subscribe()
    }

    /// Returns the most recent [`SshError`] recorded on this session, if any.
    #[must_use]
    pub fn last_error(&self) -> Option<SshError> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    /// Returns the verified server [`HostKeyInfo`] if handshake verification succeeded.
    #[must_use]
    pub fn server_host_key(&self) -> Option<HostKeyInfo> {
        self.verified_host_key.read().ok().and_then(|g| g.clone())
    }

    /// Returns `true` if the session currently has a live, authenticated SSH transport.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.transport.is_alive() && self.state().is_connected()
    }

    /// Returns the ProxyJump chain configured for this session.
    #[must_use]
    pub fn jump_hosts(&self) -> &[JumpHost] {
        &self.config.jump_hosts
    }

    /// Returns a counter incremented every time this session establishes a fresh
    /// authenticated transport (initial connect or reconnect).
    ///
    /// Channel-based subsystems (such as SFTP) cache channels per generation so a
    /// reconnect transparently invalidates channels bound to the previous transport.
    #[must_use]
    pub fn connection_generation(&self) -> u64 {
        self.connection_generation.load(Ordering::Acquire)
    }

    /// Produces an immutable [`SessionInfo`] snapshot for UI and manager queries.
    #[must_use]
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            id: self.id.clone(),
            host_id: self.config.host_id.clone(),
            hostname: self.config.hostname.clone(),
            port: self.config.port,
            username: self.config.username.clone(),
            state: self.state(),
            last_error: self.last_error(),
            server_host_key: self.server_host_key(),
            jump_hosts: self.config.jump_hosts.clone(),
            proxy_command: self.config.proxy_command.clone(),
            active_forwards: self
                .forwards
                .list()
                .iter()
                .filter(|f| f.state.is_active())
                .count(),
        }
    }

    /// Immediately cancels any in-flight connection, host-key prompt, auth exchange,
    /// command execution, or reconnection attempt on this session.
    pub fn cancel(&self) {
        if let Ok(guard) = self.cancel.read() {
            guard.cancel();
        }
    }

    /// Returns a clone of the session's current [`CancellationToken`].
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn set_state(&self, state: ConnectionState) {
        self.state_tx.send_replace(state.clone());
        let _ = self.events_tx.send(SessionEvent::StateChanged {
            session_id: self.id.clone(),
            host_id: self.config.host_id.clone(),
            state,
        });
    }

    fn set_error(&self, err: Option<SshError>) {
        if let Ok(mut guard) = self.last_error.write() {
            *guard = err;
        }
    }

    fn reset_cancel_token(&self) -> CancellationToken {
        let fresh = CancellationToken::new();
        if let Ok(mut guard) = self.cancel.write() {
            *guard = fresh.clone();
        }
        fresh
    }

    /// Establishes the TCP connection, SSH handshake, host key verification, and user
    /// authentication for this session.
    pub async fn connect(&self) -> Result<(), SshError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.config.validate()?;

        // Check if cancellation was already triggered before connect began.
        let token = self.cancellation_token();
        if token.is_cancelled() {
            self.set_error(Some(SshError::Cancelled));
            self.set_state(ConnectionState::Failed(SshError::Cancelled));
            return Err(SshError::Cancelled);
        }

        // Release any stale transport handle before dialing.
        self.release_transport_inner(false).await;
        self.set_error(None);
        self.set_state(ConnectionState::Connecting);

        match self.establish_once(&token).await {
            Ok((handle, jumps)) => {
                self.install_transport(handle, jumps).await;
                self.set_error(None);
                self.set_state(ConnectionState::Connected);
                Ok(())
            }
            Err(err) => {
                self.transport.set_alive(false);
                self.set_error(Some(err.clone()));
                self.set_state(ConnectionState::Failed(err.clone()));
                Err(err)
            }
        }
    }

    /// Re-establishes a lost or disconnected SSH session according to
    /// [`ConnectionConfig::reconnect_policy`], preserving the session ID and host ID.
    ///
    /// Security failures (changed host keys, rejected unknown hosts, authentication failures,
    /// invalid passphrases) and explicit cancellations are NEVER retried automatically.
    pub async fn reconnect(&self) -> Result<(), SshError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.config.validate()?;

        // Tear down any existing or dead transport cleanly first.
        self.release_transport_inner(true).await;

        let token = self.reset_cancel_token();
        let policy = self.config.reconnect_policy;
        let max_attempts = policy.max_attempts.max(1);
        let mut backoff = policy.initial_backoff;
        let mut last_err = SshError::NotConnected;

        for attempt in 1..=max_attempts {
            if token.is_cancelled() {
                last_err = SshError::Cancelled;
                break;
            }

            self.set_error(None);
            self.set_state(ConnectionState::Reconnecting { attempt });

            match self.establish_once(&token).await {
                Ok((handle, jumps)) => {
                    self.install_transport(handle, jumps).await;
                    self.set_error(None);
                    self.set_state(ConnectionState::Connected);
                    return Ok(());
                }
                Err(err) => {
                    last_err = err.clone();
                    let retryable = is_retryable_reconnect_error(&err);
                    if !retryable || attempt == max_attempts {
                        break;
                    }

                    tokio::select! {
                        biased;
                        () = token.cancelled() => {
                            last_err = SshError::Cancelled;
                            break;
                        }
                        () = sleep(backoff) => {}
                    }
                    backoff = backoff.saturating_mul(2).min(policy.max_backoff);
                }
            }
        }

        self.transport.set_alive(false);
        self.set_error(Some(last_err.clone()));
        self.set_state(ConnectionState::Failed(last_err.clone()));
        Err(last_err)
    }

    /// Gracefully disconnects the SSH session and releases all underlying sockets,
    /// handles, and buffers.
    pub async fn disconnect(&self) -> Result<(), SshError> {
        // Cancel any in-flight operations first so lifecycle_lock can be acquired promptly.
        self.cancel();
        // Forwards never outlive an explicit disconnect.
        self.forwards.stop_all(&self.transport).await;
        let _lifecycle = self.lifecycle_lock.lock().await;

        self.set_state(ConnectionState::Disconnecting);
        self.release_transport_inner(true).await;
        self.set_error(None);
        self.set_state(ConnectionState::Disconnected);
        Ok(())
    }

    async fn install_transport(&self, handle: ClientHandle, jumps: Vec<ClientHandle>) {
        *self.jump_transports.lock().await = jumps;
        self.transport.install(handle).await;
        let previous = self.connection_generation.fetch_add(1, Ordering::AcqRel);
        if previous > 0 {
            // Server-side listeners were bound on the previous transport.
            self.forwards
                .invalidate_remote("SSH transport was re-established; restart this forward");
        }
    }

    async fn release_transport_inner(&self, send_graceful_disconnect: bool) {
        self.forwards
            .invalidate_remote("SSH transport closed; restart this forward after reconnecting");
        if let Some(handle) = self.transport.take().await {
            if send_graceful_disconnect {
                let _ = timeout(GRACEFUL_DISCONNECT_TIMEOUT, async {
                    let guard = handle.read().await;
                    if !guard.is_closed() {
                        let _ = guard
                            .disconnect(Disconnect::ByApplication, "client disconnect", "en")
                            .await;
                    }
                })
                .await;
            }
            drop(handle);
        }
        let jumps = std::mem::take(&mut *self.jump_transports.lock().await);
        teardown_chain(jumps).await;
    }

    // ---- Port forwarding ----

    /// Starts a local, remote, or dynamic (SOCKS5) port forward on this connected session.
    ///
    /// Validates the spec (loopback-only unless explicitly allowed), detects port conflicts
    /// with other forwards of the same manager and with other programs, and returns the
    /// initial [`ForwardStatus`] including the actually bound port.
    pub async fn start_forward(&self, spec: ForwardSpec) -> Result<ForwardStatus, SshError> {
        self.forwards.start(&self.transport, spec).await
    }

    /// Stops a running forward and releases its listening socket / server binding.
    pub async fn stop_forward(&self, id: &ForwardId) -> Result<ForwardStatus, SshError> {
        self.forwards.stop(&self.transport, id).await
    }

    /// Stops every active forward on this session.
    pub async fn stop_all_forwards(&self) {
        self.forwards.stop_all(&self.transport).await;
    }

    /// Lists status snapshots of all forwards (active, stopped, and failed).
    #[must_use]
    pub fn list_forwards(&self) -> Vec<ForwardStatus> {
        self.forwards.list()
    }

    /// Returns the status of one forward.
    #[must_use]
    pub fn forward_status(&self, id: &ForwardId) -> Option<ForwardStatus> {
        self.forwards.status(id)
    }

    /// Drops stopped/failed forwards from [`Self::list_forwards`].
    pub fn clear_inactive_forwards(&self) {
        self.forwards.clear_inactive();
    }

    /// Executes a non-interactive remote command on an SSH `exec` channel and collects
    /// stdout, stderr, and exit status.
    pub async fn exec_command(
        &self,
        command: &str,
        command_timeout: Option<Duration>,
    ) -> Result<CommandOutput, SshError> {
        self.transport.ensure_connected().await?;
        let cancel = self.cancellation_token();
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }

        let exec_future = async {
            let mut channel = self.transport.open_session_channel().await?;

            channel
                .exec(true, command)
                .await
                .map_err(|err| SshError::ChannelFailed(format!("exec request failed: {err}")))?;

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_status = None;
            let mut exit_signal = None;

            loop {
                let next_msg = tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        let _ = channel.close().await;
                        return Err(SshError::Cancelled);
                    }
                    msg = channel.wait() => msg,
                };
                match next_msg {
                    None => break,
                    Some(ChannelMsg::Data { data }) => stdout.extend_from_slice(&data),
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                        stderr.extend_from_slice(&data);
                    }
                    Some(ChannelMsg::ExitStatus {
                        exit_status: status,
                    }) => {
                        exit_status = Some(status);
                    }
                    Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                        exit_signal = Some(format!("{signal_name:?}"));
                    }
                    Some(ChannelMsg::Close) => break,
                    Some(_) => {}
                }
            }

            let _ = channel.close().await;
            Ok(CommandOutput {
                stdout,
                stderr,
                exit_status,
                exit_signal,
            })
        };

        if let Some(limit) = command_timeout {
            timeout(limit, exec_future)
                .await
                .map_err(|_| SshError::Timeout {
                    operation: "remote command execution",
                    timeout_secs: limit.as_secs().max(1),
                })?
        } else {
            exec_future.await
        }
    }

    /// Opens a new session channel on the existing authenticated transport and requests
    /// the named SSH subsystem (for example `"sftp"`), returning a byte stream.
    ///
    /// No additional TCP connection or authentication is performed: the subsystem is
    /// multiplexed over this session's live transport. Honors session cancellation and an
    /// optional `open_timeout`.
    pub async fn open_subsystem_stream(
        &self,
        subsystem: &str,
        open_timeout: Option<Duration>,
    ) -> Result<SubsystemStream, SshError> {
        if subsystem.is_empty()
            || subsystem.len() > 64
            || !subsystem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        {
            return Err(SshError::InvalidTarget(format!(
                "invalid SSH subsystem name {subsystem:?}"
            )));
        }
        self.transport.ensure_connected().await?;
        let cancel = self.cancellation_token();
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }

        let open_future = async {
            let mut channel = self.transport.open_session_channel().await?;
            if let Err(err) = channel.request_subsystem(true, subsystem).await {
                let _ = channel.close().await;
                return Err(SshError::ChannelFailed(format!(
                    "subsystem {subsystem:?} request failed: {err}"
                )));
            }
            // Wait for the explicit server reply so a refused subsystem surfaces as a clean
            // error instead of a protocol timeout later on.
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => break,
                    Some(ChannelMsg::Failure) => {
                        let _ = channel.close().await;
                        return Err(SshError::ChannelFailed(format!(
                            "server refused the {subsystem:?} subsystem"
                        )));
                    }
                    Some(ChannelMsg::Close | ChannelMsg::Eof) | None => {
                        return Err(SshError::ChannelFailed(format!(
                            "channel closed while requesting the {subsystem:?} subsystem"
                        )));
                    }
                    Some(_) => {}
                }
            }
            Ok(channel.into_stream())
        };

        let guarded = async {
            tokio::select! {
                biased;
                () = cancel.cancelled() => Err(SshError::Cancelled),
                res = open_future => res,
            }
        };

        if let Some(limit) = open_timeout {
            timeout(limit, guarded)
                .await
                .map_err(|_| SshError::Timeout {
                    operation: "SSH subsystem channel open",
                    timeout_secs: limit.as_secs().max(1),
                })?
        } else {
            guarded.await
        }
    }

    /// Allocates a remote PTY with `pty_config` and opens an interactive shell session.
    pub async fn open_interactive_shell(
        &self,
        pty_config: PtyConfig,
    ) -> Result<InteractiveShell, SshError> {
        if pty_config.size.cols == 0 || pty_config.size.rows == 0 {
            return Err(SshError::InvalidTarget(format!(
                "invalid PTY size {}x{}",
                pty_config.size.cols, pty_config.size.rows
            )));
        }
        self.transport.ensure_connected().await?;
        let cancel = self.cancellation_token();
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }
        let channel = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(SshError::Cancelled),
            res = self.transport.open_session_channel() => res?,
        };

        for (key, value) in &pty_config.env {
            // Environment forwarding is optional on many OpenSSH servers (`AcceptEnv`);
            // request without requiring reply so non-permitted variables do not abort shell open.
            let _ = channel.set_env(false, key.clone(), value.clone()).await;
        }

        channel
            .request_pty(
                true,
                &pty_config.term,
                u32::from(pty_config.size.cols),
                u32::from(pty_config.size.rows),
                pty_config.pixel_width,
                pty_config.pixel_height,
                &pty_config.modes,
            )
            .await
            .map_err(|err| {
                SshError::ChannelFailed(format!("remote PTY allocation failed: {err}"))
            })?;

        channel.request_shell(true).await.map_err(|err| {
            SshError::ChannelFailed(format!("interactive shell request failed: {err}"))
        })?;

        let (read_half, write_half) = channel.split();
        Ok(InteractiveShell {
            reader: ShellReader {
                read_half,
                cancel: cancel.clone(),
            },
            writer: ShellWriter { write_half, cancel },
            pty_config,
        })
    }

    /// Establishes the full transport: every jump host in order (each verified and
    /// authenticated), then the target over a `direct-tcpip` tunnel through the last hop.
    ///
    /// Each hop gets its own `connect_timeout` budget. Returns the target handle plus the
    /// jump-host handles that must stay alive for the target tunnel to work.
    async fn establish_once(
        &self,
        cancel: &CancellationToken,
    ) -> Result<(ClientHandle, Vec<ClientHandle>), SshError> {
        let jump_count = self.config.jump_hosts.len();
        if self.jump_auth.len() != jump_count {
            return Err(SshError::InvalidTarget(format!(
                "{jump_count} jump hosts configured but {} jump credentials supplied",
                self.jump_auth.len()
            )));
        }
        let timeout_secs = self.config.connect_timeout.as_secs().max(1);
        let mut chain: Vec<ClientHandle> = Vec::with_capacity(jump_count);

        for index in 0..=jump_count {
            let hop = self.hop_endpoint(index);
            let deadline = Instant::now() + self.config.connect_timeout;

            let result = if let Some(previous) = chain.last() {
                // Tunnel to this hop through the previous jump host.
                let open = previous.channel_open_direct_tcpip(
                    hop.hostname.trim(),
                    u32::from(hop.port),
                    "127.0.0.1",
                    0,
                );
                let channel = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(SshError::Cancelled),
                    res = timeout_at(deadline, open) => match res {
                        Ok(Ok(channel)) => Ok(channel),
                        Ok(Err(err)) => Err(SshError::ChannelFailed(format!(
                            "could not open tunnel to {}:{}: {}",
                            hop.hostname,
                            hop.port,
                            SshError::from_russh_error(err, &hop.hostname, hop.port, timeout_secs)
                        ))),
                        Err(_) => Err(SshError::Timeout {
                            operation: "jump host tunnel open",
                            timeout_secs,
                        }),
                    },
                };
                match channel {
                    Ok(channel) => {
                        self.handshake_and_authenticate(
                            channel.into_stream(),
                            &hop,
                            cancel,
                            deadline,
                            timeout_secs,
                        )
                        .await
                    }
                    Err(err) => {
                        // Attribute tunnel failures to the jump host that could not reach
                        // the next hop.
                        let prev_hop = self.hop_endpoint(index - 1);
                        teardown_chain(chain).await;
                        return Err(prev_hop.wrap(err));
                    }
                }
            } else if let Some(proxy_cmd) = self.first_hop_proxy_command(&hop) {
                if cancel.is_cancelled() {
                    Err(SshError::Cancelled)
                } else {
                    match spawn_proxy_command(proxy_cmd, &hop.hostname, hop.port, &hop.username) {
                        Ok((stream, stderr_buf)) => {
                            let res = self
                                .handshake_and_authenticate(
                                    stream,
                                    &hop,
                                    cancel,
                                    deadline,
                                    timeout_secs,
                                )
                                .await;
                            res.map_err(|err| enrich_proxy_error(err, &stderr_buf))
                        }
                        Err(err) => Err(err),
                    }
                }
            } else {
                match self
                    .dial_tcp(&hop.hostname, hop.port, cancel, deadline, timeout_secs)
                    .await
                {
                    Ok(stream) => {
                        self.handshake_and_authenticate(
                            stream,
                            &hop,
                            cancel,
                            deadline,
                            timeout_secs,
                        )
                        .await
                    }
                    Err(err) => Err(err),
                }
            };

            match result {
                Ok(handle) if hop.is_jump() => chain.push(handle),
                Ok(handle) => return Ok((handle, chain)),
                Err(err) => {
                    teardown_chain(chain).await;
                    return Err(hop.wrap(err));
                }
            }
        }
        Err(SshError::NotConnected)
    }

    fn first_hop_proxy_command(&self, hop: &HopEndpoint) -> Option<&str> {
        if hop.is_jump() {
            self.config
                .jump_hosts
                .get(hop.index)
                .and_then(|j| j.proxy_command.as_deref())
        } else {
            self.config.proxy_command.as_deref()
        }
    }

    fn hop_endpoint(&self, index: usize) -> HopEndpoint {
        let jump_count = self.config.jump_hosts.len();
        if let (Some(jump), Some(auth)) =
            (self.config.jump_hosts.get(index), self.jump_auth.get(index))
        {
            HopEndpoint {
                index,
                jump_count,
                host_id: jump.host_id.clone(),
                hostname: jump.hostname.trim().to_owned(),
                port: jump.port,
                username: jump.username.trim().to_owned(),
                auth: Arc::clone(auth),
            }
        } else {
            HopEndpoint {
                index: jump_count,
                jump_count,
                host_id: self.config.host_id.clone(),
                hostname: self.config.hostname.clone(),
                port: self.config.port,
                username: self.config.username.clone(),
                auth: Arc::clone(&self.auth_provider),
            }
        }
    }

    /// Runs the SSH handshake (with host key verification for `hop`) over `stream`, then
    /// authenticates with the hop's provider.
    async fn handshake_and_authenticate<R>(
        &self,
        stream: R,
        hop: &HopEndpoint,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_secs: u64,
    ) -> Result<ClientHandle, SshError>
    where
        R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let is_jump = hop.is_jump();
        let mut russh_config = client::Config {
            keepalive_interval: self.config.keepalive_interval,
            keepalive_max: self.config.keepalive_max,
            inactivity_timeout: self.config.inactivity_timeout,
            channel_buffer_size: self.config.channel_buffer_size,
            nodelay: true,
            ..client::Config::default()
        };
        russh_config.preferred.compression = self.config.compression.algorithms();
        let known = self.verifier.known_algorithms(&hop.hostname, hop.port)?;
        prefer_known_host_keys(russh_config.preferred.key.to_mut(), &known);
        if russh_config.channel_buffer_size == 0 {
            russh_config.channel_buffer_size = DEFAULT_CHANNEL_BUFFER_SIZE;
        }

        // Jump hops get private bookkeeping slots so they never overwrite the target's
        // verified key, liveness flag, or last error.
        let (verified_host_key, transport_alive, last_error) = if is_jump {
            (
                Arc::new(StdRwLock::new(None)),
                Arc::new(StdRwLock::new(false)),
                Arc::new(StdRwLock::new(None)),
            )
        } else {
            (
                Arc::clone(&self.verified_host_key),
                Arc::clone(&self.transport.alive),
                Arc::clone(&self.last_error),
            )
        };

        let prompt_timer = Arc::new(PromptTimer::default());
        let handler = SshClientHandler {
            prompt_timer: Arc::clone(&prompt_timer),
            session_id: self.id.clone(),
            host_id: self.config.host_id.clone(),
            hostname: hop.hostname.clone(),
            port: hop.port,
            timeout_secs,
            verifier: Arc::clone(&self.verifier),
            cancel: cancel.clone(),
            state_tx: self.state_tx.clone(),
            last_error,
            verified_host_key,
            transport_alive,
            events_tx: self.events_tx.clone(),
            is_jump,
            remote_routes: (!is_jump).then(|| self.forwards.remote_routes()),
        };

        let handshake_fut = client::connect_stream(Arc::new(russh_config), stream, handler);
        let mut handle = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(SshError::Cancelled),
            res = prompt_timer.timeout_at(deadline, handshake_fut) => {
                match res {
                    Some(Ok(handle)) => handle,
                    Some(Err(handler_err)) => {
                        return Err(handler_err.into_ssh_error(
                            &hop.hostname,
                            hop.port,
                            timeout_secs,
                        ));
                    }
                    None => {
                        return Err(SshError::Timeout {
                            operation: "SSH handshake",
                            timeout_secs,
                        });
                    }
                }
            }
        };

        let deadline = deadline + prompt_timer.waited().0;

        if !is_jump {
            self.set_state(ConnectionState::Authenticating);
        }
        if let Err(auth_err) = self
            .authenticate_handle(&mut handle, hop, cancel, deadline, timeout_secs)
            .await
        {
            // Explicitly disconnect and drop handle so failed auth releases all sockets/tasks.
            let _ = timeout(
                GRACEFUL_DISCONNECT_TIMEOUT,
                handle.disconnect(Disconnect::ByApplication, "", "en"),
            )
            .await;
            drop(handle);
            return Err(auth_err);
        }

        Ok(handle)
    }

    async fn dial_tcp(
        &self,
        hostname: &str,
        port: u16,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_secs: u64,
    ) -> Result<TcpStream, SshError> {
        let host = hostname.trim();
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);

        let addrs: Vec<SocketAddr> = if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let lookup = tokio::net::lookup_host((unbracketed, port));
            let resolved = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(SshError::Cancelled),
                res = timeout_at(deadline, lookup) => {
                    match res {
                        Ok(Ok(iter)) => iter.collect::<Vec<_>>(),
                        Ok(Err(io_err)) => {
                            return Err(SshError::DnsFailure {
                                host: hostname.to_owned(),
                                reason: io_err.to_string(),
                            });
                        }
                        Err(_) => {
                            return Err(SshError::Timeout {
                                operation: "DNS resolution",
                                timeout_secs,
                            });
                        }
                    }
                }
            };
            if resolved.is_empty() {
                return Err(SshError::DnsFailure {
                    host: hostname.to_owned(),
                    reason: "DNS resolver returned no IP addresses".to_owned(),
                });
            }
            resolved
        };

        let mut last_error: Option<SshError> = None;
        for addr in addrs {
            let connect_fut = TcpStream::connect(addr);
            let res = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(SshError::Cancelled),
                res = timeout_at(deadline, connect_fut) => res,
            };

            match res {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(io_err)) => {
                    last_error = Some(SshError::from_io_error(
                        &io_err,
                        hostname,
                        port,
                        IoPhase::TcpConnect,
                    ));
                }
                Err(_) => {
                    return Err(SshError::Timeout {
                        operation: "TCP connection",
                        timeout_secs,
                    });
                }
            }
        }

        Err(last_error.unwrap_or_else(|| SshError::ConnectionRefused {
            host: hostname.to_owned(),
            port,
        }))
    }

    async fn authenticate_handle(
        &self,
        handle: &mut ClientHandle,
        hop: &HopEndpoint,
        cancel: &CancellationToken,
        deadline: Instant,
        timeout_secs: u64,
    ) -> Result<(), SshError> {
        let target = hop.auth_target();
        let resolved = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(SshError::Cancelled),
            res = timeout_at(deadline, hop.auth.resolve(&target)) => {
                match res {
                    Ok(result) => result?,
                    Err(_) => {
                        return Err(SshError::Timeout {
                            operation: "credential resolution",
                            timeout_secs,
                        });
                    }
                }
            }
        };

        match resolved {
            ResolvedAuth::Password(password) => {
                let password_str = password.as_str().map_err(|_| {
                    SshError::AuthenticationFailed(
                        "password contains invalid UTF-8 bytes".to_owned(),
                    )
                })?;

                let auth_fut = handle.authenticate_password(&hop.username, password_str);
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(SshError::Cancelled),
                    res = timeout_at(deadline, auth_fut) => {
                        match res {
                            Ok(Ok(auth_res)) => auth_res,
                            Ok(Err(err)) => {
                                return Err(SshError::from_russh_error(
                                    err,
                                    &hop.hostname,
                                    hop.port,
                                    timeout_secs,
                                ));
                            }
                            Err(_) => {
                                return Err(SshError::Timeout {
                                    operation: "password authentication",
                                    timeout_secs,
                                });
                            }
                        }
                    }
                };
                evaluate_auth_result(result, MethodKind::Password, "password")
            }
            ResolvedAuth::PublicKey { key, .. } => {
                let hash_alg = if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
                    match timeout(Duration::from_secs(2), handle.best_supported_rsa_hash()).await {
                        Ok(Ok(Some(alg))) => alg,
                        _ => None,
                    }
                } else {
                    None
                };

                let key_with_alg = PrivateKeyWithHashAlg::new(key, hash_alg);
                let auth_fut = handle.authenticate_publickey(&hop.username, key_with_alg);
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(SshError::Cancelled),
                    res = timeout_at(deadline, auth_fut) => {
                        match res {
                            Ok(Ok(auth_res)) => auth_res,
                            Ok(Err(err)) => {
                                return Err(SshError::from_russh_error(
                                    err,
                                    &hop.hostname,
                                    hop.port,
                                    timeout_secs,
                                ));
                            }
                            Err(_) => {
                                return Err(SshError::Timeout {
                                    operation: "public key authentication",
                                    timeout_secs,
                                });
                            }
                        }
                    }
                };
                evaluate_auth_result(result, MethodKind::PublicKey, "publickey")
            }
        }
    }
}

/// Moves the types of already trusted keys to the front, keeping the order otherwise.
fn prefer_known_host_keys(preferred: &mut [Algorithm], known: &[String]) {
    preferred.sort_by_key(|algorithm| {
        // One RSA key serves every RSA signature type and is stored as `ssh-rsa`.
        let key_type = match algorithm {
            Algorithm::Rsa { .. } => "ssh-rsa",
            other => other.as_str(),
        };
        !known.iter().any(|name| name == key_type)
    });
}

/// Gracefully closes jump-host transports, innermost first.
async fn teardown_chain(chain: Vec<ClientHandle>) {
    for handle in chain.into_iter().rev() {
        if !handle.is_closed() {
            let _ = timeout(
                GRACEFUL_DISCONNECT_TIMEOUT,
                handle.disconnect(Disconnect::ByApplication, "client disconnect", "en"),
            )
            .await;
        }
        drop(handle);
    }
}

fn evaluate_auth_result(
    result: AuthResult,
    attempted_kind: MethodKind,
    attempted_label: &str,
) -> Result<(), SshError> {
    match result {
        AuthResult::Success => Ok(()),
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } => {
            if partial_success {
                return Err(SshError::AuthenticationFailed(
                    "server requires additional authentication factor (partial success)".to_owned(),
                ));
            }
            if !remaining_methods.is_empty() && !remaining_methods.contains(&attempted_kind) {
                let available = remaining_methods
                    .iter()
                    .map(|kind| <&str>::from(kind).to_owned())
                    .collect();
                return Err(SshError::UnsupportedAuthentication {
                    requested: attempted_label.to_owned(),
                    available,
                });
            }
            Err(SshError::AuthenticationFailed(format!(
                "{attempted_label} authentication rejected by server"
            )))
        }
    }
}

const fn is_retryable_reconnect_error(err: &SshError) -> bool {
    matches!(
        err,
        SshError::ConnectionRefused { .. }
            | SshError::DnsFailure { .. }
            | SshError::Timeout { .. }
            | SshError::ServerDisconnected { .. }
            | SshError::NetworkInterruption(_)
    )
}

/// Enriches transport-level handshake failures with any stderr emitted by the `ProxyCommand`
/// process while preserving security, auth, and cancellation errors untouched.
fn enrich_proxy_error(err: SshError, stderr: &crate::proxy::ProxyStderrBuffer) -> SshError {
    match &err {
        SshError::NetworkInterruption(_)
        | SshError::ServerDisconnected { .. }
        | SshError::ProtocolError(_) => {
            if let Some(detail) = stderr.snippet() {
                SshError::ProxyCommandFailed(format!("{err} (proxy stderr: {detail})"))
            } else {
                err
            }
        }
        _ => err,
    }
}

impl fmt::Debug for SshSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshSession")
            .field("id", &self.id)
            .field("host_id", &self.config.host_id)
            .field("hostname", &self.config.hostname)
            .field("port", &self.config.port)
            .field("username", &self.config.username)
            .field("state", &self.state())
            .field("last_error", &self.last_error())
            .finish_non_exhaustive()
    }
}
