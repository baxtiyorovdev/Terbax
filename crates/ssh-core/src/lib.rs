//! Asynchronous SSH client engine for Terbax powered by `russh` and Tokio.
//!
//! # Architecture
//! - [`SharedRuntime`]: Single shared multi-threaded Tokio runtime reused across all
//!   SSH connections (never creates a runtime per connection and never blocks UI loops).
//! - [`HostKeyVerifier`]: Local `known_hosts` trust store backed by
//!   [`storage::KnownHostsRepository`] with unknown-host confirmation prompts,
//!   changed-host-key MITM warnings (never auto-accepted), and trusted key removal.
//! - [`AuthenticationProvider`]: Extensible credential resolution supporting passwords,
//!   unencrypted keys, and passphrase-protected keys via [`ssh_keys::KeyStore`] or PEM,
//!   while guaranteeing secrets are never exposed in errors or logs. SSH agent keys and
//!   keyboard-interactive questions ([`InteractiveAuthHandler`]) are supported as well.
//! - [`SshSession`]: Individual session lifecycle (TCP, handshake, auth, exec, PTY,
//!   interactive shell, cancellation, graceful disconnect, and reconnection).
//! - [`SshConnectionManager`]: Multi-session coordinator implementing [`SshEngine`].
//! - [`ForwardSpec`] / [`SshSession::start_forward`]: opt-in local, remote, and dynamic
//!   SOCKS5 port forwarding (loopback-only by default, with port conflict detection).
//! - [`JumpHost`]: ProxyJump chains with host key verification and per-hop errors.

mod agent;
mod auth;
mod cancel;
mod error;
mod forwarding;
mod interactive;
mod jump;
mod known_hosts;
mod login;
mod manager;
mod proxy;
mod runtime;
mod session;

pub use agent::{AgentLocation, SshAgent};
pub use auth::{
    AgentAuthProvider, AuthCredentials, AuthTarget, AuthenticationProvider, KeyStoreAuthProvider,
    KeyboardInteractiveAuthProvider, PasswordAuthProvider, PrivateKeyAuthProvider, ResolvedAuth,
};
pub use cancel::CancellationToken;
pub use error::{IoPhase, SshError};
pub use forwarding::{
    DEFAULT_FORWARD_BIND_ADDRESS, ForwardId, ForwardKind, ForwardSpec, ForwardState, ForwardStatus,
    MAX_CONNECTIONS_PER_FORWARD, SOCKS5_HANDSHAKE_TIMEOUT, check_local_port_available,
    parse_bind_address,
};
pub use interactive::{
    ChannelInteractiveAuthHandler, InteractiveAuthHandler, InteractiveAuthQueue,
    InteractiveAuthRequest, InteractivePrompt, PendingInteractiveAuth, RejectInteractiveAuth,
};
pub use jump::{JumpHost, MAX_JUMP_HOSTS, hop_label};
pub use known_hosts::{
    ChannelHostKeyPromptHandler, HostKeyDecision, HostKeyInfo, HostKeyPromptHandler,
    HostKeySecurityWarning, HostKeyStatus, HostKeyVerificationOutcome, HostKeyVerificationRequest,
    HostKeyVerifier, HostKeyWarningSeverity, PendingHostKeyPrompt, RejectUnknownHostHandler,
    format_host_pattern,
};
pub use manager::SshConnectionManager;
pub use proxy::{
    MAX_PROXY_COMMAND_LEN, expand_proxy_command, normalize_proxy_command, validate_proxy_command,
};
pub use runtime::SharedRuntime;
pub use session::{
    CommandOutput, CompressionPreference, ConnectionConfig, ConnectionState,
    DEFAULT_CHANNEL_BUFFER_SIZE, DEFAULT_CONNECT_TIMEOUT, DEFAULT_KEEPALIVE_INTERVAL,
    DEFAULT_KEEPALIVE_MAX, DEFAULT_TERMINAL_TYPE, InteractiveShell, MAX_ENVIRONMENT_VARIABLES,
    PtyConfig, ReconnectPolicy, SessionEvent, SessionInfo, SessionState, ShellEvent, ShellReader,
    ShellWriter, SshSession, SubsystemStream, validate_environment, validate_terminal_type,
};

use crypto::SecretBytes;
use ssh_keys::KeyId;
use std::fmt;
use std::time::Duration;
use storage::HostId;
use terminal_core::TerminalSize;

/// Re-export of `russh::Pty` terminal mode enum for PTY configuration.
pub use russh::Pty as TerminalPtyMode;

/// Re-export of `russh::Sig` signal enum for interactive shell signaling.
pub use russh::Sig as RemoteSignal;

/// Unique identifier for an active or historical SSH session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub String);

/// Authentication strategy requested via [`ConnectionRequest`].
#[derive(Clone, PartialEq, Eq)]
pub enum AuthMethod {
    /// Authenticate with a managed private key from `ssh-keys` (with optional passphrase).
    PublicKey {
        /// Managed key identifier.
        key_id: KeyId,
        /// Optional passphrase for passphrase-protected keys.
        passphrase: Option<SecretBytes>,
    },
    /// Authenticate using a supplied password wrapped in zeroizing [`SecretBytes`].
    Password(SecretBytes),
    /// Placeholder indicating interactive password entry is required before connecting.
    PasswordPrompt,
    /// Authenticate with the keys of the SSH agent on this computer.
    Agent,
}

impl fmt::Debug for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKey { key_id, passphrase } => f
                .debug_struct("AuthMethod::PublicKey")
                .field("key_id", key_id)
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::Password(_) => f.write_str("AuthMethod::Password([REDACTED])"),
            Self::PasswordPrompt => f.write_str("AuthMethod::PasswordPrompt"),
            Self::Agent => f.write_str("AuthMethod::Agent"),
        }
    }
}

/// Target endpoint and authentication intent for opening an SSH connection via [`SshEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequest {
    /// Optional saved host ID from `storage`.
    pub host_id: Option<HostId>,
    /// Hostname or IP address.
    pub hostname: String,
    /// TCP port.
    pub port: u16,
    /// Remote account username.
    pub username: String,
    /// Selected authentication strategy.
    pub auth: AuthMethod,
    /// Requested initial PTY size for interactive shells.
    pub initial_terminal_size: TerminalSize,
    /// Optional connection timeout override.
    pub connect_timeout: Option<Duration>,
    /// Optional OpenSSH-style `ProxyCommand` used as transport instead of direct TCP.
    pub proxy_command: Option<String>,
}

/// High-level non-blocking service interface for managing SSH connections.
pub trait SshEngine: Send + Sync {
    /// Lists currently tracked sessions.
    fn list_sessions(&self) -> Vec<SessionInfo>;

    /// Initiates a new SSH session asynchronously and returns its [`SessionId`].
    fn connect(&self, request: ConnectionRequest) -> Result<SessionId, SshError>;

    /// Initiates graceful disconnect for an active SSH session.
    fn disconnect(&self, session_id: &SessionId) -> Result<(), SshError>;
}
