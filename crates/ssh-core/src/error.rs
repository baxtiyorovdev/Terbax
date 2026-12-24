//! Structured SSH transport, host verification, authentication, and session errors.
//!
//! # Security Invariant
//! Error messages and `Debug` representations MUST NEVER include raw passwords,
//! passphrases, or private key material.

use std::io;
use thiserror::Error;

/// Transport phase used to classify low-level [`io::Error`] failures accurately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoPhase {
    /// DNS hostname resolution.
    Dns,
    /// TCP socket connection establishment.
    TcpConnect,
    /// Active SSH handshake or session transport I/O.
    Transport,
}

/// Errors produced by SSH connection management, verification, authentication, and channels.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SshError {
    /// Connection endpoint parameters (hostname, port, username) were invalid.
    #[error("invalid SSH connection target: {0}")]
    InvalidTarget(String),

    /// Remote endpoint actively refused the TCP connection.
    #[error("connection refused by {host}:{port}")]
    ConnectionRefused {
        /// Target hostname or IP address.
        host: String,
        /// Target TCP port.
        port: u16,
    },

    /// Hostname DNS resolution failed.
    #[error("DNS lookup failed for `{host}`: {reason}")]
    DnsFailure {
        /// Target hostname that failed to resolve.
        host: String,
        /// Sanitized resolver error message.
        reason: String,
    },

    /// Authentication was rejected by the remote server.
    #[error("SSH authentication failed: {0}")]
    AuthenticationFailed(String),

    /// Requested authentication method is not supported by the server or client.
    #[error("unsupported SSH authentication method `{requested}`")]
    UnsupportedAuthentication {
        /// Authentication method requested by the client.
        requested: String,
        /// Methods advertised as remaining by the remote server, if known.
        available: Vec<String>,
    },

    /// Remote host key was unknown and was not explicitly confirmed by the user.
    #[error(
        "unknown SSH host key for {host} ({algorithm}, {fingerprint}); user confirmation required"
    )]
    UnknownHostKey {
        /// Canonical host pattern (`host` or `[host]:port`).
        host: String,
        /// Presented host key algorithm.
        algorithm: String,
        /// Presented SHA-256 host key fingerprint.
        fingerprint: String,
    },

    /// Remote host key did not match the previously trusted fingerprint (possible MITM).
    #[error(
        "SECURITY WARNING: remote host key for {host} ({algorithm}) has changed! Expected {expected_fingerprint}, received {presented_fingerprint}. Connection aborted; remove the old trusted host key manually only after verifying the change."
    )]
    HostKeyChanged {
        /// Canonical host pattern (`host` or `[host]:port`).
        host: String,
        /// Presented host key algorithm.
        algorithm: String,
        /// Previously trusted SHA-256 fingerprint.
        expected_fingerprint: String,
        /// Newly presented SHA-256 fingerprint.
        presented_fingerprint: String,
    },

    /// Remote host key was malformed or failed cryptographic verification.
    #[error("invalid SSH host key for {host}: {reason}")]
    InvalidHostKey {
        /// Canonical host pattern or hostname.
        host: String,
        /// Diagnostic reason.
        reason: String,
    },

    /// Remote host key was rejected during handshake verification.
    #[error("host key verification failed for {host}")]
    HostKeyRejected {
        /// Canonical host pattern or hostname.
        host: String,
    },

    /// Network, handshake, authentication, or command operation timed out.
    #[error("SSH {operation} timed out after {timeout_secs}s")]
    Timeout {
        /// Name of the operation that timed out.
        operation: &'static str,
        /// Timeout threshold in seconds.
        timeout_secs: u64,
    },

    /// Remote SSH server closed or disconnected the session.
    #[error("SSH server disconnected: {reason}")]
    ServerDisconnected {
        /// Server disconnect reason or description.
        reason: String,
    },

    /// Network connection was interrupted unexpectedly (reset, EOF, unreachable).
    #[error("network connection interrupted: {0}")]
    NetworkInterruption(String),

    /// Connection attempt or operation was cancelled by the caller.
    #[error("SSH operation cancelled")]
    Cancelled,

    /// Managed or raw private key could not be loaded or parsed.
    #[error("failed to load SSH private key: {0}")]
    KeyLoadFailed(String),

    /// The SSH agent is missing, empty, or refused to sign.
    #[error("SSH agent: {0}")]
    Agent(String),

    /// Private key is encrypted and requires a passphrase to unlock.
    #[error("passphrase required to unlock encrypted SSH private key")]
    PassphraseRequired,

    /// Supplied passphrase could not decrypt the SSH private key.
    #[error("invalid passphrase for encrypted SSH private key")]
    InvalidPassphrase,

    /// Failed to open or operate an SSH channel, PTY, shell, or exec request.
    #[error("SSH channel error: {0}")]
    ChannelFailed(String),

    /// SSH protocol or key-exchange failure.
    #[error("SSH protocol error: {0}")]
    ProtocolError(String),

    /// Operation attempted against a session that is not currently connected.
    #[error("SSH session is not connected")]
    NotConnected,

    /// Target session ID was not found in [`crate::SshConnectionManager`].
    #[error("SSH session not found: {0}")]
    SessionNotFound(String),

    /// Known-hosts or backing repository persistence error.
    #[error("SSH storage error: {0}")]
    StorageError(String),

    /// Shared Tokio runtime could not be initialized or accessed.
    #[error("SSH async runtime error: {0}")]
    RuntimeError(String),

    /// A specific hop of a ProxyJump chain failed (jump host or final target).
    ///
    /// `cause` carries the underlying structured error so security failures (for example a
    /// changed host key on a bastion) keep their exact classification.
    #[error("{hop_label} ({host}:{port}) failed: {cause}")]
    HopFailed {
        /// Zero-based hop index (`0` = first jump host; `jump_count` = final target).
        hop: usize,
        /// Human-readable hop label such as `jump host 1 of 2` or `target`.
        hop_label: String,
        /// Hop hostname.
        host: String,
        /// Hop port.
        port: u16,
        /// Underlying error at this hop.
        cause: Box<SshError>,
    },

    /// A port-forwarding specification was invalid (ports, addresses, or exposure policy).
    #[error("invalid port forward: {0}")]
    InvalidForward(String),

    /// A forwarding listener could not bind because the address/port is already in use.
    #[error("port conflict on {bind_address}:{port}: {reason}")]
    PortConflict {
        /// Bind address (local for local/dynamic forwards, remote for remote forwards).
        bind_address: String,
        /// Conflicting port.
        port: u16,
        /// Description of the conflict.
        reason: String,
    },

    /// Port-forwarding runtime failure (bind error, server refusal, tunnel failure).
    #[error("port forwarding failed: {0}")]
    ForwardingFailed(String),

    /// Requested port forward is not tracked on this session.
    #[error("port forward not found: {0}")]
    ForwardNotFound(String),

    /// Configured `ProxyCommand` failed to start or terminated before handshake completed.
    #[error("SSH ProxyCommand failed: {0}")]
    ProxyCommandFailed(String),
}

impl SshError {
    /// Returns the innermost error, unwrapping [`SshError::HopFailed`] layers.
    #[must_use]
    pub fn root_cause(&self) -> &Self {
        let mut current = self;
        while let Self::HopFailed { cause, .. } = current {
            current = cause;
        }
        current
    }

    /// Whether the connection may work again later without the user doing anything: the network
    /// or the server is unavailable, but nothing was refused for security reasons.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self.root_cause() {
            Self::ConnectionRefused { .. }
            | Self::DnsFailure { .. }
            | Self::Timeout { .. }
            | Self::ServerDisconnected { .. }
            | Self::NetworkInterruption(_)
            | Self::ProxyCommandFailed(_) => true,
            // A jump host is reachable, but the next server is not.
            Self::ChannelFailed(_) => matches!(self, Self::HopFailed { .. }),
            _ => false,
        }
    }

    /// Wraps `self` with ProxyJump hop context (idempotent: an already-wrapped error is
    /// returned unchanged so the innermost failing hop is reported).
    #[must_use]
    pub fn at_hop(self, hop: usize, hop_label: String, host: &str, port: u16) -> Self {
        match self {
            already @ Self::HopFailed { .. } => already,
            Self::Cancelled => Self::Cancelled,
            other => Self::HopFailed {
                hop,
                hop_label,
                host: host.to_owned(),
                port,
                cause: Box::new(other),
            },
        }
    }

    /// Classifies a standard [`io::Error`] into a structured [`SshError`].
    #[must_use]
    pub fn from_io_error(err: &io::Error, host: &str, port: u16, phase: IoPhase) -> Self {
        match err.kind() {
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused {
                host: host.to_owned(),
                port,
            },
            io::ErrorKind::TimedOut => Self::Timeout {
                operation: match phase {
                    IoPhase::Dns => "DNS lookup",
                    IoPhase::TcpConnect => "TCP connection",
                    IoPhase::Transport => "network I/O",
                },
                timeout_secs: 0,
            },
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected => Self::NetworkInterruption(err.to_string()),
            _ => {
                let message = err.to_string();
                let lower = message.to_ascii_lowercase();
                if phase == IoPhase::Dns || looks_like_dns_error(&lower) {
                    Self::DnsFailure {
                        host: host.to_owned(),
                        reason: message,
                    }
                } else {
                    Self::NetworkInterruption(message)
                }
            }
        }
    }

    /// Maps a [`russh::Error`] into a structured [`SshError`] without exposing any secrets.
    #[must_use]
    pub fn from_russh_error(err: russh::Error, host: &str, port: u16, timeout_secs: u64) -> Self {
        match err {
            russh::Error::Disconnect | russh::Error::HUP => Self::ServerDisconnected {
                reason: "remote server closed the SSH connection".to_owned(),
            },
            russh::Error::ConnectionTimeout => Self::Timeout {
                operation: "SSH connection",
                timeout_secs,
            },
            russh::Error::KeepaliveTimeout => Self::NetworkInterruption(
                "SSH keepalive timeout: remote host stopped responding".to_owned(),
            ),
            russh::Error::InactivityTimeout => Self::Timeout {
                operation: "SSH session inactivity",
                timeout_secs,
            },
            russh::Error::Elapsed(_) => Self::Timeout {
                operation: "SSH operation",
                timeout_secs,
            },
            russh::Error::UnknownKey => Self::HostKeyRejected {
                host: host.to_owned(),
            },
            russh::Error::WrongServerSig => Self::InvalidHostKey {
                host: host.to_owned(),
                reason: "server host key signature verification failed".to_owned(),
            },
            russh::Error::KeyChanged { .. } => Self::InvalidHostKey {
                host: host.to_owned(),
                reason: "server host key changed".to_owned(),
            },
            russh::Error::NotAuthenticated | russh::Error::NoAuthMethod => {
                Self::AuthenticationFailed("server rejected authentication".to_owned())
            }
            russh::Error::UnsupportedAuthMethod => Self::UnsupportedAuthentication {
                requested: "requested method".to_owned(),
                available: Vec::new(),
            },
            russh::Error::IO(io_err) => {
                Self::from_io_error(&io_err, host, port, IoPhase::Transport)
            }
            russh::Error::ChannelOpenFailure(reason) => {
                Self::ChannelFailed(format!("server refused to open channel: {reason:?}"))
            }
            russh::Error::WrongChannel => Self::ChannelFailed("SSH channel is not open".to_owned()),
            russh::Error::RequestDenied => {
                Self::ChannelFailed("remote server denied channel request".to_owned())
            }
            russh::Error::SendError => {
                Self::NetworkInterruption("SSH session channel closed".to_owned())
            }
            russh::Error::CouldNotReadKey | russh::Error::Keys(_) => {
                Self::KeyLoadFailed("failed to decode SSH key material".to_owned())
            }
            russh::Error::Version
            | russh::Error::KexInit
            | russh::Error::Kex
            | russh::Error::UnknownAlgo
            | russh::Error::NoCommonAlgo { .. }
            | russh::Error::PacketAuth
            | russh::Error::DecryptionError
            | russh::Error::Inconsistent
            | russh::Error::PacketSize(_)
            | russh::Error::StrictKeyExchangeViolation { .. } => {
                Self::ProtocolError(err.to_string())
            }
            other => Self::ProtocolError(other.to_string()),
        }
    }
}

fn looks_like_dns_error(lower: &str) -> bool {
    lower.contains("failed to lookup address")
        || lower.contains("no such host")
        || lower.contains("name or service not known")
        || lower.contains("nodename nor servname")
        || lower.contains("temporary failure in name resolution")
        || lower.contains("dns")
        || lower.contains("getaddrinfo")
        || lower.contains("host not found")
}
