//! Structured SFTP error type with classification of remote status codes, transport
//! loss, and local filesystem failures.

use russh_sftp::client::error::Error as ClientError;
use russh_sftp::protocol::StatusCode;
use ssh_core::SshError;
use std::io;
use std::path::Path;
use thiserror::Error;

/// Errors returned by SFTP operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SftpError {
    /// Target SSH session is missing, disconnected, or the SFTP channel was lost.
    #[error("SFTP session unavailable: {0}")]
    SessionUnavailable(String),

    /// Remote or local file or directory could not be found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Remote server or local filesystem denied permission for the requested action.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Destination already exists and overwriting was not explicitly confirmed.
    #[error("already exists: {0}")]
    AlreadyExists(String),

    /// Path or file name failed validation (traversal, NUL bytes, separators, length).
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// Operation expected a directory but found another entry type.
    #[error("not a directory: {0}")]
    NotADirectory(String),

    /// Operation expected a regular file but found another entry type.
    #[error("not a regular file: {0}")]
    NotAFile(String),

    /// Operation refused because it would act through a symbolic link.
    #[error("refusing to operate through symbolic link: {0}")]
    SymlinkRefused(String),

    /// Operation was cancelled by the user.
    #[error("operation cancelled")]
    Cancelled,

    /// Remote server did not answer in time.
    #[error("SFTP operation timed out: {0}")]
    Timeout(String),

    /// Server does not support the requested operation.
    #[error("operation not supported by server: {0}")]
    Unsupported(String),

    /// Safety limit (entry count, recursion depth) exceeded.
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),

    /// Local filesystem I/O failure.
    #[error("local I/O error on {path}: {message}")]
    LocalIo {
        /// Local path involved.
        path: String,
        /// Underlying error description.
        message: String,
    },

    /// Generic remote failure reported by the server.
    #[error("remote error: {0}")]
    Remote(String),

    /// Malformed or unexpected protocol traffic.
    #[error("SFTP protocol error: {0}")]
    Protocol(String),
}

impl SftpError {
    /// Returns `true` when the error indicates the SFTP channel or SSH transport is gone,
    /// meaning a cached SFTP client must be discarded and reopened.
    #[must_use]
    pub const fn is_connection_loss(&self) -> bool {
        matches!(self, Self::SessionUnavailable(_))
    }

    /// Short user-facing category label for UI toasts and transfer rows.
    #[must_use]
    pub const fn category(&self) -> &'static str {
        match self {
            Self::SessionUnavailable(_) => "Disconnected",
            Self::NotFound(_) => "Not found",
            Self::PermissionDenied(_) => "Permission denied",
            Self::AlreadyExists(_) => "Already exists",
            Self::InvalidPath(_) => "Invalid path",
            Self::NotADirectory(_) => "Not a directory",
            Self::NotAFile(_) => "Not a file",
            Self::SymlinkRefused(_) => "Symbolic link",
            Self::Cancelled => "Cancelled",
            Self::Timeout(_) => "Timed out",
            Self::Unsupported(_) => "Unsupported",
            Self::LimitExceeded(_) => "Limit exceeded",
            Self::LocalIo { .. } => "Local I/O error",
            Self::Remote(_) => "Remote error",
            Self::Protocol(_) => "Protocol error",
        }
    }

    /// Maps a `russh-sftp` client error into a structured [`SftpError`] with path context.
    #[must_use]
    pub fn from_client(err: ClientError, context: &str) -> Self {
        match err {
            ClientError::Status(status) => {
                Self::from_status(status.status_code, &status.error_message, context)
            }
            ClientError::IO(msg) => Self::SessionUnavailable(format!("{context}: {msg}")),
            ClientError::Timeout => Self::Timeout(context.to_owned()),
            ClientError::Limited(msg) => Self::LimitExceeded(format!("{context}: {msg}")),
            ClientError::UnexpectedPacket => {
                Self::Protocol(format!("{context}: unexpected packet"))
            }
            ClientError::UnexpectedBehavior(msg) => {
                // Channel send/receive failures mean the underlying stream is gone.
                if msg.contains("SendError")
                    || msg.contains("RecvError")
                    || msg == "session closed"
                    || msg == "sender dropped"
                {
                    Self::SessionUnavailable(format!("{context}: SFTP channel closed"))
                } else {
                    Self::Protocol(format!("{context}: {msg}"))
                }
            }
        }
    }

    /// Maps an SFTP status code to a structured error.
    #[must_use]
    pub fn from_status(code: StatusCode, message: &str, context: &str) -> Self {
        match code {
            StatusCode::NoSuchFile => Self::NotFound(context.to_owned()),
            StatusCode::PermissionDenied => Self::PermissionDenied(context.to_owned()),
            StatusCode::OpUnsupported => Self::Unsupported(context.to_owned()),
            StatusCode::NoConnection | StatusCode::ConnectionLost => {
                Self::SessionUnavailable(context.to_owned())
            }
            StatusCode::BadMessage | StatusCode::Eof => {
                Self::Protocol(format!("{context}: {message}"))
            }
            StatusCode::Ok | StatusCode::Failure => {
                if message.is_empty() || message.eq_ignore_ascii_case("failure") {
                    Self::Remote(format!("{context}: operation failed"))
                } else {
                    Self::Remote(format!("{context}: {message}"))
                }
            }
        }
    }

    /// Maps an I/O error produced by a remote SFTP file handle (`AsyncRead`/`AsyncWrite`).
    #[must_use]
    pub fn from_remote_io(err: &io::Error, context: &str) -> Self {
        if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<ClientError>()) {
            return Self::from_client(inner.clone(), context);
        }
        match err.kind() {
            io::ErrorKind::TimedOut => Self::Timeout(context.to_owned()),
            io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof => Self::SessionUnavailable(format!("{context}: {err}")),
            _ => {
                let msg = err.to_string();
                if msg.eq_ignore_ascii_case("permission denied") {
                    Self::PermissionDenied(context.to_owned())
                } else if msg.eq_ignore_ascii_case("no such file") {
                    Self::NotFound(context.to_owned())
                } else {
                    Self::Remote(format!("{context}: {msg}"))
                }
            }
        }
    }

    /// Maps a local filesystem I/O error with path context.
    #[must_use]
    pub fn from_local_io(err: &io::Error, path: &Path) -> Self {
        let display = path.display().to_string();
        match err.kind() {
            io::ErrorKind::NotFound => Self::NotFound(format!("local {display}")),
            io::ErrorKind::PermissionDenied => Self::PermissionDenied(format!("local {display}")),
            io::ErrorKind::AlreadyExists => Self::AlreadyExists(format!("local {display}")),
            _ => Self::LocalIo {
                path: display,
                message: err.to_string(),
            },
        }
    }
}

impl From<SshError> for SftpError {
    fn from(err: SshError) -> Self {
        match err {
            SshError::Cancelled => Self::Cancelled,
            SshError::Timeout { operation, .. } => Self::Timeout(operation.to_owned()),
            other => Self::SessionUnavailable(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::protocol::Status;

    #[test]
    fn status_codes_map_to_structured_errors() {
        let err = |code| {
            SftpError::from_client(
                ClientError::Status(Status {
                    id: 1,
                    status_code: code,
                    error_message: String::new(),
                    language_tag: "en".into(),
                }),
                "/x",
            )
        };
        assert_eq!(
            err(StatusCode::NoSuchFile),
            SftpError::NotFound("/x".into())
        );
        assert_eq!(
            err(StatusCode::PermissionDenied),
            SftpError::PermissionDenied("/x".into())
        );
        assert!(err(StatusCode::ConnectionLost).is_connection_loss());
        assert!(matches!(err(StatusCode::Failure), SftpError::Remote(_)));
        assert!(
            SftpError::from_client(ClientError::UnexpectedBehavior("RecvError: x".into()), "/x")
                .is_connection_loss()
        );
    }

    #[test]
    fn remote_io_errors_unwrap_client_errors() {
        let io_err: io::Error = ClientError::Timeout.into();
        assert_eq!(
            SftpError::from_remote_io(&io_err, "/f"),
            SftpError::Timeout("/f".into())
        );
        let denied = io::Error::other("Permission denied");
        assert_eq!(
            SftpError::from_remote_io(&denied, "/f"),
            SftpError::PermissionDenied("/f".into())
        );
    }
}
