//! SFTP file manager engine for Terbax.
//!
//! - [`RemotePath`] / [`validate_file_name`]: validated, normalized remote paths that
//!   can never traverse above `/` or smuggle separators through file names.
//! - [`SftpClient`]: one `sftp` subsystem channel multiplexed over an existing,
//!   authenticated `ssh-core` [`ssh_core::SshSession`] (no extra TCP connection or auth).
//! - [`SftpManager`]: caches one channel per SSH session (reopened only after channel
//!   loss or SSH reconnect) and runs a bounded, cancellable transfer queue.
//! - [`upload_file`] / [`download_file`]: streaming transfers with bounded buffers,
//!   exclusive temporary files, atomic commit, and explicit [`OverwritePolicy`].
//! - [`list_local_dir`] / [`safe_local_child`]: local pane listing and traversal-safe
//!   download destinations.
//!
//! The SFTP protocol itself is provided by `russh-sftp`, which operates on any
//! `AsyncRead + AsyncWrite` stream and is therefore independent of the `russh` version
//! used by `ssh-core`.

mod client;
mod error;
mod local;
mod manager;
mod model;
mod path;
mod transfer;

pub use client::{RemoveSummary, SftpClient, SftpConfig};
pub use error::SftpError;
pub use local::{
    LocalEntry, MAX_LOCAL_LISTING_ENTRIES, list_local_dir, safe_local_child,
    validate_local_file_name,
};
pub use manager::{SftpManager, TransferHandle};
pub use model::{
    EntryKind, FileCategory, RemoteEntry, format_octal_permissions, format_permissions,
    format_size, parse_octal_permissions, sort_entries_dirs_first,
};
pub use path::{
    Breadcrumb, MAX_FILE_NAME_LEN, MAX_REMOTE_PATH_LEN, RemotePath, validate_file_name,
};
pub use transfer::{
    OverwritePolicy, TransferControl, TransferDirection, TransferId, TransferNotifyFn,
    TransferProgress, TransferState, download_dir, download_file, upload_dir, upload_file,
};
