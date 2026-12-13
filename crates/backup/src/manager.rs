//! [`BackupManager`]: the concrete offline backup service, plus safe file helpers.

use crate::archive::{ArchiveInfo, BackupArchive, inspect_archive, open_archive};
use crate::export::{ExportOptions, ExportedBackup, build_export};
use crate::format::{ArchiveLimits, validate_backup_file_name};
use crate::restore::{
    ImportPreview, RestoreProgress, RestoreReport, RestoreSelection, build_preview, execute_restore,
};
use crate::store::RestoreStore;
use crate::{BackupError, BackupService};
use crypto::SecretBytes;
use platform::SecureSecretStore;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

/// Offline backup service: exports `.sshx` archives from local storage and restores them
/// atomically. Works entirely without network access.
pub struct BackupManager {
    store: Arc<dyn RestoreStore>,
    secret_store: Option<Arc<dyn SecureSecretStore>>,
    limits: ArchiveLimits,
    generator: String,
}

impl fmt::Debug for BackupManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupManager")
            .field("secret_store", &self.secret_store.is_some())
            .field("limits", &self.limits)
            .field("generator", &self.generator)
            .finish_non_exhaustive()
    }
}

impl BackupManager {
    /// Creates a manager over `store`. `secret_store` is required only for exporting or
    /// restoring private keys.
    #[must_use]
    pub fn new(
        store: Arc<dyn RestoreStore>,
        secret_store: Option<Arc<dyn SecureSecretStore>>,
    ) -> Self {
        Self {
            store,
            secret_store,
            limits: ArchiveLimits::default(),
            generator: format!("Terbax {}", env!("CARGO_PKG_VERSION")),
        }
    }

    /// Overrides archive reading limits.
    #[must_use]
    pub fn with_limits(mut self, limits: ArchiveLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Overrides the generator string written into manifests.
    #[must_use]
    pub fn with_generator(mut self, generator: impl Into<String>) -> Self {
        self.generator = generator.into();
        self
    }

    /// Active reading limits.
    #[must_use]
    pub fn limits(&self) -> ArchiveLimits {
        self.limits
    }
}

impl BackupService for BackupManager {
    fn export(&self, options: &ExportOptions) -> Result<ExportedBackup, BackupError> {
        let state = self.store.load_state()?;
        build_export(
            &state,
            self.secret_store.as_deref(),
            options,
            &self.generator,
        )
    }

    fn inspect(&self, bytes: &[u8]) -> Result<ArchiveInfo, BackupError> {
        inspect_archive(bytes, &self.limits)
    }

    fn open(
        &self,
        bytes: &[u8],
        password: Option<&SecretBytes>,
    ) -> Result<BackupArchive, BackupError> {
        open_archive(bytes, password, &self.limits)
    }

    fn preview(&self, archive: &BackupArchive) -> Result<ImportPreview, BackupError> {
        let local = self.store.load_state()?;
        Ok(build_preview(archive, &local))
    }

    fn restore_with_progress(
        &self,
        archive: &BackupArchive,
        selection: &RestoreSelection,
        progress: &mut dyn FnMut(RestoreProgress) -> ControlFlow<()>,
    ) -> Result<RestoreReport, BackupError> {
        execute_restore(
            archive,
            selection,
            self.store.as_ref(),
            self.secret_store.as_deref(),
            progress,
        )
    }

    fn limits(&self) -> ArchiveLimits {
        self.limits
    }
}

/// Reads a `.sshx` file after validating its extension and size (before reading it).
pub fn read_backup_file(path: &Path, limits: &ArchiveLimits) -> Result<Vec<u8>, BackupError> {
    validate_backup_file_name(path)?;
    let file = File::open(path)
        .map_err(|err| BackupError::Io(format!("cannot open `{}`: {err}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|err| BackupError::Io(format!("cannot stat `{}`: {err}", path.display())))?;
    if !meta.is_file() {
        return Err(BackupError::Io(format!(
            "`{}` is not a regular file",
            path.display()
        )));
    }
    if meta.len() > limits.max_archive_bytes {
        return Err(BackupError::LimitExceeded(format!(
            "file is {} bytes; the maximum is {} bytes",
            meta.len(),
            limits.max_archive_bytes
        )));
    }
    let mut bytes = Vec::new();
    file.take(limits.max_archive_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| BackupError::Io(format!("cannot read `{}`: {err}", path.display())))?;
    if bytes.len() as u64 > limits.max_archive_bytes {
        return Err(BackupError::LimitExceeded(
            "file grew beyond the maximum size while reading".to_owned(),
        ));
    }
    Ok(bytes)
}

/// Writes a `.sshx` file atomically (temporary file + rename, owner-only permissions).
///
/// An existing file is only replaced when `overwrite_confirmed` is `true`.
pub fn write_backup_file(
    path: &Path,
    bytes: &[u8],
    overwrite_confirmed: bool,
) -> Result<(), BackupError> {
    validate_backup_file_name(path)?;
    if path.exists() && !overwrite_confirmed {
        return Err(BackupError::FileExists(path.display().to_string()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(BackupError::Io(format!(
            "folder `{}` does not exist",
            parent.display()
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.sshx");
    let suffix = crypto::random_bytes(6)
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>())
        .unwrap_or_else(|_| "tmp".to_owned());
    let tmp_path = parent.join(format!(".{file_name}.{suffix}.part"));

    let write = || -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
    };
    write().map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        BackupError::Io(format!("cannot write `{}`: {err}", path.display()))
    })
}
