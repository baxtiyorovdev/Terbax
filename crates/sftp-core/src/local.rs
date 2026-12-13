//! Local filesystem helpers for the dual-pane file manager: directory listing and
//! traversal-safe construction of download destinations.
//!
//! Remote file names are attacker-controlled (a malicious server can return any bytes in
//! a directory listing), so they are never joined onto local paths without validation:
//! [`safe_local_child`] accepts exactly one plain component and rejects separators,
//! `.`/`..`, NUL/control characters, and Windows-reserved names.

use crate::error::SftpError;
use crate::model::{EntryKind, FileCategory, sort_entries_dirs_first};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Upper bound on entries returned for a single local directory listing.
pub const MAX_LOCAL_LISTING_ENTRIES: usize = 100_000;

/// Metadata for a single local directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEntry {
    /// Entry file name (lossy UTF-8 for display).
    pub name: String,
    /// Full local path.
    pub path: PathBuf,
    /// Entry classification (symlinks are not followed).
    pub kind: EntryKind,
    /// For symlinks: the kind of the link target when it resolves.
    pub link_target_kind: Option<EntryKind>,
    /// Size in bytes for regular files.
    pub size: Option<u64>,
    /// POSIX mode bits on Unix.
    pub mode: Option<u32>,
    /// Last modification time as Unix seconds.
    pub modified: Option<i64>,
}

impl LocalEntry {
    /// Returns `true` if the entry is a directory or a symlink resolving to a directory.
    #[must_use]
    pub fn is_navigable_dir(&self) -> bool {
        self.kind == EntryKind::Directory
            || (self.kind == EntryKind::Symlink
                && self.link_target_kind == Some(EntryKind::Directory))
    }

    /// Detects the coarse [`FileCategory`] for icons and labels.
    #[must_use]
    pub fn category(&self) -> FileCategory {
        FileCategory::detect(&self.name, self.kind, self.mode)
    }
}

fn kind_of(file_type: fs::FileType) -> EntryKind {
    if file_type.is_symlink() {
        EntryKind::Symlink
    } else if file_type.is_dir() {
        EntryKind::Directory
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.mode())
}

#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Lists a local directory without following symlinks for entry classification.
///
/// Entries are sorted directories-first. Unreadable individual entries are skipped.
pub fn list_local_dir(dir: &Path) -> Result<Vec<LocalEntry>, SftpError> {
    let meta = fs::metadata(dir).map_err(|e| SftpError::from_local_io(&e, dir))?;
    if !meta.is_dir() {
        return Err(SftpError::NotADirectory(format!("local {}", dir.display())));
    }
    let reader = fs::read_dir(dir).map_err(|e| SftpError::from_local_io(&e, dir))?;
    let mut entries = Vec::new();
    for item in reader {
        let Ok(item) = item else { continue };
        if entries.len() >= MAX_LOCAL_LISTING_ENTRIES {
            break;
        }
        let path = item.path();
        let Ok(lmeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let kind = kind_of(lmeta.file_type());
        let link_target_kind = if kind == EntryKind::Symlink {
            fs::metadata(&path).ok().map(|m| kind_of(m.file_type()))
        } else {
            None
        };
        let modified = lmeta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok());
        entries.push(LocalEntry {
            name: item.file_name().to_string_lossy().into_owned(),
            path,
            kind,
            link_target_kind,
            size: (kind == EntryKind::File).then_some(lmeta.len()),
            mode: mode_of(&lmeta),
            modified,
        });
    }
    sort_entries_dirs_first(&mut entries, LocalEntry::is_navigable_dir, |e| {
        e.name.as_str()
    });
    Ok(entries)
}

#[cfg(windows)]
fn windows_name_violation(name: &str) -> Option<&'static str> {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if name
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Some("contains a character reserved on Windows");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Some("ends with a dot or space");
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        return Some("is a reserved Windows device name");
    }
    None
}

#[cfg(not(windows))]
const fn windows_name_violation(_name: &str) -> Option<&'static str> {
    None
}

/// Validates that `name` is safe to use as a single local file-name component.
pub fn validate_local_file_name(name: &str) -> Result<(), SftpError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(SftpError::InvalidPath(format!(
            "local file name {name:?} is not allowed"
        )));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(SftpError::InvalidPath(format!(
            "local file name contains a path separator: {name:?}"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(SftpError::InvalidPath(
            "local file name contains control characters".to_owned(),
        ));
    }
    if name.len() > crate::path::MAX_FILE_NAME_LEN {
        return Err(SftpError::InvalidPath(
            "local file name is too long".to_owned(),
        ));
    }
    if let Some(reason) = windows_name_violation(name) {
        return Err(SftpError::InvalidPath(format!(
            "local file name {name:?} {reason}"
        )));
    }
    // Defense in depth: the name must parse as exactly one normal path component.
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SftpError::InvalidPath(format!(
            "local file name {name:?} is not a single path component"
        ))),
    }
}

/// Joins a validated single-component `name` onto local directory `dir`.
///
/// Guarantees the resulting path's parent is exactly `dir`, preventing local path
/// traversal from untrusted (server-provided) names.
pub fn safe_local_child(dir: &Path, name: &str) -> Result<PathBuf, SftpError> {
    validate_local_file_name(name)?;
    let child = dir.join(name);
    if child.parent() != Some(dir) {
        return Err(SftpError::InvalidPath(format!(
            "local path {} escapes {}",
            child.display(),
            dir.display()
        )));
    }
    Ok(child)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_separator_names() {
        let dir = Path::new("/tmp/downloads");
        assert_eq!(
            safe_local_child(dir, "report.pdf").unwrap(),
            dir.join("report.pdf")
        );
        for bad in [
            "",
            ".",
            "..",
            "../etc/passwd",
            "a/b",
            "a\\b",
            "evil\0",
            "line\nbreak",
            "/etc/passwd",
        ] {
            assert!(
                safe_local_child(dir, bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn lists_directory_without_following_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join("sub")).unwrap();
        fs::write(tmp.path().join("b.txt"), b"hello").unwrap();
        fs::write(tmp.path().join("A.rs"), b"fn main() {}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path().join("sub"), tmp.path().join("link")).unwrap();

        let entries = list_local_dir(tmp.path()).unwrap();
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        #[cfg(unix)]
        assert_eq!(names, ["link", "sub", "A.rs", "b.txt"]);
        #[cfg(not(unix))]
        assert_eq!(names, ["sub", "A.rs", "b.txt"]);
        let b = entries.iter().find(|e| e.name == "b.txt").unwrap();
        assert_eq!(b.size, Some(5));
        assert_eq!(b.category(), FileCategory::Text);
        #[cfg(unix)]
        {
            let link = entries.iter().find(|e| e.name == "link").unwrap();
            assert_eq!(link.kind, EntryKind::Symlink);
            assert!(link.is_navigable_dir());
        }
        assert!(list_local_dir(&tmp.path().join("b.txt")).is_err());
        assert!(matches!(
            list_local_dir(&tmp.path().join("missing")),
            Err(SftpError::NotFound(_))
        ));
    }
}
