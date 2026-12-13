//! Validated, normalized remote POSIX paths and file-name validation.
//!
//! Every remote path handled by Terbax is absolute and lexically normalized: `.` and
//! empty components are removed and `..` is resolved without ever escaping `/`. File
//! names used to build child paths must be a single component, so a malicious server
//! listing (or user input) can never smuggle `../` traversal or embedded separators.

use crate::error::SftpError;
use std::fmt;

/// Maximum accepted remote path length in bytes (matches common `PATH_MAX`).
pub const MAX_REMOTE_PATH_LEN: usize = 4096;

/// Maximum accepted single file-name length in bytes (matches common `NAME_MAX`).
pub const MAX_FILE_NAME_LEN: usize = 255;

/// Canonical absolute UTF-8 POSIX path on a remote SFTP host.
///
/// Construct with [`RemotePath::parse`], [`RemotePath::root`], or [`RemotePath::join`];
/// the inner string is guaranteed to be absolute, normalized, and free of NUL bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RemotePath(String);

/// A single breadcrumb segment for path navigation UIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breadcrumb {
    /// Display label (`/` for the root segment, otherwise the component name).
    pub label: String,
    /// Absolute path the segment navigates to.
    pub path: RemotePath,
}

impl RemotePath {
    /// Returns the remote filesystem root `/`.
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    /// Parses and normalizes an absolute remote path.
    ///
    /// Rejects relative paths, NUL bytes, over-long paths, and `..` components that would
    /// climb above `/`.
    pub fn parse(raw: &str) -> Result<Self, SftpError> {
        if raw.is_empty() {
            return Err(SftpError::InvalidPath("remote path is empty".to_owned()));
        }
        if !raw.starts_with('/') {
            return Err(SftpError::InvalidPath(format!(
                "remote path must be absolute: {raw:?}"
            )));
        }
        Self::root().resolve(raw)
    }

    /// Resolves user `input` relative to `self` (absolute input replaces it entirely).
    ///
    /// `..` is resolved lexically and may not climb above `/`.
    pub fn resolve(&self, input: &str) -> Result<Self, SftpError> {
        let input = input.trim_end_matches('\n');
        if input.is_empty() {
            return Err(SftpError::InvalidPath("remote path is empty".to_owned()));
        }
        if input.len() > MAX_REMOTE_PATH_LEN {
            return Err(SftpError::InvalidPath(format!(
                "remote path exceeds {MAX_REMOTE_PATH_LEN} bytes"
            )));
        }
        if input.contains('\0') {
            return Err(SftpError::InvalidPath(
                "remote path contains a NUL byte".to_owned(),
            ));
        }

        let mut components: Vec<&str> = if input.starts_with('/') {
            Vec::new()
        } else {
            self.components().collect()
        };
        for part in input.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if components.pop().is_none() {
                        return Err(SftpError::InvalidPath(format!(
                            "path escapes the filesystem root: {input:?}"
                        )));
                    }
                }
                name => {
                    if name.len() > MAX_FILE_NAME_LEN {
                        return Err(SftpError::InvalidPath(format!(
                            "path component exceeds {MAX_FILE_NAME_LEN} bytes"
                        )));
                    }
                    components.push(name);
                }
            }
        }
        let joined = if components.is_empty() {
            "/".to_owned()
        } else {
            let mut s = String::with_capacity(input.len() + 1);
            for c in components {
                s.push('/');
                s.push_str(c);
            }
            s
        };
        if joined.len() > MAX_REMOTE_PATH_LEN {
            return Err(SftpError::InvalidPath(format!(
                "remote path exceeds {MAX_REMOTE_PATH_LEN} bytes"
            )));
        }
        Ok(Self(joined))
    }

    /// Returns the normalized absolute path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when this is the filesystem root `/`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Iterates over the path components (excluding the root).
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/').filter(|c| !c.is_empty())
    }

    /// Returns the final component, or `None` for `/`.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            self.0.rsplit('/').next()
        }
    }

    /// Returns the parent directory, or `None` for `/`.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) | None => Some(Self::root()),
            Some(idx) => Some(Self(self.0[..idx].to_owned())),
        }
    }

    /// Joins a single, strictly validated file name (see [`validate_file_name`]).
    ///
    /// Use this for names supplied by the user (new folder, rename, upload target).
    pub fn join(&self, name: &str) -> Result<Self, SftpError> {
        validate_file_name(name)?;
        Ok(self.join_unchecked_component(name))
    }

    /// Joins a directory-listing name received from the server.
    ///
    /// Applies the structural checks that prevent traversal (no separators, NUL, `.`, `..`)
    /// but tolerates unusual characters that legitimately exist on remote filesystems.
    pub fn join_listed(&self, name: &str) -> Result<Self, SftpError> {
        validate_component_structure(name)?;
        Ok(self.join_unchecked_component(name))
    }

    fn join_unchecked_component(&self, name: &str) -> Self {
        if self.is_root() {
            Self(format!("/{name}"))
        } else {
            Self(format!("{}/{name}", self.0))
        }
    }

    /// Returns `true` if `self` is `other` or an ancestor directory of `other`.
    #[must_use]
    pub fn contains(&self, other: &Self) -> bool {
        if self.is_root() {
            return true;
        }
        other.0 == self.0
            || (other.0.starts_with(&self.0) && other.0.as_bytes().get(self.0.len()) == Some(&b'/'))
    }

    /// Builds breadcrumb segments from `/` down to this path.
    #[must_use]
    pub fn breadcrumbs(&self) -> Vec<Breadcrumb> {
        let mut crumbs = vec![Breadcrumb {
            label: "/".to_owned(),
            path: Self::root(),
        }];
        let mut current = Self::root();
        for component in self.components() {
            current = current.join_unchecked_component(component);
            crumbs.push(Breadcrumb {
                label: component.to_owned(),
                path: current.clone(),
            });
        }
        crumbs
    }
}

impl fmt::Display for RemotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_component_structure(name: &str) -> Result<(), SftpError> {
    if name.is_empty() {
        return Err(SftpError::InvalidPath("file name is empty".to_owned()));
    }
    if name == "." || name == ".." {
        return Err(SftpError::InvalidPath(format!(
            "file name {name:?} is reserved"
        )));
    }
    if name.contains('/') {
        return Err(SftpError::InvalidPath(format!(
            "file name contains a path separator: {name:?}"
        )));
    }
    if name.contains('\0') {
        return Err(SftpError::InvalidPath(
            "file name contains a NUL byte".to_owned(),
        ));
    }
    if name.len() > MAX_FILE_NAME_LEN {
        return Err(SftpError::InvalidPath(format!(
            "file name exceeds {MAX_FILE_NAME_LEN} bytes"
        )));
    }
    Ok(())
}

/// Strictly validates a single file name chosen by the user for a new remote entry.
///
/// Rejects empty names, `.`/`..`, path separators, NUL and other control characters,
/// leading/trailing whitespace, and names longer than [`MAX_FILE_NAME_LEN`] bytes.
pub fn validate_file_name(name: &str) -> Result<(), SftpError> {
    validate_component_structure(name)?;
    if name.chars().any(char::is_control) {
        return Err(SftpError::InvalidPath(
            "file name contains control characters".to_owned(),
        ));
    }
    if name.trim() != name {
        return Err(SftpError::InvalidPath(
            "file name has leading or trailing whitespace".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_normalizes_and_rejects_traversal() {
        assert_eq!(RemotePath::parse("/").unwrap().as_str(), "/");
        assert_eq!(
            RemotePath::parse("//srv/./app//logs/").unwrap().as_str(),
            "/srv/app/logs"
        );
        assert_eq!(
            RemotePath::parse("/srv/app/../etc").unwrap().as_str(),
            "/srv/etc"
        );
        assert!(RemotePath::parse("/..").is_err());
        assert!(RemotePath::parse("/a/../../b").is_err());
        assert!(RemotePath::parse("relative/path").is_err());
        assert!(RemotePath::parse("").is_err());
        assert!(RemotePath::parse("/a\0b").is_err());
        assert!(RemotePath::parse(&format!("/{}", "a".repeat(300))).is_err());
        assert!(RemotePath::parse(&"/abc".repeat(1100)).is_err());
    }

    #[test]
    fn resolve_relative_input_against_current_directory() {
        let cwd = RemotePath::parse("/home/deploy").unwrap();
        assert_eq!(cwd.resolve("logs").unwrap().as_str(), "/home/deploy/logs");
        assert_eq!(cwd.resolve("..").unwrap().as_str(), "/home");
        assert_eq!(cwd.resolve("/etc").unwrap().as_str(), "/etc");
        assert!(cwd.resolve("../../..").is_err());
    }

    #[test]
    fn join_rejects_unsafe_names() {
        let dir = RemotePath::parse("/data").unwrap();
        assert_eq!(dir.join("file.txt").unwrap().as_str(), "/data/file.txt");
        assert_eq!(RemotePath::root().join("etc").unwrap().as_str(), "/etc");
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "../x",
            "a\0b",
            "new\nline",
            " lead",
            "trail ",
        ] {
            assert!(dir.join(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(dir.join(&"x".repeat(256)).is_err());
        // Server listings may contain unusual (but structurally safe) names.
        assert!(dir.join_listed("odd\nname").is_ok());
        assert!(dir.join_listed("../escape").is_err());
        assert!(dir.join_listed("..").is_err());
    }

    #[test]
    fn parent_file_name_and_breadcrumbs() {
        let p = RemotePath::parse("/srv/app/releases").unwrap();
        assert_eq!(p.file_name(), Some("releases"));
        assert_eq!(p.parent().unwrap().as_str(), "/srv/app");
        assert_eq!(
            RemotePath::parse("/srv")
                .unwrap()
                .parent()
                .unwrap()
                .as_str(),
            "/"
        );
        assert!(RemotePath::root().parent().is_none());
        assert!(RemotePath::root().file_name().is_none());
        let crumbs = p.breadcrumbs();
        let labels: Vec<_> = crumbs.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, ["/", "srv", "app", "releases"]);
        assert_eq!(crumbs[2].path.as_str(), "/srv/app");
    }

    #[test]
    fn contains_checks_component_boundaries() {
        let a = RemotePath::parse("/srv/app").unwrap();
        assert!(a.contains(&RemotePath::parse("/srv/app/x").unwrap()));
        assert!(a.contains(&a));
        assert!(!a.contains(&RemotePath::parse("/srv/application").unwrap()));
        assert!(RemotePath::root().contains(&a));
    }
}
