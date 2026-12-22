//! Platform-specific ways to replace the running copy of Terbax.
//!
//! Each module provides an `Installer` with `detect` (how was this copy installed, and
//! may it be replaced?), `file_name` (which release file fits) and `install`.

#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "android", path = "android.rs")]
#[cfg_attr(
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        windows
    )),
    path = "unsupported.rs"
)]
mod imp;

pub use imp::{Installer, clean_up};

use std::io;
use std::process::Command;

/// Starts the updated app. On Windows this may also run the installer first, which
/// needs the current process to be gone.
#[derive(Debug)]
#[must_use = "the updated app starts only when launched"]
pub struct Restart(Command);

impl Restart {
    /// Call right before the process exits.
    pub fn launch(mut self) -> io::Result<()> {
        self.0.spawn().map(drop)
    }
}

/// Architecture as spelled in release file names.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x64"
};

/// Whether files in `dir` can be replaced by the current user.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn is_writable(dir: &std::path::Path) -> bool {
    let probe = dir.join(format!(".terbax-write-test-{}", std::process::id()));
    let writable = std::fs::File::create(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    writable
}

/// `path` with `suffix` appended to its file name, in the same directory.
#[cfg(any(target_os = "linux", windows))]
fn sibling(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}
