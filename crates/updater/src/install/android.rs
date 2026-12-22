use super::Restart;
use crate::UpdateError;
use std::path::Path;

/// Android installs packages itself: the app only downloads the APK and asks the
/// system to open it, which `apps/mobile` does through `Intent.ACTION_VIEW`.
#[derive(Debug)]
pub struct Installer;

impl Installer {
    pub const fn detect() -> Option<Self> {
        Some(Self)
    }

    pub fn file_name(&self, tag: &str) -> String {
        format!("terbax-{tag}-android.apk")
    }

    pub fn install(&self, _file: &Path, _staging: &Path) -> Result<Restart, UpdateError> {
        Err(UpdateError::Install(
            "Android packages are installed by the system".to_owned(),
        ))
    }
}

pub const fn clean_up() {}
