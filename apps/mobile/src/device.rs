//! Device features the shared `platform` traits do not cover: multi-file and folder
//! pickers, the public Downloads folder, package installation and the background
//! notification.

use platform::PickedDocument;
use std::path::{Path, PathBuf};

/// Implemented by the Android JNI bridge and by the desktop preview.
///
/// Methods documented as blocking wait for the user or copy files, so they must not
/// run on the UI thread: the activity cannot leave the screen until that thread
/// answers its lifecycle callbacks.
pub trait DeviceBridge: Send + Sync {
    /// Lets the user pick files and copies them into `staging`. Blocking.
    fn pick_files(&self, staging: &Path) -> Result<Vec<PathBuf>, String>;

    /// Lets the user pick a folder and copies it into `staging`. Blocking.
    fn pick_folder(&self, staging: &Path) -> Result<Option<PathBuf>, String>;

    /// Copies a file or folder into the public Downloads folder and returns the place
    /// to show to the user. Blocking.
    fn save_to_downloads(&self, path: &Path) -> Result<String, String>;

    /// Asks the system to install an application package.
    fn install_package(&self, package: &Path) -> Result<(), String>;

    /// Opens a web page.
    fn open_url(&self, url: &str) -> Result<(), String>;

    /// Tells the system how many sessions and transfers must survive in the background.
    fn set_active_sessions(&self, count: i32);

    /// Leaves the app without closing its sessions.
    fn move_to_background(&self);

    /// Takes the document another app asked Terbax to open, if there is one.
    fn take_opened_document(&self) -> Option<PickedDocument>;
}

/// Used by the desktop preview: picks `TERBAX_PREVIEW_PICK` and saves to `~/Downloads`.
#[derive(Debug, Default)]
pub struct PreviewDevice;

impl PreviewDevice {
    fn picked() -> Result<PathBuf, String> {
        std::env::var_os("TERBAX_PREVIEW_PICK")
            .map(PathBuf::from)
            .ok_or_else(|| "Set TERBAX_PREVIEW_PICK to a path to pick it in the preview".to_owned())
    }
}

impl DeviceBridge for PreviewDevice {
    fn pick_files(&self, staging: &Path) -> Result<Vec<PathBuf>, String> {
        copy_into(&Self::picked()?, staging).map(|path| vec![path])
    }

    fn pick_folder(&self, staging: &Path) -> Result<Option<PathBuf>, String> {
        copy_into(&Self::picked()?, staging).map(Some)
    }

    fn save_to_downloads(&self, path: &Path) -> Result<String, String> {
        let home = std::env::home_dir().ok_or("no home folder")?;
        copy_into(path, &home.join("Downloads/Terbax")).map(|saved| saved.display().to_string())
    }

    fn install_package(&self, package: &Path) -> Result<(), String> {
        Err(format!("the preview cannot install {}", package.display()))
    }

    fn open_url(&self, url: &str) -> Result<(), String> {
        Err(format!("the preview cannot open {url}"))
    }

    fn set_active_sessions(&self, _count: i32) {}

    fn move_to_background(&self) {}

    fn take_opened_document(&self) -> Option<PickedDocument> {
        None
    }
}

/// Copies a file or folder tree into `dir` and returns the path of the copy.
fn copy_into(source: &Path, dir: &Path) -> Result<PathBuf, String> {
    let name = source.file_name().ok_or("the path has no name")?;
    let target = dir.join(name);
    let error = |err: std::io::Error| format!("{}: {err}", source.display());
    std::fs::create_dir_all(dir).map_err(error)?;
    if source.is_dir() {
        std::fs::create_dir_all(&target).map_err(error)?;
        for entry in std::fs::read_dir(source).map_err(error)? {
            copy_into(&entry.map_err(error)?.path(), &target)?;
        }
    } else {
        std::fs::copy(source, &target).map_err(error)?;
    }
    Ok(target)
}
