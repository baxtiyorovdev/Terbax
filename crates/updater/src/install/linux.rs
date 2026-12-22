use super::{ARCH, Restart, is_writable, sibling};
use crate::UpdateError;
use std::env;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEB_ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "amd64"
};

#[derive(Debug)]
pub enum Installer {
    AppImage(PathBuf),
    /// Installed by `apt`/`dpkg`; needs administrator rights, asked for by `pkexec`.
    Deb(PathBuf),
    /// Unpacked from the `.tar.gz` archive.
    Portable(PathBuf),
}

impl Installer {
    pub fn detect() -> Option<Self> {
        let exe = env::current_exe().ok()?;
        // These variables are inherited by child processes, so make sure they
        // describe this program and not the AppImage it was started from.
        if let (Some(mount), Some(image)) = (env::var_os("APPDIR"), env::var_os("APPIMAGE"))
            && exe.starts_with(fs::canonicalize(mount).ok()?)
        {
            let image = fs::canonicalize(image).ok()?;
            return is_writable(image.parent()?).then_some(Self::AppImage(image));
        }
        if exe == Path::new("/usr/bin/terbax") {
            let from_deb = Path::new("/var/lib/dpkg/info/terbax.list").exists();
            let can_elevate = ["/usr/bin/pkexec", "/bin/pkexec"]
                .iter()
                .any(|path| Path::new(path).exists());
            return (from_deb && can_elevate).then_some(Self::Deb(exe));
        }
        is_writable(exe.parent()?).then_some(Self::Portable(exe))
    }

    pub fn file_name(&self, tag: &str) -> String {
        match self {
            Self::AppImage(_) => format!("terbax-{tag}-linux-{ARCH}.AppImage"),
            Self::Deb(_) => format!("terbax-{tag}-linux-{DEB_ARCH}.deb"),
            Self::Portable(_) => format!("terbax-{tag}-linux-{ARCH}.tar.gz"),
        }
    }

    pub fn install(&self, file: &Path, staging: &Path) -> Result<Restart, UpdateError> {
        let program = match self {
            Self::AppImage(image) => {
                replace_program(file, image)?;
                image
            }
            Self::Deb(exe) => {
                install_deb(file)?;
                exe
            }
            Self::Portable(exe) => {
                let status = Command::new("tar")
                    .arg("-xzf")
                    .arg(file)
                    .arg("-C")
                    .arg(staging)
                    .arg("--strip-components=1")
                    .status()?;
                if !status.success() {
                    return Err(UpdateError::Install("could not unpack the archive".into()));
                }
                replace_program(&staging.join("terbax"), exe)?;
                exe
            }
        };
        Ok(Restart(Command::new(program)))
    }
}

pub const fn clean_up() {}

fn install_deb(file: &Path) -> Result<(), UpdateError> {
    let status = Command::new("pkexec")
        .args(["apt-get", "install", "-y"])
        .arg(file)
        .status()?;
    match status.code() {
        Some(0) => Ok(()),
        // The password prompt was dismissed.
        Some(126) => Err(UpdateError::Cancelled),
        _ => Err(UpdateError::Install(format!("apt-get failed ({status})"))),
    }
}

/// Atomically replaces `target`; the running process keeps its old, unlinked file.
fn replace_program(new: &Path, target: &Path) -> Result<(), UpdateError> {
    let incoming = sibling(target, ".new");
    let result = fs::copy(new, &incoming)
        .and_then(|_| fs::set_permissions(&incoming, Permissions::from_mode(0o755)))
        .and_then(|()| fs::rename(&incoming, target));
    if result.is_err() {
        let _ = fs::remove_file(&incoming);
    }
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use super::{Installer, replace_program};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    const SUMS: &str = include_str!("../../tests/data/SHA256SUMS.txt");

    #[test]
    fn file_names_match_published_releases() {
        for installer in [
            Installer::AppImage(PathBuf::new()),
            Installer::Deb(PathBuf::new()),
            Installer::Portable(PathBuf::new()),
        ] {
            let name = installer.file_name("v0.1.0-build.14");
            assert!(crate::find_checksum(SUMS, &name).is_some(), "{name}");
        }
    }

    #[test]
    fn replaces_portable_binary_from_archive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("src/terbax-v9.9.9-linux-x64");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("terbax"), "new").unwrap();
        let archive = dir.path().join("update.tar.gz");
        let packed = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(dir.path().join("src"))
            .arg("terbax-v9.9.9-linux-x64")
            .status()
            .unwrap();
        assert!(packed.success());

        let staging = dir.path().join("staging");
        fs::create_dir(&staging).unwrap();
        let exe = dir.path().join("terbax");
        fs::write(&exe, "old").unwrap();

        let _restart = Installer::Portable(exe.clone())
            .install(&archive, &staging)
            .unwrap();
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        let mode = fs::metadata(&exe).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    #[test]
    fn failed_replacement_keeps_the_old_program() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("terbax");
        fs::write(&exe, "old").unwrap();
        assert!(replace_program(&dir.path().join("missing"), &exe).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
