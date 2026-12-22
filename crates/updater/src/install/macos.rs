use super::{ARCH, Restart, is_writable};
use crate::UpdateError;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const BUNDLE: &str = "Terbax.app";

/// Replaces the whole `.app` bundle.
#[derive(Debug)]
pub struct Installer {
    bundle: PathBuf,
}

impl Installer {
    pub fn detect() -> Option<Self> {
        // <bundle>.app/Contents/MacOS/terbax
        let exe = env::current_exe().ok()?;
        let bundle = exe.ancestors().nth(3)?;
        let is_bundle = bundle.extension().is_some_and(|ext| ext == "app");
        // Started straight from a download, macOS runs a read-only copy elsewhere.
        let is_translocated = exe
            .components()
            .any(|part| part.as_os_str() == "AppTranslocation");
        (is_bundle && !is_translocated && is_writable(bundle.parent()?)).then(|| Self {
            bundle: bundle.to_owned(),
        })
    }

    #[allow(clippy::unused_self)] // Same signature on every platform.
    pub fn file_name(&self, tag: &str) -> String {
        format!("terbax-{tag}-macos-{ARCH}.tar.gz")
    }

    pub fn install(&self, file: &Path, _staging: &Path) -> Result<Restart, UpdateError> {
        // Unpack next to the bundle so both renames stay on one volume.
        let work = self
            .bundle
            .with_file_name(format!(".terbax-update-{}", std::process::id()));
        fs::create_dir(&work)?;
        let result = swap_bundle(file, &work, &self.bundle);
        let _ = fs::remove_dir_all(&work);
        result?;

        let mut open = Command::new("/usr/bin/open");
        open.arg("-n").arg(&self.bundle);
        Ok(Restart(open))
    }
}

pub const fn clean_up() {}

fn swap_bundle(archive: &Path, work: &Path, bundle: &Path) -> Result<(), UpdateError> {
    let status = Command::new("/usr/bin/tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(work)
        .status()?;
    let incoming = work.join(BUNDLE);
    if !status.success() || !incoming.is_dir() {
        return Err(UpdateError::Install("could not unpack the archive".into()));
    }

    let old = work.join("old.app");
    fs::rename(bundle, &old)?;
    if let Err(err) = fs::rename(&incoming, bundle) {
        fs::rename(&old, bundle)?;
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Installer;
    use std::fs;
    use std::process::Command;

    const SUMS: &str = include_str!("../../tests/data/SHA256SUMS.txt");

    #[test]
    fn swaps_the_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        fs::create_dir_all(source.join("Terbax.app/Contents")).unwrap();
        fs::write(source.join("Terbax.app/Contents/version"), "new").unwrap();
        let archive = dir.path().join("update.tar.gz");
        let packed = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .arg("Terbax.app")
            .status()
            .unwrap();
        assert!(packed.success());

        let apps = dir.path().join("Applications");
        let bundle = apps.join("Terbax.app");
        fs::create_dir_all(bundle.join("Contents")).unwrap();
        fs::write(bundle.join("Contents/version"), "old").unwrap();
        let installer = Installer {
            bundle: bundle.clone(),
        };

        assert!(
            installer
                .install(&dir.path().join("no"), dir.path())
                .is_err()
        );
        assert_eq!(fs::read(bundle.join("Contents/version")).unwrap(), b"old");

        let _restart = installer.install(&archive, dir.path()).unwrap();
        assert_eq!(fs::read(bundle.join("Contents/version")).unwrap(), b"new");
        assert_eq!(fs::read_dir(&apps).unwrap().count(), 1);

        let name = installer.file_name("v0.1.0-build.14");
        assert!(crate::find_checksum(SUMS, &name).is_some());
    }
}
