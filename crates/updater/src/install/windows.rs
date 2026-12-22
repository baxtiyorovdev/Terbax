use super::{ARCH, Restart, is_writable, sibling};
use crate::UpdateError;
use std::env;
use std::fs::{self, File};
use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const OLD_SUFFIX: &str = ".old";

/// Runs the installer, then starts Terbax again, also when the installer was cancelled.
/// Paths are passed as variables so that `cmd` never parses their contents.
const RUN_MSI: &str = concat!(
    r#"/D /S /C "start "" /wait "%SystemRoot%\System32\msiexec.exe" "#,
    r#"/i "%TERBAX_UPDATE_MSI%" /passive /norestart "#,
    r#"& start "" "%TERBAX_UPDATE_EXE%"""#
);

#[derive(Debug)]
pub enum Installer {
    /// Installed by the MSI into `Program Files`.
    Msi(PathBuf),
    /// `terbax.exe` unpacked from the `.zip` archive.
    Portable(PathBuf),
}

impl Installer {
    pub fn detect() -> Option<Self> {
        let exe = env::current_exe().ok()?;
        let from_msi = ["ProgramW6432", "ProgramFiles"]
            .iter()
            .filter_map(env::var_os)
            .any(|dir| {
                Path::new(&dir)
                    .join(r"Terbax\terbax.exe")
                    .as_os_str()
                    .eq_ignore_ascii_case(&exe)
            });
        if from_msi {
            return Some(Self::Msi(exe));
        }
        is_writable(exe.parent()?).then_some(Self::Portable(exe))
    }

    pub fn file_name(&self, tag: &str) -> String {
        let extension = match self {
            Self::Msi(_) => "msi",
            Self::Portable(_) => "zip",
        };
        format!("terbax-{tag}-windows-{ARCH}.{extension}")
    }

    pub fn install(&self, file: &Path, staging: &Path) -> Result<Restart, UpdateError> {
        match self {
            Self::Msi(exe) => {
                let system = env::var_os("SystemRoot")
                    .ok_or_else(|| UpdateError::Install("SystemRoot is not set".into()))?;
                let mut cmd = Command::new(Path::new(&system).join(r"System32\cmd.exe"));
                cmd.raw_arg(RUN_MSI)
                    .env("TERBAX_UPDATE_MSI", file)
                    .env("TERBAX_UPDATE_EXE", exe)
                    .creation_flags(CREATE_NO_WINDOW);
                Ok(Restart(cmd))
            }
            Self::Portable(exe) => {
                let unpacked = staging.join("terbax.exe");
                unpack_program(file, &unpacked)
                    .map_err(|err| UpdateError::Install(err.to_string()))?;
                replace_program(&unpacked, exe)?;
                Ok(Restart(Command::new(exe)))
            }
        }
    }
}

/// Removes the previous program file, which cannot be deleted while it is running.
pub fn clean_up() {
    if let Ok(exe) = env::current_exe() {
        let _ = fs::remove_file(sibling(&exe, OLD_SUFFIX));
    }
}

fn unpack_program(archive: &Path, target: &Path) -> Result<(), zip::result::ZipError> {
    let mut archive = zip::ZipArchive::new(File::open(archive)?)?;
    let mut program = archive.by_name("terbax.exe")?;
    io::copy(&mut program, &mut File::create(target)?)?;
    Ok(())
}

/// Windows lets a running program be renamed but not overwritten.
fn replace_program(new: &Path, target: &Path) -> Result<(), UpdateError> {
    let incoming = sibling(target, ".new");
    let old = sibling(target, OLD_SUFFIX);
    let _ = fs::remove_file(&old);

    let result = fs::copy(new, &incoming)
        .and_then(|_| fs::rename(target, &old))
        .and_then(|()| {
            fs::rename(&incoming, target).inspect_err(|_| {
                let _ = fs::rename(&old, target);
            })
        });
    if result.is_err() {
        let _ = fs::remove_file(&incoming);
    }
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use super::{Installer, RUN_MSI, replace_program};
    use std::env;
    use std::fs;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::thread::sleep;
    use std::time::Duration;

    const SUMS: &str = include_str!("../../tests/data/SHA256SUMS.txt");

    #[test]
    fn file_names_match_published_releases() {
        for installer in [
            Installer::Msi(PathBuf::new()),
            Installer::Portable(PathBuf::new()),
        ] {
            let name = installer.file_name("v0.1.0-build.14");
            assert!(crate::find_checksum(SUMS, &name).is_some(), "{name}");
        }
    }

    #[test]
    fn replaces_a_running_program() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("terbax.exe");
        fs::copy(r"C:\Windows\System32\ping.exe", &exe).unwrap();
        let mut running = Command::new(&exe)
            .args(["-n", "30", "127.0.0.1"])
            .spawn()
            .unwrap();
        let new = dir.path().join("incoming");
        fs::write(&new, "new").unwrap();

        let result = replace_program(&new, &exe);
        running.kill().unwrap();
        running.wait().unwrap();
        result.unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");

        assert!(replace_program(Path::new("missing"), &exe).is_err());
        assert_eq!(fs::read(&exe).unwrap(), b"new");
    }

    /// Runs the real command line with a missing installer: `msiexec` fails at once,
    /// and the app must be started again regardless. The "app" is this test program,
    /// which finds the marker variable and reports back through this same test.
    #[test]
    fn restarts_after_the_installer() {
        const MARKER: &str = "TERBAX_TEST_MARKER";
        if let Some(marker) = env::var_os(MARKER) {
            fs::write(marker, "started").unwrap();
            return;
        }

        let dir = tempfile::Builder::new()
            .prefix("terbax & 100% test ")
            .tempdir()
            .unwrap();
        let marker = dir.path().join("marker");
        let app = dir.path().join("app.exe");
        fs::copy(env::current_exe().unwrap(), &app).unwrap();

        // `/quiet` keeps the expected error from opening a message box.
        Command::new("cmd.exe")
            .raw_arg(RUN_MSI.replace("/passive", "/quiet"))
            .env("TERBAX_UPDATE_MSI", dir.path().join("missing.msi"))
            .env("TERBAX_UPDATE_EXE", &app)
            .env(MARKER, &marker)
            .status()
            .unwrap();
        for _ in 0..200 {
            if marker.exists() {
                return;
            }
            sleep(Duration::from_millis(100));
        }
        panic!("the app was not started again");
    }

    #[test]
    #[ignore = "temporary: upgrades a real installation"]
    fn upgrades_a_real_installation() {
        let msi = PathBuf::from(env::var_os("TERBAX_TEST_MSI").unwrap());
        let exe = PathBuf::from(r"C:\Program Files\Terbax\terbax.exe");
        Installer::Msi(exe)
            .install(&msi, Path::new("."))
            .unwrap()
            .launch()
            .unwrap();
    }
}
