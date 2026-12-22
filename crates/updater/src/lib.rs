//! Finds, verifies and installs new Terbax releases from GitHub.
//!
//! - The newest version is read from the `releases/latest` redirect, so there is no
//!   API rate limit and nothing about the user is sent.
//! - An update is installed only when `SHA256SUMS.txt` carries a valid signature from
//!   the release key built into the app and the downloaded file matches its checksum.
//! - Copies that cannot update themselves (no write access, unknown packaging, unsigned
//!   release) are still told about the new version, with [`Update::page_url`] to get it.
//!
//! All functions block; call them from a worker thread.

mod install;
mod signature;
mod version;

use install::Installer;
pub use install::Restart;
use ring::digest;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use ureq::ResponseExt;
use ureq::tls::{RootCerts, TlsConfig};
pub use version::ReleaseVersion;

const RELEASES_URL: &str = "https://github.com/baxtiyorovdev/Terbax/releases";
const CHECKSUMS_FILE: &str = "SHA256SUMS.txt";
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_TEXT_BYTES: u64 = 256 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

/// Why an update could not be found or installed.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("could not reach GitHub: {0}")]
    Network(String),
    #[error("the latest release has an unexpected version")]
    UnknownRelease,
    #[error("the release signature is not valid, so the update was not installed")]
    InvalidSignature,
    #[error("the downloaded file is damaged; please try again")]
    ChecksumMismatch,
    #[error("the update was cancelled")]
    Cancelled,
    #[error("could not install the update: {0}")]
    Install(String),
}

impl From<ureq::Error> for UpdateError {
    fn from(err: ureq::Error) -> Self {
        Self::Network(err.to_string())
    }
}

impl From<io::Error> for UpdateError {
    fn from(err: io::Error) -> Self {
        Self::Install(err.to_string())
    }
}

/// The version of this build, or `None` for local builds, which are never updated.
/// The release workflow sets `TERBAX_RELEASE_TAG` when compiling.
#[must_use]
pub fn current_version() -> Option<ReleaseVersion> {
    ReleaseVersion::parse(option_env!("TERBAX_RELEASE_TAG")?)
}

/// A release newer than the running one.
#[derive(Debug)]
pub struct Update {
    version: ReleaseVersion,
    package: Option<Package>,
}

/// A verified release file and the way to install it over the running copy.
#[derive(Debug)]
struct Package {
    installer: Installer,
    file_name: String,
    sha256: [u8; 32],
}

impl Update {
    #[must_use]
    pub const fn version(&self) -> &ReleaseVersion {
        &self.version
    }

    /// Whether [`Update::install`] can update this copy without the user's help.
    #[must_use]
    pub const fn can_install(&self) -> bool {
        self.package.is_some()
    }

    /// Web page with the release files.
    #[must_use]
    pub fn page_url(&self) -> String {
        format!("{RELEASES_URL}/tag/{}", self.version.tag())
    }

    /// Downloads and installs the update, keeping temporary files in `staging`, which
    /// must not be shared with another running installation.
    ///
    /// `progress` receives downloaded and total bytes (`0` if unknown) and returns
    /// `false` to cancel. Once the result is [`Restart::launch`]ed the app must exit.
    ///
    /// Not available on Android, where the system installs the [`Update::download`]ed
    /// package.
    pub fn install(
        &self,
        staging: &Path,
        progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<Restart, UpdateError> {
        let file = self.download(staging, progress)?;
        self.package()?.installer.install(&file, staging)
    }

    /// Downloads the release file for this copy into `staging` and verifies it.
    /// `progress` works as in [`Update::install`].
    pub fn download(
        &self,
        staging: &Path,
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<PathBuf, UpdateError> {
        let package = self.package()?;
        fs::create_dir_all(staging)?;
        let file = staging.join(&package.file_name);

        let url = download_url(&self.version, &package.file_name);
        let mut response = agent(DOWNLOAD_TIMEOUT).get(&url).call()?;
        let total = response.body().content_length().unwrap_or(0);
        let reader = response
            .body_mut()
            .with_config()
            .limit(MAX_DOWNLOAD_BYTES)
            .reader();
        save_verified(reader, &file, &package.sha256, |done| progress(done, total))?;
        Ok(file)
    }

    fn package(&self) -> Result<&Package, UpdateError> {
        self.package
            .as_ref()
            .ok_or_else(|| UpdateError::Install("this copy cannot update itself".to_owned()))
    }
}

/// Looks for a release newer than `current`.
pub fn check(current: &ReleaseVersion) -> Result<Option<Update>, UpdateError> {
    let agent = agent(CHECK_TIMEOUT);
    let response = agent.head(format!("{RELEASES_URL}/latest")).call()?;
    let version =
        version_from_release_path(response.get_uri().path()).ok_or(UpdateError::UnknownRelease)?;
    if !version.is_newer_than(current) {
        return Ok(None);
    }

    let package = match Installer::detect() {
        Some(installer) => find_package(&agent, &version, installer)?,
        None => None,
    };
    Ok(Some(Update { version, package }))
}

/// Removes files left over from an earlier update.
pub fn clean_up(staging: &Path) {
    let _ = fs::remove_dir_all(staging);
    install::clean_up();
}

/// Returns `None` when the release is unsigned or has no file for this copy.
fn find_package(
    agent: &ureq::Agent,
    version: &ReleaseVersion,
    installer: Installer,
) -> Result<Option<Package>, UpdateError> {
    let sums_url = download_url(version, CHECKSUMS_FILE);
    let Some(sums) = fetch_text(agent, &sums_url)? else {
        return Ok(None);
    };
    let Some(signature) = fetch_text(agent, &format!("{sums_url}.asc"))? else {
        return Ok(None);
    };
    if !signature::verify_release_signature(sums.as_bytes(), &signature) {
        return Err(UpdateError::InvalidSignature);
    }

    // The file name contains the tag, so checksums signed for an older release
    // cannot be passed off as belonging to this one.
    let file_name = installer.file_name(version.tag());
    Ok(find_checksum(&sums, &file_name).map(|sha256| Package {
        installer,
        file_name,
        sha256,
    }))
}

fn download_url(version: &ReleaseVersion, file_name: &str) -> String {
    format!("{RELEASES_URL}/download/{}/{file_name}", version.tag())
}

// `ring` is deprecated in rustls for lacking post-quantum key exchange. That protects
// secrecy, which public downloads do not need, and `ring` is already used for SSH.
#[expect(deprecated)]
fn agent(timeout: Duration) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .root_certs(if cfg!(target_os = "android") {
            RootCerts::WebPki
        } else {
            RootCerts::PlatformVerifier
        })
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(timeout))
        .user_agent("terbax-updater")
        .tls_config(tls)
        .build()
        .into()
}

fn fetch_text(agent: &ureq::Agent, url: &str) -> Result<Option<String>, UpdateError> {
    match agent.get(url).call() {
        Ok(mut response) => Ok(Some(
            response
                .body_mut()
                .with_config()
                .limit(MAX_TEXT_BYTES)
                .read_to_string()?,
        )),
        Err(ureq::Error::StatusCode(404)) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn version_from_release_path(path: &str) -> Option<ReleaseVersion> {
    let (_, tag) = path.rsplit_once("/releases/tag/")?;
    ReleaseVersion::parse(tag)
}

/// Finds a file's hash in `sha256sum` output (`<hex>  <name>` per line).
fn find_checksum(sums: &str, file_name: &str) -> Option<[u8; 32]> {
    let hex = sums.lines().find_map(|line| {
        let (hex, name) = line.split_once("  ")?;
        (name == file_name).then_some(hex)
    })?;
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Streams `reader` to `path` and keeps the file only if its SHA-256 matches.
fn save_verified(
    mut reader: impl Read,
    path: &Path,
    sha256: &[u8; 32],
    mut progress: impl FnMut(u64) -> bool,
) -> Result<(), UpdateError> {
    let result = (|| {
        let mut file = File::create(path)?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut buffer = vec![0; 64 * 1024];
        let mut done = 0;
        loop {
            let count = reader
                .read(&mut buffer)
                .map_err(|err| UpdateError::Network(err.to_string()))?;
            if count == 0 {
                break;
            }
            file.write_all(&buffer[..count])?;
            hash.update(&buffer[..count]);
            done += count as u64;
            if !progress(done) {
                return Err(UpdateError::Cancelled);
            }
        }
        file.sync_all()?;
        if hash.finish().as_ref() == sha256 {
            Ok(())
        } else {
            Err(UpdateError::ChecksumMismatch)
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{UpdateError, find_checksum, save_verified, version_from_release_path};
    use ring::digest;

    const SUMS: &str = include_str!("../tests/data/SHA256SUMS.txt");

    #[test]
    fn reads_version_from_redirect_target() {
        let version =
            version_from_release_path("/baxtiyorovdev/Terbax/releases/tag/v0.1.0-build.14");
        assert_eq!(version.unwrap().tag(), "v0.1.0-build.14");
        // Without any release GitHub redirects to the plain list.
        assert!(version_from_release_path("/baxtiyorovdev/Terbax/releases").is_none());
    }

    #[test]
    fn finds_checksums_by_exact_name() {
        let sum = find_checksum(SUMS, "terbax-v0.1.0-build.14-windows-x64.msi").unwrap();
        assert_eq!(sum[..2], [0xac, 0xd3]);
        assert!(find_checksum(SUMS, "terbax-v0.1.0-build.15-windows-x64.msi").is_none());
        assert!(find_checksum(SUMS, "windows-x64.msi").is_none());
        assert!(find_checksum("xyz  a", "a").is_none());
    }

    #[test]
    fn keeps_only_matching_downloads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let data = b"release".as_slice();
        let mut sum = [0; 32];
        sum.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());

        save_verified(data, &path, &sum, |_| true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);

        let cancelled = save_verified(data, &path, &sum, |_| false);
        assert!(matches!(cancelled, Err(UpdateError::Cancelled)));
        assert!(!path.exists());

        let damaged = save_verified(b"other".as_slice(), &path, &sum, |_| true);
        assert!(matches!(damaged, Err(UpdateError::ChecksumMismatch)));
        assert!(!path.exists());
    }
}
