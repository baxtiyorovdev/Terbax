//! Release tags as produced by `.github/workflows/release.yml`.

use std::cmp::Ordering;
use std::fmt;

const MAX_TAG_LEN: usize = 64;

/// A parsed release tag: `v0.1.1` or `v1.0.0-rc.1`. Releases before `v0.1.1` were
/// numbered `v0.1.0-build.14`, and copies of them still have to be updated.
///
/// The original tag is kept because it is part of every release file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseVersion {
    tag: String,
    core: [u64; 3],
    /// `false` for `-alpha`/`-beta`/`-rc` tags, which sort before the final release.
    stable: bool,
    build: u64,
}

impl ReleaseVersion {
    /// Parses a tag, rejecting anything that is not a plain version. The accepted
    /// alphabet makes the tag safe to use in URLs and file names.
    #[must_use]
    pub fn parse(tag: &str) -> Option<Self> {
        if tag.len() > MAX_TAG_LEN {
            return None;
        }
        let bare = tag.strip_prefix('v')?;
        let (core_text, suffix) = match bare.split_once('-') {
            Some((core, suffix)) => (core, Some(suffix)),
            None => (bare, None),
        };

        let mut core = [0; 3];
        let mut parts = core_text.split('.');
        for slot in &mut core {
            *slot = parse_number(parts.next()?)?;
        }
        if parts.next().is_some() {
            return None;
        }

        let (stable, build) = match suffix {
            None => (true, 0),
            Some(suffix) => {
                let (label, number) = match suffix.split_once('.') {
                    Some((label, number)) => (label, parse_number(number)?),
                    None => (suffix, 0),
                };
                match label {
                    "build" => (true, number),
                    "alpha" | "beta" | "rc" => (false, number),
                    _ => return None,
                }
            }
        };

        Some(Self {
            tag: tag.to_owned(),
            core,
            stable,
            build,
        })
    }

    /// The tag exactly as published, e.g. `v0.1.1`.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Whether `self` should replace an installed `current`.
    #[must_use]
    pub fn is_newer_than(&self, current: &Self) -> bool {
        self.sort_key().cmp(&current.sort_key()) == Ordering::Greater
    }

    fn sort_key(&self) -> ([u64; 3], bool, u64) {
        (self.core, self.stable, self.build)
    }
}

/// Displays the version without the leading `v`.
impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag.strip_prefix('v').unwrap_or(&self.tag))
    }
}

fn parse_number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::ReleaseVersion;

    fn newer(candidate: &str, current: &str) -> bool {
        ReleaseVersion::parse(candidate)
            .unwrap()
            .is_newer_than(&ReleaseVersion::parse(current).unwrap())
    }

    #[test]
    fn orders_releases() {
        assert!(newer("v0.1.0-build.14", "v0.1.0-build.9"));
        assert!(newer("v0.2.0-build.15", "v0.1.0-build.99"));
        assert!(newer("v0.10.0", "v0.9.0"));
        assert!(newer("v1.0.0", "v1.0.0-rc.2"));
        assert!(newer("v1.0.0-build.20", "v1.0.0"));
        // Copies numbered the old way move on to plain versions.
        assert!(newer("v0.1.1", "v0.1.0-build.14"));
        assert!(newer("v0.1.10", "v0.1.9"));
        assert!(!newer("v0.1.0-build.14", "v0.1.0-build.14"));
        assert!(!newer("v0.1.0-build.13", "v0.1.0-build.14"));
    }

    #[test]
    fn rejects_unexpected_tags() {
        for tag in [
            "",
            "latest",
            "0.1.0",
            "v1.0",
            "v1.0.0.0",
            "v1.0.0-build.",
            "v1.0.0-build.1/../../x",
            "v1.0.0-build.+1",
            "v1.0.0-nightly.1",
            "v1.0.99999999999999999999999",
        ] {
            assert!(ReleaseVersion::parse(tag).is_none(), "accepted `{tag}`");
        }
    }

    #[test]
    fn displays_without_prefix() {
        let version = ReleaseVersion::parse("v0.1.0-build.14").unwrap();
        assert_eq!(version.to_string(), "0.1.0-build.14");
        assert_eq!(version.tag(), "v0.1.0-build.14");
    }
}
