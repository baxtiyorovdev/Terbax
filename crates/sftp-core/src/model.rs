//! Remote/local directory entry models, permission formatting, and file type detection.

use crate::path::RemotePath;
use russh_sftp::protocol::FileAttributes;

/// POSIX file-type bit mask (`S_IFMT`).
const S_IFMT: u32 = 0o170_000;
const S_IFSOCK: u32 = 0o140_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFREG: u32 = 0o100_000;
const S_IFBLK: u32 = 0o060_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFIFO: u32 = 0o010_000;

/// Kind of filesystem entry (remote or local).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link (never followed implicitly by destructive operations).
    Symlink,
    /// Other special entry (FIFO, socket, device).
    Other,
}

impl EntryKind {
    /// Classifies POSIX `st_mode` bits.
    #[must_use]
    pub const fn from_mode(mode: u32) -> Self {
        match mode & S_IFMT {
            S_IFDIR => Self::Directory,
            S_IFREG => Self::File,
            S_IFLNK => Self::Symlink,
            _ => Self::Other,
        }
    }

    /// Single-character type prefix used in `ls -l` style permission strings.
    #[must_use]
    pub const fn type_char(self) -> char {
        match self {
            Self::File => '-',
            Self::Directory => 'd',
            Self::Symlink => 'l',
            Self::Other => '?',
        }
    }
}

/// Formats POSIX mode bits as an `ls -l` style string such as `drwxr-xr-x`.
///
/// Handles setuid/setgid/sticky bits and all special file types.
#[must_use]
pub fn format_permissions(mode: u32) -> String {
    let type_char = match mode & S_IFMT {
        S_IFDIR => 'd',
        S_IFREG => '-',
        S_IFLNK => 'l',
        S_IFSOCK => 's',
        S_IFBLK => 'b',
        S_IFCHR => 'c',
        S_IFIFO => 'p',
        _ => '-',
    };
    let bit = |mask: u32, c: char| if mode & mask != 0 { c } else { '-' };
    let special = |exec: bool, special: bool, lower: char, upper: char| match (exec, special) {
        (true, true) => lower,
        (false, true) => upper,
        (true, false) => 'x',
        (false, false) => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(type_char);
    s.push(bit(0o400, 'r'));
    s.push(bit(0o200, 'w'));
    s.push(special(mode & 0o100 != 0, mode & 0o4000 != 0, 's', 'S'));
    s.push(bit(0o040, 'r'));
    s.push(bit(0o020, 'w'));
    s.push(special(mode & 0o010 != 0, mode & 0o2000 != 0, 's', 'S'));
    s.push(bit(0o004, 'r'));
    s.push(bit(0o002, 'w'));
    s.push(special(mode & 0o001 != 0, mode & 0o1000 != 0, 't', 'T'));
    s
}

/// Formats permission bits as a 4-digit octal string such as `0755`.
#[must_use]
pub fn format_octal_permissions(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

/// Parses user-entered octal permission text (`755`, `0644`, `1777`).
#[must_use]
pub fn parse_octal_permissions(input: &str) -> Option<u32> {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4
        || !trimmed.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return None;
    }
    u32::from_str_radix(trimmed, 8)
        .ok()
        .filter(|m| *m <= 0o7777)
}

/// Formats a byte count using binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[must_use]
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Coarse file category used for icons and type labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileCategory {
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Compressed archive or package.
    Archive,
    /// Raster or vector image.
    Image,
    /// Audio file.
    Audio,
    /// Video file.
    Video,
    /// Source code or script.
    Code,
    /// Configuration / structured data.
    Config,
    /// Plain text, logs, or markup.
    Text,
    /// Office document or PDF.
    Document,
    /// Executable file (exec bit set or binary extension).
    Executable,
    /// SSH keys, certificates, and other credential material.
    Key,
    /// Special file (socket, FIFO, device).
    Special,
    /// Unknown regular file.
    Other,
}

impl FileCategory {
    /// Detects a category from entry kind, file name extension, and mode bits.
    #[must_use]
    pub fn detect(name: &str, kind: EntryKind, mode: Option<u32>) -> Self {
        match kind {
            EntryKind::Directory => return Self::Directory,
            EntryKind::Symlink => return Self::Symlink,
            EntryKind::Other => return Self::Special,
            EntryKind::File => {}
        }
        let lower = name.to_ascii_lowercase();
        // A leading dot marks a hidden file (`.bashrc`), not an extension.
        let ext = lower
            .trim_start_matches('.')
            .rsplit_once('.')
            .map_or("", |(_, e)| e);
        let compound_archive = [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"]
            .iter()
            .any(|suffix| lower.ends_with(suffix));
        if compound_archive {
            return Self::Archive;
        }
        let by_ext = match ext {
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "deb" | "rpm"
            | "apk" | "jar" | "war" | "iso" | "dmg" => Some(Self::Archive),
            "png" | "jpg" | "jpeg" | "gif" | "bmp" | "svg" | "webp" | "ico" | "tif" | "tiff"
            | "heic" => Some(Self::Image),
            "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" => Some(Self::Audio),
            "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v" => Some(Self::Video),
            "rs" | "c" | "h" | "cpp" | "hpp" | "cc" | "go" | "py" | "js" | "ts" | "tsx" | "jsx"
            | "java" | "kt" | "swift" | "rb" | "php" | "sh" | "bash" | "zsh" | "fish" | "pl"
            | "lua" | "cs" | "sql" | "slint" | "html" | "css" | "scss" => Some(Self::Code),
            "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "cfg" | "env" | "xml"
            | "properties" | "service" | "lock" => Some(Self::Config),
            "txt" | "md" | "log" | "csv" | "tsv" | "rst" | "out" => Some(Self::Text),
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "rtf" => {
                Some(Self::Document)
            }
            "exe" | "bin" | "so" | "dll" | "dylib" | "appimage" | "msi" => Some(Self::Executable),
            "pem" | "key" | "crt" | "cer" | "pub" | "p12" | "pfx" | "der" => Some(Self::Key),
            _ => None,
        };
        if let Some(category) = by_ext {
            return category;
        }
        if lower.starts_with("id_") || lower == "authorized_keys" || lower == "known_hosts" {
            return Self::Key;
        }
        if matches!(lower.as_str(), "makefile" | "dockerfile" | "cmakelists.txt") {
            return Self::Code;
        }
        if lower.starts_with('.') && ext.is_empty() {
            // Dotfiles such as `.bashrc`, `.profile`.
            return Self::Config;
        }
        if mode.is_some_and(|m| m & 0o111 != 0) {
            return Self::Executable;
        }
        Self::Other
    }

    /// Short human-readable type label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Directory => "Folder",
            Self::Symlink => "Link",
            Self::Archive => "Archive",
            Self::Image => "Image",
            Self::Audio => "Audio",
            Self::Video => "Video",
            Self::Code => "Source",
            Self::Config => "Config",
            Self::Text => "Text",
            Self::Document => "Document",
            Self::Executable => "Executable",
            Self::Key => "Key",
            Self::Special => "Special",
            Self::Other => "File",
        }
    }

    /// Stable machine-readable icon key for UI layers.
    #[must_use]
    pub const fn icon_key(self) -> &'static str {
        match self {
            Self::Directory => "folder",
            Self::Symlink => "link",
            Self::Archive => "archive",
            Self::Image => "image",
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Code => "code",
            Self::Config => "config",
            Self::Text => "text",
            Self::Document => "document",
            Self::Executable => "exec",
            Self::Key => "key",
            Self::Special => "special",
            Self::Other => "file",
        }
    }
}

/// Metadata for a single remote directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    /// Entry file name (basename).
    pub name: String,
    /// Full normalized remote path.
    pub path: RemotePath,
    /// Entry classification (from `lstat`, so symlinks are reported as [`EntryKind::Symlink`]).
    pub kind: EntryKind,
    /// For symlinks: the kind of the link target when it could be resolved.
    pub link_target_kind: Option<EntryKind>,
    /// File size in bytes when reported.
    pub size: Option<u64>,
    /// Full POSIX mode bits (type + permissions) when reported.
    pub mode: Option<u32>,
    /// Last modification time as Unix seconds when reported.
    pub modified: Option<i64>,
    /// Owner user ID when reported.
    pub uid: Option<u32>,
    /// Owner group ID when reported.
    pub gid: Option<u32>,
}

impl RemoteEntry {
    /// Builds an entry from SFTP attributes (as returned by `lstat`/`readdir`).
    #[must_use]
    pub fn from_attrs(name: String, path: RemotePath, attrs: &FileAttributes) -> Self {
        let kind = attrs
            .permissions
            .map_or(EntryKind::Other, EntryKind::from_mode);
        Self {
            name,
            path,
            kind,
            link_target_kind: None,
            size: attrs.size,
            mode: attrs.permissions,
            modified: attrs.mtime.map(i64::from),
            uid: attrs.uid,
            gid: attrs.gid,
        }
    }

    /// Returns `true` if the entry is a directory or a symlink resolving to a directory.
    #[must_use]
    pub fn is_navigable_dir(&self) -> bool {
        self.kind == EntryKind::Directory
            || (self.kind == EntryKind::Symlink
                && self.link_target_kind == Some(EntryKind::Directory))
    }

    /// Returns the `ls -l` style permission string, or `?---------` when unknown.
    #[must_use]
    pub fn permissions_string(&self) -> String {
        self.mode
            .map_or_else(|| "?---------".to_owned(), format_permissions)
    }

    /// Detects the coarse [`FileCategory`] for icons and labels.
    #[must_use]
    pub fn category(&self) -> FileCategory {
        FileCategory::detect(&self.name, self.kind, self.mode)
    }
}

/// Sorts entries directories-first, then by case-insensitive name.
pub fn sort_entries_dirs_first<T>(
    entries: &mut [T],
    is_dir: impl Fn(&T) -> bool,
    name: impl Fn(&T) -> &str,
) {
    entries.sort_by(|a, b| {
        is_dir(b).cmp(&is_dir(a)).then_with(|| {
            name(a)
                .to_lowercase()
                .cmp(&name(b).to_lowercase())
                .then_with(|| name(a).cmp(name(b)))
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_strings_cover_types_and_special_bits() {
        assert_eq!(format_permissions(0o040_755), "drwxr-xr-x");
        assert_eq!(format_permissions(0o100_644), "-rw-r--r--");
        assert_eq!(format_permissions(0o120_777), "lrwxrwxrwx");
        assert_eq!(format_permissions(0o104_755), "-rwsr-xr-x");
        assert_eq!(format_permissions(0o041_777), "drwxrwxrwt");
        assert_eq!(format_permissions(0o102_644), "-rw-r-Sr--");
        assert_eq!(format_octal_permissions(0o100_640), "0640");
        assert_eq!(parse_octal_permissions("755"), Some(0o755));
        assert_eq!(parse_octal_permissions("0644"), Some(0o644));
        assert_eq!(parse_octal_permissions("888"), None);
        assert_eq!(parse_octal_permissions("17777"), None);
        assert_eq!(parse_octal_permissions(""), None);
    }

    #[test]
    fn entry_kinds_and_categories() {
        assert_eq!(EntryKind::from_mode(0o040_000), EntryKind::Directory);
        assert_eq!(EntryKind::from_mode(0o100_000), EntryKind::File);
        assert_eq!(EntryKind::from_mode(0o120_000), EntryKind::Symlink);
        assert_eq!(EntryKind::from_mode(0o140_000), EntryKind::Other);
        let f = |n| FileCategory::detect(n, EntryKind::File, Some(0o100_644));
        assert_eq!(f("release.tar.gz"), FileCategory::Archive);
        assert_eq!(f("photo.JPG"), FileCategory::Image);
        assert_eq!(f("main.rs"), FileCategory::Code);
        assert_eq!(f("config.yaml"), FileCategory::Config);
        assert_eq!(f("server.log"), FileCategory::Text);
        assert_eq!(f("id_ed25519"), FileCategory::Key);
        assert_eq!(f(".bashrc"), FileCategory::Config);
        assert_eq!(f("README"), FileCategory::Other);
        assert_eq!(
            FileCategory::detect("deploy", EntryKind::File, Some(0o100_755)),
            FileCategory::Executable
        );
        assert_eq!(
            FileCategory::detect("x", EntryKind::Directory, None),
            FileCategory::Directory
        );
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(format_size(300 * 1024 * 1024 * 1024), "300 GiB");
    }

    #[test]
    fn dirs_sort_first_case_insensitively() {
        let mut v = vec![("b", false), ("A", false), ("z", true), ("c", true)];
        sort_entries_dirs_first(&mut v, |e| e.1, |e| e.0);
        let names: Vec<_> = v.iter().map(|e| e.0).collect();
        assert_eq!(names, ["c", "z", "A", "b"]);
    }
}
