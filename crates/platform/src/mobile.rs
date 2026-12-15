//! Mobile platform abstractions for Android and iOS.
//!
//! Covers:
//! - App-sandboxed directory resolution ([`StaticPlatformPaths`], [`AndroidPlatformPaths`],
//!   [`IosPlatformPaths`])
//! - Mobile clipboard bridges ([`BridgeClipboard`], [`InMemoryClipboard`])
//! - System document picker & share sheet contracts ([`DocumentPicker`], [`ShareService`])
//! - Mobile lifecycle, network reachability, memory pressure, and soft-keyboard metrics
//!   consumed by `app-core` and `apps/mobile`

use crate::{AppDirectories, ClipboardService, PlatformContext, PlatformError, PlatformKind, PlatformPaths};
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

// ============================================================================
// Mobile Application Directory Resolvers
// ============================================================================

/// Explicit directory resolver for sandboxed mobile environments (Android / iOS)
/// and deterministic testing.
///
/// Android supplies `internal_data_path` (`Context.getFilesDir()`) and optional
/// `cache_dir` (`Context.getCacheDir()`). iOS supplies the sandbox container's
/// `Application Support` and `Caches` directories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticPlatformPaths {
    data_root: PathBuf,
    cache_root: PathBuf,
}

impl StaticPlatformPaths {
    /// Creates a resolver rooted at `data_root` and `cache_root`.
    #[must_use]
    pub fn new(data_root: impl Into<PathBuf>, cache_root: impl Into<PathBuf>) -> Self {
        Self {
            data_root: data_root.into(),
            cache_root: cache_root.into(),
        }
    }

    /// Creates a resolver from a single app-private root directory, placing
    /// `config/`, `data/`, and `cache/` underneath it.
    #[must_use]
    pub fn from_app_root(app_root: impl Into<PathBuf>) -> Self {
        let root = app_root.into();
        let cache_root = root.join("cache");
        Self {
            data_root: root,
            cache_root,
        }
    }

    /// Builds a [`PlatformContext`] for `kind` using these directories.
    pub fn resolve_context(
        &self,
        kind: PlatformKind,
        app_id: &str,
    ) -> Result<PlatformContext, PlatformError> {
        let directories = self.directories(app_id)?;
        Ok(PlatformContext::new(kind, directories))
    }
}

impl PlatformPaths for StaticPlatformPaths {
    fn directories(&self, app_id: &str) -> Result<AppDirectories, PlatformError> {
        let safe_id = sanitize_app_id(app_id)?;
        let base = self.data_root.join(safe_id);
        let cache = self.cache_root.join(safe_id);
        Ok(AppDirectories {
            config_dir: base.join("config"),
            data_dir: base.join("data"),
            cache_dir: cache,
        })
    }
}

/// Android app-sandbox path resolver backed by `Context.filesDir` and `Context.cacheDir`.
///
/// Sensitive keys must NEVER be stored in Android `SharedPreferences`; use
/// [`crate::AndroidKeystoreStore`] (or [`crate::EncryptedFileSecretStore`] in `data_dir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidPlatformPaths {
    inner: StaticPlatformPaths,
}

impl AndroidPlatformPaths {
    /// Creates an Android resolver from `Context.getFilesDir()` and `Context.getCacheDir()`.
    #[must_use]
    pub fn new(files_dir: impl Into<PathBuf>, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            inner: StaticPlatformPaths::new(files_dir, cache_dir),
        }
    }

    /// Creates an Android resolver when only `AndroidApp::internal_data_path()` is available.
    #[must_use]
    pub fn from_internal_data_path(internal_data_path: impl Into<PathBuf>) -> Self {
        let files_dir = internal_data_path.into();
        let cache_dir = files_dir
            .parent()
            .map(|p| p.join("cache"))
            .unwrap_or_else(|| files_dir.join("cache"));
        Self::new(files_dir, cache_dir)
    }

    /// Builds a [`PlatformContext`] tagged as [`PlatformKind::Android`].
    pub fn resolve_context(&self, app_id: &str) -> Result<PlatformContext, PlatformError> {
        self.inner.resolve_context(PlatformKind::Android, app_id)
    }
}

impl PlatformPaths for AndroidPlatformPaths {
    fn directories(&self, app_id: &str) -> Result<AppDirectories, PlatformError> {
        self.inner.directories(app_id)
    }
}

/// iOS app-sandbox path resolver using `<Container>/Library/Application Support`
/// and `<Container>/Library/Caches`.
///
/// Sensitive keys must NEVER be stored in `NSUserDefaults`; use [`crate::IosKeychainStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosPlatformPaths {
    container_home: Option<PathBuf>,
}

impl IosPlatformPaths {
    /// Creates an iOS path resolver using the standard iOS sandbox `$HOME` directory.
    #[must_use]
    pub const fn from_sandbox_env() -> Self {
        Self {
            container_home: None,
        }
    }

    /// Creates an iOS path resolver rooted at an explicit sandbox container path.
    #[must_use]
    pub fn from_container(container_home: impl Into<PathBuf>) -> Self {
        Self {
            container_home: Some(container_home.into()),
        }
    }

    /// Builds a [`PlatformContext`] tagged as [`PlatformKind::Ios`].
    pub fn resolve_context(&self, app_id: &str) -> Result<PlatformContext, PlatformError> {
        let directories = self.directories(app_id)?;
        Ok(PlatformContext::new(PlatformKind::Ios, directories))
    }

    fn resolve_home(&self) -> Result<PathBuf, PlatformError> {
        if let Some(home) = &self.container_home {
            return Ok(home.clone());
        }
        env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or(PlatformError::DirectoryUnavailable("HOME"))
    }
}

impl Default for IosPlatformPaths {
    fn default() -> Self {
        Self::from_sandbox_env()
    }
}

impl PlatformPaths for IosPlatformPaths {
    fn directories(&self, app_id: &str) -> Result<AppDirectories, PlatformError> {
        let safe_id = sanitize_app_id(app_id)?;
        let home = self.resolve_home()?;
        let library = home.join("Library");
        let app_support = library.join("Application Support").join(safe_id);
        let caches = library.join("Caches").join(safe_id);
        Ok(AppDirectories {
            config_dir: app_support.join("config"),
            data_dir: app_support.join("data"),
            cache_dir: caches,
        })
    }
}

fn sanitize_app_id(app_id: &str) -> Result<&str, PlatformError> {
    let trimmed = app_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(PlatformError::DirectoryUnavailable("invalid app_id"));
    }
    Ok(trimmed)
}

/// Ensures that `config_dir`, `data_dir`, and `cache_dir` exist on disk.
pub fn ensure_app_directories(dirs: &AppDirectories) -> Result<(), PlatformError> {
    for (label, path) in [
        ("config_dir", &dirs.config_dir),
        ("data_dir", &dirs.data_dir),
        ("cache_dir", &dirs.cache_dir),
    ] {
        ensure_dir(path, label)?;
    }
    Ok(())
}

fn ensure_dir(path: &Path, label: &'static str) -> Result<(), PlatformError> {
    std::fs::create_dir_all(path).map_err(|_| PlatformError::DirectoryUnavailable(label))
}

// ============================================================================
// Mobile Clipboard Bridges
// ============================================================================

/// Thread-safe in-memory [`ClipboardService`] for tests or environments without
/// a native clipboard bridge.
#[derive(Debug, Default)]
pub struct InMemoryClipboard {
    content: RwLock<Option<String>>,
}

impl InMemoryClipboard {
    /// Creates an empty in-memory clipboard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ClipboardService for InMemoryClipboard {
    fn read_text(&self) -> Result<Option<String>, PlatformError> {
        self.content
            .read()
            .map(|g| g.clone())
            .map_err(|_| PlatformError::Clipboard("clipboard lock poisoned".to_owned()))
    }

    fn write_text(&self, text: &str) -> Result<(), PlatformError> {
        let mut guard = self
            .content
            .write()
            .map_err(|_| PlatformError::Clipboard("clipboard lock poisoned".to_owned()))?;
        *guard = Some(text.to_owned());
        Ok(())
    }
}

/// Callback type for reading text from a native mobile clipboard (Android JNI / iOS UIPasteboard).
pub type ClipboardReadFn = Arc<dyn Fn() -> Result<Option<String>, PlatformError> + Send + Sync>;

/// Callback type for writing text to a native mobile clipboard (Android JNI / iOS UIPasteboard).
pub type ClipboardWriteFn = Arc<dyn Fn(&str) -> Result<(), PlatformError> + Send + Sync>;

/// [`ClipboardService`] delegating to native Android (`ClipboardManager`) or iOS (`UIPasteboard`)
/// bridge callbacks injected by the mobile host shell.
pub struct BridgeClipboard {
    reader: ClipboardReadFn,
    writer: ClipboardWriteFn,
}

impl BridgeClipboard {
    /// Constructs a [`BridgeClipboard`] backed by host-provided read and write closures.
    #[must_use]
    pub fn new(reader: ClipboardReadFn, writer: ClipboardWriteFn) -> Self {
        Self { reader, writer }
    }
}

impl fmt::Debug for BridgeClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeClipboard").finish_non_exhaustive()
    }
}

impl ClipboardService for BridgeClipboard {
    fn read_text(&self) -> Result<Option<String>, PlatformError> {
        (self.reader)()
    }

    fn write_text(&self, text: &str) -> Result<(), PlatformError> {
        (self.writer)(text)
    }
}

// ============================================================================
// System Document Picker & Share Sheet Abstractions
// ============================================================================

/// File filter passed to Android SAF (`ACTION_OPEN_DOCUMENT`) or iOS
/// (`UIDocumentPickerViewController`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentFilter {
    /// Human-readable filter title (e.g. `"Terbax Backup (.sshx)"`).
    pub label: String,
    /// Lowercase file extensions without leading dot (e.g. `["sshx"]`).
    pub extensions: Vec<String>,
    /// MIME types for Android SAF (e.g. `["application/octet-stream", "application/zip"]`).
    pub mime_types: Vec<String>,
}

impl DocumentFilter {
    /// Preset filter for `.sshx` encrypted backup archives.
    #[must_use]
    pub fn sshx_backup() -> Self {
        Self {
            label: "Terbax Backup (*.sshx)".to_owned(),
            extensions: vec!["sshx".to_owned()],
            mime_types: vec![
                "application/vnd.terbax.sshx".to_owned(),
                "application/octet-stream".to_owned(),
                "application/zip".to_owned(),
                "*/*".to_owned(),
            ],
        }
    }

    /// Preset filter for SSH key files (`.pem`, `.key`, `.pub`, or extensionless OpenSSH keys).
    #[must_use]
    pub fn ssh_key() -> Self {
        Self {
            label: "SSH Key Files".to_owned(),
            extensions: vec!["pem".to_owned(), "key".to_owned(), "pub".to_owned()],
            mime_types: vec![
                "text/plain".to_owned(),
                "application/x-pem-file".to_owned(),
                "application/octet-stream".to_owned(),
                "*/*".to_owned(),
            ],
        }
    }
}

/// Contents and metadata returned by a system document open picker.
#[derive(Clone, PartialEq, Eq)]
pub struct PickedDocument {
    /// User-visible file name (e.g. `"terbax-backup-2026.sshx"`).
    pub display_name: String,
    /// Optional MIME type reported by the OS.
    pub mime_type: Option<String>,
    /// Optional platform URI or sandbox path (informational only; content is in `bytes`).
    pub source_uri: Option<String>,
    /// Raw file bytes read via the OS content resolver or security-scoped URL.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for PickedDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PickedDocument")
            .field("display_name", &self.display_name)
            .field("mime_type", &self.mime_type)
            .field("source_uri", &self.source_uri)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

/// Request to save a document through the OS save-as picker (`ACTION_CREATE_DOCUMENT` /
/// `UIDocumentPickerViewController(forExporting:)`).
#[derive(Clone, PartialEq, Eq)]
pub struct SaveDocumentRequest {
    /// Suggested file name (e.g. `"terbax-backup-2026-12-15.sshx"`).
    pub suggested_name: String,
    /// MIME type for the created file.
    pub mime_type: String,
    /// File bytes to write to the user-chosen destination.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for SaveDocumentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveDocumentRequest")
            .field("suggested_name", &self.suggested_name)
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

/// Outcome of a successful save-document picker operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveDocumentResult {
    /// User-visible saved file name or destination description.
    pub display_name: String,
    /// Optional OS destination URI or path.
    pub destination_uri: Option<String>,
    /// Number of bytes written.
    pub bytes_written: usize,
}

/// Payload passed to the mobile OS share sheet (`Intent.ACTION_SEND` / `UIActivityViewController`).
#[derive(Clone, PartialEq, Eq)]
pub struct SharePayload {
    /// Share sheet title / subject line.
    pub title: String,
    /// File name exposed to receiving apps.
    pub file_name: String,
    /// MIME type of the shared file.
    pub mime_type: String,
    /// Raw bytes staged into an app cache file and shared via `FileProvider` / URL.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for SharePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharePayload")
            .field("title", &self.title)
            .field("file_name", &self.file_name)
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

/// Platform-independent contract for opening and saving documents through the OS file picker.
///
/// - Android: backed by Storage Access Framework (`ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT`).
/// - iOS: backed by `UIDocumentPickerViewController`.
pub trait DocumentPicker: Send + Sync {
    /// Presents the OS document open picker and reads the chosen document's bytes.
    ///
    /// Returns `Ok(None)` if the user cancelled the picker.
    fn pick_open(&self, filter: &DocumentFilter) -> Result<Option<PickedDocument>, PlatformError>;

    /// Presents the OS document save picker and writes `request.bytes` to the chosen destination.
    ///
    /// Returns `Ok(None)` if the user cancelled the picker.
    fn pick_save(
        &self,
        request: &SaveDocumentRequest,
    ) -> Result<Option<SaveDocumentResult>, PlatformError>;
}

/// Platform-independent contract for presenting the OS Share Sheet for exported backups.
pub trait ShareService: Send + Sync {
    /// Returns `true` when the native OS Share Sheet is supported on this host.
    fn is_supported(&self) -> bool {
        true
    }

    /// Presents the OS Share Sheet for `payload`.
    fn share_file(&self, payload: &SharePayload) -> Result<(), PlatformError>;
}

/// Callback-backed [`DocumentPicker`] wired to Android JNI or iOS Swift bridges.
pub type PickOpenFn =
    Arc<dyn Fn(&DocumentFilter) -> Result<Option<PickedDocument>, PlatformError> + Send + Sync>;

/// Callback-backed save handler wired to Android JNI or iOS Swift bridges.
pub type PickSaveFn = Arc<
    dyn Fn(&SaveDocumentRequest) -> Result<Option<SaveDocumentResult>, PlatformError> + Send + Sync,
>;

/// [`DocumentPicker`] adapter backed by platform closures.
pub struct CallbackDocumentPicker {
    on_open: PickOpenFn,
    on_save: PickSaveFn,
}

impl CallbackDocumentPicker {
    /// Creates a callback-backed document picker.
    #[must_use]
    pub fn new(on_open: PickOpenFn, on_save: PickSaveFn) -> Self {
        Self { on_open, on_save }
    }
}

impl fmt::Debug for CallbackDocumentPicker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackDocumentPicker")
            .finish_non_exhaustive()
    }
}

impl DocumentPicker for CallbackDocumentPicker {
    fn pick_open(&self, filter: &DocumentFilter) -> Result<Option<PickedDocument>, PlatformError> {
        (self.on_open)(filter)
    }

    fn pick_save(
        &self,
        request: &SaveDocumentRequest,
    ) -> Result<Option<SaveDocumentResult>, PlatformError> {
        (self.on_save)(request)
    }
}

/// Callback type for native share sheet invocation.
pub type ShareFileFn = Arc<dyn Fn(&SharePayload) -> Result<(), PlatformError> + Send + Sync>;

/// [`ShareService`] adapter backed by a platform closure.
pub struct CallbackShareService {
    on_share: ShareFileFn,
}

impl CallbackShareService {
    /// Creates a callback-backed share service.
    #[must_use]
    pub fn new(on_share: ShareFileFn) -> Self {
        Self { on_share }
    }
}

impl fmt::Debug for CallbackShareService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackShareService")
            .finish_non_exhaustive()
    }
}

impl ShareService for CallbackShareService {
    fn share_file(&self, payload: &SharePayload) -> Result<(), PlatformError> {
        (self.on_share)(payload)
    }
}

/// Fallback [`DocumentPicker`] returning [`PlatformError::Unsupported`].
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedDocumentPicker;

impl DocumentPicker for UnsupportedDocumentPicker {
    fn pick_open(&self, _filter: &DocumentFilter) -> Result<Option<PickedDocument>, PlatformError> {
        Err(PlatformError::Unsupported("document picker"))
    }

    fn pick_save(
        &self,
        _request: &SaveDocumentRequest,
    ) -> Result<Option<SaveDocumentResult>, PlatformError> {
        Err(PlatformError::Unsupported("document save picker"))
    }
}

/// Fallback [`ShareService`] returning [`PlatformError::Unsupported`].
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedShareService;

impl ShareService for UnsupportedShareService {
    fn is_supported(&self) -> bool {
        false
    }

    fn share_file(&self, _payload: &SharePayload) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("share sheet"))
    }
}

// ============================================================================
// Mobile Lifecycle, Network, Memory & Keyboard Telemetry
// ============================================================================

/// High-level mobile OS application lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppLifecycleState {
    /// App is visible in the foreground and receiving user input.
    #[default]
    Foreground,
    /// App is visible but temporarily inactive (e.g. app switcher, notification shade, call).
    Inactive,
    /// App moved to the background; the mobile OS may suspend sockets/threads at any time.
    Background,
    /// Device screen is locked; UI rendering is paused and protected data may be unavailable.
    ScreenLocked,
    /// OS requested application termination; tear down sessions and flush state immediately.
    Terminating,
}

impl AppLifecycleState {
    /// Returns `true` when the app should pause UI redraws and background polling.
    #[must_use]
    pub const fn should_pause_rendering(self) -> bool {
        matches!(self, Self::Background | Self::ScreenLocked | Self::Terminating)
    }

    /// Human-readable label for diagnostics and status indicators.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Foreground => "Foreground",
            Self::Inactive => "Inactive",
            Self::Background => "Backgrounded",
            Self::ScreenLocked => "Screen Locked",
            Self::Terminating => "Terminating",
        }
    }
}

/// Active network transport classification reported by Android `ConnectivityManager`
/// or iOS `NWPathMonitor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkTransport {
    /// Wi-Fi interface.
    Wifi,
    /// Cellular (4G/5G) interface.
    Cellular,
    /// Wired Ethernet / USB tethering.
    Ethernet,
    /// VPN tunnel interface.
    Vpn,
    /// Other or unspecified interface.
    #[default]
    Unknown,
}

impl NetworkTransport {
    /// Short display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Wifi => "Wi-Fi",
            Self::Cellular => "Cellular",
            Self::Ethernet => "Ethernet",
            Self::Vpn => "VPN",
            Self::Unknown => "Network",
        }
    }
}

/// Network connectivity state reported by the mobile OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkConnectivity {
    /// Device has an active network route.
    Online {
        /// Primary network interface type.
        transport: NetworkTransport,
        /// Whether the OS marks this route as metered/expensive.
        metered: bool,
    },
    /// Device has no usable network route.
    Offline,
    /// Active network interface changed (e.g. Wi-Fi <-> Cellular handoff), which
    /// commonly invalidates existing TCP sockets.
    Changed {
        /// New active transport.
        transport: NetworkTransport,
        /// Whether the new route is metered.
        metered: bool,
    },
}

impl Default for NetworkConnectivity {
    fn default() -> Self {
        Self::Online {
            transport: NetworkTransport::Unknown,
            metered: false,
        }
    }
}

impl NetworkConnectivity {
    /// Returns `true` when the device currently has network connectivity.
    #[must_use]
    pub const fn is_online(self) -> bool {
        !matches!(self, Self::Offline)
    }

    /// Human-readable status text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Offline => "Offline",
            Self::Online { transport, .. } | Self::Changed { transport, .. } => transport.label(),
        }
    }
}

/// Memory pressure level reported by Android `ComponentCallbacks2.onTrimMemory`
/// or iOS `didReceiveMemoryWarning`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum MemoryPressureLevel {
    /// Normal memory availability.
    #[default]
    Normal,
    /// OS requested non-essential cache/buffer trimming (e.g. `TRIM_MEMORY_RUNNING_MODERATE`).
    Moderate,
    /// Critical memory pressure (e.g. `TRIM_MEMORY_RUNNING_CRITICAL` or iOS memory warning).
    Critical,
}

impl MemoryPressureLevel {
    /// Human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Moderate => "Moderate",
            Self::Critical => "Critical",
        }
    }
}

/// Soft keyboard visibility and geometry reported by Android IME insets / iOS UIResponder
/// or Slint's `Window.virtual-keyboard-size`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct SoftKeyboardMetrics {
    /// Whether the system soft keyboard is currently shown.
    pub visible: bool,
    /// Logical height in dp/pt occluded by the soft keyboard (`0.0` when hidden).
    pub height_dp: f32,
    /// Safe bottom inset (gesture bar / home indicator) in dp/pt.
    pub safe_bottom_inset_dp: f32,
}

impl SoftKeyboardMetrics {
    /// Effective bottom inset to reserve above the soft keyboard or home indicator.
    #[must_use]
    pub fn effective_bottom_inset_dp(self) -> f32 {
        if self.visible && self.height_dp > 0.0 {
            self.height_dp
        } else {
            self.safe_bottom_inset_dp.max(0.0)
        }
    }
}
