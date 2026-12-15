//! iOS host entrypoint and C/Swift FFI bridge for Terbax Mobile.
//!
//! Uses Slint's iOS `backend-winit` + Skia/Metal renderer with UIKit's
//! `SlintWindowSceneDelegate`, delegates secrets to `platform::IosKeychainStore`
//! (Apple Data Protection Keychain), and exposes C ABI hooks matching
//! `apps/mobile/ios/TerbaxBridge.h` & `TerbaxBridge.swift`.

#![allow(unsafe_code)]

use crate::runtime_events::{MobileRuntimeEvent, dispatch_runtime_event};
use crate::{MobilePlatformBundle, run_mobile_app};
use platform::{
    AppLifecycleState, BridgeClipboard, CallbackDocumentPicker, CallbackShareService,
    DocumentFilter, IosPlatformPaths, MemoryPressureLevel, NetworkConnectivity, NetworkTransport,
    PickedDocument, PlatformError, SaveDocumentRequest, SaveDocumentResult, SharePayload,
    SoftKeyboardMetrics,
};
use std::ffi::{CStr, CString, c_char};
use std::slice;
use std::sync::{Arc, OnceLock, RwLock};

/// Buffer returned from Swift across the C ABI (freed via `IosNativeHooks::free_buffer`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IosByteBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub name_ptr: *mut c_char,
}

/// Native iOS UIKit / Foundation hook table registered by `TerbaxBridge.swift` at startup.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IosNativeHooks {
    pub read_clipboard: Option<unsafe extern "C" fn() -> *mut c_char>,
    pub write_clipboard: Option<unsafe extern "C" fn(text: *const c_char) -> bool>,
    pub pick_open_document: Option<unsafe extern "C" fn(extensions_csv: *const c_char) -> IosByteBuffer>,
    pub pick_save_document: Option<
        unsafe extern "C" fn(
            suggested_name: *const c_char,
            data: *const u8,
            len: usize,
        ) -> bool,
    >,
    pub share_file: Option<
        unsafe extern "C" fn(
            title: *const c_char,
            file_name: *const c_char,
            data: *const u8,
            len: usize,
        ) -> bool,
    >,
    pub free_c_string: Option<unsafe extern "C" fn(ptr: *mut c_char)>,
    pub free_buffer: Option<unsafe extern "C" fn(buf: IosByteBuffer)>,
}

impl std::fmt::Debug for IosNativeHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IosNativeHooks")
            .field("has_clipboard", &self.read_clipboard.is_some())
            .field("has_picker", &self.pick_open_document.is_some())
            .field("has_share", &self.share_file.is_some())
            .finish()
    }
}

fn hooks_slot() -> &'static RwLock<Option<IosNativeHooks>> {
    static HOOKS: OnceLock<RwLock<Option<IosNativeHooks>>> = OnceLock::new();
    HOOKS.get_or_init(|| RwLock::new(None))
}

/// Registers UIKit/Foundation native hooks from Swift before launching the Slint event loop.
#[unsafe(no_mangle)]
pub extern "C" fn terbax_ios_register_hooks(hooks: IosNativeHooks) {
    if let Ok(mut guard) = hooks_slot().write() {
        *guard = Some(hooks);
    }
}

fn current_hooks() -> Option<IosNativeHooks> {
    hooks_slot().read().ok().and_then(|g| *g)
}

/// Main iOS Rust entrypoint invoked by `apps/mobile/src/main.rs` on `target_os = "ios"`.
pub fn ios_main() -> Result<(), Box<dyn std::error::Error>> {
    let platform_context = IosPlatformPaths::from_sandbox_env().resolve_context("terbax")?;

    let clipboard = Arc::new(BridgeClipboard::new(
        Arc::new(ios_read_clipboard),
        Arc::new(ios_write_clipboard),
    ));
    let document_picker = Arc::new(CallbackDocumentPicker::new(
        Arc::new(ios_pick_open),
        Arc::new(ios_pick_save),
    ));
    let share_service = Arc::new(CallbackShareService::new(Arc::new(ios_share_file)));

    let bundle = MobilePlatformBundle {
        platform_context,
        clipboard,
        document_picker,
        share_service,
    };

    run_mobile_app(bundle)
}

fn ios_read_clipboard() -> Result<Option<String>, PlatformError> {
    let Some(hooks) = current_hooks() else {
        return Err(PlatformError::Unsupported("iOS UIPasteboard hook not registered"));
    };
    let Some(read_fn) = hooks.read_clipboard else {
        return Ok(None);
    };
    // SAFETY: Swift returns either NULL or a NUL-terminated UTF-8 string freed with `free_c_string`.
    let ptr = unsafe { read_fn() };
    if ptr.is_null() {
        return Ok(None);
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    if let Some(free_fn) = hooks.free_c_string {
        unsafe { free_fn(ptr) };
    }
    Ok(Some(text))
}

fn ios_write_clipboard(text: &str) -> Result<(), PlatformError> {
    let Some(hooks) = current_hooks() else {
        return Err(PlatformError::Unsupported("iOS UIPasteboard hook not registered"));
    };
    let Some(write_fn) = hooks.write_clipboard else {
        return Err(PlatformError::Unsupported("iOS UIPasteboard write"));
    };
    let cstr = CString::new(text).map_err(|_| PlatformError::Clipboard("NUL in text".to_owned()))?;
    // SAFETY: `cstr` stays alive across synchronous FFI call.
    let ok = unsafe { write_fn(cstr.as_ptr()) };
    if ok {
        Ok(())
    } else {
        Err(PlatformError::Clipboard("UIPasteboard write failed".to_owned()))
    }
}

fn ios_pick_open(filter: &DocumentFilter) -> Result<Option<PickedDocument>, PlatformError> {
    let Some(hooks) = current_hooks() else {
        return Err(PlatformError::Unsupported("iOS document picker hook not registered"));
    };
    let Some(open_fn) = hooks.pick_open_document else {
        return Err(PlatformError::Unsupported("iOS document picker"));
    };
    let csv = CString::new(filter.extensions.join(","))
        .map_err(|_| PlatformError::DocumentPicker("invalid extension list".to_owned()))?;
    // SAFETY: Swift allocates `IosByteBuffer` and releases it via `free_buffer`.
    let buf = unsafe { open_fn(csv.as_ptr()) };
    if buf.ptr.is_null() || buf.len == 0 {
        if let Some(free_fn) = hooks.free_buffer {
            unsafe { free_fn(buf) };
        }
        return Ok(None);
    }
    let bytes = unsafe { slice::from_raw_parts(buf.ptr, buf.len) }.to_vec();
    let display_name = if buf.name_ptr.is_null() {
        "picked-document".to_owned()
    } else {
        unsafe { CStr::from_ptr(buf.name_ptr) }
            .to_string_lossy()
            .into_owned()
    };
    if let Some(free_fn) = hooks.free_buffer {
        unsafe { free_fn(buf) };
    }
    Ok(Some(PickedDocument {
        display_name,
        mime_type: filter.mime_types.first().cloned(),
        source_uri: None,
        bytes,
    }))
}

fn ios_pick_save(req: &SaveDocumentRequest) -> Result<Option<SaveDocumentResult>, PlatformError> {
    let Some(hooks) = current_hooks() else {
        return Err(PlatformError::Unsupported("iOS save picker hook not registered"));
    };
    let Some(save_fn) = hooks.pick_save_document else {
        return Err(PlatformError::Unsupported("iOS document save picker"));
    };
    let name = CString::new(req.suggested_name.as_str())
        .map_err(|_| PlatformError::DocumentPicker("invalid filename".to_owned()))?;
    // SAFETY: `name` and `req.bytes` remain valid during synchronous export call.
    let ok = unsafe { save_fn(name.as_ptr(), req.bytes.as_ptr(), req.bytes.len()) };
    if !ok {
        return Ok(None);
    }
    Ok(Some(SaveDocumentResult {
        display_name: req.suggested_name.clone(),
        destination_uri: None,
        bytes_written: req.bytes.len(),
    }))
}

fn ios_share_file(payload: &SharePayload) -> Result<(), PlatformError> {
    let Some(hooks) = current_hooks() else {
        return Err(PlatformError::Unsupported("iOS share sheet hook not registered"));
    };
    let Some(share_fn) = hooks.share_file else {
        return Err(PlatformError::Unsupported("iOS share sheet"));
    };
    let title = CString::new(payload.title.as_str())
        .map_err(|_| PlatformError::DocumentPicker("invalid share title".to_owned()))?;
    let name = CString::new(payload.file_name.as_str())
        .map_err(|_| PlatformError::DocumentPicker("invalid share filename".to_owned()))?;
    // SAFETY: Strings and payload slice stay valid during FFI call.
    let ok = unsafe {
        share_fn(
            title.as_ptr(),
            name.as_ptr(),
            payload.bytes.as_ptr(),
            payload.bytes.len(),
        )
    };
    if ok {
        Ok(())
    } else {
        Err(PlatformError::DocumentPicker("UIActivityViewController failed".to_owned()))
    }
}

// ============================================================================
// Inbound C ABI Callbacks from `TerbaxBridge.swift`
// ============================================================================

/// Called by Swift `UIApplication` lifecycle & Data Protection observers.
/// `state_code`: 0 = Foreground, 1 = Inactive, 2 = Background, 3 = ScreenLocked, 4 = Terminating.
#[unsafe(no_mangle)]
pub extern "C" fn terbax_ios_on_lifecycle(state_code: i32) {
    let state = match state_code {
        1 => AppLifecycleState::Inactive,
        2 => AppLifecycleState::Background,
        3 => AppLifecycleState::ScreenLocked,
        4 => AppLifecycleState::Terminating,
        _ => AppLifecycleState::Foreground,
    };
    dispatch_runtime_event(MobileRuntimeEvent::Lifecycle(state));
}

/// Called by Swift `NWPathMonitor` when network reachability or transport changes.
/// `state_code`: 0 = Offline, 1 = Online, 2 = Interface Changed.
/// `transport_code`: 0 = Unknown, 1 = Wi-Fi, 2 = Cellular, 3 = Wired, 4 = VPN.
#[unsafe(no_mangle)]
pub extern "C" fn terbax_ios_on_network(state_code: i32, transport_code: i32, metered: bool) {
    let transport = match transport_code {
        1 => NetworkTransport::Wifi,
        2 => NetworkTransport::Cellular,
        3 => NetworkTransport::Ethernet,
        4 => NetworkTransport::Vpn,
        _ => NetworkTransport::Unknown,
    };
    let connectivity = match state_code {
        0 => NetworkConnectivity::Offline,
        2 => NetworkConnectivity::Changed { transport, metered },
        _ => NetworkConnectivity::Online { transport, metered },
    };
    dispatch_runtime_event(MobileRuntimeEvent::Network(connectivity));
}

/// Called by Swift `UIApplication.didReceiveMemoryWarningNotification`.
/// `level`: 0 = Normal, 1 = Moderate, 2 = Critical.
#[unsafe(no_mangle)]
pub extern "C" fn terbax_ios_on_memory_warning(level: i32) {
    let pressure = match level {
        1 => MemoryPressureLevel::Moderate,
        2 => MemoryPressureLevel::Critical,
        _ => MemoryPressureLevel::Normal,
    };
    dispatch_runtime_event(MobileRuntimeEvent::MemoryPressure(pressure));
}

/// Called by Swift `UIResponder.keyboardWillChangeFrameNotification`.
#[unsafe(no_mangle)]
pub extern "C" fn terbax_ios_on_keyboard_frame(visible: bool, height_pt: f32, safe_bottom_pt: f32) {
    dispatch_runtime_event(MobileRuntimeEvent::KeyboardMetrics(SoftKeyboardMetrics {
        visible,
        height_dp: height_pt.max(0.0),
        safe_bottom_inset_dp: safe_bottom_pt.max(0.0),
    }));
}
