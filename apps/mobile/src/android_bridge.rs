//! Android host entrypoint and JNI bridge for Terbax Mobile.
//!
//! Uses Slint's official `backend-android-activity-06` (`slint::android::init_with_event_listener`),
//! delegates sensitive keys to `platform::AndroidKeystoreStore` (backed by Android Keystore via
//! `ndk-context`), and bridges Android `ClipboardManager`, Storage Access Framework document picker,
//! Share Sheet, `ConnectivityManager`, `onTrimMemory`, screen lock, and IME insets via JNI.

#![allow(unsafe_code)]

use crate::runtime_events::{MobileRuntimeEvent, dispatch_runtime_event};
use crate::{MobilePlatformBundle, run_mobile_app};
use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jfloat, jint};
use platform::{
    AndroidPlatformPaths, AppLifecycleState, BridgeClipboard, CallbackDocumentPicker,
    CallbackShareService, DocumentFilter, MemoryPressureLevel, NetworkConnectivity,
    NetworkTransport, PickedDocument, PlatformError, SaveDocumentRequest, SaveDocumentResult,
    SharePayload, SoftKeyboardMetrics,
};
use slint::android::android_activity::{MainEvent, PollEvent};
use std::path::PathBuf;
use std::sync::Arc;

/// Android `NativeActivity` Rust entry point invoked by `android-activity`.
#[unsafe(no_mangle)]
pub fn android_main(app: slint::android::AndroidApp) {
    install_panic_logger();
    android_log("Terbax android_main started");

    // Initialize Slint with an Android activity lifecycle listener.
    if let Err(err) = slint::android::init_with_event_listener(app.clone(), |event| {
        if let PollEvent::Main(main_event) = event {
            match main_event {
                MainEvent::Resume { .. } | MainEvent::GainedFocus => {
                    dispatch_runtime_event(MobileRuntimeEvent::Lifecycle(
                        AppLifecycleState::Foreground,
                    ));
                }
                MainEvent::Pause | MainEvent::LostFocus => {
                    dispatch_runtime_event(MobileRuntimeEvent::Lifecycle(
                        AppLifecycleState::Inactive,
                    ));
                }
                MainEvent::Stop => {
                    dispatch_runtime_event(MobileRuntimeEvent::Lifecycle(
                        AppLifecycleState::Background,
                    ));
                }
                MainEvent::LowMemory => {
                    dispatch_runtime_event(MobileRuntimeEvent::MemoryPressure(
                        MemoryPressureLevel::Critical,
                    ));
                }
                MainEvent::Destroy => {
                    dispatch_runtime_event(MobileRuntimeEvent::Lifecycle(
                        AppLifecycleState::Terminating,
                    ));
                }
                _ => {}
            }
        }
    }) {
        android_log(&format!("Terbax Android Slint initialization failed: {err}"));
        return;
    }

    let internal_data = app
        .internal_data_path()
        .unwrap_or_else(|| PathBuf::from("/data/local/tmp/terbax"));
    let platform_context = match AndroidPlatformPaths::from_internal_data_path(internal_data)
        .resolve_context("terbax")
    {
        Ok(ctx) => ctx,
        Err(err) => {
            android_log(&format!("Terbax Android path resolution failed: {err}"));
            return;
        }
    };

    let bundle = match build_jni_bundle(&app, platform_context.clone()) {
        Ok(b) => b,
        Err(err) => {
            android_log(&format!("Terbax Android JNI bridge fallback: {err}"));
            MobilePlatformBundle::minimal(platform_context)
        }
    };

    if let Err(err) = run_mobile_app(bundle) {
        android_log(&format!("Terbax Android runtime error: {err}"));
    }
}

unsafe extern "C" {
    fn __android_log_write(
        prio: std::ffi::c_int,
        tag: *const std::ffi::c_char,
        text: *const std::ffi::c_char,
    ) -> std::ffi::c_int;
}

/// Writes a line to Android logcat (tag `Terbax`). `eprintln!` output is discarded on Android.
pub(crate) fn android_log(message: &str) {
    const ANDROID_LOG_ERROR: std::ffi::c_int = 6;
    let text = std::ffi::CString::new(message.replace('\0', " ")).unwrap_or_default();
    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.
    unsafe {
        __android_log_write(ANDROID_LOG_ERROR, c"Terbax".as_ptr(), text.as_ptr());
    }
}

fn install_panic_logger() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let backtrace = std::backtrace::Backtrace::force_capture();
        android_log(&format!("PANIC: {info}\n{backtrace}"));
        previous(info);
    }));
}

struct AndroidJniContext {
    vm: JavaVM,
    activity: GlobalRef,
}

impl AndroidJniContext {
    fn from_app(app: &slint::android::AndroidApp) -> Result<Self, PlatformError> {
        // SAFETY: `android-activity` guarantees `vm_as_ptr` and `activity_as_ptr` are valid
        // JNI pointers for the lifetime of `AndroidApp`.
        let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }
            .map_err(|err| PlatformError::Clipboard(format!("JNI JavaVM init failed: {err}")))?;
        let activity = {
            let env = vm
                .attach_current_thread()
                .map_err(|err| PlatformError::Clipboard(format!("JNI attach failed: {err}")))?;
            let obj = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };
            env.new_global_ref(obj)
                .map_err(|err| PlatformError::Clipboard(format!("JNI global ref failed: {err}")))?
        };
        Ok(Self { vm, activity })
    }

    fn read_clipboard(&self) -> Result<Option<String>, PlatformError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
        let val = env
            .call_method(
                &self.activity,
                "readClipboardText",
                "()Ljava/lang/String;",
                &[],
            )
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?
            .l()
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
        if val.is_null() {
            return Ok(None);
        }
        let jstr = JString::from(val);
        let text: String = env
            .get_string(&jstr)
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?
            .into();
        Ok(Some(text))
    }

    fn write_clipboard(&self, text: &str) -> Result<(), PlatformError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
        let jtext = env
            .new_string(text)
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
        env.call_method(
            &self.activity,
            "writeClipboardText",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&jtext)],
        )
        .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
        Ok(())
    }

    fn pick_open(&self, filter: &DocumentFilter) -> Result<Option<PickedDocument>, PlatformError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let mime = filter
            .mime_types
            .first()
            .map(String::as_str)
            .unwrap_or("*/*");
        let jmime = env
            .new_string(mime)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;

        let arr = env
            .call_method(
                &self.activity,
                "openDocumentBlocking",
                "(Ljava/lang/String;)[B",
                &[JValue::Object(&jmime)],
            )
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?
            .l()
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        if arr.is_null() {
            return Ok(None);
        }
        let jbytes = JByteArray::from(arr);
        let bytes = env
            .convert_byte_array(jbytes)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;

        let name_obj = env
            .call_method(
                &self.activity,
                "lastPickedDisplayName",
                "()Ljava/lang/String;",
                &[],
            )
            .ok()
            .and_then(|v| v.l().ok())
            .filter(|o| !o.is_null());
        let display_name = match name_obj {
            Some(obj) => env
                .get_string(&JString::from(obj))
                .map(String::from)
                .unwrap_or_else(|_| "picked-document".to_owned()),
            None => "picked-document".to_owned(),
        };

        Ok(Some(PickedDocument {
            display_name,
            mime_type: Some(mime.to_owned()),
            source_uri: None,
            bytes,
        }))
    }

    fn pick_save(
        &self,
        req: &SaveDocumentRequest,
    ) -> Result<Option<SaveDocumentResult>, PlatformError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jname = env
            .new_string(&req.suggested_name)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jmime = env
            .new_string(&req.mime_type)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jbytes = env
            .byte_array_from_slice(&req.bytes)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;

        let saved = env
            .call_method(
                &self.activity,
                "saveDocumentBlocking",
                "(Ljava/lang/String;Ljava/lang/String;[B)Z",
                &[
                    JValue::Object(&jname),
                    JValue::Object(&jmime),
                    JValue::Object(&jbytes),
                ],
            )
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?
            .z()
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;

        if !saved {
            return Ok(None);
        }
        Ok(Some(SaveDocumentResult {
            display_name: req.suggested_name.clone(),
            destination_uri: None,
            bytes_written: req.bytes.len(),
        }))
    }

    fn share_file(&self, payload: &SharePayload) -> Result<(), PlatformError> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jtitle = env
            .new_string(&payload.title)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jname = env
            .new_string(&payload.file_name)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jmime = env
            .new_string(&payload.mime_type)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        let jbytes = env
            .byte_array_from_slice(&payload.bytes)
            .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;

        env.call_method(
            &self.activity,
            "shareFileBytes",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[B)V",
            &[
                JValue::Object(&jtitle),
                JValue::Object(&jname),
                JValue::Object(&jmime),
                JValue::Object(&jbytes),
            ],
        )
        .map_err(|e| PlatformError::DocumentPicker(e.to_string()))?;
        Ok(())
    }
}

fn build_jni_bundle(
    app: &slint::android::AndroidApp,
    platform_context: platform::PlatformContext,
) -> Result<MobilePlatformBundle, PlatformError> {
    let ctx = Arc::new(AndroidJniContext::from_app(app)?);

    let clip_r = Arc::clone(&ctx);
    let clip_w = Arc::clone(&ctx);
    let clipboard = Arc::new(BridgeClipboard::new(
        Arc::new(move || clip_r.read_clipboard()),
        Arc::new(move |text| clip_w.write_clipboard(text)),
    ));

    let pick_open_ctx = Arc::clone(&ctx);
    let pick_save_ctx = Arc::clone(&ctx);
    let document_picker = Arc::new(CallbackDocumentPicker::new(
        Arc::new(move |filter| pick_open_ctx.pick_open(filter)),
        Arc::new(move |req| pick_save_ctx.pick_save(req)),
    ));

    let share_ctx = Arc::clone(&ctx);
    let share_service = Arc::new(CallbackShareService::new(Arc::new(move |payload| {
        share_ctx.share_file(payload)
    })));

    Ok(MobilePlatformBundle {
        platform_context,
        clipboard,
        document_picker,
        share_service,
    })
}

// ============================================================================
// Inbound JNI Callbacks from `dev.terbax.mobile.TerbaxBridge`
// ============================================================================

/// Called by Kotlin `ConnectivityManager.NetworkCallback`.
/// `state`: 0 = offline, 1 = online, 2 = network interface changed.
/// `transport`: 0 = unknown, 1 = wifi, 2 = cellular, 3 = ethernet, 4 = vpn.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_terbax_mobile_TerbaxBridge_nativeOnNetworkChanged(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    state: jint,
    transport_code: jint,
    metered: jboolean,
) {
    let transport = match transport_code {
        1 => NetworkTransport::Wifi,
        2 => NetworkTransport::Cellular,
        3 => NetworkTransport::Ethernet,
        4 => NetworkTransport::Vpn,
        _ => NetworkTransport::Unknown,
    };
    let is_metered = metered != 0;
    let connectivity = match state {
        0 => NetworkConnectivity::Offline,
        2 => NetworkConnectivity::Changed {
            transport,
            metered: is_metered,
        },
        _ => NetworkConnectivity::Online {
            transport,
            metered: is_metered,
        },
    };
    dispatch_runtime_event(MobileRuntimeEvent::Network(connectivity));
}

/// Called by Kotlin `ComponentCallbacks2.onTrimMemory`.
/// `level`: 0 = normal, 1 = moderate, 2 = critical.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_terbax_mobile_TerbaxBridge_nativeOnMemoryTrim(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    level: jint,
) {
    let pressure = match level {
        1 => MemoryPressureLevel::Moderate,
        2 => MemoryPressureLevel::Critical,
        _ => MemoryPressureLevel::Normal,
    };
    dispatch_runtime_event(MobileRuntimeEvent::MemoryPressure(pressure));
}

/// Called by Kotlin `ACTION_SCREEN_OFF` / `ACTION_USER_PRESENT` receiver.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_terbax_mobile_TerbaxBridge_nativeOnScreenLockChanged(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    locked: jboolean,
) {
    let state = if locked != 0 {
        AppLifecycleState::ScreenLocked
    } else {
        AppLifecycleState::Foreground
    };
    dispatch_runtime_event(MobileRuntimeEvent::Lifecycle(state));
}

/// Called by Kotlin `OnApplyWindowInsetsListener` when Android IME opens or closes.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_terbax_mobile_TerbaxBridge_nativeOnKeyboardHeight(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    visible: jboolean,
    height_dp: jfloat,
    safe_bottom_dp: jfloat,
) {
    dispatch_runtime_event(MobileRuntimeEvent::KeyboardMetrics(SoftKeyboardMetrics {
        visible: visible != 0,
        height_dp: height_dp.max(0.0),
        safe_bottom_inset_dp: safe_bottom_dp.max(0.0),
    }));
}
