//! Android host entrypoint and JNI bridge for Terbax Mobile.
//!
//! Uses Slint's official `backend-android-activity-06` (`slint::android::init_with_event_listener`),
//! delegates sensitive keys to `platform::AndroidKeystoreStore` (backed by Android Keystore via
//! `ndk-context`), and bridges Android `ClipboardManager`, Storage Access Framework document picker,
//! Share Sheet, `ConnectivityManager`, `onTrimMemory`, screen lock, and IME insets via JNI.

#![allow(unsafe_code)]

use crate::device::DeviceBridge;
use crate::runtime_events::{MobileRuntimeEvent, dispatch_runtime_event};
use crate::{MobilePlatformBundle, run_mobile_app};
use jni::JNIEnv;
use jni::JavaVM;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jfloat, jint};
use platform::{
    AndroidPlatformPaths, AppLifecycleState, BridgeClipboard, CallbackDocumentPicker,
    CallbackShareService, MemoryPressureLevel, NetworkConnectivity, NetworkTransport,
    PickedDocument, PlatformError, SaveDocumentRequest, SaveDocumentResult, SharePayload,
    SoftKeyboardMetrics,
};
use slint::android::android_activity::{MainEvent, PollEvent};
use std::path::{Path, PathBuf};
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
        android_log(&format!(
            "Terbax Android Slint initialization failed: {err}"
        ));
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

/// Calls methods of `MainActivity`.
struct AndroidJniContext {
    vm: JavaVM,
    activity: GlobalRef,
}

const PICKED_FILE: &str = "()Ldev/terbax/mobile/PickedFile;";

impl AndroidJniContext {
    fn from_app(app: &slint::android::AndroidApp) -> Result<Self, String> {
        // SAFETY: `android-activity` guarantees `vm_as_ptr` and `activity_as_ptr` are valid
        // JNI pointers for the lifetime of `AndroidApp`.
        let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }
            .map_err(|err| format!("JNI JavaVM init failed: {err}"))?;
        let activity = {
            let env = vm
                .attach_current_thread()
                .map_err(|err| format!("JNI attach failed: {err}"))?;
            let obj = unsafe { JObject::from_raw(app.activity_as_ptr().cast()) };
            env.new_global_ref(obj)
                .map_err(|err| format!("JNI global ref failed: {err}"))?
        };
        Ok(Self { vm, activity })
    }

    /// Runs `f` on the current thread and frees the Java objects it created.
    ///
    /// A Java exception becomes an error with its message. It must not stay pending:
    /// the next JNI call would abort the process.
    fn with_env<T>(
        &self,
        f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> Result<T, String> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|err| err.to_string())?;
        let result = env.with_local_frame(32, |env| f(env, self.activity.as_obj()));
        result.map_err(|err| take_exception(&mut env).unwrap_or_else(|| err.to_string()))
    }

    /// Calls a method that takes strings and returns nothing.
    fn call(&self, method: &str, args: &[&str]) -> Result<(), String> {
        let signature = format!("({})V", "Ljava/lang/String;".repeat(args.len()));
        self.with_env(|env, activity| {
            let args = args
                .iter()
                .map(|arg| env.new_string(arg))
                .collect::<Result<Vec<_>, _>>()?;
            let args: Vec<_> = args.iter().map(|arg| JValue::Object(arg)).collect();
            env.call_method(activity, method, signature, &args)?.v()
        })
    }

    /// Calls a method that takes and returns a path or another string, or `null`.
    fn call_for_string(&self, method: &str, arg: &str) -> Result<Option<String>, String> {
        self.with_env(|env, activity| {
            let arg = env.new_string(arg)?;
            let value = env
                .call_method(
                    activity,
                    method,
                    "(Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(&arg)],
                )?
                .l()?;
            optional_string(env, value)
        })
    }

    fn read_clipboard(&self) -> Result<Option<String>, String> {
        self.with_env(|env, activity| {
            let value = env
                .call_method(activity, "readClipboardText", "()Ljava/lang/String;", &[])?
                .l()?;
            optional_string(env, value)
        })
    }

    /// Calls a method that returns a `PickedFile` or `null`.
    fn picked_file(&self, method: &str) -> Result<Option<PickedDocument>, String> {
        self.with_env(|env, activity| {
            let file = env.call_method(activity, method, PICKED_FILE, &[])?.l()?;
            if file.is_null() {
                return Ok(None);
            }
            let name = env.get_field(&file, "name", "Ljava/lang/String;")?.l()?;
            let bytes = JByteArray::from(env.get_field(&file, "bytes", "[B")?.l()?);
            Ok(Some(PickedDocument {
                display_name: optional_string(env, name)?.unwrap_or_default(),
                mime_type: None,
                source_uri: None,
                bytes: env.convert_byte_array(bytes)?,
            }))
        })
    }

    fn pick_save(&self, req: &SaveDocumentRequest) -> Result<Option<SaveDocumentResult>, String> {
        let name = self.with_env(|env, activity| {
            let name = env.new_string(&req.suggested_name)?;
            let mime = env.new_string(&req.mime_type)?;
            let bytes = env.byte_array_from_slice(&req.bytes)?;
            let saved = env
                .call_method(
                    activity,
                    "saveDocumentBlocking",
                    "(Ljava/lang/String;Ljava/lang/String;[B)Ljava/lang/String;",
                    &[
                        JValue::Object(&name),
                        JValue::Object(&mime),
                        JValue::Object(&bytes),
                    ],
                )?
                .l()?;
            optional_string(env, saved)
        })?;
        Ok(name.map(|display_name| SaveDocumentResult {
            display_name,
            destination_uri: None,
            bytes_written: req.bytes.len(),
        }))
    }

    fn share_file(&self, payload: &SharePayload) -> Result<(), String> {
        self.with_env(|env, activity| {
            let title = env.new_string(&payload.title)?;
            let name = env.new_string(&payload.file_name)?;
            let mime = env.new_string(&payload.mime_type)?;
            let bytes = env.byte_array_from_slice(&payload.bytes)?;
            env.call_method(
                activity,
                "shareFileBytes",
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[B)V",
                &[
                    JValue::Object(&title),
                    JValue::Object(&name),
                    JValue::Object(&mime),
                    JValue::Object(&bytes),
                ],
            )?
            .v()
        })
    }
}

impl DeviceBridge for AndroidJniContext {
    fn pick_files(&self, staging: &Path) -> Result<Vec<PathBuf>, String> {
        let staging = path_text(staging)?;
        // One path per line: the Kotlin side removes control characters from names.
        let paths = self.call_for_string("pickFilesBlocking", staging)?;
        Ok(paths
            .as_deref()
            .unwrap_or_default()
            .lines()
            .map(PathBuf::from)
            .collect())
    }

    fn pick_folder(&self, staging: &Path) -> Result<Option<PathBuf>, String> {
        let path = self.call_for_string("pickFolderBlocking", path_text(staging)?)?;
        Ok(path.map(PathBuf::from))
    }

    fn save_to_downloads(&self, path: &Path) -> Result<String, String> {
        self.call_for_string("saveToDownloads", path_text(path)?)
            .map(Option::unwrap_or_default)
    }

    fn install_package(&self, package: &Path) -> Result<(), String> {
        self.call("installPackage", &[path_text(package)?])
    }

    fn open_url(&self, url: &str) -> Result<(), String> {
        self.call("openUrl", &[url])
    }

    fn set_active_sessions(&self, count: i32) {
        let result = self.with_env(|env, activity| {
            env.call_method(activity, "setActiveSessions", "(I)V", &[JValue::Int(count)])?
                .v()
        });
        if let Err(err) = result {
            android_log(&format!("Background notification failed: {err}"));
        }
    }

    fn move_to_background(&self) {
        if let Err(err) = self.call("moveToBackground", &[]) {
            android_log(&format!("Leaving the app failed: {err}"));
        }
    }

    fn take_opened_document(&self) -> Option<PickedDocument> {
        self.picked_file("takeOpenedDocument")
            .unwrap_or_else(|err| {
                android_log(&format!("Opening a document failed: {err}"));
                None
            })
    }
}

fn path_text(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("unsupported file name: {}", path.display()))
}

fn optional_string(
    env: &mut JNIEnv<'_>,
    value: JObject<'_>,
) -> jni::errors::Result<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    let value = JString::from(value);
    let text = env.get_string(&value)?.into();
    Ok(Some(text))
}

/// Clears the pending Java exception and returns its message.
fn take_exception(env: &mut JNIEnv<'_>) -> Option<String> {
    let exception = env.exception_occurred().ok().filter(|e| !e.is_null())?;
    let _ = env.exception_clear();
    let mut text = |method: &str| {
        let value = env
            .call_method(&exception, method, "()Ljava/lang/String;", &[])
            .and_then(|value| value.l())
            .and_then(|value| optional_string(env, value));
        let _ = env.exception_clear();
        value.ok().flatten().filter(|text| !text.is_empty())
    };
    text("getLocalizedMessage").or_else(|| text("toString"))
}

fn build_jni_bundle(
    app: &slint::android::AndroidApp,
    platform_context: platform::PlatformContext,
) -> Result<MobilePlatformBundle, PlatformError> {
    let ctx = Arc::new(AndroidJniContext::from_app(app).map_err(PlatformError::Clipboard)?);

    let clip_r = Arc::clone(&ctx);
    let clip_w = Arc::clone(&ctx);
    let clipboard = Arc::new(BridgeClipboard::new(
        Arc::new(move || clip_r.read_clipboard().map_err(PlatformError::Clipboard)),
        Arc::new(move |text| {
            clip_w
                .call("writeClipboardText", &[text])
                .map_err(PlatformError::Clipboard)
        }),
    ));

    let pick_open_ctx = Arc::clone(&ctx);
    let pick_save_ctx = Arc::clone(&ctx);
    let document_picker = Arc::new(CallbackDocumentPicker::new(
        // The system picker shows every file: Android does not know the types of
        // `.sshx` archives and SSH keys, so a filter would hide them.
        Arc::new(move |_filter| {
            pick_open_ctx
                .picked_file("openDocumentBlocking")
                .map_err(PlatformError::DocumentPicker)
        }),
        Arc::new(move |req| {
            pick_save_ctx
                .pick_save(req)
                .map_err(PlatformError::DocumentPicker)
        }),
    ));

    let share_ctx = Arc::clone(&ctx);
    let share_service = Arc::new(CallbackShareService::new(Arc::new(move |payload| {
        share_ctx
            .share_file(payload)
            .map_err(PlatformError::DocumentPicker)
    })));

    Ok(MobilePlatformBundle {
        platform_context,
        clipboard,
        document_picker,
        share_service,
        device: ctx,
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

/// Called when Slint did not use the system Back button or gesture.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_terbax_mobile_TerbaxBridge_nativeOnBackPressed(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    dispatch_runtime_event(MobileRuntimeEvent::BackPressed);
}

/// Called when another app opened a document in the running activity.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_terbax_mobile_TerbaxBridge_nativeOnDocumentOpened(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    dispatch_runtime_event(MobileRuntimeEvent::DocumentOpened);
}
