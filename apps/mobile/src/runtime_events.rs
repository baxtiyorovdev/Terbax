//! Thread-safe mobile runtime event dispatcher routing OS lifecycle, network,
//! memory pressure, and soft-keyboard metrics onto the Slint UI event loop.

use platform::{AppLifecycleState, MemoryPressureLevel, NetworkConnectivity, SoftKeyboardMetrics};
use std::sync::{Arc, OnceLock, RwLock};

/// Mobile OS runtime event dispatched from Android JNI / `android-activity`
/// callbacks.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MobileRuntimeEvent {
    /// Application moved between foreground, inactive, background, screen lock, or termination.
    Lifecycle(AppLifecycleState),
    /// Network connectivity changed (Wi-Fi, Cellular, Offline, handoff).
    Network(NetworkConnectivity),
    /// OS memory pressure warning (`onTrimMemory`).
    MemoryPressure(MemoryPressureLevel),
    /// Native soft keyboard height / visibility update.
    KeyboardMetrics(SoftKeyboardMetrics),
    /// The system Back button or gesture.
    BackPressed,
    /// Another app asked Terbax to open a document.
    DocumentOpened,
}

type EventSink = Arc<dyn Fn(MobileRuntimeEvent) + Send + Sync>;

fn event_sink_slot() -> &'static RwLock<Option<EventSink>> {
    static SLOT: OnceLock<RwLock<Option<EventSink>>> = OnceLock::new();
    SLOT.get_or_init(|| RwLock::new(None))
}

/// Registers the active mobile UI event sink (invoked once when `MobileWindow` initializes).
pub fn register_runtime_event_sink(sink: EventSink) {
    if let Ok(mut guard) = event_sink_slot().write() {
        *guard = Some(sink);
    }
}

/// Unregisters the runtime event sink during teardown.
pub fn unregister_runtime_event_sink() {
    if let Ok(mut guard) = event_sink_slot().write() {
        *guard = None;
    }
}

/// Dispatches an OS lifecycle/network/memory/keyboard event to the active mobile UI shell.
pub fn dispatch_runtime_event(event: MobileRuntimeEvent) {
    let sink = event_sink_slot()
        .read()
        .ok()
        .and_then(|guard| guard.clone());
    if let Some(sink) = sink {
        sink(event);
    }
}
