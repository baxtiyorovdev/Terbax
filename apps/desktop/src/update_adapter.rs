//! Connects `crates/updater` to the update dialog.
//!
//! The check runs once at startup, silently unless there is a new version, and on
//! demand from Settings → About. Network and disk work runs on worker threads.

use crate::ui::{MainWindow, UpdateStage, UpdateUi};
use slint::{ComponentHandle, Weak};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use updater::{Restart, Update, UpdateError};

/// Owns the update found by the last check and the restart prepared by installing it.
#[derive(Debug, Default)]
struct Shared {
    update: Mutex<Option<Arc<Update>>>,
    restart: Mutex<Option<Restart>>,
    /// Gives each download its own directory: a cancelled one may still be stopping.
    attempts: AtomicU32,
}

/// Returned by [`install`]; lets `main` start the new version after a clean shutdown.
#[derive(Debug)]
pub struct UpdateHandle(Arc<Shared>);

impl UpdateHandle {
    /// Starts the updated app if an update was installed. Call last, before exiting.
    pub fn restart_if_updated(&self) {
        if let Some(restart) = take(&self.0.restart)
            && let Err(err) = restart.launch()
        {
            eprintln!("could not start the updated Terbax: {err}");
        }
    }
}

/// Binds the update dialog and starts the startup check. `staging` is a directory
/// used only for update downloads; its contents are deleted.
pub fn install(window: &MainWindow, staging: PathBuf) -> UpdateHandle {
    let shared = Arc::new(Shared::default());
    let ui = window.global::<UpdateUi>();
    updater::clean_up(&staging);

    {
        let weak = window.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_check_clicked(move || check(&weak, &shared, true));
    }

    // Each download also has its own flag, so a retry cannot revive a cancelled one.
    let cancel = Arc::new(Mutex::new(Arc::new(AtomicBool::new(false))));
    {
        let cancel = Arc::clone(&cancel);
        ui.on_cancel_clicked(move || lock(&cancel).store(true, Ordering::Relaxed));
    }
    {
        let weak = window.as_weak();
        let shared = Arc::clone(&shared);
        ui.on_install_clicked(move || {
            let cancelled = Arc::new(AtomicBool::new(false));
            *lock(&cancel) = Arc::clone(&cancelled);
            let attempt = shared.attempts.fetch_add(1, Ordering::Relaxed);
            let staging = staging.join(attempt.to_string());
            download_and_install(&weak, &shared, staging, cancelled);
        });
    }

    if updater::current_version().is_some() {
        check(&window.as_weak(), &shared, false);
    }
    UpdateHandle(shared)
}

/// `requested` is `true` when the user asked, so "up to date" and errors are shown.
fn check(window: &Weak<MainWindow>, shared: &Arc<Shared>, requested: bool) {
    let Some(win) = window.upgrade() else {
        return;
    };
    let Some(current) = updater::current_version() else {
        crate::show_toast(&win, "This is a local build, so it is not updated", 0);
        return;
    };
    if requested {
        win.global::<UpdateUi>().set_checking(true);
    }

    let window = window.clone();
    let shared = Arc::clone(shared);
    thread::spawn(move || {
        let result = updater::check(&current);
        on_ui(&window, move |win| {
            let ui = win.global::<UpdateUi>();
            if requested {
                ui.set_checking(false);
            }
            // The other check already found the update and the dialog is in use.
            if ui.get_open() {
                return;
            }
            match result {
                Ok(Some(update)) => offer(win, &shared, update),
                Ok(None) if requested => {
                    crate::show_toast(win, "You have the latest version", 1);
                }
                Err(err) if requested => {
                    crate::show_toast(win, &format!("Update check failed: {err}"), 2);
                }
                Ok(None) | Err(_) => {}
            }
        });
    });
}

fn offer(win: &MainWindow, shared: &Shared, update: Update) {
    let ui = win.global::<UpdateUi>();
    ui.set_version(update.version().to_string().into());
    ui.set_page_url(update.page_url().into());
    ui.set_stage(if update.can_install() {
        UpdateStage::Available
    } else {
        UpdateStage::Manual
    });
    *lock(&shared.update) = Some(Arc::new(update));
    ui.set_open(true);
}

fn download_and_install(
    window: &Weak<MainWindow>,
    shared: &Arc<Shared>,
    staging: PathBuf,
    cancelled: Arc<AtomicBool>,
) {
    let (Some(win), Some(update)) = (window.upgrade(), lock(&shared.update).clone()) else {
        return;
    };
    let ui = win.global::<UpdateUi>();
    ui.set_progress(0.0);
    ui.set_stage(UpdateStage::Downloading);

    let window = window.clone();
    let shared = Arc::clone(shared);
    thread::spawn(move || {
        let mut shown_percent = 0;
        let result = update.install(&staging, |done, total| {
            if cancelled.load(Ordering::Relaxed) {
                return false;
            }
            let percent = (done * 100).checked_div(total).unwrap_or(0).min(100);
            if percent != shown_percent {
                shown_percent = percent;
                let cancelled = Arc::clone(&cancelled);
                on_ui(&window, move |win| show_progress(win, percent, &cancelled));
            }
            true
        });
        on_ui(&window, move |win| finish(win, &shared, result, &cancelled));
    });
}

fn show_progress(win: &MainWindow, percent: u64, cancelled: &AtomicBool) {
    if cancelled.load(Ordering::Relaxed) {
        return;
    }
    let ui = win.global::<UpdateUi>();
    ui.set_progress(f32::from(u8::try_from(percent).unwrap_or(100)) / 100.0);
    if percent == 100 {
        ui.set_stage(UpdateStage::Installing);
    }
}

fn finish(
    win: &MainWindow,
    shared: &Shared,
    result: Result<Restart, UpdateError>,
    cancelled: &AtomicBool,
) {
    // The dialog is already closed, or even open again for another attempt. If the
    // files were replaced just before that, the new version starts next time.
    if cancelled.load(Ordering::Relaxed) {
        return;
    }
    let ui = win.global::<UpdateUi>();
    match result {
        Ok(restart) => {
            *lock(&shared.restart) = Some(restart);
            let _ = slint::quit_event_loop();
        }
        // Cancelled outside the dialog: the system's password prompt was dismissed.
        Err(UpdateError::Cancelled) => ui.set_stage(UpdateStage::Available),
        Err(err) => {
            let mut message = err.to_string();
            if let Some(first) = message.get_mut(..1) {
                first.make_ascii_uppercase();
            }
            ui.set_error(message.into());
            ui.set_stage(UpdateStage::Failed);
        }
    }
}

fn on_ui(window: &Weak<MainWindow>, action: impl FnOnce(&MainWindow) + Send + 'static) {
    let _ = window.upgrade_in_event_loop(move |win| action(&win));
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn take<T>(mutex: &Mutex<Option<T>>) -> Option<T> {
    lock(mutex).take()
}
