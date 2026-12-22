//! Connects `crates/updater` to the update sheet.
//!
//! The check runs once at startup, silently unless there is a new version, and on
//! demand from Settings. Terbax downloads and verifies the APK, and Android installs it.

use crate::shell::{run_in_background, with_shell};
use crate::show_toast;
use crate::ui::{MobileWindow, UpdateStage, UpdateUi};
use slint::ComponentHandle;
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use updater::{Update, UpdateError};

#[derive(Default)]
struct State {
    update: Option<Arc<Update>>,
    /// Downloaded and verified package of `update`.
    package: Option<PathBuf>,
    /// Belongs to one download, so that a retry cannot revive a cancelled one.
    cancelled: Arc<AtomicBool>,
    /// Gives each download its own folder: a cancelled one may still be stopping.
    attempts: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|state| f(&mut state.borrow_mut()))
}

pub(crate) fn install(window: &MobileWindow) {
    with_state(|s| *s = State::default());
    let ui = window.global::<UpdateUi>();
    let weak = window.as_weak();
    ui.on_check(move || {
        if let Some(win) = weak.upgrade() {
            check(&win, true);
        }
    });
    let weak = window.as_weak();
    ui.on_cancel(move || {
        with_state(|s| s.cancelled.store(true, Ordering::Relaxed));
        if let Some(win) = weak.upgrade() {
            win.global::<UpdateUi>().set_open(false);
        }
    });
    let weak = window.as_weak();
    ui.on_install(move || {
        if let Some(win) = weak.upgrade() {
            // Android may have asked for a permission first, so installing can be repeated.
            match with_state(|s| s.package.clone()) {
                Some(package) => open_installer(&win, package),
                None => download(&win),
            }
        }
    });
    let weak = window.as_weak();
    ui.on_open_page(move || {
        let page = with_state(|s| s.update.as_ref().map(|u| u.page_url().to_owned()));
        if let (Some(win), Some(page)) = (weak.upgrade(), page) {
            win.global::<UpdateUi>().set_open(false);
            with_shell(|shell| {
                if let Err(err) = shell.device.open_url(&page) {
                    show_toast(&win, &err, 3);
                }
            });
        }
    });

    if let (Some(current), Some(staging)) = (updater::current_version(), staging_dir()) {
        ui.set_current_version(current.to_string().into());
        std::thread::spawn(move || updater::clean_up(&staging));
        check(window, false);
    }
}

fn staging_dir() -> Option<PathBuf> {
    with_shell(|shell| shell.cache_dir.join("updates"))
}

/// `requested` is `true` when the user asked, so "up to date" and errors are shown.
fn check(window: &MobileWindow, requested: bool) {
    let Some(current) = updater::current_version() else {
        show_toast(window, "This is a local build, so it is not updated", 0);
        return;
    };
    if requested {
        window.global::<UpdateUi>().set_checking(true);
    }
    run_in_background(
        window,
        move || updater::check(&current),
        move |win, result| {
            let ui = win.global::<UpdateUi>();
            if requested {
                ui.set_checking(false);
            }
            if ui.get_open() {
                return;
            }
            match result {
                Ok(Some(update)) => offer(win, update),
                Ok(None) if requested => show_toast(win, "You have the latest version", 1),
                Err(err) if requested => {
                    show_toast(win, &format!("Update check failed: {err}"), 3);
                }
                Ok(None) | Err(_) => {}
            }
        },
    );
}

fn offer(window: &MobileWindow, update: Update) {
    let ui = window.global::<UpdateUi>();
    ui.set_version(update.version().to_string().into());
    ui.set_stage(if update.can_install() {
        UpdateStage::Available
    } else {
        UpdateStage::Manual
    });
    with_state(|s| {
        s.update = Some(Arc::new(update));
        s.package = None;
    });
    ui.set_open(true);
}

fn download(window: &MobileWindow) {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (update, attempt) = with_state(|s| {
        s.cancelled = Arc::clone(&cancelled);
        s.attempts += 1;
        (s.update.clone(), s.attempts)
    });
    let (Some(update), Some(staging)) = (update, staging_dir()) else {
        return;
    };
    let staging = staging.join(attempt.to_string());
    let ui = window.global::<UpdateUi>();
    ui.set_progress(0.0);
    ui.set_stage(UpdateStage::Downloading);

    let weak = window.as_weak();
    let flag = Arc::clone(&cancelled);
    run_in_background(
        window,
        move || {
            let mut shown = 0;
            update.download(&staging, |done, total| {
                let percent = (done * 100).checked_div(total).unwrap_or(0).min(100);
                if percent != shown {
                    shown = percent;
                    let flag = Arc::clone(&flag);
                    let _ = weak.upgrade_in_event_loop(move |win| {
                        if !flag.load(Ordering::Relaxed) {
                            let percent = u8::try_from(percent).unwrap_or(100);
                            win.global::<UpdateUi>()
                                .set_progress(f32::from(percent) / 100.0);
                        }
                    });
                }
                !flag.load(Ordering::Relaxed)
            })
        },
        move |win, result| {
            if cancelled.load(Ordering::Relaxed) {
                return;
            }
            match result {
                Ok(package) => {
                    with_state(|s| s.package = Some(package.clone()));
                    open_installer(win, package);
                }
                Err(UpdateError::Cancelled) => win.global::<UpdateUi>().set_open(false),
                Err(err) => fail(win, &err.to_string()),
            }
        },
    );
}

fn open_installer(window: &MobileWindow, package: PathBuf) {
    let result = with_shell(|shell| shell.device.install_package(&package));
    match result {
        Some(Ok(())) => window
            .global::<UpdateUi>()
            .set_stage(UpdateStage::Installing),
        Some(Err(err)) => fail(window, &err),
        None => {}
    }
}

fn fail(window: &MobileWindow, message: &str) {
    let mut message = message.to_owned();
    if let Some(first) = message.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let ui = window.global::<UpdateUi>();
    ui.set_error(message.into());
    ui.set_stage(UpdateStage::Failed);
}
