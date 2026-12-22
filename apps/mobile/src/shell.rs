//! UI-thread state shared by the page modules.

use crate::MobileUiState;
use crate::backup_adapter::MobileBackupState;
use crate::device::DeviceBridge;
use crate::terminal_adapter::MobileTerminalAdapter;
use crate::ui::MobileWindow;
use app_core::{
    AppController, InteractiveTerminalSession, MobileLifecycleCoordinator, TerminalSessionStatus,
};
use slint::{ComponentHandle, ModelRc, VecModel};
use ssh_core::SharedRuntime;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

pub(crate) struct Shell {
    pub controller: Rc<RefCell<AppController>>,
    pub terminals: Rc<RefCell<MobileTerminalAdapter>>,
    pub ui_state: Rc<RefCell<MobileUiState>>,
    pub lifecycle: Rc<RefCell<MobileLifecycleCoordinator>>,
    pub backup: Rc<RefCell<MobileBackupState>>,
    pub device: Arc<dyn DeviceBridge>,
    pub cache_dir: PathBuf,
    /// Last count passed to [`DeviceBridge::set_active_sessions`].
    pub reported_sessions: Cell<i32>,
}

thread_local! {
    static SHELL: RefCell<Option<Rc<Shell>>> = const { RefCell::new(None) };
}

pub(crate) fn install(shell: Shell) {
    SHELL.with(|slot| *slot.borrow_mut() = Some(Rc::new(shell)));
}

pub(crate) fn uninstall() {
    SHELL.with(|slot| slot.borrow_mut().take());
}

/// Runs `f` with the shell; does nothing before start-up and after shutdown.
pub(crate) fn with_shell<R>(f: impl FnOnce(&Rc<Shell>) -> R) -> Option<R> {
    let shell = SHELL.with(|slot| slot.borrow().clone())?;
    Some(f(&shell))
}

impl Shell {
    pub fn runtime(&self) -> Option<SharedRuntime> {
        self.controller
            .borrow()
            .services()
            .ssh_manager
            .as_ref()
            .map(|m| m.runtime().clone())
    }

    /// The visible terminal tab if it is connected.
    pub fn connected_tab(&self) -> Option<Arc<InteractiveTerminalSession>> {
        self.terminals
            .borrow()
            .manager
            .active_session()
            .filter(|tab| tab.status() == TerminalSessionStatus::Connected)
    }

    /// Keeps the background notification in step with open sessions and transfers.
    pub fn report_active_sessions(&self) {
        let terminals = self
            .terminals
            .borrow()
            .manager
            .sessions()
            .iter()
            .filter(|tab| tab.ssh_session().is_connected())
            .count();
        let count = i32::try_from(terminals).unwrap_or(i32::MAX - 1)
            + i32::from(crate::sftp::needs_background());
        if self.reported_sessions.replace(count) != count {
            self.device.set_active_sessions(count);
        }
    }
}

pub(crate) fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows))
}

/// Runs blocking `work` on its own thread and passes its result to `done` on the UI thread.
pub(crate) fn run_in_background<T: Send + 'static>(
    window: &MobileWindow,
    work: impl FnOnce() -> T + Send + 'static,
    done: impl FnOnce(&MobileWindow, T) + Send + 'static,
) {
    let weak = window.as_weak();
    std::thread::spawn(move || {
        let output = work();
        let _ = weak.upgrade_in_event_loop(move |win| done(&win, output));
    });
}
