//! SFTP file manager page.
//!
//! Protocol work runs on the shared Tokio runtime through [`SftpBrowserContext`], and
//! results come back to the UI thread. Android only hands out file contents, not paths,
//! so uploads and downloads pass through a staging folder in the app cache.

use crate::shell::{Shell, model, run_in_background, with_shell};
use crate::ui::{MobileWindow, SftpCrumb, SftpEntryItem, SftpTargetItem, SftpUi, TransferItem};
use crate::{AuthPurpose, needs_ssh_agent, prompt_for_credentials, show_toast};
use app_core::{
    SftpBrowserContext, SftpHostTarget, SftpListing, format_unix_date, transfer_progress_text,
};
use sftp_core::{
    EntryKind, FileCategory, OverwritePolicy, RemoteEntry, RemotePath, SftpError,
    TransferDirection, TransferHandle, TransferId, TransferNotifyFn, TransferProgress,
    TransferState, format_octal_permissions, format_size, parse_octal_permissions,
    validate_file_name,
};
use slint::{ComponentHandle, SharedString};
use ssh_core::{AuthCredentials, ConnectionState, SessionId, SshSession};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use storage::{HostId, HostSort};

const NEW_FOLDER: i32 = 1;
const RENAME: i32 = 2;
const PERMISSIONS: i32 = 3;
const GO_TO_PATH: i32 = 4;

/// Asked one at a time, so that several picked files do not replace each other's question.
enum Question {
    Delete { path: RemotePath, recursive: bool },
    ReplaceRemote { upload: Upload, message: String },
}

/// A staged local copy and the remote folder it goes to.
#[derive(Clone)]
struct Upload {
    local: PathBuf,
    remote_dir: RemotePath,
    is_dir: bool,
}

impl Upload {
    fn discard(&self) {
        if let Some(staging) = self.local.parent() {
            // The staging folder is shared by files picked together.
            let _ = if self.is_dir {
                std::fs::remove_dir_all(&self.local)
            } else {
                std::fs::remove_file(&self.local)
            };
            let _ = std::fs::remove_dir(staging);
        }
    }
}

#[derive(Default)]
struct State {
    browser: Option<SftpBrowserContext>,
    /// The SSH session was opened for this page and closes with it.
    owns_session: bool,
    connecting: Option<Arc<SshSession>>,
    path: Option<RemotePath>,
    entries: Vec<RemoteEntry>,
    questions: VecDeque<Question>,
    /// Incremented for each listing request, so that late answers are ignored.
    listing_seq: u64,
    active_transfers: i32,
    /// Finished downloads still being copied to the Downloads folder.
    saving: i32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::default();
}

static STAGING_COUNTER: AtomicU32 = AtomicU32::new(0);
/// Set while a refresh of the transfer list is already queued on the UI thread.
static TRANSFERS_DIRTY: AtomicBool = AtomicBool::new(false);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|state| f(&mut state.borrow_mut()))
}

/// Whether an open connection or a transfer must survive in the background.
pub(crate) fn needs_background() -> bool {
    with_state(|s| {
        s.active_transfers > 0
            || s.saving > 0
            || s.owns_session
                && s.browser
                    .as_ref()
                    .is_some_and(SftpBrowserContext::is_connected)
    })
}

pub(crate) fn install(window: &MobileWindow) {
    with_state(|s| *s = State::default());
    with_shell(|shell| {
        let staging = staging_root(shell);
        std::thread::spawn(move || std::fs::remove_dir_all(staging));
    });

    let ui = window.global::<SftpUi>();
    macro_rules! bind {
        ($setter:ident, |$win:ident, $shell:ident $(, $arg:ident)*| $body:expr) => {{
            let weak = window.as_weak();
            ui.$setter(move |$($arg),*| {
                if let Some($win) = weak.upgrade() {
                    let $win = &$win;
                    with_shell(|$shell| $body);
                }
            });
        }};
    }

    bind!(on_connect_target, |win, shell, kind, id| {
        if kind == 0 {
            connect_session(win, shell, &SessionId(id.to_string()));
        } else {
            connect_host(win, shell, &HostId(id.to_string()), None);
        }
    });
    bind!(on_disconnect, |win, shell| {
        detach(win, shell);
        render_targets(win, shell);
    });
    bind!(on_open_entry, |win, shell, name| {
        if let Some(entry) = find_entry(&name) {
            load(win, shell, Location::Path(entry.path));
        }
    });
    bind!(on_open_path, |win, shell, path| {
        load(win, shell, Location::Text(path.to_string()));
    });
    bind!(on_go_up, |win, shell| {
        let parent = with_state(|s| s.path.as_ref().and_then(RemotePath::parent));
        if let Some(parent) = parent {
            load(win, shell, Location::Path(parent));
        }
    });
    bind!(on_refresh, |win, shell| refresh_listing(win, shell));
    bind!(on_upload_files, |win, shell| pick_upload(win, shell, false));
    bind!(on_upload_folder, |win, shell| pick_upload(win, shell, true));
    bind!(on_download_selected, |win, shell| download_selected(
        win, shell
    ));
    bind!(on_copy_path, |win, shell| {
        if let Some(entry) = take_selected(win) {
            let result = shell
                .controller
                .borrow()
                .copy_to_clipboard(entry.path.as_str());
            match result {
                Ok(()) => show_toast(win, "Path copied", 1),
                Err(err) => show_toast(win, &err.to_string(), 3),
            }
        }
    });
    bind!(on_begin_name_dialog, |win, _shell, kind| begin_name_dialog(
        win, kind
    ));
    bind!(on_submit_name, |win, shell| submit_name(win, shell));
    bind!(on_delete_selected, |win, _shell| {
        if let Some(entry) = take_selected(win) {
            let recursive = entry.kind == EntryKind::Directory;
            ask(
                win,
                Question::Delete {
                    path: entry.path,
                    recursive,
                },
            );
        }
    });
    bind!(on_respond_confirm, |win, shell, accepted| answer(
        win, shell, accepted
    ));
    bind!(on_cancel_transfer, |win, shell, id| {
        if let (Ok(manager), Ok(id)) = (shell.controller.borrow().sftp_manager(), u64::try_from(id))
        {
            manager.cancel_transfer(TransferId(id));
        }
        render_transfers(win, shell);
    });
    bind!(on_clear_transfers, |win, shell| {
        if let Ok(manager) = shell.controller.borrow().sftp_manager() {
            manager.clear_finished_transfers();
        }
        render_transfers(win, shell);
    });
}

/// Called when the page becomes visible.
pub(crate) fn on_shown(window: &MobileWindow) {
    with_shell(|shell| {
        render_targets(window, shell);
        render_session(window);
        render_transfers(window, shell);
    });
}

pub(crate) fn shut_down() {
    with_shell(|shell| {
        if let Ok(manager) = shell.controller.borrow().sftp_manager() {
            manager.cancel_all_transfers();
        }
    });
    with_state(|s| *s = State::default());
}

/// Runs `work` on the shared runtime and passes its result to `done` on the UI thread.
fn spawn<T: Send + 'static>(
    window: &MobileWindow,
    shell: &Shell,
    work: impl Future<Output = T> + Send + 'static,
    done: impl FnOnce(&MobileWindow, &Shell, T) + Send + 'static,
) {
    let Some(runtime) = shell.runtime() else {
        return;
    };
    let weak = window.as_weak();
    runtime.spawn(async move {
        let output = work.await;
        let _ = weak.upgrade_in_event_loop(move |win| {
            with_shell(|shell| done(&win, shell, output));
        });
    });
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

fn connect_session(window: &MobileWindow, shell: &Shell, id: &SessionId) {
    let result = shell.controller.borrow().sftp_context_for_session(id);
    match result {
        Ok(browser) => {
            detach(window, shell);
            attach(window, shell, browser, false);
        }
        Err(err) => {
            show_toast(window, &format!("Cannot open files: {err}"), 3);
            render_targets(window, shell);
        }
    }
}

/// Opens the files of a saved host, asking for a password or passphrase if needed.
pub(crate) fn connect_host(
    window: &MobileWindow,
    shell: &Shell,
    host_id: &HostId,
    credentials: Option<AuthCredentials>,
) {
    if !shell.lifecycle.borrow().network_state().is_online() {
        show_toast(window, "The device is offline", 2);
        return;
    }
    if needs_ssh_agent(window, &shell.controller.borrow(), host_id) {
        return;
    }
    let target = shell
        .controller
        .borrow()
        .sftp_target_for_host(host_id, credentials);
    match target {
        Ok(SftpHostTarget::Reuse(browser)) => {
            detach(window, shell);
            attach(window, shell, browser, false);
        }
        Ok(SftpHostTarget::NeedsCredentials { host, reason }) => prompt_for_credentials(
            window,
            &mut shell.ui_state.borrow_mut(),
            &host,
            reason,
            AuthPurpose::Sftp,
        ),
        Ok(SftpHostTarget::Connect { session, host }) => {
            detach(window, shell);
            with_state(|s| s.connecting = Some(Arc::clone(&session)));
            render_session(window);
            let connecting = Arc::clone(&session);
            spawn(
                window,
                shell,
                async move { connecting.connect().await },
                move |win, shell, result| finish_connect(win, shell, &session, &host.name, result),
            );
        }
        Err(err) => show_toast(window, &format!("Cannot open files: {err}"), 3),
    }
}

fn finish_connect(
    window: &MobileWindow,
    shell: &Shell,
    session: &Arc<SshSession>,
    host_name: &str,
    result: Result<(), ssh_core::SshError>,
) {
    let wanted = with_state(|s| {
        let wanted = s
            .connecting
            .as_ref()
            .is_some_and(|c| c.id() == session.id());
        if wanted {
            s.connecting = None;
        }
        wanted
    });
    let opened = result.map_err(|err| err.to_string()).and_then(|()| {
        if !wanted {
            return Err(String::new());
        }
        shell
            .controller
            .borrow()
            .sftp_context_for_connected(Arc::clone(session))
            .map_err(|err| err.to_string())
    });
    match opened {
        Ok(browser) => attach(window, shell, browser, true),
        Err(err) => {
            remove_session(shell, session.id());
            if wanted {
                render_session(window);
                show_toast(
                    window,
                    &format!("Could not connect to {host_name}: {err}"),
                    3,
                );
            }
        }
    }
}

fn remove_session(shell: &Shell, id: &SessionId) {
    if let Some(ssh) = &shell.controller.borrow().services().ssh_manager {
        let _ = ssh.remove_session(id);
    }
}

fn attach(window: &MobileWindow, shell: &Shell, browser: SftpBrowserContext, owns_session: bool) {
    let session = Arc::clone(browser.session());
    with_state(|s| {
        s.browser = Some(browser);
        s.owns_session = owns_session;
    });
    render_session(window);
    render_entries(window);
    watch_session(window, shell, session);
    load(window, shell, Location::Home);
    shell.report_active_sessions();
}

fn watch_session(window: &MobileWindow, shell: &Shell, session: Arc<SshSession>) {
    let Some(runtime) = shell.runtime() else {
        return;
    };
    let weak = window.as_weak();
    runtime.spawn(async move {
        let mut changes = session.subscribe_state();
        let id = session.id().clone();
        drop(session);
        while changes.changed().await.is_ok() {
            let state = changes.borrow().clone();
            let closed = matches!(state, ConnectionState::Disconnected);
            let id = id.clone();
            let _ = weak.upgrade_in_event_loop(move |win| {
                let bound =
                    with_state(|s| s.browser.as_ref().is_some_and(|b| b.session().id() == &id));
                if bound {
                    render_session(&win);
                    with_shell(|shell| {
                        shell.report_active_sessions();
                        if matches!(state, ConnectionState::Connected) {
                            refresh_listing(&win, shell);
                        }
                    });
                }
            });
            if closed {
                break;
            }
        }
    });
}

fn detach(window: &MobileWindow, shell: &Shell) {
    let (browser, owned) = with_state(|s| {
        s.path = None;
        s.entries.clear();
        s.listing_seq += 1;
        // A connection attempt that is not wanted any more closes itself when it ends.
        s.connecting = None;
        (s.browser.take(), std::mem::take(&mut s.owns_session))
    });
    if let (Some(browser), Some(runtime)) = (browser, shell.runtime()) {
        let ssh = shell.controller.borrow().services().ssh_manager.clone();
        runtime.spawn(async move {
            let id = browser.session().id().clone();
            browser.manager().close_session(&id).await;
            // Sessions shared with a terminal tab stay open.
            if let Some(ssh) = ssh.filter(|_| owned) {
                let _ = ssh.remove_session(&id);
            }
        });
    }
    let ui = window.global::<SftpUi>();
    ui.set_loading(false);
    ui.set_error(SharedString::new());
    ui.set_selected(SharedString::new());
    render_session(window);
    render_entries(window);
    shell.report_active_sessions();
}

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

enum Location {
    Home,
    Path(RemotePath),
    /// Typed by the user: absolute, or relative to the open folder.
    Text(String),
}

fn load(window: &MobileWindow, shell: &Shell, location: Location) {
    let Some((browser, current, seq)) = with_state(|s| {
        s.listing_seq += 1;
        let current = s.path.clone().unwrap_or_else(RemotePath::root);
        Some((s.browser.clone()?, current, s.listing_seq))
    }) else {
        return;
    };
    let ui = window.global::<SftpUi>();
    ui.set_loading(true);
    ui.set_error(SharedString::new());
    spawn(
        window,
        shell,
        async move {
            match location {
                Location::Home => browser.open_home().await,
                Location::Path(path) => browser.list(path).await,
                Location::Text(text) => browser.navigate(&current, &text).await,
            }
        },
        move |win, _, result: Result<SftpListing, SftpError>| {
            if with_state(|s| s.listing_seq) != seq {
                return;
            }
            let ui = win.global::<SftpUi>();
            ui.set_loading(false);
            match result {
                Ok(listing) => {
                    with_state(|s| {
                        s.path = Some(listing.path);
                        s.entries = listing.entries;
                    });
                    render_entries(win);
                }
                Err(err) => {
                    ui.set_error(err.to_string().into());
                    if err.is_connection_loss() {
                        render_session(win);
                    }
                }
            }
        },
    );
}

fn refresh_listing(window: &MobileWindow, shell: &Shell) {
    let location = with_state(|s| s.path.clone()).map_or(Location::Home, Location::Path);
    load(window, shell, location);
}

fn find_entry(name: &str) -> Option<RemoteEntry> {
    with_state(|s| s.entries.iter().find(|e| e.name == name).cloned())
}

/// The entry of the open action sheet; closes the sheet.
fn take_selected(window: &MobileWindow) -> Option<RemoteEntry> {
    let ui = window.global::<SftpUi>();
    let entry = find_entry(&ui.get_selected());
    ui.set_selected(SharedString::new());
    entry
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn render_targets(window: &MobileWindow, shell: &Shell) {
    let ctrl = shell.controller.borrow();
    let mut targets: Vec<SftpTargetItem> = ctrl
        .list_sftp_session_choices()
        .into_iter()
        .map(|choice| {
            let host = choice
                .host_id
                .as_ref()
                .and_then(|id| ctrl.get_host(id).ok().flatten());
            SftpTargetItem {
                kind: 0,
                id: choice.session_id.0.into(),
                label: host.map_or_else(|| choice.label.clone(), |h| h.name).into(),
                detail: format!("{}, open session", choice.label).into(),
            }
        })
        .collect();
    let hosts = ctrl.list_hosts(HostSort::default()).unwrap_or_default();
    targets.extend(hosts.into_iter().map(|host| SftpTargetItem {
        kind: 1,
        id: host.id.0.into(),
        label: host.name.into(),
        detail: format!("{}@{}:{}", host.username, host.hostname, host.port).into(),
    }));
    window.global::<SftpUi>().set_targets(model(targets));
}

fn render_session(window: &MobileWindow) {
    let ui = window.global::<SftpUi>();
    let (status, label, detail) = with_state(|s| match (&s.browser, &s.connecting) {
        (_, Some(session)) => (2, app_core::session_label(session), "Connecting…"),
        (Some(browser), None) if browser.is_connected() => {
            (1, browser.label().to_owned(), "Connected")
        }
        (Some(browser), None) => (3, browser.label().to_owned(), "Connection lost"),
        (None, None) => (0, String::new(), ""),
    });
    ui.set_status(status);
    ui.set_host_label(label.into());
    ui.set_status_detail(detail.into());
}

fn render_entries(window: &MobileWindow) {
    let ui = window.global::<SftpUi>();
    with_state(|s| {
        ui.set_entries(model(s.entries.iter().map(entry_item).collect()));
        ui.set_path(
            s.path
                .as_ref()
                .map(RemotePath::as_str)
                .unwrap_or_default()
                .into(),
        );
        let crumbs = s
            .path
            .as_ref()
            .map(RemotePath::breadcrumbs)
            .unwrap_or_default();
        ui.set_crumbs(model(
            crumbs
                .into_iter()
                .map(|crumb| SftpCrumb {
                    label: crumb.label.into(),
                    path: crumb.path.as_str().into(),
                })
                .collect(),
        ));
    });
}

fn entry_item(entry: &RemoteEntry) -> SftpEntryItem {
    let category = entry.category();
    let (icon, tone) = match category {
        FileCategory::Directory => ("folder", 0),
        FileCategory::Symlink => ("link", 1),
        FileCategory::Archive => ("archive", 4),
        FileCategory::Image | FileCategory::Video => ("eye", 3),
        FileCategory::Audio => ("play", 3),
        FileCategory::Code => ("code", 2),
        FileCategory::Config => ("settings", 2),
        FileCategory::Executable => ("terminal", 6),
        FileCategory::Key => ("key", 5),
        FileCategory::Special => ("database", 1),
        FileCategory::Text | FileCategory::Document | FileCategory::Other => ("file", 1),
    };
    let kind = match (entry.kind, entry.link_target_kind) {
        (EntryKind::Symlink, Some(EntryKind::Directory)) => "Link to folder".to_owned(),
        (EntryKind::Symlink, Some(_)) => "Link to file".to_owned(),
        (EntryKind::Symlink, None) => "Broken link".to_owned(),
        (EntryKind::File, _) => entry
            .size
            .map_or_else(|| category.label().to_owned(), format_size),
        _ => category.label().to_owned(),
    };
    let detail = match entry.modified {
        Some(time) => format!("{kind} · {}", format_unix_date(time)),
        None => kind,
    };
    SftpEntryItem {
        name: entry.name.as_str().into(),
        is_dir: entry.is_navigable_dir(),
        is_link: entry.kind == EntryKind::Symlink,
        icon: icon.into(),
        tone,
        detail: detail.into(),
        permissions: entry.permissions_string().into(),
    }
}

fn render_transfers(window: &MobileWindow, shell: &Shell) {
    let mut transfers = match shell.controller.borrow().sftp_manager() {
        Ok(manager) => manager.transfers(),
        Err(_) => return,
    };
    transfers.reverse(); // newest first
    let active = transfers.iter().filter(|t| !t.state.is_finished()).count();
    let active = i32::try_from(active).unwrap_or(i32::MAX);
    with_state(|s| s.active_transfers = active);
    let ui = window.global::<SftpUi>();
    ui.set_active_transfers(active);
    ui.set_transfers(model(transfers.iter().map(transfer_item).collect()));
    shell.report_active_sessions();
}

fn transfer_item(progress: &TransferProgress) -> TransferItem {
    let failed = matches!(progress.state, TransferState::Failed(_));
    TransferItem {
        id: i32::try_from(progress.id.0).unwrap_or(i32::MAX),
        name: progress.file_name.as_str().into(),
        is_upload: progress.direction == TransferDirection::Upload,
        progress: transfer_progress_text(progress).into(),
        fraction: progress.fraction().unwrap_or(0.0),
        status: match &progress.state {
            TransferState::Failed(err) => format!("Failed: {err}"),
            other => other.label(),
        }
        .into(),
        active: !progress.state.is_finished(),
        failed,
    }
}

// ---------------------------------------------------------------------------
// Transfers
// ---------------------------------------------------------------------------

fn staging_root(shell: &Shell) -> PathBuf {
    shell.cache_dir.join("sftp")
}

/// A new, not yet created folder for one pick or download.
fn new_staging_dir(shell: &Shell) -> PathBuf {
    let number = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    staging_root(shell).join(format!("{}-{number}", std::process::id()))
}

fn transfer_notifier(window: &MobileWindow) -> TransferNotifyFn {
    let weak = window.as_weak();
    Arc::new(move |_: &TransferProgress| {
        if TRANSFERS_DIRTY.swap(true, Ordering::AcqRel) {
            return;
        }
        let queued = weak.upgrade_in_event_loop(|win| {
            TRANSFERS_DIRTY.store(false, Ordering::Release);
            with_shell(|shell| render_transfers(&win, shell));
        });
        if queued.is_err() {
            TRANSFERS_DIRTY.store(false, Ordering::Release);
        }
    })
}

fn pick_upload(window: &MobileWindow, shell: &Shell, folder: bool) {
    window.global::<SftpUi>().set_add_open(false);
    let Some(remote_dir) = with_state(|s| s.path.clone()) else {
        return;
    };
    let device = Arc::clone(&shell.device);
    let staging = new_staging_dir(shell);
    run_in_background(
        window,
        move || {
            if folder {
                device
                    .pick_folder(&staging)
                    .map(|picked| picked.into_iter().collect::<Vec<_>>())
            } else {
                device.pick_files(&staging)
            }
        },
        move |win, picked| match picked {
            Ok(paths) => {
                with_shell(|shell| {
                    for local in paths {
                        let upload = Upload {
                            is_dir: local.is_dir(),
                            local,
                            remote_dir: remote_dir.clone(),
                        };
                        request_upload(win, shell, upload);
                    }
                });
            }
            Err(err) => show_toast(win, &format!("Could not read the selection: {err}"), 3),
        },
    );
}

/// Uploads, or asks first when the name is already taken.
fn request_upload(window: &MobileWindow, shell: &Shell, upload: Upload) {
    let Some(browser) = with_state(|s| s.browser.clone()) else {
        upload.discard();
        return;
    };
    let (local, remote_dir) = (upload.local.clone(), upload.remote_dir.clone());
    spawn(
        window,
        shell,
        async move { browser.upload_conflict(&local, &remote_dir).await },
        move |win, shell, existing| match existing {
            Ok(None) => start_upload(win, shell, upload, OverwritePolicy::Fail),
            Ok(Some(entry)) if !upload.is_dir && entry.kind == EntryKind::File => {
                let size = entry.size.map(format_size).unwrap_or_default();
                let message = format!(
                    "{} already exists in {} ({size}).",
                    entry.name, upload.remote_dir
                );
                ask(win, Question::ReplaceRemote { upload, message });
            }
            Ok(Some(entry)) if upload.is_dir && entry.kind == EntryKind::Directory => {
                let message = format!(
                    "{} already exists in {}. Files with the same names will be replaced.",
                    entry.name, upload.remote_dir
                );
                ask(win, Question::ReplaceRemote { upload, message });
            }
            Ok(Some(entry)) => {
                upload.discard();
                let message = format!("{} exists and has a different type", entry.name);
                show_toast(win, &message, 3);
            }
            Err(err) => {
                upload.discard();
                show_toast(win, &err.to_string(), 3);
            }
        },
    );
}

fn start_upload(window: &MobileWindow, shell: &Shell, upload: Upload, overwrite: OverwritePolicy) {
    let Some(browser) = with_state(|s| s.browser.clone()) else {
        upload.discard();
        return;
    };
    let notify = Some(transfer_notifier(window));
    let local = upload.local.clone();
    let started = if upload.is_dir {
        browser.start_upload_dir(local, &upload.remote_dir, overwrite, notify)
    } else {
        browser.start_upload(local, &upload.remote_dir, overwrite, notify)
    };
    watch(window, shell, started, move |win, shell, name, result| {
        upload.discard();
        if result.is_ok() {
            show_toast(win, &format!("Uploaded {name}"), 1);
            let shown = with_state(|s| s.path.as_ref() == Some(&upload.remote_dir));
            if shown {
                refresh_listing(win, shell);
            }
        }
    });
}

fn download_selected(window: &MobileWindow, shell: &Shell) {
    let Some(entry) = take_selected(window) else {
        return;
    };
    if entry.kind == EntryKind::Other
        || entry.kind == EntryKind::Symlink && entry.link_target_kind.is_none()
    {
        show_toast(window, "Only files and folders can be downloaded", 2);
        return;
    }
    let Some(browser) = with_state(|s| s.browser.clone()) else {
        return;
    };
    let staging = new_staging_dir(shell);
    let target = std::fs::create_dir_all(&staging)
        .map_err(|err| SftpError::from_local_io(&err, &staging))
        .and_then(|()| SftpBrowserContext::download_target(&entry.path, &staging));
    let target = match target {
        Ok(target) => target,
        Err(err) => {
            show_toast(window, &err.to_string(), 3);
            return;
        }
    };
    let notify = Some(transfer_notifier(window));
    let started = if entry.is_navigable_dir() {
        browser.start_download_dir(&entry.path, &staging, OverwritePolicy::Fail, notify)
    } else {
        browser.start_download(&entry.path, &staging, OverwritePolicy::Fail, notify)
    };
    watch(window, shell, started, move |win, shell, name, result| {
        if result.is_ok() {
            save_download(win, shell, name, target, staging);
        } else {
            let _ = std::fs::remove_dir_all(staging);
        }
    });
}

/// Moves a finished download from the cache to the public Downloads folder.
fn save_download(
    window: &MobileWindow,
    shell: &Shell,
    name: String,
    file: PathBuf,
    staging: PathBuf,
) {
    with_state(|s| s.saving += 1);
    let device = Arc::clone(&shell.device);
    run_in_background(
        window,
        move || {
            let saved = device.save_to_downloads(&file);
            let _ = std::fs::remove_dir_all(staging);
            saved
        },
        move |win, saved| {
            with_state(|s| s.saving -= 1);
            with_shell(|shell| shell.report_active_sessions());
            match saved {
                Ok(place) => show_toast(win, &format!("{name} saved to {place}"), 1),
                Err(err) => show_toast(win, &format!("Could not save {name}: {err}"), 3),
            }
        },
    );
}

/// Shows the transfer, and calls `done` with its name when it ends.
fn watch(
    window: &MobileWindow,
    shell: &Shell,
    started: Result<TransferHandle, SftpError>,
    done: impl FnOnce(&MobileWindow, &Shell, String, &Result<u64, SftpError>) + Send + 'static,
) {
    let handle = match started {
        Ok(handle) => handle,
        Err(err) => {
            show_toast(window, &err.to_string(), 3);
            done(window, shell, String::new(), &Err(err));
            return;
        }
    };
    let name = handle.progress().file_name;
    render_transfers(window, shell);
    spawn(
        window,
        shell,
        handle.wait(),
        move |win, shell, result: Result<u64, SftpError>| {
            match &result {
                Ok(_) => {}
                Err(SftpError::Cancelled) => show_toast(win, &format!("Cancelled {name}"), 0),
                Err(err) => show_toast(win, &format!("{name}: {err}"), 3),
            }
            // Before the refresh, so that a download being saved still counts as active.
            done(win, shell, name, &result);
            render_transfers(win, shell);
        },
    );
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

fn ask(window: &MobileWindow, question: Question) {
    let first = with_state(|s| {
        s.questions.push_back(question);
        s.questions.len() == 1
    });
    if first {
        show_question(window);
    }
}

fn show_question(window: &MobileWindow) {
    let ui = window.global::<SftpUi>();
    let texts = with_state(|s| {
        Some(match s.questions.front()? {
            Question::Delete { path, recursive } => (
                if *recursive {
                    "Delete folder?"
                } else {
                    "Delete file?"
                },
                if *recursive {
                    format!("{path} and everything in it will be deleted from the server.")
                } else {
                    format!("{path} will be deleted from the server.")
                },
                "Delete",
            ),
            Question::ReplaceRemote { upload, message } => (
                if upload.is_dir {
                    "Merge folders?"
                } else {
                    "Replace file?"
                },
                message.clone(),
                if upload.is_dir { "Merge" } else { "Replace" },
            ),
        })
    });
    if let Some((title, message, label)) = texts {
        ui.set_confirm_title(title.into());
        ui.set_confirm_message(message.into());
        ui.set_confirm_label(label.into());
        ui.set_confirm_open(true);
    } else {
        ui.set_confirm_open(false);
    }
}

fn answer(window: &MobileWindow, shell: &Shell, accepted: bool) {
    let question = with_state(|s| s.questions.pop_front());
    show_question(window);
    match question {
        Some(Question::ReplaceRemote { upload, .. }) if accepted => {
            start_upload(window, shell, upload, OverwritePolicy::Overwrite);
        }
        Some(Question::ReplaceRemote { upload, .. }) => upload.discard(),
        Some(Question::Delete { path, recursive }) if accepted => {
            let Some(browser) = with_state(|s| s.browser.clone()) else {
                return;
            };
            let name = path.file_name().unwrap_or_default().to_owned();
            spawn(
                window,
                shell,
                async move { browser.delete(&path, recursive).await },
                move |win, shell, result| {
                    match result {
                        Ok(_) => show_toast(win, &format!("Deleted {name}"), 1),
                        Err(err) => show_toast(win, &format!("Could not delete: {err}"), 3),
                    }
                    refresh_listing(win, shell);
                },
            );
        }
        Some(Question::Delete { .. }) | None => {}
    }
}

fn begin_name_dialog(window: &MobileWindow, kind: i32) {
    let ui = window.global::<SftpUi>();
    let selected = ui.get_selected();
    let value = match kind {
        RENAME => selected.to_string(),
        PERMISSIONS => find_entry(&selected)
            .and_then(|e| e.mode)
            .map(|mode| format_octal_permissions(mode & 0o7777))
            .unwrap_or_default(),
        GO_TO_PATH => ui.get_path().to_string(),
        _ => String::new(),
    };
    ui.set_name_value(value.into());
    ui.set_name_error(SharedString::new());
    ui.set_name_dialog(kind);
}

fn submit_name(window: &MobileWindow, shell: &Shell) {
    let ui = window.global::<SftpUi>();
    let kind = ui.get_name_dialog();
    let value = ui.get_name_value().trim().to_owned();
    if kind == GO_TO_PATH {
        ui.set_name_dialog(0);
        load(window, shell, Location::Text(value));
        return;
    }
    let Some((browser, dir)) = with_state(|s| Some((s.browser.clone()?, s.path.clone()?))) else {
        ui.set_name_dialog(0);
        return;
    };
    let mode = parse_octal_permissions(&value);
    let problem = if kind == PERMISSIONS {
        mode.is_none()
            .then(|| "Enter an octal mode such as 644 or 755".to_owned())
    } else {
        validate_file_name(&value).err().map(|err| err.to_string())
    };
    if let Some(problem) = problem {
        ui.set_name_error(problem.into());
        return;
    }
    let entry = find_entry(&ui.get_selected());
    spawn(
        window,
        shell,
        async move {
            match (kind, entry, mode) {
                (NEW_FOLDER, _, _) => browser.create_dir(&dir, &value).await.map(|_| ()),
                (RENAME, Some(entry), _) => browser.rename(&entry.path, &value).await.map(|_| ()),
                (PERMISSIONS, Some(entry), Some(mode)) => {
                    browser.set_permissions(&entry.path, mode).await
                }
                _ => Ok(()),
            }
        },
        |win, shell, result| {
            let ui = win.global::<SftpUi>();
            match result {
                Ok(()) => {
                    ui.set_name_dialog(0);
                    ui.set_selected(SharedString::new());
                    refresh_listing(win, shell);
                }
                Err(err) => ui.set_name_error(err.to_string().into()),
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discarding_an_upload_keeps_other_files_picked_with_it() {
        let staging = std::env::temp_dir().join(format!("terbax-upload-{}", std::process::id()));
        std::fs::create_dir_all(&staging).unwrap();
        let upload = |name: &str| {
            let local = staging.join(name);
            std::fs::write(&local, name).unwrap();
            Upload {
                local,
                remote_dir: RemotePath::root(),
                is_dir: false,
            }
        };
        let (first, second) = (upload("a"), upload("b"));
        first.discard();
        assert!(!first.local.exists() && second.local.exists());
        second.discard();
        assert!(!staging.exists());
    }
}
