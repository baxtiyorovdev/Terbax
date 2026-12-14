//! Slint UI adapter for the SFTP file manager.
//!
//! Keeps the UI thin: all protocol work runs on the shared Tokio runtime through
//! `app_core::SftpBrowserContext`, and results are delivered back to the UI thread with
//! `slint::invoke_from_event_loop`. Transfer progress notifications are coalesced so the
//! UI is refreshed at most once per event-loop turn regardless of transfer count.

use crate::ui::{MainWindow, SftpCrumb, SftpEntry, SftpTargetItem, SftpUi, TransferItem};
use app_core::{AppController, SftpBrowserContext, SftpHostTarget, SftpListing};
use sftp_core::{
    EntryKind, FileCategory, LocalEntry, OverwritePolicy, RemoteEntry, RemotePath, SftpError,
    TransferDirection, TransferNotifyFn, TransferProgress, TransferState, format_octal_permissions,
    format_size, list_local_dir, parse_octal_permissions,
};
use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use ssh_core::{ConnectionState, SharedRuntime, SshSession};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use storage::{HostId, HostSort};

/// Pending single-field dialog action.
#[derive(Debug, Clone)]
enum NameAction {
    NewFolder { dir: RemotePath },
    Rename { path: RemotePath },
    Chmod { path: RemotePath },
}

/// Pending confirmation dialog action.
#[derive(Debug, Clone)]
enum ConfirmAction {
    Delete {
        path: RemotePath,
        recursive: bool,
    },
    OverwriteUpload {
        local: PathBuf,
        remote_dir: RemotePath,
        is_dir: bool,
    },
    OverwriteDownload {
        remote: RemotePath,
        local_dir: PathBuf,
        is_dir: bool,
    },
}

/// Queued confirmation prompt so multi-file drops never overwrite each other's dialog.
#[derive(Debug, Clone)]
struct PendingConfirm {
    action: ConfirmAction,
    title: String,
    message: String,
    label: String,
}

/// UI-thread state of the SFTP page.
#[derive(Debug, Default)]
pub struct SftpUiState {
    context: Option<SftpBrowserContext>,
    /// `true` when the SSH session was opened specifically for SFTP (closed with it).
    owns_session: bool,
    connecting: Option<Arc<SshSession>>,
    remote_path: Option<RemotePath>,
    remote_entries: Vec<RemoteEntry>,
    local_path: Option<PathBuf>,
    local_entries: Vec<LocalEntry>,
    name_action: Option<NameAction>,
    confirm_action: Option<ConfirmAction>,
    pending_confirms: VecDeque<PendingConfirm>,
    /// Incremented per remote listing request so stale async results are discarded.
    listing_seq: u64,
}

struct Context {
    controller: Rc<RefCell<AppController>>,
    state: Rc<RefCell<SftpUiState>>,
    runtime: SharedRuntime,
    transfers_dirty: Arc<AtomicBool>,
}

thread_local! {
    static SFTP_CONTEXT: RefCell<Option<Rc<Context>>> = const { RefCell::new(None) };
}

fn with_ctx<R>(f: impl FnOnce(&Context) -> R) -> Option<R> {
    let ctx = SFTP_CONTEXT.with(|slot| slot.borrow().clone())?;
    Some(f(&ctx))
}

/// Runs `fut` on the shared runtime and delivers its output to `done` on the UI thread.
fn spawn_ui<T, F, D>(runtime: &SharedRuntime, window: Weak<MainWindow>, fut: F, done: D)
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
    D: FnOnce(&MainWindow, T) + Send + 'static,
{
    runtime.spawn(async move {
        let output = fut.await;
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(win) = window.upgrade() {
                done(&win, output);
            }
        });
    });
}

fn toast(window: &MainWindow, message: &str, kind: i32) {
    crate::show_toast(window, message, kind);
}

fn error_message(err: &SftpError) -> String {
    match err {
        SftpError::Cancelled => "Cancelled".to_owned(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// View-model conversion
// ---------------------------------------------------------------------------

fn icon_for(category: FileCategory) -> (&'static str, i32) {
    match category {
        FileCategory::Directory => ("DIR", 0),
        FileCategory::Symlink => ("LNK", 7),
        FileCategory::Archive => ("ZIP", 4),
        FileCategory::Image => ("IMG", 3),
        FileCategory::Audio => ("AUD", 3),
        FileCategory::Video => ("VID", 3),
        FileCategory::Code => ("SRC", 2),
        FileCategory::Config => ("CFG", 2),
        FileCategory::Text => ("TXT", 1),
        FileCategory::Document => ("DOC", 1),
        FileCategory::Executable => ("EXE", 6),
        FileCategory::Key => ("KEY", 5),
        FileCategory::Special => ("SPC", 7),
        FileCategory::Other => ("FIL", 1),
    }
}

fn format_modified(ts: Option<i64>) -> String {
    ts.map_or_else(|| "—".to_owned(), crate::format_unix_date)
}

fn remote_entry_item(entry: &RemoteEntry) -> SftpEntry {
    let category = entry.category();
    let (icon, tone) = icon_for(category);
    let type_label = if entry.kind == EntryKind::Symlink {
        match entry.link_target_kind {
            Some(EntryKind::Directory) => "Link → folder",
            Some(EntryKind::File) => "Link → file",
            _ => "Broken link",
        }
    } else {
        category.label()
    };
    SftpEntry {
        name: entry.name.as_str().into(),
        is_dir: entry.is_navigable_dir(),
        is_link: entry.kind == EntryKind::Symlink,
        icon: icon.into(),
        icon_tone: tone,
        type_label: type_label.into(),
        size: match entry.kind {
            EntryKind::File => entry.size.map_or_else(|| "—".to_owned(), format_size),
            _ => "—".to_owned(),
        }
        .into(),
        permissions: entry.permissions_string().into(),
        modified: format_modified(entry.modified).into(),
        owner: entry
            .uid
            .map_or_else(String::new, |uid| uid.to_string())
            .into(),
    }
}

fn local_entry_item(entry: &LocalEntry) -> SftpEntry {
    let category = entry.category();
    let (icon, tone) = icon_for(category);
    SftpEntry {
        name: entry.name.as_str().into(),
        is_dir: entry.is_navigable_dir(),
        is_link: entry.kind == EntryKind::Symlink,
        icon: icon.into(),
        icon_tone: tone,
        type_label: category.label().into(),
        size: entry
            .size
            .map_or_else(|| "—".to_owned(), format_size)
            .into(),
        permissions: entry
            .mode
            .map_or_else(|| "—".to_owned(), sftp_core::format_permissions)
            .into(),
        modified: format_modified(entry.modified).into(),
        owner: SharedString::new(),
    }
}

fn remote_crumbs(path: &RemotePath) -> Vec<SftpCrumb> {
    path.breadcrumbs()
        .into_iter()
        .map(|c| SftpCrumb {
            label: c.label.into(),
            path: c.path.as_str().into(),
        })
        .collect()
}

fn local_crumbs(path: &Path) -> Vec<SftpCrumb> {
    let mut crumbs: Vec<SftpCrumb> = path
        .ancestors()
        .map(|p| SftpCrumb {
            label: p
                .file_name()
                .map_or_else(
                    || p.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                )
                .into(),
            path: p.display().to_string().into(),
        })
        .collect();
    crumbs.reverse();
    crumbs
}

fn transfer_item(p: &TransferProgress) -> TransferItem {
    let total = p.total_bytes.map(format_size);
    let done = format_size(p.bytes_transferred);
    let progress = if p.is_dir {
        match (&p.state, p.total_files, total) {
            (TransferState::Running, Some(tf), Some(total)) => format!(
                "{}/{tf} files · {done} / {total} · {}/s",
                p.files_transferred,
                format_size(p.bytes_per_second)
            ),
            (TransferState::Running, Some(tf), None) => {
                format!("{}/{tf} files · {done}", p.files_transferred)
            }
            (TransferState::Running, None, _) => "Scanning folder…".to_owned(),
            (TransferState::Completed, Some(tf), Some(total)) => {
                let noun = if tf == 1 { "file" } else { "files" };
                format!("{tf} {noun} · {total}")
            }
            (TransferState::Completed, Some(tf), None) => {
                let noun = if tf == 1 { "file" } else { "files" };
                format!("{tf} {noun} · {done}")
            }
            (_, Some(tf), Some(total)) => {
                format!("{}/{tf} files · {done} / {total}", p.files_transferred)
            }
            (_, Some(tf), None) => format!("{}/{tf} files · {done}", p.files_transferred),
            (_, None, Some(total)) => format!("{done} / {total}"),
            (_, None, None) => done,
        }
    } else {
        match (&p.state, total) {
            (TransferState::Running, Some(total)) => {
                format!("{done} / {total} · {}/s", format_size(p.bytes_per_second))
            }
            (TransferState::Completed, Some(total)) => total,
            (_, Some(total)) => format!("{done} / {total}"),
            (_, None) => done,
        }
    };
    let status = match &p.state {
        TransferState::Failed(err) => format!("Failed: {}", error_message(err)),
        other => other.label(),
    };
    TransferItem {
        id: i32::try_from(p.id.0).unwrap_or(i32::MAX),
        name: p.file_name.as_str().into(),
        is_dir: p.is_dir,
        direction: match p.direction {
            TransferDirection::Upload => "↑",
            TransferDirection::Download => "↓",
        }
        .into(),
        size: p.total_bytes.map(format_size).unwrap_or_default().into(),
        progress: progress.into(),
        fraction: p.fraction().unwrap_or(0.0),
        status: status.into(),
        active: !p.state.is_finished(),
        failed: matches!(p.state, TransferState::Failed(_)),
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn render_session(window: &MainWindow, state: &SftpUiState) {
    let ui = window.global::<SftpUi>();
    if let Some(ctx) = &state.context {
        let connected = ctx.is_connected();
        ui.set_connected(connected);
        ui.set_status(if connected { 1 } else { 3 });
        ui.set_host_label(ctx.label().into());
        let has_proxy = ctx.session().config().proxy_command.is_some();
        ui.set_status_detail(
            if !connected {
                "SSH session lost — reconnect to continue"
            } else if state.owns_session && has_proxy {
                "dedicated SSH connection · ProxyCommand"
            } else if state.owns_session {
                "dedicated SSH connection"
            } else if has_proxy {
                "reusing live SSH session · ProxyCommand"
            } else {
                "reusing live SSH session"
            }
            .into(),
        );
    } else if let Some(session) = &state.connecting {
        ui.set_connected(false);
        ui.set_status(2);
        ui.set_host_label(app_core::session_label(session).into());
        ui.set_status_detail("connecting…".into());
    } else {
        ui.set_connected(false);
        ui.set_status(0);
        ui.set_host_label("No SFTP session".into());
        ui.set_status_detail(SharedString::new());
    }
}

fn render_remote(window: &MainWindow, state: &SftpUiState) {
    let ui = window.global::<SftpUi>();
    let items: Vec<SftpEntry> = state.remote_entries.iter().map(remote_entry_item).collect();
    ui.set_remote_entries(ModelRc::from(Rc::new(VecModel::from(items))));
    match &state.remote_path {
        Some(path) => {
            ui.set_remote_path(path.as_str().into());
            ui.set_remote_path_input(path.as_str().into());
            ui.set_remote_crumbs(ModelRc::from(Rc::new(VecModel::from(remote_crumbs(path)))));
        }
        None => {
            ui.set_remote_path(SharedString::new());
            ui.set_remote_path_input(SharedString::new());
            ui.set_remote_crumbs(ModelRc::default());
        }
    }
    let selected = ui.get_remote_selected();
    if !state
        .remote_entries
        .iter()
        .any(|e| e.name == selected.as_str())
    {
        ui.set_remote_selected(SharedString::new());
    }
}

fn render_local(window: &MainWindow, state: &SftpUiState) {
    let ui = window.global::<SftpUi>();
    let items: Vec<SftpEntry> = state.local_entries.iter().map(local_entry_item).collect();
    ui.set_local_entries(ModelRc::from(Rc::new(VecModel::from(items))));
    if let Some(path) = &state.local_path {
        ui.set_local_path(path.display().to_string().into());
        ui.set_local_path_input(path.display().to_string().into());
        ui.set_local_crumbs(ModelRc::from(Rc::new(VecModel::from(local_crumbs(path)))));
    }
    let selected = ui.get_local_selected();
    if !state
        .local_entries
        .iter()
        .any(|e| e.name == selected.as_str())
    {
        ui.set_local_selected(SharedString::new());
    }
}

fn render_transfers(window: &MainWindow, controller: &AppController) {
    let ui = window.global::<SftpUi>();
    let Ok(manager) = controller.sftp_manager() else {
        return;
    };
    let mut transfers = manager.transfers();
    transfers.reverse(); // newest first
    ui.set_has_finished_transfers(transfers.iter().any(|t| t.state.is_finished()));
    let items: Vec<TransferItem> = transfers.iter().map(transfer_item).collect();
    ui.set_transfers(ModelRc::from(Rc::new(VecModel::from(items))));
}

fn render_targets(window: &MainWindow, controller: &AppController) {
    let mut targets: Vec<SftpTargetItem> = controller
        .list_sftp_session_choices()
        .into_iter()
        .map(|choice| {
            let host_name = choice
                .host_id
                .as_ref()
                .and_then(|id| controller.get_host(id).ok().flatten())
                .map(|h| h.name);
            SftpTargetItem {
                kind: 0,
                id: choice.session_id.0.into(),
                label: host_name.unwrap_or_else(|| choice.label.clone()).into(),
                detail: format!("{} · reuse connection", choice.label).into(),
            }
        })
        .collect();
    if let Ok(hosts) = controller.list_hosts(HostSort::default()) {
        targets.extend(hosts.into_iter().map(|host| {
            let has_proxy = controller
                .get_connection_profile(&host.id)
                .ok()
                .and_then(|p| p.proxy_command)
                .is_some();
            let detail = if has_proxy {
                format!("{}@{}:{} · ProxyCommand", host.username, host.hostname, host.port)
            } else {
                format!("{}@{}:{}", host.username, host.hostname, host.port)
            };
            SftpTargetItem {
                kind: 1,
                id: host.id.0.into(),
                label: host.name.into(),
                detail: detail.into(),
            }
        }));
    }
    window
        .global::<SftpUi>()
        .set_targets(ModelRc::from(Rc::new(VecModel::from(targets))));
}

// ---------------------------------------------------------------------------
// Remote operations
// ---------------------------------------------------------------------------

/// Lists `target` (or the home directory when `None`) on the attached session.
fn load_remote(
    window: &MainWindow,
    ctx: &Context,
    target: Option<RemotePath>,
    input: Option<String>,
) {
    let Some(browser) = ctx.state.borrow().context.clone() else {
        return;
    };
    let seq = {
        let mut st = ctx.state.borrow_mut();
        st.listing_seq += 1;
        st.listing_seq
    };
    let ui = window.global::<SftpUi>();
    ui.set_remote_loading(true);
    ui.set_remote_error(SharedString::new());
    let current = ctx.state.borrow().remote_path.clone();
    spawn_ui(
        &ctx.runtime,
        window.as_weak(),
        async move {
            match (input, current, target) {
                (Some(text), Some(cur), _) => browser.navigate(&cur, &text).await,
                (Some(text), None, _) => browser.navigate(&RemotePath::root(), &text).await,
                (None, _, Some(path)) => browser.list(path).await,
                (None, _, None) => browser.open_home().await,
            }
        },
        move |win, result: Result<SftpListing, SftpError>| {
            with_ctx(|ctx| {
                if ctx.state.borrow().listing_seq != seq {
                    return; // superseded by a newer navigation
                }
                let ui = win.global::<SftpUi>();
                ui.set_remote_loading(false);
                match result {
                    Ok(listing) => {
                        {
                            let mut st = ctx.state.borrow_mut();
                            st.remote_path = Some(listing.path);
                            st.remote_entries = listing.entries;
                        }
                        render_remote(win, &ctx.state.borrow());
                    }
                    Err(err) => {
                        ui.set_remote_error(error_message(&err).into());
                        // Restore the path field to the last good location.
                        if let Some(path) = &ctx.state.borrow().remote_path {
                            ui.set_remote_path_input(path.as_str().into());
                        }
                        if err.is_connection_loss() {
                            render_session(win, &ctx.state.borrow());
                        }
                    }
                }
            });
        },
    );
}

fn refresh_remote(window: &MainWindow, ctx: &Context) {
    let path = ctx.state.borrow().remote_path.clone();
    load_remote(window, ctx, path, None);
}

fn selected_remote(window: &MainWindow, ctx: &Context) -> Option<RemoteEntry> {
    let name = window.global::<SftpUi>().get_remote_selected();
    ctx.state
        .borrow()
        .remote_entries
        .iter()
        .find(|e| e.name == name.as_str())
        .cloned()
}

fn selected_local(window: &MainWindow, ctx: &Context) -> Option<LocalEntry> {
    let name = window.global::<SftpUi>().get_local_selected();
    ctx.state
        .borrow()
        .local_entries
        .iter()
        .find(|e| e.name == name.as_str())
        .cloned()
}

fn attach(window: &MainWindow, ctx: &Context, browser: SftpBrowserContext, owns_session: bool) {
    {
        let mut st = ctx.state.borrow_mut();
        st.connecting = None;
        st.context = Some(browser.clone());
        st.owns_session = owns_session;
        st.remote_path = None;
        st.remote_entries.clear();
    }
    let ui = window.global::<SftpUi>();
    ui.set_picker_open(false);
    ui.set_remote_selected(SharedString::new());
    render_session(window, &ctx.state.borrow());
    render_remote(window, &ctx.state.borrow());
    watch_session_state(window, ctx, Arc::clone(browser.session()));
    load_remote(window, ctx, None, None);
}

/// Re-renders the session header whenever the bound SSH session changes state.
fn watch_session_state(window: &MainWindow, ctx: &Context, session: Arc<SshSession>) {
    let weak = window.as_weak();
    ctx.runtime.spawn(async move {
        let mut rx = session.subscribe_state();
        while rx.changed().await.is_ok() {
            let state = rx.borrow().clone();
            let disconnected = matches!(state, ConnectionState::Disconnected);
            let weak = weak.clone();
            let id = session.id().clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = weak.upgrade() {
                    with_ctx(|ctx| {
                        let bound = ctx
                            .state
                            .borrow()
                            .context
                            .as_ref()
                            .is_some_and(|c| c.session().id() == &id);
                        if bound {
                            render_session(&win, &ctx.state.borrow());
                            if matches!(state, ConnectionState::Connected) {
                                refresh_remote(&win, ctx);
                            }
                        }
                    });
                }
            });
            if disconnected {
                break;
            }
        }
    });
}

fn detach(window: &MainWindow, ctx: &Context) {
    let (browser, owns) = {
        let mut st = ctx.state.borrow_mut();
        st.remote_path = None;
        st.remote_entries.clear();
        st.connecting = None;
        (st.context.take(), std::mem::take(&mut st.owns_session))
    };
    if let Some(browser) = browser {
        let manager = Arc::clone(browser.manager());
        let session_id = browser.session().id().clone();
        let ssh_manager = ctx.controller.borrow().services().ssh_manager.clone();
        ctx.runtime.spawn(async move {
            manager.close_session(&session_id).await;
            // Only tear down SSH connections that were opened specifically for SFTP;
            // sessions shared with terminal tabs stay connected.
            if owns && let Some(ssh) = ssh_manager {
                let _ = ssh.remove_session(&session_id);
            }
        });
    }
    let ui = window.global::<SftpUi>();
    ui.set_remote_error(SharedString::new());
    ui.set_remote_loading(false);
    render_session(window, &ctx.state.borrow());
    render_remote(window, &ctx.state.borrow());
}

fn connect_target(window: &MainWindow, ctx: &Context, kind: i32, id: &str) {
    if kind == 0 {
        let session_id = ssh_core::SessionId(id.to_owned());
        let result = ctx
            .controller
            .borrow()
            .sftp_context_for_session(&session_id);
        match result {
            Ok(browser) => {
                detach(window, ctx);
                attach(window, ctx, browser, false);
            }
            Err(err) => toast(window, &format!("Cannot open SFTP: {err}"), 2),
        }
        return;
    }

    let host_id = HostId(id.to_owned());
    let proxy_override = ssh_core::normalize_proxy_command(Some(
        window.global::<SftpUi>().get_proxy_command().to_string(),
    ));
    let target =
        ctx.controller
            .borrow()
            .sftp_target_for_host_with_proxy(&host_id, None, proxy_override);
    match target {
        Ok(SftpHostTarget::Reuse(browser)) => {
            detach(window, ctx);
            attach(window, ctx, browser, false);
            toast(window, "Reusing the live SSH session for SFTP", 0);
        }
        Ok(SftpHostTarget::NeedsCredentials { host, .. }) => {
            window.global::<SftpUi>().set_picker_open(false);
            toast(
                window,
                &format!(
                    "{} needs credentials: open a terminal to it first, then reuse that live session here",
                    host.name
                ),
                1,
            );
        }
        Ok(SftpHostTarget::Connect { session, host }) => {
            detach(window, ctx);
            ctx.state.borrow_mut().connecting = Some(Arc::clone(&session));
            window.global::<SftpUi>().set_picker_open(false);
            render_session(window, &ctx.state.borrow());
            let session_for_task = Arc::clone(&session);
            spawn_ui(
                &ctx.runtime,
                window.as_weak(),
                async move { session_for_task.connect().await },
                move |win, result| {
                    with_ctx(|ctx| {
                        let still_wanted = ctx
                            .state
                            .borrow()
                            .connecting
                            .as_ref()
                            .is_some_and(|s| s.id() == session.id());
                        let ssh_manager = ctx.controller.borrow().services().ssh_manager.clone();
                        if !still_wanted {
                            if let Some(ssh) = ssh_manager {
                                let _ = ssh.remove_session(session.id());
                            }
                            return;
                        }
                        match result {
                            Ok(()) => {
                                let browser = ctx
                                    .controller
                                    .borrow()
                                    .sftp_context_for_connected(Arc::clone(&session));
                                match browser {
                                    Ok(browser) => attach(win, ctx, browser, true),
                                    Err(err) => toast(win, &err.to_string(), 2),
                                }
                            }
                            Err(err) => {
                                ctx.state.borrow_mut().connecting = None;
                                if let Some(ssh) = ssh_manager {
                                    let _ = ssh.remove_session(session.id());
                                }
                                render_session(win, &ctx.state.borrow());
                                toast(
                                    win,
                                    &format!("SFTP connection to {} failed: {err}", host.name),
                                    2,
                                );
                            }
                        }
                    });
                },
            );
        }
        Err(err) => toast(window, &format!("Cannot open SFTP: {err}"), 2),
    }
}

/// Opens an ad-hoc SFTP session to `(hostname, port, username)` with an optional `ProxyCommand`.
pub fn connect_endpoint(
    window: &MainWindow,
    label: String,
    hostname: String,
    port: u16,
    username: String,
    credentials: ssh_core::AuthCredentials,
    proxy_command: Option<String>,
) -> Result<(), app_core::AppError> {
    let Some(res) = with_ctx(|ctx| {
        let session = ctx.controller.borrow().create_endpoint_sftp_session(
            hostname,
            port,
            username,
            credentials,
            proxy_command,
        )?;
        detach(window, ctx);
        ctx.state.borrow_mut().connecting = Some(Arc::clone(&session));
        window.global::<SftpUi>().set_picker_open(false);
        render_session(window, &ctx.state.borrow());
        let session_for_task = Arc::clone(&session);
        spawn_ui(
            &ctx.runtime,
            window.as_weak(),
            async move { session_for_task.connect().await },
            move |win, result| {
                with_ctx(|ctx| {
                    let still_wanted = ctx
                        .state
                        .borrow()
                        .connecting
                        .as_ref()
                        .is_some_and(|s| s.id() == session.id());
                    let ssh_manager = ctx.controller.borrow().services().ssh_manager.clone();
                    if !still_wanted {
                        if let Some(ssh) = ssh_manager {
                            let _ = ssh.remove_session(session.id());
                        }
                        return;
                    }
                    match result {
                        Ok(()) => {
                            let browser = ctx
                                .controller
                                .borrow()
                                .sftp_context_for_connected(Arc::clone(&session));
                            match browser {
                                Ok(browser) => attach(win, ctx, browser, true),
                                Err(err) => toast(win, &err.to_string(), 2),
                            }
                        }
                        Err(err) => {
                            ctx.state.borrow_mut().connecting = None;
                            if let Some(ssh) = ssh_manager {
                                let _ = ssh.remove_session(session.id());
                            }
                            render_session(win, &ctx.state.borrow());
                            toast(
                                win,
                                &format!("SFTP connection to {label} failed: {err}"),
                                2,
                            );
                        }
                    }
                });
            },
        );
        Ok(())
    }) else {
        return Err(app_core::AppError::ServiceUnavailable("SFTP manager"));
    };
    res
}

// ---------------------------------------------------------------------------
// Local pane
// ---------------------------------------------------------------------------

fn default_local_dir() -> PathBuf {
    std::env::home_dir()
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn load_local(window: &MainWindow, ctx: &Context, dir: PathBuf) {
    spawn_ui(
        &ctx.runtime,
        window.as_weak(),
        async move {
            let listed_dir = dir.clone();
            tokio::task::spawn_blocking(move || {
                let canonical = std::fs::canonicalize(&listed_dir)
                    .map_err(|e| SftpError::from_local_io(&e, &listed_dir))?;
                list_local_dir(&canonical).map(|entries| (canonical, entries))
            })
            .await
            .unwrap_or_else(|e| {
                Err(SftpError::LocalIo {
                    path: dir.display().to_string(),
                    message: e.to_string(),
                })
            })
        },
        |win, result| {
            with_ctx(|ctx| {
                let ui = win.global::<SftpUi>();
                match result {
                    Ok((path, entries)) => {
                        ui.set_local_error(SharedString::new());
                        {
                            let mut st = ctx.state.borrow_mut();
                            st.local_path = Some(path);
                            st.local_entries = entries;
                        }
                        render_local(win, &ctx.state.borrow());
                    }
                    Err(err) => {
                        ui.set_local_error(error_message(&err).into());
                        if let Some(path) = &ctx.state.borrow().local_path {
                            ui.set_local_path_input(path.display().to_string().into());
                        }
                    }
                }
            });
        },
    );
}

fn current_local_dir(ctx: &Context) -> PathBuf {
    ctx.state
        .borrow()
        .local_path
        .clone()
        .unwrap_or_else(default_local_dir)
}

// ---------------------------------------------------------------------------
// Transfers
// ---------------------------------------------------------------------------

fn transfer_notifier(window: &MainWindow, ctx: &Context) -> TransferNotifyFn {
    let dirty = Arc::clone(&ctx.transfers_dirty);
    let weak = window.as_weak();
    Arc::new(move |_progress: &TransferProgress| {
        // Coalesce: schedule at most one UI refresh until it has run.
        if dirty.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(win) = weak.upgrade() {
                with_ctx(|ctx| {
                    ctx.transfers_dirty.store(false, Ordering::Release);
                    render_transfers(&win, &ctx.controller.borrow());
                });
            }
        });
    })
}

fn watch_transfer(window: &MainWindow, ctx: &Context, handle: sftp_core::TransferHandle) {
    let snapshot = handle.progress();
    let direction = snapshot.direction;
    let is_dir = snapshot.is_dir;
    let name = snapshot.file_name;
    render_transfers(window, &ctx.controller.borrow());
    spawn_ui(
        &ctx.runtime,
        window.as_weak(),
        handle.wait(),
        move |win, result| {
            with_ctx(|ctx| {
                render_transfers(win, &ctx.controller.borrow());
                let kind_prefix = if is_dir { "folder " } else { "" };
                match (result, direction) {
                    (Ok(_), TransferDirection::Upload) => {
                        toast(win, &format!("Uploaded {kind_prefix}{name}"), 0);
                        refresh_remote(win, ctx);
                    }
                    (Ok(_), TransferDirection::Download) => {
                        toast(win, &format!("Downloaded {kind_prefix}{name}"), 0);
                        let dir = current_local_dir(ctx);
                        load_local(win, ctx, dir);
                    }
                    (Err(SftpError::Cancelled), _) => toast(win, &format!("Cancelled {name}"), 1),
                    (Err(err), _) => toast(win, &format!("{name}: {}", error_message(&err)), 2),
                }
            });
        },
    );
}

fn begin_upload(
    window: &MainWindow,
    ctx: &Context,
    local: PathBuf,
    remote_dir: RemotePath,
    is_dir: bool,
    overwrite: OverwritePolicy,
) {
    let Some(browser) = ctx.state.borrow().context.clone() else {
        return;
    };
    let notify = transfer_notifier(window, ctx);
    let started = if is_dir {
        browser.start_upload_dir(local, &remote_dir, overwrite, Some(notify))
    } else {
        browser.start_upload(local, &remote_dir, overwrite, Some(notify))
    };
    match started {
        Ok(handle) => watch_transfer(window, ctx, handle),
        Err(err) => toast(window, &error_message(&err), 2),
    }
}

fn begin_download(
    window: &MainWindow,
    ctx: &Context,
    remote: RemotePath,
    local_dir: PathBuf,
    is_dir: bool,
    overwrite: OverwritePolicy,
) {
    let Some(browser) = ctx.state.borrow().context.clone() else {
        return;
    };
    let notify = transfer_notifier(window, ctx);
    let started = if is_dir {
        browser.start_download_dir(&remote, &local_dir, overwrite, Some(notify))
    } else {
        browser.start_download(&remote, &local_dir, overwrite, Some(notify))
    };
    match started {
        Ok(handle) => watch_transfer(window, ctx, handle),
        Err(err) => toast(window, &error_message(&err), 2),
    }
}

fn request_upload(window: &MainWindow, ctx: &Context) {
    let Some(remote_dir) = ctx.state.borrow().remote_path.clone() else {
        toast(window, "Open a remote folder first", 1);
        return;
    };
    let Some(local) = selected_local(window, ctx) else {
        toast(window, "Select a local file or folder to upload", 1);
        return;
    };
    if local.kind == EntryKind::Other {
        toast(window, "Only regular files and folders can be uploaded", 1);
        return;
    }
    request_upload_path(window, ctx, local.path, remote_dir);
}

fn request_upload_path(
    window: &MainWindow,
    ctx: &Context,
    local_path: PathBuf,
    remote_dir: RemotePath,
) {
    let Some(browser) = ctx.state.borrow().context.clone() else {
        toast(window, "Connect to a remote host first", 1);
        return;
    };
    let meta = match std::fs::metadata(&local_path) {
        Ok(meta) => meta,
        Err(err) => {
            toast(
                window,
                &error_message(&SftpError::from_local_io(&err, &local_path)),
                2,
            );
            return;
        }
    };
    let is_dir = if meta.is_dir() {
        true
    } else if meta.is_file() {
        false
    } else {
        toast(window, "Only regular files and folders can be uploaded", 1);
        return;
    };
    let check_path = local_path.clone();
    let check_dir = remote_dir.clone();
    // Check for an existing destination first so overwrites/merges are always confirmed.
    spawn_ui(
        &ctx.runtime,
        window.as_weak(),
        async move { browser.upload_conflict(&check_path, &check_dir).await },
        move |win, result| {
            with_ctx(|ctx| match result {
                Ok(None) => begin_upload(
                    win,
                    ctx,
                    local_path,
                    remote_dir,
                    is_dir,
                    OverwritePolicy::Fail,
                ),
                Ok(Some(existing)) if !is_dir && existing.kind == EntryKind::File => {
                    queue_confirm(
                        win,
                        ctx,
                        PendingConfirm {
                            action: ConfirmAction::OverwriteUpload {
                                local: local_path,
                                remote_dir,
                                is_dir: false,
                            },
                            title: "Replace remote file?".to_owned(),
                            message: format!(
                                "“{}” already exists in {} ({}). Replace it with your local file?",
                                existing.name,
                                existing.path.parent().unwrap_or_else(RemotePath::root),
                                existing
                                    .size
                                    .map_or_else(|| "unknown size".to_owned(), format_size)
                            ),
                            label: "Replace".to_owned(),
                        },
                    );
                }
                Ok(Some(existing)) if is_dir && existing.kind == EntryKind::Directory => {
                    queue_confirm(
                        win,
                        ctx,
                        PendingConfirm {
                            action: ConfirmAction::OverwriteUpload {
                                local: local_path,
                                remote_dir,
                                is_dir: true,
                            },
                            title: "Merge with remote folder?".to_owned(),
                            message: format!(
                                "Folder “{}” already exists in {}. Upload into it and replace any conflicting files?",
                                existing.name,
                                existing.path.parent().unwrap_or_else(RemotePath::root),
                            ),
                            label: "Merge & Replace".to_owned(),
                        },
                    );
                }
                Ok(Some(existing)) => toast(
                    win,
                    &format!(
                        "“{}” exists remotely with a different type and cannot be replaced",
                        existing.name
                    ),
                    2,
                ),
                Err(err) => toast(win, &error_message(&err), 2),
            });
        },
    );
}

fn request_download(window: &MainWindow, ctx: &Context, entry: Option<RemoteEntry>) {
    let Some(entry) = entry.or_else(|| selected_remote(window, ctx)) else {
        toast(window, "Select a remote file or folder to download", 1);
        return;
    };
    let local_dir = current_local_dir(ctx);
    request_download_to(window, ctx, entry, local_dir);
}

fn request_download_to(
    window: &MainWindow,
    ctx: &Context,
    entry: RemoteEntry,
    local_dir: PathBuf,
) {
    if entry.kind == EntryKind::Symlink && entry.link_target_kind.is_none() {
        toast(window, "This link is broken or its target is inaccessible", 1);
        return;
    }
    if entry.kind == EntryKind::Other {
        toast(
            window,
            "Only regular files and folders can be downloaded",
            1,
        );
        return;
    }
    let is_dir = entry.is_navigable_dir() || entry.kind == EntryKind::Directory;
    match SftpBrowserContext::download_conflict_kind(&entry.path, &local_dir) {
        Ok(None) => begin_download(
            window,
            ctx,
            entry.path,
            local_dir,
            is_dir,
            OverwritePolicy::Fail,
        ),
        Ok(Some(EntryKind::File)) if !is_dir => {
            let message = format!(
                "“{}” already exists in {}. Replace it with the remote file?",
                entry.name,
                local_dir.display()
            );
            queue_confirm(
                window,
                ctx,
                PendingConfirm {
                    action: ConfirmAction::OverwriteDownload {
                        remote: entry.path,
                        local_dir,
                        is_dir: false,
                    },
                    title: "Replace local file?".to_owned(),
                    message,
                    label: "Replace".to_owned(),
                },
            );
        }
        Ok(Some(EntryKind::Directory)) if is_dir => {
            let message = format!(
                "Folder “{}” already exists in {}. Download into it and replace any conflicting files?",
                entry.name,
                local_dir.display()
            );
            queue_confirm(
                window,
                ctx,
                PendingConfirm {
                    action: ConfirmAction::OverwriteDownload {
                        remote: entry.path,
                        local_dir,
                        is_dir: true,
                    },
                    title: "Merge with local folder?".to_owned(),
                    message,
                    label: "Merge & Replace".to_owned(),
                },
            );
        }
        Ok(Some(_)) => toast(
            window,
            &format!(
                "“{}” exists locally with a different type and cannot be replaced",
                entry.name
            ),
            2,
        ),
        Err(err) => toast(window, &error_message(&err), 2),
    }
}

fn handle_drop_local_to_remote(
    window: &MainWindow,
    ctx: &Context,
    local_name: &str,
    target_remote_subdir: &str,
) {
    let Some(local_entry) = ctx
        .state
        .borrow()
        .local_entries
        .iter()
        .find(|e| e.name == local_name)
        .cloned()
    else {
        return;
    };
    if local_entry.kind == EntryKind::Other {
        toast(window, "Only regular files and folders can be uploaded", 1);
        return;
    }
    let remote_dir = if target_remote_subdir.is_empty() {
        ctx.state.borrow().remote_path.clone()
    } else {
        ctx.state
            .borrow()
            .remote_entries
            .iter()
            .find(|e| e.name == target_remote_subdir && e.is_navigable_dir())
            .map(|e| e.path.clone())
            .or_else(|| ctx.state.borrow().remote_path.clone())
    };
    let Some(remote_dir) = remote_dir else {
        toast(window, "Open a remote folder first", 1);
        return;
    };
    request_upload_path(window, ctx, local_entry.path, remote_dir);
}

fn handle_drop_remote_to_local(
    window: &MainWindow,
    ctx: &Context,
    remote_name: &str,
    target_local_subdir: &str,
) {
    let Some(remote_entry) = ctx
        .state
        .borrow()
        .remote_entries
        .iter()
        .find(|e| e.name == remote_name)
        .cloned()
    else {
        return;
    };
    let local_dir = if target_local_subdir.is_empty() {
        current_local_dir(ctx)
    } else {
        ctx.state
            .borrow()
            .local_entries
            .iter()
            .find(|e| e.name == target_local_subdir && e.is_navigable_dir())
            .map(|e| e.path.clone())
            .unwrap_or_else(|| current_local_dir(ctx))
    };
    request_download_to(window, ctx, remote_entry, local_dir);
}

fn handle_os_drag_hover(window: &MainWindow, path: &Path) {
    if window.get_active_section_index() != 4 {
        return;
    }
    let ui = window.global::<SftpUi>();
    if !ui.get_connected() || ui.get_picker_open() {
        return;
    }
    let item_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "files".to_owned());
    let dest = ui.get_remote_path();
    ui.set_os_drag_label(format!("Drop “{item_name}” to upload to {dest}").into());
    ui.set_os_drag_hover(true);
}

fn handle_os_drag_leave(window: &MainWindow) {
    let ui = window.global::<SftpUi>();
    if ui.get_os_drag_hover() {
        ui.set_os_drag_hover(false);
        ui.set_os_drag_label(SharedString::new());
    }
}

fn handle_os_file_dropped(window: &MainWindow, path: PathBuf) {
    handle_os_drag_leave(window);
    if window.get_active_section_index() != 4 {
        return;
    }
    with_ctx(|ctx| {
        let Some(remote_dir) = ctx.state.borrow().remote_path.clone() else {
            toast(
                window,
                "Connect to a remote host first to upload dropped files",
                1,
            );
            return;
        };
        if window.global::<SftpUi>().get_picker_open() {
            window.global::<SftpUi>().set_picker_open(false);
        }
        request_upload_path(window, ctx, path, remote_dir);
    });
}

// ---------------------------------------------------------------------------
// Dialogs
// ---------------------------------------------------------------------------

fn open_confirm(window: &MainWindow, title: &str, message: &str, label: &str) {
    let ui = window.global::<SftpUi>();
    ui.set_confirm_title(title.into());
    ui.set_confirm_message(message.into());
    ui.set_confirm_label(label.into());
    ui.set_confirm_destructive(true);
    ui.set_confirm_open(true);
}

fn queue_confirm(window: &MainWindow, ctx: &Context, prompt: PendingConfirm) {
    let show_now = {
        let mut st = ctx.state.borrow_mut();
        if st.confirm_action.is_none() {
            st.confirm_action = Some(prompt.action.clone());
            true
        } else {
            st.pending_confirms.push_back(prompt.clone());
            false
        }
    };
    if show_now {
        open_confirm(window, &prompt.title, &prompt.message, &prompt.label);
    }
}

fn show_next_pending_confirm(window: &MainWindow, ctx: &Context) {
    let next = {
        let mut st = ctx.state.borrow_mut();
        let next = st.pending_confirms.pop_front();
        if let Some(ref prompt) = next {
            st.confirm_action = Some(prompt.action.clone());
        }
        next
    };
    if let Some(prompt) = next {
        open_confirm(window, &prompt.title, &prompt.message, &prompt.label);
    }
}

#[allow(clippy::too_many_arguments)]
fn open_name_dialog(
    window: &MainWindow,
    ctx: &Context,
    action: NameAction,
    title: &str,
    subtitle: &str,
    label: &str,
    value: &str,
    helper: &str,
    submit: &str,
    monospace: bool,
) {
    ctx.state.borrow_mut().name_action = Some(action);
    let ui = window.global::<SftpUi>();
    ui.set_name_dialog_title(title.into());
    ui.set_name_dialog_subtitle(subtitle.into());
    ui.set_name_dialog_label(label.into());
    ui.set_name_dialog_value(value.into());
    ui.set_name_dialog_helper(helper.into());
    ui.set_name_dialog_error(SharedString::new());
    ui.set_name_dialog_submit_label(submit.into());
    ui.set_name_dialog_busy(false);
    ui.set_name_dialog_monospace(monospace);
    ui.set_name_dialog_open(true);
}

fn submit_name_dialog(window: &MainWindow, ctx: &Context, value: String) {
    let (Some(action), Some(browser)) = (
        ctx.state.borrow().name_action.clone(),
        ctx.state.borrow().context.clone(),
    ) else {
        window.global::<SftpUi>().set_name_dialog_open(false);
        return;
    };
    let ui = window.global::<SftpUi>();
    // Validate locally before touching the server.
    let validation = match &action {
        NameAction::NewFolder { .. } | NameAction::Rename { .. } => {
            sftp_core::validate_file_name(value.trim()).map(|()| None)
        }
        NameAction::Chmod { .. } => parse_octal_permissions(&value).map(Some).ok_or_else(|| {
            SftpError::InvalidPath("enter octal permissions such as 644 or 0755".to_owned())
        }),
    };
    let mode = match validation {
        Ok(mode) => mode,
        Err(err) => {
            ui.set_name_dialog_error(error_message(&err).into());
            return;
        }
    };
    ui.set_name_dialog_busy(true);
    ui.set_name_dialog_error(SharedString::new());
    let action_for_task = action.clone();
    spawn_ui(
        &ctx.runtime,
        window.as_weak(),
        async move {
            match action_for_task {
                NameAction::NewFolder { dir } => browser
                    .create_dir(&dir, &value)
                    .await
                    .map(|p| format!("Created folder {p}")),
                NameAction::Rename { path } => browser
                    .rename(&path, &value)
                    .await
                    .map(|p| format!("Renamed to {}", p.file_name().unwrap_or_default())),
                NameAction::Chmod { path } => browser
                    .set_permissions(&path, mode.unwrap_or(0o644))
                    .await
                    .map(|()| {
                        format!(
                            "Permissions of {} set to {}",
                            path.file_name().unwrap_or_default(),
                            format_octal_permissions(mode.unwrap_or(0o644))
                        )
                    }),
            }
        },
        move |win, result| {
            with_ctx(|ctx| {
                let ui = win.global::<SftpUi>();
                ui.set_name_dialog_busy(false);
                match result {
                    Ok(message) => {
                        ui.set_name_dialog_open(false);
                        ctx.state.borrow_mut().name_action = None;
                        toast(win, &message, 0);
                        refresh_remote(win, ctx);
                    }
                    Err(err) => ui.set_name_dialog_error(error_message(&err).into()),
                }
            });
        },
    );
}

fn accept_confirm(window: &MainWindow, ctx: &Context) {
    window.global::<SftpUi>().set_confirm_open(false);
    let Some(action) = ctx.state.borrow_mut().confirm_action.take() else {
        return;
    };
    match action {
        ConfirmAction::OverwriteUpload {
            local,
            remote_dir,
            is_dir,
        } => {
            begin_upload(
                window,
                ctx,
                local,
                remote_dir,
                is_dir,
                OverwritePolicy::Overwrite,
            );
        }
        ConfirmAction::OverwriteDownload {
            remote,
            local_dir,
            is_dir,
        } => {
            begin_download(
                window,
                ctx,
                remote,
                local_dir,
                is_dir,
                OverwritePolicy::Overwrite,
            );
        }
        ConfirmAction::Delete { path, recursive } => {
            let Some(browser) = ctx.state.borrow().context.clone() else {
                return;
            };
            let name = path.file_name().unwrap_or_default().to_owned();
            spawn_ui(
                &ctx.runtime,
                window.as_weak(),
                async move { browser.delete(&path, recursive).await },
                move |win, result| {
                    with_ctx(|ctx| {
                        match result {
                            Ok(summary) if summary.dirs_removed > 0 && recursive => toast(
                                win,
                                &format!(
                                    "Deleted {name} ({} files, {} folders)",
                                    summary.files_removed, summary.dirs_removed
                                ),
                                0,
                            ),
                            Ok(_) => toast(win, &format!("Deleted {name}"), 0),
                            Err(err) => {
                                toast(win, &format!("Delete failed: {}", error_message(&err)), 2)
                            }
                        }
                        refresh_remote(win, ctx);
                    });
                },
            );
        }
    }
    show_next_pending_confirm(window, ctx);
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

/// Called when the SFTP section becomes visible: refreshes picker targets, the local
/// pane, and transfer list.
pub fn on_section_shown(window: &MainWindow) {
    with_ctx(|ctx| {
        render_targets(window, &ctx.controller.borrow());
        render_session(window, &ctx.state.borrow());
        render_transfers(window, &ctx.controller.borrow());
        let dir = current_local_dir(ctx);
        load_local(window, ctx, dir);
        let ui = window.global::<SftpUi>();
        if ctx.state.borrow().context.is_none() && ctx.state.borrow().connecting.is_none() {
            ui.set_picker_open(true);
        }
    });
}

/// Unregisters the UI-thread SFTP context on shutdown and cancels running transfers.
pub fn unregister() {
    SFTP_CONTEXT.with(|slot| {
        if let Some(ctx) = slot.borrow_mut().take()
            && let Ok(manager) = ctx.controller.borrow().sftp_manager()
        {
            manager.cancel_all_transfers();
        }
    });
}

/// Wires every `SftpUi` callback. Requires a configured SFTP manager.
#[allow(clippy::too_many_lines)]
pub fn install(window: &MainWindow, controller: Rc<RefCell<AppController>>) {
    let Some(runtime) = controller
        .borrow()
        .sftp_manager()
        .ok()
        .map(|m| m.runtime().clone())
    else {
        return;
    };
    let ctx = Rc::new(Context {
        controller,
        state: Rc::new(RefCell::new(SftpUiState::default())),
        runtime,
        transfers_dirty: Arc::new(AtomicBool::new(false)),
    });
    SFTP_CONTEXT.with(|slot| *slot.borrow_mut() = Some(ctx));

    let ui = window.global::<SftpUi>();
    macro_rules! bind {
        ($setter:ident, |$win:ident, $ctx:ident $(, $arg:ident : $ty:ty)*| $body:block) => {{
            let weak = window.as_weak();
            ui.$setter(move |$($arg: $ty),*| {
                if let Some($win) = weak.upgrade() {
                    with_ctx(|$ctx| $body);
                }
            });
        }};
    }

    bind!(on_open_picker, |win, ctx| {
        render_targets(&win, &ctx.controller.borrow());
        let ui = win.global::<SftpUi>();
        ui.set_picker_open(!ui.get_picker_open());
    });
    bind!(on_quick_connect, |win, ctx| {
        let first_key = ctx
            .controller
            .borrow()
            .list_keys()
            .ok()
            .and_then(|k| k.into_iter().find(|m| m.has_private_key))
            .map(|m| m.id.0)
            .unwrap_or_default();
        let default_proxy = win.global::<SftpUi>().get_proxy_command();
        win.set_connect_sftp_mode(true);
        win.set_connect_label("".into());
        win.set_connect_hostname("".into());
        win.set_connect_port("22".into());
        win.set_connect_username("".into());
        win.set_connect_auth_mode(0);
        win.set_connect_key_id(first_key.into());
        win.set_connect_password("".into());
        win.set_connect_key_passphrase("".into());
        win.set_connect_proxy_command(default_proxy);
        win.set_connect_error("".into());
        win.set_connect_ssh_modal_open(true);
    });
    bind!(
        on_connect_target,
        |win, ctx, kind: i32, id: SharedString| {
            connect_target(&win, ctx, kind, id.as_str());
        }
    );
    bind!(on_disconnect, |win, ctx| {
        detach(&win, ctx);
        render_targets(&win, &ctx.controller.borrow());
    });

    // Remote navigation
    bind!(on_remote_select, |win, ctx, _name: SharedString| {
        let _ = (&win, ctx);
    });
    bind!(on_remote_activate, |win, ctx, name: SharedString| {
        let entry = ctx
            .state
            .borrow()
            .remote_entries
            .iter()
            .find(|e| e.name == name.as_str())
            .cloned();
        if let Some(entry) = entry {
            if entry.is_navigable_dir() {
                load_remote(&win, ctx, Some(entry.path), None);
            } else if entry.kind == EntryKind::Symlink && entry.link_target_kind.is_none() {
                toast(&win, "This link is broken or its target is inaccessible", 1);
            } else {
                request_download(&win, ctx, Some(entry));
            }
        }
    });
    bind!(on_remote_navigate, |win, ctx, input: SharedString| {
        if ctx.state.borrow().context.is_some() {
            load_remote(&win, ctx, None, Some(input.to_string()));
        }
    });
    bind!(on_remote_up, |win, ctx| {
        let parent = ctx
            .state
            .borrow()
            .remote_path
            .as_ref()
            .and_then(RemotePath::parent);
        if let Some(parent) = parent {
            load_remote(&win, ctx, Some(parent), None);
        }
    });
    bind!(on_remote_refresh, |win, ctx| {
        refresh_remote(&win, ctx);
    });
    bind!(on_remote_home, |win, ctx| {
        load_remote(&win, ctx, None, None);
    });

    // Local navigation
    bind!(on_local_select, |win, ctx, _name: SharedString| {
        let _ = (&win, ctx);
    });
    bind!(on_local_activate, |win, ctx, name: SharedString| {
        let entry = ctx
            .state
            .borrow()
            .local_entries
            .iter()
            .find(|e| e.name == name.as_str())
            .cloned();
        if let Some(entry) = entry {
            if entry.is_navigable_dir() {
                load_local(&win, ctx, entry.path);
            } else {
                win.global::<SftpUi>().set_local_selected(name);
                request_upload(&win, ctx);
            }
        }
    });
    bind!(on_local_navigate, |win, ctx, input: SharedString| {
        let text = input.trim();
        if text.is_empty() {
            return;
        }
        let candidate = Path::new(text);
        let target = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            current_local_dir(ctx).join(candidate)
        };
        load_local(&win, ctx, target);
    });
    bind!(on_local_up, |win, ctx| {
        let parent = current_local_dir(ctx).parent().map(Path::to_path_buf);
        if let Some(parent) = parent {
            load_local(&win, ctx, parent);
        }
    });
    bind!(on_local_refresh, |win, ctx| {
        let dir = current_local_dir(ctx);
        load_local(&win, ctx, dir);
    });
    bind!(on_local_home, |win, ctx| {
        load_local(&win, ctx, default_local_dir());
    });

    // File operations
    bind!(on_upload, |win, ctx| {
        request_upload(&win, ctx);
    });
    bind!(on_download, |win, ctx| {
        request_download(&win, ctx, None);
    });
    bind!(
        on_drop_local_to_remote,
        |win, ctx, local_name: SharedString, target_subdir: SharedString| {
            handle_drop_local_to_remote(&win, ctx, local_name.as_str(), target_subdir.as_str());
        }
    );
    bind!(
        on_drop_remote_to_local,
        |win, ctx, remote_name: SharedString, target_subdir: SharedString| {
            handle_drop_remote_to_local(&win, ctx, remote_name.as_str(), target_subdir.as_str());
        }
    );
    bind!(on_new_folder, |win, ctx| {
        let Some(dir) = ctx.state.borrow().remote_path.clone() else {
            toast(&win, "Open a remote folder first", 1);
            return;
        };
        let subtitle = format!("in {dir}");
        open_name_dialog(
            &win,
            ctx,
            NameAction::NewFolder { dir },
            "New folder",
            &subtitle,
            "Folder name",
            "",
            "A single name without “/”. Existing entries are never replaced.",
            "Create",
            false,
        );
    });
    bind!(on_rename, |win, ctx| {
        let Some(entry) = selected_remote(&win, ctx) else {
            toast(&win, "Select a remote entry to rename", 1);
            return;
        };
        let subtitle = entry.path.to_string();
        let name = entry.name.clone();
        open_name_dialog(
            &win,
            ctx,
            NameAction::Rename { path: entry.path },
            "Rename",
            &subtitle,
            "New name",
            &name,
            "Renaming never overwrites an existing entry.",
            "Rename",
            false,
        );
    });
    bind!(on_chmod, |win, ctx| {
        let Some(entry) = selected_remote(&win, ctx) else {
            toast(&win, "Select a remote entry first", 1);
            return;
        };
        if entry.kind == EntryKind::Symlink {
            toast(
                &win,
                "Permissions of symbolic links cannot be changed safely",
                1,
            );
            return;
        }
        let current = entry.mode.map(format_octal_permissions).unwrap_or_default();
        let subtitle = format!("{} · currently {}", entry.path, entry.permissions_string());
        open_name_dialog(
            &win,
            ctx,
            NameAction::Chmod { path: entry.path },
            "Change permissions",
            &subtitle,
            "Octal mode",
            &current,
            "For example 644 (rw-r--r--) or 755 (rwxr-xr-x).",
            "Apply",
            true,
        );
    });
    bind!(on_delete, |win, ctx| {
        let Some(entry) = selected_remote(&win, ctx) else {
            toast(&win, "Select a remote entry to delete", 1);
            return;
        };
        let (message, recursive) = match entry.kind {
            EntryKind::Directory => (
                format!(
                    "Delete the folder “{}” and everything inside it? Symbolic links inside are removed without touching their targets. This cannot be undone.",
                    entry.path
                ),
                true,
            ),
            EntryKind::Symlink => (
                format!(
                    "Delete the symbolic link “{}”? Only the link is removed; its target is not affected.",
                    entry.path
                ),
                false,
            ),
            _ => (
                format!("Delete “{}”? This cannot be undone.", entry.path),
                false,
            ),
        };
        queue_confirm(
            &win,
            ctx,
            PendingConfirm {
                action: ConfirmAction::Delete {
                    path: entry.path,
                    recursive,
                },
                title: "Delete from server?".to_owned(),
                message,
                label: "Delete".to_owned(),
            },
        );
    });

    // Dialogs
    bind!(on_name_dialog_submitted, |win, ctx, value: SharedString| {
        submit_name_dialog(&win, ctx, value.to_string());
    });
    bind!(on_name_dialog_cancelled, |win, ctx| {
        ctx.state.borrow_mut().name_action = None;
        win.global::<SftpUi>().set_name_dialog_open(false);
    });
    bind!(on_confirm_accepted, |win, ctx| {
        accept_confirm(&win, ctx);
    });
    bind!(on_confirm_cancelled, |win, ctx| {
        ctx.state.borrow_mut().confirm_action = None;
        win.global::<SftpUi>().set_confirm_open(false);
        show_next_pending_confirm(&win, ctx);
    });

    // Transfers
    bind!(on_cancel_transfer, |win, ctx, id: i32| {
        if let (Ok(manager), Ok(id)) = (ctx.controller.borrow().sftp_manager(), u64::try_from(id)) {
            manager.cancel_transfer(sftp_core::TransferId(id));
        }
        render_transfers(&win, &ctx.controller.borrow());
    });
    bind!(on_dismiss_transfer, |win, ctx, id: i32| {
        if let (Ok(manager), Ok(id)) = (ctx.controller.borrow().sftp_manager(), u64::try_from(id)) {
            manager.dismiss_transfer(sftp_core::TransferId(id));
        }
        render_transfers(&win, &ctx.controller.borrow());
    });
    bind!(on_clear_finished, |win, ctx| {
        if let Ok(manager) = ctx.controller.borrow().sftp_manager() {
            manager.clear_finished_transfers();
        }
        render_transfers(&win, &ctx.controller.borrow());
    });

    // OS-level drag-and-drop (files & folders dragged from system file manager)
    {
        let weak = window.as_weak();
        window
            .window()
            .on_winit_window_event(move |_slint_win, event| {
                match event {
                    WindowEvent::HoveredFile(path) => {
                        if let Some(win) = weak.upgrade() {
                            handle_os_drag_hover(&win, path);
                        }
                    }
                    WindowEvent::HoveredFileCancelled => {
                        if let Some(win) = weak.upgrade() {
                            handle_os_drag_leave(&win);
                        }
                    }
                    WindowEvent::DroppedFile(path) => {
                        if let Some(win) = weak.upgrade() {
                            handle_os_file_dropped(&win, path.clone());
                        }
                    }
                    _ => {}
                }
                EventResult::Propagate
            });
    }

    with_ctx(|ctx| {
        render_session(window, &ctx.state.borrow());
        let dir = default_local_dir();
        load_local(window, ctx, dir);
    });
}
