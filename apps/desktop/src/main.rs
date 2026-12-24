#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop entry point for Terbax.
//!
//! Wires real platform services (`SqliteStorage`, `SecureSecretStore`, `SshKeyManager`,
//! `DesktopClipboard`, `SshConnectionManager`, `VtTerminal`) into `app-core` and binds
//! the Slint UI through immutable snapshots, incremental dirty-row updates, and
//! declarative callbacks. All displayed server and group data comes exclusively from
//! real local storage — zero mock server data.

mod advanced_adapter;
mod backup_adapter;
mod interactive_auth;
mod server_adapter;
mod sftp_adapter;
mod shortcuts;
mod terminal_adapter;
mod update_adapter;
mod window_events;

use app_core::format_unix_date;
use app_core::{AppController, AppServices, AppSnapshot};
use crypto::SecretBytes;
use platform::{
    ClipboardService, DesktopClipboard, DesktopPlatformPaths, EncryptedFileSecretStore,
    platform_secure_secret_store,
};
use server_adapter::{
    PendingDeletion, ServerUiState, prepare_add_server_form, prepare_edit_server_form,
    register_ui_server_context, start_one_click_connect, sync_server_ui, take_server_form_input,
    unregister_ui_server_context,
};
use slint::{ComponentHandle, ModelRc, VecModel};
use ssh_core::{AuthCredentials, ChannelHostKeyPromptHandler, ChannelInteractiveAuthHandler};
use ssh_keys::{
    ExportEncryptedBackupRequest, ExportPrivateKeyRequest, GenerateKeyRequest,
    ImportEncryptedBackupRequest, ImportKeyRequest, ImportPublicKeyRequest, KeyAlgorithm,
    KeyId as SshKeyId, KeyMetadata, PrivateKeyExportConfirmation, PrivateKeyExportMode,
};
use std::cell::{Cell, RefCell};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use storage::{GroupId, HostId, HostSort, KeyId as StorageKeyId, SqliteStorage, ThemePreference};
use terminal_adapter::{
    DesktopTerminalAdapter, dispatch_ui_host_key_prompt, register_ui_terminal_adapter,
    unregister_ui_terminal_adapter,
};

#[allow(missing_debug_implementations)]
mod ui {
    // Slint's generated component structs do not derive `Debug`.
    slint::include_modules!();
}

use terminal_core::{KeyModifiers, MouseAction, MouseButton, MouseEvent, SearchDirection};
use ui::{KeyHostLinkItem, MainWindow, SshKeyItem, TerminalSearchUi, Theme};

#[derive(Debug, Default)]
struct KeyUiState {
    selected_key_id: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let platform_context = DesktopPlatformPaths.resolve_context("terbax")?;
    let data_dir = platform_context.directories().data_dir.clone();
    let db_path = data_dir.join("terbax.db");
    let vault_path = data_dir.join("secrets.tbxvault");
    let updates_dir = data_dir.join("updates");
    let clipboard: Option<Arc<dyn ClipboardService>> = Some(Arc::new(DesktopClipboard));

    let mut startup_warning: Option<String> = None;

    let services = match SqliteStorage::open(&db_path) {
        Ok(storage) => {
            let storage = Arc::new(storage);
            match platform_secure_secret_store() {
                Ok(secret_store) => AppServices::with_sqlite_and_keys(
                    platform_context,
                    storage,
                    secret_store,
                    clipboard,
                ),
                Err(err) => {
                    // Never silently fall back to plaintext storage.
                    // Explicitly wire the locked passphrase-protected EncryptedFileSecretStore.
                    startup_warning = Some(format!(
                        "Native OS secure store unavailable ({err}); unlock the encrypted vault with your passphrase to manage private keys and saved passwords"
                    ));
                    let fallback = Arc::new(EncryptedFileSecretStore::new(vault_path));
                    AppServices::with_sqlite_and_encrypted_vault(
                        platform_context,
                        storage,
                        fallback,
                        clipboard,
                    )
                }
            }
        }
        Err(err) => {
            startup_warning = Some(format!(
                "Local database unavailable ({err}); using in-memory fallback without persistence"
            ));
            AppServices::in_memory(platform_context)
        }
    };

    let (host_key_handler, mut host_key_rx) = ChannelHostKeyPromptHandler::new(32);
    let (interactive_handler, interactive_rx) = ChannelInteractiveAuthHandler::new(32);
    let services = services
        .with_host_key_prompt_handler(Arc::new(host_key_handler))
        .with_interactive_auth_handler(Arc::new(interactive_handler));

    let controller = Rc::new(RefCell::new(AppController::new(services)));
    let key_ui_state = Rc::new(RefCell::new(KeyUiState::default()));
    let server_state = Rc::new(RefCell::new(ServerUiState::default()));

    let initial_settings = controller.borrow().load_settings().unwrap_or_default();
    let terminal_adapter = Rc::new(RefCell::new(DesktopTerminalAdapter::new(
        initial_settings.scrollback_limit as usize,
    )));

    let window = MainWindow::new()?;
    #[cfg(unix)]
    {
        // Match `terbax.desktop` / `StartupWMClass=terbax` so Wayland and X11
        // docks/taskbars resolve the Terbax application icon reliably.
        let _ = slint::set_xdg_app_id("terbax");
    }
    terminal_adapter.borrow().bind_row_model(&window);
    register_ui_terminal_adapter(Rc::clone(&terminal_adapter));
    register_ui_server_context(
        Rc::clone(&controller),
        Rc::clone(&terminal_adapter),
        Rc::clone(&server_state),
    );

    let terminal_notifier =
        DesktopTerminalAdapter::build_notifier(window.as_weak(), Rc::clone(&terminal_adapter));

    // Bridge questions from SSH connections onto the Slint UI thread (zero polling).
    if let Some(ssh_manager) = controller.borrow().services().ssh_manager.clone() {
        interactive_auth::install(&window, ssh_manager.runtime(), interactive_rx);
        let win_weak = window.as_weak();
        ssh_manager.runtime().spawn(async move {
            while let Some(prompt) = host_key_rx.recv().await {
                let win_weak = win_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = win_weak.upgrade() {
                        dispatch_ui_host_key_prompt(&win, prompt);
                    }
                });
            }
        });
    }

    apply_snapshot(&window, &controller.borrow().snapshot()?);
    window
        .global::<Theme>()
        .set_dark_mode(!matches!(initial_settings.theme, ThemePreference::Light));
    window.set_terminal_font_family(initial_settings.terminal_font.clone().into());
    window.set_terminal_font_size(i32::from(initial_settings.terminal_font_size));
    window.set_terminal_scrollback_limit(
        i32::try_from(initial_settings.scrollback_limit).unwrap_or(5000),
    );
    window.set_keepalive_enabled(initial_settings.keepalive_interval_secs > 0);
    window.set_copy_on_select(initial_settings.copy_on_select);
    window.set_auto_reconnect(initial_settings.auto_reconnect);
    terminal_adapter
        .borrow_mut()
        .manager
        .set_auto_reconnect(initial_settings.auto_reconnect);
    sync_keys_ui(&window, &controller.borrow(), &key_ui_state.borrow());
    sync_server_ui(
        &window,
        &controller.borrow(),
        &terminal_adapter.borrow(),
        &mut server_state.borrow_mut(),
    );
    terminal_adapter.borrow_mut().sync_ui(&window, true);

    if let Some(warning) = startup_warning {
        show_toast(&window, &warning, 2);
    }

    // ========================================================================
    // Navigation
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_select_section(move |index| {
            let Ok(section_index) = usize::try_from(index) else {
                return;
            };
            let snapshot = {
                let mut ctrl = controller.borrow_mut();
                ctrl.select_section_by_index(section_index);
                ctrl.snapshot()
            };
            if let (Some(win), Ok(snap)) = (window_weak.upgrade(), snapshot) {
                apply_snapshot(&win, &snap);
                if section_index == 2 {
                    sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                } else if section_index == 4 {
                    sftp_adapter::on_section_shown(&win);
                } else if section_index == 0 || section_index == 1 {
                    sync_server_ui(
                        &win,
                        &controller.borrow(),
                        &terminal_adapter.borrow(),
                        &mut server_state.borrow_mut(),
                    );
                }
            }
        });
    }

    // ========================================================================
    // Server Manager: Search, Filter, Sort (100% Real SQLite Queries)
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_search_changed(move |query| {
            server_state.borrow_mut().search_query = query.to_string();
            if let Some(win) = window_weak.upgrade() {
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_host_filter_changed(move |mode| {
            server_state.borrow_mut().host_filter_mode = mode;
            if let Some(win) = window_weak.upgrade() {
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_host_group_filter_changed(move |group_id| {
            server_state.borrow_mut().group_filter_id = group_id.to_string();
            if let Some(win) = window_weak.upgrade() {
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_host_sort_changed(move |mode| {
            server_state.borrow_mut().sort_mode = mode;
            if let Some(win) = window_weak.upgrade() {
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_clear_host_filters(move || {
            {
                let mut state = server_state.borrow_mut();
                state.search_query.clear();
                state.host_filter_mode = 0;
                state.group_filter_id.clear();
            }
            if let Some(win) = window_weak.upgrade() {
                win.set_search_query("".into());
                win.set_host_filter_mode(0);
                win.set_host_group_filter_id("".into());
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }

    // ========================================================================
    // Server Manager: Add, Edit, Duplicate, Delete, Favorite, Inspect
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_open_add_server(move |default_group_id| {
            let snap = {
                let mut ctrl = controller.borrow_mut();
                ctrl.select_section_by_index(0);
                ctrl.snapshot()
            };
            if let Some(win) = window_weak.upgrade() {
                if let Ok(snap) = snap {
                    apply_snapshot(&win, &snap);
                }
                sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                prepare_add_server_form(&win, &controller.borrow(), default_group_id.as_str());
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_open_edit_server(move |host_id| {
            let snap = {
                let mut ctrl = controller.borrow_mut();
                ctrl.select_section_by_index(0);
                ctrl.snapshot()
            };
            if let Some(win) = window_weak.upgrade() {
                if let Ok(snap) = snap {
                    apply_snapshot(&win, &snap);
                }
                sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                if !prepare_edit_server_form(
                    &win,
                    &controller.borrow(),
                    &HostId(host_id.to_string()),
                ) {
                    show_toast(&win, "Server no longer exists in storage", 2);
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_submit_server_form(move || {
            let Some(win) = window_weak.upgrade() else {
                return;
            };
            let (editing_id, input) = take_server_form_input(&win);
            let result = match editing_id {
                Some(ref id) => controller.borrow().edit_server(id, input),
                None => controller.borrow().add_server(input),
            };

            match result {
                Ok(saved) => {
                    let is_edit = editing_id.is_some();
                    server_state.borrow_mut().selected_host_id = Some(saved.id.clone());
                    win.set_server_form_editing_id("".into());
                    win.set_server_form_error("".into());
                    win.set_hosts_subview(1);
                    sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                    sync_server_ui(
                        &win,
                        &controller.borrow(),
                        &terminal_adapter.borrow(),
                        &mut server_state.borrow_mut(),
                    );
                    let verb = if is_edit { "Updated" } else { "Saved" };
                    show_toast(&win, &format!("{verb} server `{}`", saved.name), 1);
                }
                Err(err) => {
                    win.set_server_form_error(err.to_string().into());
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_duplicate_host(move |host_id| {
            let result = controller
                .borrow()
                .duplicate_server(&HostId(host_id.to_string()));
            if let Some(win) = window_weak.upgrade() {
                match result {
                    Ok(copy) => {
                        server_state.borrow_mut().selected_host_id = Some(copy.id.clone());
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        sync_server_ui(
                            &win,
                            &controller.borrow(),
                            &terminal_adapter.borrow(),
                            &mut server_state.borrow_mut(),
                        );
                        show_toast(&win, &format!("Duplicated server as `{}`", copy.name), 1);
                    }
                    Err(err) => {
                        show_toast(&win, &format!("Failed to duplicate server: {err}"), 2);
                    }
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_inspect_host(move |host_id| {
            server_state.borrow_mut().selected_host_id = Some(HostId(host_id.to_string()));
            if let Some(win) = window_weak.upgrade() {
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_toggle_favorite(move |host_id| {
            let result = controller
                .borrow()
                .toggle_host_favorite(&HostId(host_id.to_string()));
            if let Some(win) = window_weak.upgrade() {
                match result {
                    Ok(updated) => {
                        sync_server_ui(
                            &win,
                            &controller.borrow(),
                            &terminal_adapter.borrow(),
                            &mut server_state.borrow_mut(),
                        );
                        let msg = if updated.favorite {
                            format!("Pinned `{}` to Favorite Servers", updated.name)
                        } else {
                            format!("Removed `{}` from Favorite Servers", updated.name)
                        };
                        show_toast(&win, &msg, 0);
                    }
                    Err(err) => show_toast(&win, &format!("Failed to update favorite: {err}"), 2),
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let server_state = Rc::clone(&server_state);
        window.on_request_delete_host(move |host_id| {
            let hid = HostId(host_id.to_string());
            let host = controller.borrow().get_host(&hid).ok().flatten();
            let label = host
                .as_ref()
                .map(|h| format!("`{}` ({}@{}:{})", h.name, h.username, h.hostname, h.port))
                .unwrap_or_else(|| "this server".to_owned());

            server_state.borrow_mut().pending_confirmation = Some(PendingDeletion::Host(hid));
            if let Some(win) = window_weak.upgrade() {
                win.set_confirm_title("Delete Server".into());
                win.set_confirm_message(
                    format!(
                        "Permanently delete {label} and any saved password from local storage?"
                    )
                    .into(),
                );
                win.set_confirm_action_label("Delete Server".into());
                win.set_confirm_destructive(true);
                win.set_confirm_open(true);
            }
        });
    }

    // ========================================================================
    // One-Click Asynchronous SSH Connection Pipeline
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_connect_host(move |host_id| {
            if let Some(win) = window_weak.upgrade() {
                start_one_click_connect(
                    &win,
                    window_weak.clone(),
                    &controller,
                    &terminal_adapter,
                    &server_state,
                    &notifier,
                    HostId(host_id.to_string()),
                    None,
                    false,
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_connect_host_new_session(move |host_id| {
            if let Some(win) = window_weak.upgrade() {
                start_one_click_connect(
                    &win,
                    window_weak.clone(),
                    &controller,
                    &terminal_adapter,
                    &server_state,
                    &notifier,
                    HostId(host_id.to_string()),
                    None,
                    true,
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_cancel_connecting(move || {
            let cancelled = {
                let mut state = server_state.borrow_mut();
                state.in_flight.pop()
            };
            if let Some(conn) = cancelled {
                conn.session.cancel();
                if let Some(win) = window_weak.upgrade() {
                    sync_server_ui(
                        &win,
                        &controller.borrow(),
                        &terminal_adapter.borrow(),
                        &mut server_state.borrow_mut(),
                    );
                    show_toast(
                        &win,
                        &format!("Cancelling connection to `{}`", conn.host_name),
                        0,
                    );
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_submit_auth_prompt(move |host_id, mode, secret, key_id, save_pw| {
            let Some(win) = window_weak.upgrade() else {
                return;
            };
            let secret_str = secret.to_string();
            // Immediately scrub secret input from Slint UI property.
            win.set_auth_prompt_secret("".into());

            let hid = HostId(host_id.to_string());
            let credentials = match mode {
                0 => {
                    if secret_str.is_empty() {
                        win.set_auth_prompt_error("Password is required.".into());
                        return;
                    }
                    let pw_secret = SecretBytes::from_string(secret_str);
                    if save_pw {
                        let _ = controller.borrow().set_host_password(&hid, &pw_secret);
                    }
                    AuthCredentials::Password(pw_secret)
                }
                1 => {
                    if secret_str.is_empty() {
                        win.set_auth_prompt_error(
                            "Passphrase is required to unlock this key.".into(),
                        );
                        return;
                    }
                    let kid = key_id.trim();
                    if kid.is_empty() {
                        win.set_auth_prompt_error("SSH key identifier is missing.".into());
                        return;
                    }
                    AuthCredentials::ManagedKey {
                        key_id: SshKeyId(kid.to_owned()),
                        passphrase: Some(SecretBytes::from_string(secret_str)),
                    }
                }
                2 => {
                    let kid = key_id.trim();
                    if kid.is_empty() {
                        win.set_auth_prompt_error(
                            "Please select a managed SSH private key.".into(),
                        );
                        return;
                    }
                    let _ = controller
                        .borrow()
                        .assign_key_to_host(&hid, Some(&StorageKeyId(kid.to_owned())));
                    let pass_opt = if secret_str.is_empty() {
                        None
                    } else {
                        Some(SecretBytes::from_string(secret_str))
                    };
                    AuthCredentials::ManagedKey {
                        key_id: SshKeyId(kid.to_owned()),
                        passphrase: pass_opt,
                    }
                }
                _ => return,
            };

            win.set_auth_prompt_error("".into());
            win.set_auth_prompt_open(false);

            start_one_click_connect(
                &win,
                window_weak.clone(),
                &controller,
                &terminal_adapter,
                &server_state,
                &notifier,
                hid,
                Some(credentials),
                true,
            );
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_retry_failed_connection(move |host_id| {
            if let Some(win) = window_weak.upgrade() {
                start_one_click_connect(
                    &win,
                    window_weak.clone(),
                    &controller,
                    &terminal_adapter,
                    &server_state,
                    &notifier,
                    HostId(host_id.to_string()),
                    None,
                    true,
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_forget_host_key_for_server(move |host_id| {
            let hid = HostId(host_id.to_string());
            if let (Some(win), Ok(Some(host))) =
                (window_weak.upgrade(), controller.borrow().get_host(&hid))
            {
                match controller
                    .borrow()
                    .remove_known_host_endpoint(&host.hostname, host.port)
                {
                    Ok(()) => show_toast(
                        &win,
                        &format!(
                            "Removed trusted host key for {}:{}; click Connect to verify the new key",
                            host.hostname, host.port
                        ),
                        1,
                    ),
                    Err(err) => show_toast(&win, &format!("Failed to remove host key: {err}"), 2),
                }
            }
        });
    }

    // ========================================================================
    // Dashboard Active Session Controls
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_dashboard_focus_session(move |idx| {
            let Ok(i) = usize::try_from(idx) else {
                return;
            };
            terminal_adapter.borrow_mut().manager.select_tab(i);
            let snap = {
                let mut ctrl = controller.borrow_mut();
                ctrl.select_section_by_index(3);
                ctrl.snapshot()
            };
            if let Some(win) = window_weak.upgrade() {
                win.set_terminal_subview(0);
                if let Ok(snap) = snap {
                    apply_snapshot(&win, &snap);
                }
                terminal_adapter.borrow_mut().sync_ui(&win, true);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_dashboard_disconnect_session(move |idx| {
            let Ok(i) = usize::try_from(idx) else {
                return;
            };
            let label = terminal_adapter
                .borrow()
                .manager
                .sessions()
                .get(i)
                .map(|s| {
                    s.disconnect();
                    s.host_label().to_owned()
                });
            if let (Some(win), Some(lbl)) = (window_weak.upgrade(), label) {
                terminal_adapter.borrow_mut().sync_ui(&win, false);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
                show_toast(&win, &format!("Disconnected `{lbl}`"), 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_dashboard_reconnect_session(move |idx| {
            let Ok(i) = usize::try_from(idx) else {
                return;
            };
            let label = terminal_adapter
                .borrow()
                .manager
                .sessions()
                .get(i)
                .map(|s| {
                    s.reconnect();
                    s.host_label().to_owned()
                });
            if let (Some(win), Some(lbl)) = (window_weak.upgrade(), label) {
                terminal_adapter.borrow_mut().sync_ui(&win, false);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
                show_toast(&win, &format!("Reconnecting `{lbl}`..."), 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_dashboard_close_session(move |idx| {
            let Ok(i) = usize::try_from(idx) else {
                return;
            };
            if terminal_adapter.borrow_mut().manager.close_tab(i).is_some()
                && let Some(win) = window_weak.upgrade()
            {
                terminal_adapter.borrow_mut().sync_ui(&win, true);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }

    // ========================================================================
    // Server Groups Management (100% Real SQLite Groups)
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_select_group(move |group_id| {
            server_state.borrow_mut().selected_group_id = group_id.to_string();
            if let Some(win) = window_weak.upgrade() {
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        window.on_open_new_group(move || {
            if let Some(win) = window_weak.upgrade() {
                win.set_group_modal_editing_id("".into());
                win.set_draft_group_name("".into());
                win.set_draft_group_description("".into());
                win.set_group_modal_error("".into());
                win.set_group_modal_open(true);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_open_edit_group(move |group_id| {
            let gid = GroupId(group_id.to_string());
            if let (Some(win), Ok(Some(grp))) =
                (window_weak.upgrade(), controller.borrow().get_group(&gid))
            {
                win.set_group_modal_editing_id(grp.id.0.into());
                win.set_draft_group_name(grp.name.into());
                win.set_draft_group_description(grp.description.into());
                win.set_group_modal_error("".into());
                win.set_group_modal_open(true);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_submit_group_form(move |editing_id, name, description| {
            let Some(win) = window_weak.upgrade() else {
                return;
            };
            let result = if editing_id.trim().is_empty() {
                controller
                    .borrow()
                    .create_server_group(name.as_str(), description.as_str())
            } else {
                controller.borrow().update_server_group(
                    &GroupId(editing_id.to_string()),
                    name.as_str(),
                    description.as_str(),
                )
            };

            match result {
                Ok(saved) => {
                    let is_edit = !editing_id.trim().is_empty();
                    server_state.borrow_mut().selected_group_id = saved.id.0.clone();
                    win.set_group_modal_error("".into());
                    win.set_group_modal_open(false);
                    sync_server_ui(
                        &win,
                        &controller.borrow(),
                        &terminal_adapter.borrow(),
                        &mut server_state.borrow_mut(),
                    );
                    let verb = if is_edit { "Updated" } else { "Created" };
                    show_toast(&win, &format!("{verb} group `{}`", saved.name), 1);
                }
                Err(err) => {
                    win.set_group_modal_error(err.to_string().into());
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let server_state = Rc::clone(&server_state);
        window.on_request_delete_group(move |group_id| {
            let gid = GroupId(group_id.to_string());
            let ctrl = controller.borrow();
            let grp = ctrl.get_group(&gid).ok().flatten();
            let member_count = ctrl
                .list_hosts_in_group(&gid, HostSort::default())
                .map_or(0, |h| h.len());
            let name = grp
                .as_ref()
                .map(|g| g.name.as_str())
                .unwrap_or("this group");

            server_state.borrow_mut().pending_confirmation =
                Some(PendingDeletion::Group(gid));
            if let Some(win) = window_weak.upgrade() {
                win.set_confirm_title("Delete Server Group".into());
                win.set_confirm_message(
                    format!(
                        "Delete group `{name}`? {member_count} server(s) in this group will remain saved as Unassigned."
                    )
                    .into(),
                );
                win.set_confirm_action_label("Delete Group".into());
                win.set_confirm_destructive(true);
                win.set_confirm_open(true);
            }
        });
    }

    // ========================================================================
    // SSH Key Manager Callbacks (100% Real SshKeyManager + SQLite + SecureSecretStore)
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_create_ssh_key(move |name, comment, passphrase| {
            let pass_opt = if passphrase.is_empty() {
                None
            } else {
                Some(SecretBytes::from_string(passphrase.to_string()))
            };

            let result = controller.borrow().generate_ssh_key(GenerateKeyRequest {
                label: name.to_string(),
                algorithm: KeyAlgorithm::Ed25519,
                comment: comment.to_string(),
                passphrase: pass_opt,
            });

            if let Some(win) = window_weak.upgrade() {
                win.set_draft_key_passphrase("".into());
                win.set_draft_key_passphrase_confirm("".into());

                match result {
                    Ok(created) => {
                        key_ui_state.borrow_mut().selected_key_id = Some(created.id.0.clone());
                        win.set_key_modal_open(false);
                        win.set_generate_key_error("".into());
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        show_toast(
                            &win,
                            &format!(
                                "Generated Ed25519 key `{}` ({})",
                                created.label, created.fingerprint
                            ),
                            1,
                        );
                    }
                    Err(err) => {
                        win.set_generate_key_error(err.to_string().into());
                    }
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let browse_dialog_open = Rc::new(Cell::new(false));
        window.on_browse_key_file(move |mode| {
            if browse_dialog_open.replace(true) {
                return;
            }
            let current_path = window_weak
                .upgrade()
                .map(|win| win.get_import_key_file_path().to_string())
                .unwrap_or_default();
            let dialog = build_import_key_file_dialog(mode, &current_path);
            let window_weak = window_weak.clone();
            let browse_dialog_open_done = Rc::clone(&browse_dialog_open);
            if slint::spawn_local(async move {
                let picked = dialog.pick_file().await;
                browse_dialog_open_done.set(false);
                if let Some(handle) = picked
                    && let Some(win) = window_weak.upgrade()
                    && win.get_import_key_modal_open()
                {
                    load_key_file_into_dialog(&win, handle.path());
                }
            })
            .is_err()
            {
                browse_dialog_open.set(false);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        window.on_load_key_file(move |path| {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                return;
            }
            if let Some(win) = window_weak.upgrade() {
                load_key_file_into_dialog(&win, Path::new(trimmed));
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_import_private_key(move |name, pem, passphrase| {
            let pass_opt = if passphrase.is_empty() {
                None
            } else {
                Some(SecretBytes::from_string(passphrase.to_string()))
            };

            let result = controller.borrow().import_private_key(ImportKeyRequest {
                label: name.to_string(),
                private_key_material: SecretBytes::from_string(pem.to_string()),
                passphrase: pass_opt,
            });

            if let Some(win) = window_weak.upgrade() {
                win.set_import_key_passphrase("".into());
                match result {
                    Ok(imported) => {
                        win.set_import_key_content("".into());
                        win.set_import_key_modal_open(false);
                        win.set_import_key_error("".into());
                        key_ui_state.borrow_mut().selected_key_id = Some(imported.id.0.clone());
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        show_toast(
                            &win,
                            &format!(
                                "Imported private key `{}` ({})",
                                imported.label, imported.fingerprint
                            ),
                            1,
                        );
                    }
                    Err(err) => {
                        win.set_import_key_error(err.to_string().into());
                    }
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_import_public_key(move |name, pub_line| {
            let result = controller
                .borrow()
                .import_public_key(ImportPublicKeyRequest {
                    label: name.to_string(),
                    public_key_openssh: pub_line.to_string(),
                });

            if let Some(win) = window_weak.upgrade() {
                match result {
                    Ok(imported) => {
                        win.set_import_key_content("".into());
                        win.set_import_key_modal_open(false);
                        win.set_import_key_error("".into());
                        key_ui_state.borrow_mut().selected_key_id = Some(imported.id.0.clone());
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        show_toast(
                            &win,
                            &format!(
                                "Imported public key `{}` ({})",
                                imported.label, imported.fingerprint
                            ),
                            1,
                        );
                    }
                    Err(err) => {
                        win.set_import_key_error(err.to_string().into());
                    }
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_import_backup_key(move |label_override, armored, backup_pass, key_pass| {
            let key_pass_opt = if key_pass.is_empty() {
                None
            } else {
                Some(SecretBytes::from_string(key_pass.to_string()))
            };
            let label_opt = if label_override.trim().is_empty() {
                None
            } else {
                Some(label_override.trim().to_owned())
            };

            let result =
                controller
                    .borrow()
                    .import_key_encrypted_backup(ImportEncryptedBackupRequest {
                        armored_backup: armored.to_string(),
                        backup_passphrase: SecretBytes::from_string(backup_pass.to_string()),
                        key_passphrase: key_pass_opt,
                        label_override: label_opt,
                    });

            if let Some(win) = window_weak.upgrade() {
                win.set_import_key_passphrase("".into());
                win.set_import_key_backup_passphrase("".into());
                match result {
                    Ok(imported) => {
                        win.set_import_key_content("".into());
                        win.set_import_key_modal_open(false);
                        win.set_import_key_error("".into());
                        key_ui_state.borrow_mut().selected_key_id = Some(imported.id.0.clone());
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        show_toast(
                            &win,
                            &format!(
                                "Restored encrypted key backup `{}` ({})",
                                imported.label, imported.fingerprint
                            ),
                            1,
                        );
                    }
                    Err(err) => {
                        win.set_import_key_error(err.to_string().into());
                    }
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        window.on_inspect_ssh_key(move |key_id| {
            key_ui_state.borrow_mut().selected_key_id = Some(key_id.to_string());
            if let Some(win) = window_weak.upgrade() {
                sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_rename_ssh_key(move |key_id, new_name| {
            let result = controller
                .borrow()
                .rename_ssh_key(&SshKeyId(key_id.to_string()), new_name.as_str());
            if let Some(win) = window_weak.upgrade() {
                match result {
                    Ok(updated) => {
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        sync_server_ui(
                            &win,
                            &controller.borrow(),
                            &terminal_adapter.borrow(),
                            &mut server_state.borrow_mut(),
                        );
                        show_toast(&win, &format!("Renamed key to `{}`", updated.label), 1);
                    }
                    Err(err) => show_toast(&win, &format!("Rename failed: {err}"), 2),
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_copy_public_key(move |key_id| {
            let ctrl = controller.borrow();
            if let Some(win) = window_weak.upgrade() {
                match ctrl.export_public_key(&SshKeyId(key_id.to_string())) {
                    Ok(pub_key) => match ctrl.copy_to_clipboard(&pub_key) {
                        Ok(()) => show_toast(&win, "Copied OpenSSH public key to clipboard", 1),
                        Err(err) => show_toast(&win, &format!("Clipboard unavailable: {err}"), 2),
                    },
                    Err(err) => show_toast(&win, &format!("Failed to load public key: {err}"), 2),
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_copy_fingerprint(move |key_id| {
            let ctrl = controller.borrow();
            if let Some(win) = window_weak.upgrade() {
                match ctrl.get_key(&SshKeyId(key_id.to_string())) {
                    Ok(Some(meta)) => match ctrl.copy_to_clipboard(&meta.fingerprint) {
                        Ok(()) => {
                            show_toast(&win, &format!("Copied fingerprint {}", meta.fingerprint), 1)
                        }
                        Err(err) => show_toast(&win, &format!("Clipboard unavailable: {err}"), 2),
                    },
                    Ok(None) => show_toast(&win, "SSH key not found", 2),
                    Err(err) => show_toast(&win, &format!("Failed to load key: {err}"), 2),
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_open_export_key(move |key_id| {
            let ctrl = controller.borrow();
            if let (Some(win), Ok(Some(meta))) = (
                window_weak.upgrade(),
                ctrl.get_key(&SshKeyId(key_id.to_string())),
            ) {
                let backend = ctrl
                    .secret_store_backend()
                    .map_or("Not configured", |b| b.display_name());
                let hosts = ctrl
                    .list_hosts_using_key(&StorageKeyId(meta.id.0.clone()), HostSort::default())
                    .unwrap_or_default();
                win.set_export_target_key(key_metadata_to_ui(&meta, backend, hosts.len()));
                win.set_export_key_mode(0);
                win.set_export_destination_path("".into());
                win.set_export_key_passphrase("".into());
                win.set_export_backup_passphrase("".into());
                win.set_export_backup_passphrase_confirm("".into());
                win.set_export_private_format(0);
                win.set_export_risk_acknowledged(false);
                win.set_export_confirmation_phrase("".into());
                win.set_export_key_error("".into());
                win.set_export_key_modal_open(true);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_export_public_key_file(move |key_id, dest_path| {
            let ctrl = controller.borrow();
            if let Some(win) = window_weak.upgrade() {
                match ctrl.export_public_key(&SshKeyId(key_id.to_string())) {
                    Ok(pub_key) => {
                        let content = format!("{pub_key}\n");
                        match write_exported_file(
                            Path::new(dest_path.trim()),
                            content.as_bytes(),
                            false,
                        ) {
                            Ok(()) => {
                                win.set_export_key_modal_open(false);
                                show_toast(
                                    &win,
                                    &format!("Exported public key to `{}`", dest_path.trim()),
                                    1,
                                );
                            }
                            Err(err) => win.set_export_key_error(err.into()),
                        }
                    }
                    Err(err) => win.set_export_key_error(err.to_string().into()),
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_export_backup_key_file(
            move |key_id, dest_path, key_pass, backup_pass, confirmed| {
                let ctrl = controller.borrow();
                let confirmation = if confirmed {
                    PrivateKeyExportConfirmation::ExplicitlyConfirmed
                } else {
                    PrivateKeyExportConfirmation::NotConfirmed
                };
                let key_pass_opt = if key_pass.is_empty() {
                    None
                } else {
                    Some(SecretBytes::from_string(key_pass.to_string()))
                };

                let result = ctrl.export_key_encrypted_backup(ExportEncryptedBackupRequest {
                    key_id: SshKeyId(key_id.to_string()),
                    confirmation,
                    key_passphrase: key_pass_opt,
                    backup_passphrase: SecretBytes::from_string(backup_pass.to_string()),
                });

                if let Some(win) = window_weak.upgrade() {
                    win.set_export_key_passphrase("".into());
                    win.set_export_backup_passphrase("".into());
                    win.set_export_backup_passphrase_confirm("".into());
                    match result {
                        Ok(armored) => {
                            match write_exported_file(
                                Path::new(dest_path.trim()),
                                armored.as_bytes(),
                                true,
                            ) {
                                Ok(()) => {
                                    win.set_export_risk_acknowledged(false);
                                    win.set_export_key_modal_open(false);
                                    show_toast(
                                        &win,
                                        &format!(
                                            "Saved encrypted key backup to `{}`",
                                            dest_path.trim()
                                        ),
                                        1,
                                    );
                                }
                                Err(err) => win.set_export_key_error(err.into()),
                            }
                        }
                        Err(err) => win.set_export_key_error(err.to_string().into()),
                    }
                }
            },
        );
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_export_private_key_file(
            move |key_id, dest_path, key_pass, format_idx, confirmed| {
                let ctrl = controller.borrow();
                let confirmation = if confirmed {
                    PrivateKeyExportConfirmation::ExplicitlyConfirmed
                } else {
                    PrivateKeyExportConfirmation::NotConfirmed
                };
                let key_pass_opt = if key_pass.is_empty() {
                    None
                } else {
                    Some(SecretBytes::from_string(key_pass.to_string()))
                };
                let mode = if format_idx == 1 {
                    PrivateKeyExportMode::Decrypted
                } else {
                    PrivateKeyExportMode::AsStored
                };

                let result = ctrl.export_private_key(ExportPrivateKeyRequest {
                    key_id: SshKeyId(key_id.to_string()),
                    confirmation,
                    passphrase: key_pass_opt,
                    mode,
                });

                if let Some(win) = window_weak.upgrade() {
                    win.set_export_key_passphrase("".into());
                    match result {
                        Ok(pem_secret) => {
                            match write_exported_file(
                                Path::new(dest_path.trim()),
                                pem_secret.as_slice(),
                                true,
                            ) {
                                Ok(()) => {
                                    win.set_export_risk_acknowledged(false);
                                    win.set_export_confirmation_phrase("".into());
                                    win.set_export_key_modal_open(false);
                                    show_toast(
                                        &win,
                                        &format!("Exported private key to `{}`", dest_path.trim()),
                                        2,
                                    );
                                }
                                Err(err) => win.set_export_key_error(err.into()),
                            }
                        }
                        Err(err) => win.set_export_key_error(err.to_string().into()),
                    }
                }
            },
        );
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_toggle_host_key_association(move |host_id, key_id, associate| {
            let target_key = if associate {
                Some(StorageKeyId(key_id.to_string()))
            } else {
                None
            };
            let result = controller
                .borrow()
                .assign_key_to_host(&HostId(host_id.to_string()), target_key.as_ref());
            if let Some(win) = window_weak.upgrade() {
                match result {
                    Ok(host) => {
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        sync_server_ui(
                            &win,
                            &controller.borrow(),
                            &terminal_adapter.borrow(),
                            &mut server_state.borrow_mut(),
                        );
                        let msg = if associate {
                            format!("Associated SSH key with host `{}`", host.name)
                        } else {
                            format!("Unlinked SSH key from host `{}`", host.name)
                        };
                        show_toast(&win, &msg, 1);
                    }
                    Err(err) => show_toast(&win, &format!("Host association failed: {err}"), 2),
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let server_state = Rc::clone(&server_state);
        window.on_request_delete_key(move |key_id| {
            server_state.borrow_mut().pending_confirmation =
                Some(PendingDeletion::Key(key_id.to_string()));

            let ctrl = controller.borrow();
            let details = ctrl.get_key(&SshKeyId(key_id.to_string())).ok().flatten();
            let host_count = ctrl
                .list_hosts_using_key(&StorageKeyId(key_id.to_string()), HostSort::default())
                .map_or(0, |h| h.len());

            if let Some(win) = window_weak.upgrade() {
                let message = match details {
                    Some(meta) if meta.has_private_key => format!(
                        "Permanently delete `{}` ({})? Its private key will be erased from {} and {} associated host(s) will be unlinked.",
                        meta.label,
                        meta.fingerprint,
                        ctrl.secret_store_backend()
                            .map_or("secure storage", |b| b.display_name()),
                        host_count
                    ),
                    Some(meta) => format!(
                        "Delete public key `{}` ({})? {} associated host(s) will be unlinked.",
                        meta.label, meta.fingerprint, host_count
                    ),
                    None => "Delete this SSH key from managed storage?".to_owned(),
                };
                win.set_confirm_title("Delete SSH Key".into());
                win.set_confirm_message(message.into());
                win.set_confirm_action_label("Delete Permanently".into());
                win.set_confirm_destructive(true);
                win.set_confirm_open(true);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_unlock_encrypted_vault(move |passphrase| {
            let pass = SecretBytes::from_string(passphrase.to_string());
            let result = controller
                .borrow()
                .unlock_or_initialize_encrypted_vault(&pass);
            if let Some(win) = window_weak.upgrade() {
                win.set_unlock_vault_passphrase("".into());
                win.set_unlock_vault_passphrase_confirm("".into());
                match result {
                    Ok(()) => {
                        win.set_unlock_vault_error("".into());
                        win.set_unlock_vault_modal_open(false);
                        sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                        sync_server_ui(
                            &win,
                            &controller.borrow(),
                            &terminal_adapter.borrow(),
                            &mut server_state.borrow_mut(),
                        );
                        show_toast(&win, "Encrypted vault unlocked", 1);
                    }
                    Err(err) => {
                        win.set_unlock_vault_error(err.to_string().into());
                    }
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_lock_encrypted_vault(move || {
            controller.borrow().lock_encrypted_vault();
            if let Some(win) = window_weak.upgrade() {
                sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
                show_toast(&win, "Encrypted vault locked and zeroized in memory", 0);
            }
        });
    }

    // ========================================================================
    // Interactive SSH Terminal Tabs, PTY I/O, Resize, Scrollback, Typography
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_select_terminal_tab(move |idx| {
            let Ok(i) = usize::try_from(idx) else {
                return;
            };
            let mut adapter = terminal_adapter.borrow_mut();
            if adapter.manager.select_tab(i)
                && let Some(win) = window_weak.upgrade()
            {
                adapter.sync_ui(&win, true);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_close_terminal_tab(move |idx| {
            let Ok(i) = usize::try_from(idx) else {
                return;
            };
            let closed = terminal_adapter.borrow_mut().manager.close_tab(i).is_some();
            if closed && let Some(win) = window_weak.upgrade() {
                terminal_adapter.borrow_mut().sync_ui(&win, true);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_terminal_close_active(move || {
            let closed = terminal_adapter
                .borrow_mut()
                .manager
                .close_active_tab()
                .is_some();
            if closed && let Some(win) = window_weak.upgrade() {
                terminal_adapter.borrow_mut().sync_ui(&win, true);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_open_new_terminal_tab(move || {
            if let Some(win) = window_weak.upgrade() {
                let first_key = controller
                    .borrow()
                    .list_keys()
                    .ok()
                    .and_then(|k| k.into_iter().find(|m| m.has_private_key))
                    .map(|m| m.id.0)
                    .unwrap_or_default();
                win.set_connect_sftp_mode(false);
                win.set_connect_label("".into());
                win.set_connect_hostname("".into());
                win.set_connect_port("22".into());
                win.set_connect_username("".into());
                win.set_connect_auth_mode(0);
                win.set_connect_key_id(first_key.into());
                win.set_connect_password("".into());
                win.set_connect_key_passphrase("".into());
                win.set_connect_proxy_command("".into());
                win.set_connect_error("".into());
                win.set_connect_ssh_modal_open(true);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_submit_connect_ssh(
            move |label,
                  hostname,
                  port,
                  username,
                  auth_mode,
                  password,
                  key_id,
                  key_passphrase,
                  proxy_command| {
                let Some(win) = window_weak.upgrade() else {
                    return;
                };
                let sftp_mode = win.get_connect_sftp_mode();
                let pass_str = password.to_string();
                let key_pass_str = key_passphrase.to_string();
                win.set_connect_password("".into());
                win.set_connect_key_passphrase("".into());

                let host_trimmed = hostname.trim();
                let user_trimmed = username.trim();
                if host_trimmed.is_empty() {
                    win.set_connect_error("Hostname / IP address is required.".into());
                    return;
                }
                if user_trimmed.is_empty() {
                    win.set_connect_error("Username is required.".into());
                    return;
                }
                let parsed_port = match port.trim().parse::<u16>() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        win.set_connect_error("Port must be a number between 1 and 65535.".into());
                        return;
                    }
                };
                let proxy_cmd = ssh_core::normalize_proxy_command(Some(proxy_command.to_string()));
                if let Some(cmd) = &proxy_cmd
                    && let Err(err) = ssh_core::validate_proxy_command(cmd)
                {
                    win.set_connect_error(err.to_string().into());
                    return;
                }

                let credentials = if auth_mode == 1 {
                    let kid = key_id.trim();
                    if kid.is_empty() {
                        win.set_connect_error("Please select a managed SSH private key.".into());
                        return;
                    }
                    let pass_opt = if key_pass_str.is_empty() {
                        None
                    } else {
                        Some(SecretBytes::from_string(key_pass_str))
                    };
                    AuthCredentials::ManagedKey {
                        key_id: SshKeyId(kid.to_owned()),
                        passphrase: pass_opt,
                    }
                } else {
                    if pass_str.is_empty() {
                        win.set_connect_error(
                            "Password is required for password authentication.".into(),
                        );
                        return;
                    }
                    AuthCredentials::Password(SecretBytes::from_string(pass_str))
                };

                let tab_label = if label.trim().is_empty() {
                    format!("{user_trimmed}@{host_trimmed}")
                } else {
                    label.trim().to_owned()
                };

                if sftp_mode {
                    let sftp_res = sftp_adapter::connect_endpoint(
                        &win,
                        tab_label.clone(),
                        host_trimmed.to_owned(),
                        parsed_port,
                        user_trimmed.to_owned(),
                        credentials,
                        proxy_cmd,
                    );
                    match sftp_res {
                        Ok(()) => {
                            win.set_connect_error("".into());
                            win.set_connect_sftp_mode(false);
                            win.set_connect_proxy_command("".into());
                            win.set_connect_ssh_modal_open(false);
                            let snapshot = {
                                let mut ctrl = controller.borrow_mut();
                                ctrl.select_section_by_index(4);
                                ctrl.snapshot()
                            };
                            if let Ok(snap) = snapshot {
                                apply_snapshot(&win, &snap);
                            }
                            show_toast(&win, &format!("Connecting SFTP to {tab_label}"), 0);
                        }
                        Err(err) => {
                            win.set_connect_error(err.to_string().into());
                        }
                    }
                    return;
                }

                let size = terminal_adapter.borrow().viewport_size();
                let open_result = controller.borrow().open_endpoint_terminal_tab_with_proxy(
                    &mut terminal_adapter.borrow_mut().manager,
                    tab_label.clone(),
                    host_trimmed.to_owned(),
                    parsed_port,
                    user_trimmed.to_owned(),
                    credentials,
                    proxy_cmd,
                    size,
                    Some(Arc::clone(&notifier)),
                );

                match open_result {
                    Ok(_) => {
                        win.set_connect_error("".into());
                        win.set_connect_proxy_command("".into());
                        win.set_connect_ssh_modal_open(false);
                        let snapshot = {
                            let mut ctrl = controller.borrow_mut();
                            ctrl.select_section_by_index(3);
                            ctrl.snapshot()
                        };
                        win.set_terminal_subview(0);
                        if let Ok(snap) = snapshot {
                            apply_snapshot(&win, &snap);
                        }
                        terminal_adapter.borrow_mut().sync_ui(&win, true);
                        sync_server_ui(
                            &win,
                            &controller.borrow(),
                            &terminal_adapter.borrow(),
                            &mut server_state.borrow_mut(),
                        );
                        show_toast(&win, &format!("Opening SSH PTY session to {tab_label}"), 0);
                    }
                    Err(err) => {
                        win.set_connect_error(err.to_string().into());
                    }
                }
            },
        );
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_host_key_decision(move |code| {
            if let Some(win) = window_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .resolve_host_key_decision(&win, code);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_key_pressed(move |text, ctrl, alt, shift, meta| {
            let modifiers = KeyModifiers {
                ctrl,
                alt,
                shift,
                meta,
            };
            if let Some(win) = window_weak.upgrade()
                && let Some(msg) = terminal_adapter.borrow_mut().handle_key_event(
                    &win,
                    &controller.borrow(),
                    text.as_str(),
                    modifiers,
                )
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_touch_key(move |key| {
            if let Some(win) = window_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .handle_touch_key(&win, key.as_str());
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_resized(move |cols, rows| {
            if let Some(win) = window_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .handle_viewport_resize(&win, cols, rows);
            }
        });
    }
    {
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_mouse(move |action, button, col, row, ctrl, alt| {
            let button = match button {
                1 => Some(MouseButton::Left),
                2 => Some(MouseButton::Middle),
                3 => Some(MouseButton::Right),
                _ => None,
            };
            let action = match (action, button) {
                (0, Some(button)) => MouseAction::Press(button),
                (1, Some(button)) => MouseAction::Release(button),
                (2, button) => MouseAction::Move(button),
                _ => return,
            };
            if let Some(active) = terminal_adapter.borrow().active_session() {
                active.send_mouse(MouseEvent {
                    action,
                    col: grid_cell(col),
                    row: grid_cell(row),
                    modifiers: KeyModifiers {
                        ctrl,
                        alt,
                        ..KeyModifiers::default()
                    },
                });
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_scrolled(move |lines, col, row, ctrl, alt, shift| {
            let mut adapter = terminal_adapter.borrow_mut();
            if let Some(active) = adapter.active_session() {
                let modifiers = KeyModifiers {
                    ctrl,
                    alt,
                    shift,
                    meta: false,
                };
                active.scroll_at(lines, grid_cell(col), grid_cell(row), modifiers);
                if let Some(win) = window_weak.upgrade() {
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_scroll_bottom(move || {
            let mut adapter = terminal_adapter.borrow_mut();
            if let Some(active) = adapter.active_session() {
                active.scroll_to_bottom();
                if let Some(win) = window_weak.upgrade() {
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_selection_changed(move |sc, sr, ec, er| {
            let mut adapter = terminal_adapter.borrow_mut();
            if let Some(active) = adapter.active_session()
                && let (Ok(sc), Ok(sr), Ok(ec), Ok(er)) = (
                    u16::try_from(sc.max(0)),
                    u16::try_from(sr.max(0)),
                    u16::try_from(ec.max(0)),
                    u16::try_from(er.max(0)),
                )
            {
                active.set_viewport_selection(sc, sr, ec, er);
                if let Some(win) = window_weak.upgrade() {
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_selection_cleared(move || {
            let mut adapter = terminal_adapter.borrow_mut();
            if let Some(active) = adapter.active_session() {
                active.clear_selection();
                if let Some(win) = window_weak.upgrade() {
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_copy(move || {
            if let Some(win) = window_weak.upgrade()
                && let Some(msg) = terminal_adapter
                    .borrow()
                    .copy_active_selection(&controller.borrow())
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_paste(move || {
            if let Some(win) = window_weak.upgrade()
                && let Some(msg) = terminal_adapter
                    .borrow_mut()
                    .paste_into_active(&win, &controller.borrow())
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_clear(move || {
            let mut adapter = terminal_adapter.borrow_mut();
            if let Some(active) = adapter.active_session() {
                active.clear_terminal();
                if let Some(win) = window_weak.upgrade() {
                    adapter.sync_ui(&win, true);
                }
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.global::<TerminalSearchUi>().on_updated(move || {
            if let Some(win) = window_weak.upgrade() {
                terminal_adapter.borrow_mut().update_search(&win);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.global::<TerminalSearchUi>().on_step(move |older| {
            let direction = if older {
                SearchDirection::Older
            } else {
                SearchDirection::Newer
            };
            if let Some(win) = window_weak.upgrade() {
                terminal_adapter.borrow_mut().search_step(&win, direction);
            }
        });
    }
    {
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_stop_reconnecting(move || {
            if let Some(active) = terminal_adapter.borrow().active_session() {
                active.disconnect();
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_terminal_reconnect(move || {
            let label = {
                let adapter = terminal_adapter.borrow();
                adapter.active_session().map(|active| {
                    active.reconnect();
                    active.host_label().to_owned()
                })
            };
            if let (Some(win), Some(lbl)) = (window_weak.upgrade(), label) {
                terminal_adapter.borrow_mut().sync_ui(&win, false);
                sync_server_ui(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
                show_toast(&win, &format!("Reconnecting {lbl}..."), 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_cycle_font(move || {
            if let Some(win) = window_weak.upgrade()
                && let Some(msg) = terminal_adapter
                    .borrow_mut()
                    .cycle_font_family(&win, &controller.borrow())
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_font_changed(move |font| {
            if let Some(win) = window_weak.upgrade()
                && let Some(msg) = terminal_adapter.borrow_mut().set_font_family(
                    &win,
                    &controller.borrow(),
                    font.as_str(),
                )
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_font_size_changed(move |size| {
            if let Some(win) = window_weak.upgrade()
                && let Ok(sz) = u16::try_from(size.max(8))
                && let Some(msg) =
                    terminal_adapter
                        .borrow_mut()
                        .set_font_size(&win, &controller.borrow(), sz)
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_font_size_delta(move |delta| {
            if let Some(win) = window_weak.upgrade()
                && let Some(msg) = terminal_adapter.borrow_mut().adjust_font_size(
                    &win,
                    &controller.borrow(),
                    delta,
                )
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_scrollback_limit_changed(move |limit| {
            if let Some(win) = window_weak.upgrade()
                && let Ok(lim) = u32::try_from(limit.max(100))
                && let Some(msg) = terminal_adapter.borrow_mut().set_scrollback_limit(
                    &win,
                    &controller.borrow(),
                    lim,
                )
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let controller = Rc::clone(&controller);
        window.on_theme_changed(move |dark| {
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.theme = if dark {
                    ThemePreference::Dark
                } else {
                    ThemePreference::Light
                };
                let _ = ctrl.save_settings(&settings);
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_keepalive_changed(move |enabled| {
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.keepalive_interval_secs = if enabled { 30 } else { 0 };
                let _ = ctrl.save_settings(&settings);
            }
            if let Some(win) = window_weak.upgrade() {
                show_toast(
                    &win,
                    if enabled {
                        "Keepalive enabled (30s)"
                    } else {
                        "Keepalive disabled"
                    },
                    0,
                );
            }
        });
    }
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_copy_on_select_changed(move |enabled| {
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.copy_on_select = enabled;
                let _ = ctrl.save_settings(&settings);
            }
            if let Some(win) = window_weak.upgrade() {
                show_toast(
                    &win,
                    if enabled {
                        "Copy on select enabled"
                    } else {
                        "Copy on select disabled"
                    },
                    0,
                );
            }
        });
    }

    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_auto_reconnect_changed(move |enabled| {
            terminal_adapter
                .borrow_mut()
                .manager
                .set_auto_reconnect(enabled);
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.auto_reconnect = enabled;
                let _ = ctrl.save_settings(&settings);
            }
            if let Some(win) = window_weak.upgrade() {
                let text = if enabled {
                    "Lost sessions reconnect by themselves"
                } else {
                    "Lost sessions wait for you to reconnect"
                };
                show_toast(&win, text, 0);
            }
        });
    }

    // SFTP file manager
    sftp_adapter::install(&window, Rc::clone(&controller));

    // Keyboard shortcuts, then the window events that feed them and the drag & drop
    let shortcuts = shortcuts::install(&window, Rc::clone(&controller));
    window_events::install(&window, Rc::clone(&shortcuts));

    // Command snippets, connection profiles & port forwarding (Terminal section)
    advanced_adapter::install(
        &window,
        Rc::clone(&controller),
        Rc::clone(&terminal_adapter),
    );

    // Backup & Restore (offline .sshx archives)
    {
        let controller_for_refresh = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let on_data_changed: backup_adapter::DataChangedFn = Rc::new(move |win: &MainWindow| {
            let ctrl = controller_for_refresh.borrow();
            sync_keys_ui(win, &ctrl, &key_ui_state.borrow());
            if let Ok(settings) = ctrl.load_settings() {
                win.global::<Theme>()
                    .set_dark_mode(!matches!(settings.theme, ThemePreference::Light));
                win.set_terminal_font_family(settings.terminal_font.clone().into());
                win.set_terminal_font_size(i32::from(settings.terminal_font_size));
                win.set_keepalive_enabled(settings.keepalive_interval_secs > 0);
                win.set_copy_on_select(settings.copy_on_select);
                win.set_auto_reconnect(settings.auto_reconnect);
                terminal_adapter
                    .borrow_mut()
                    .manager
                    .set_auto_reconnect(settings.auto_reconnect);
                shortcuts.load(win, &settings.shortcuts);
                let _ = terminal_adapter.borrow_mut().set_scrollback_limit(
                    win,
                    &ctrl,
                    settings.scrollback_limit,
                );
            }
            drop(ctrl);
            server_adapter::dispatch_ui_server_refresh(win);
            advanced_adapter::dispatch_ui_refresh(win);
        });
        backup_adapter::install(&window, Rc::clone(&controller), on_data_changed);
    }

    // ========================================================================
    // Shared ConfirmationDialog Handler (Delete Server / Group / SSH Key)
    // ========================================================================
    {
        let window_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let key_ui_state = Rc::clone(&key_ui_state);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let server_state = Rc::clone(&server_state);
        window.on_confirm_dialog_accepted(move || {
            let pending = server_state.borrow_mut().pending_confirmation.take();
            let Some(win) = window_weak.upgrade() else {
                return;
            };

            match pending {
                Some(PendingDeletion::Host(host_id)) => {
                    match controller.borrow().delete_server(&host_id) {
                        Ok(()) => {
                            if server_state.borrow().selected_host_id.as_ref() == Some(&host_id) {
                                server_state.borrow_mut().selected_host_id = None;
                                if win.get_hosts_subview() == 3 {
                                    win.set_hosts_subview(1);
                                }
                            }
                            sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                            sync_server_ui(
                                &win,
                                &controller.borrow(),
                                &terminal_adapter.borrow(),
                                &mut server_state.borrow_mut(),
                            );
                            show_toast(&win, "Deleted server from local storage", 2);
                        }
                        Err(err) => {
                            show_toast(&win, &format!("Failed to delete server: {err}"), 2);
                        }
                    }
                }
                Some(PendingDeletion::Group(group_id)) => {
                    match controller.borrow().delete_server_group(&group_id) {
                        Ok(()) => {
                            if server_state.borrow().group_filter_id == group_id.0 {
                                server_state.borrow_mut().group_filter_id.clear();
                                win.set_host_group_filter_id("".into());
                            }
                            sync_server_ui(
                                &win,
                                &controller.borrow(),
                                &terminal_adapter.borrow(),
                                &mut server_state.borrow_mut(),
                            );
                            show_toast(
                                &win,
                                "Deleted server group (servers moved to Unassigned)",
                                2,
                            );
                        }
                        Err(err) => {
                            show_toast(&win, &format!("Failed to delete group: {err}"), 2);
                        }
                    }
                }
                Some(PendingDeletion::Key(key_id)) => {
                    match controller
                        .borrow()
                        .delete_ssh_key(&SshKeyId(key_id.clone()))
                    {
                        Ok(()) => {
                            if key_ui_state.borrow().selected_key_id.as_deref()
                                == Some(key_id.as_str())
                            {
                                key_ui_state.borrow_mut().selected_key_id = None;
                                win.set_keys_subview(0);
                            }
                            sync_keys_ui(&win, &controller.borrow(), &key_ui_state.borrow());
                            sync_server_ui(
                                &win,
                                &controller.borrow(),
                                &terminal_adapter.borrow(),
                                &mut server_state.borrow_mut(),
                            );
                            show_toast(&win, "Deleted SSH key from secure storage and database", 2);
                        }
                        Err(err) => {
                            show_toast(&win, &format!("Failed to delete SSH key: {err}"), 2);
                        }
                    }
                }
                None => {}
            }
        });
    }

    // Generic toast callback from Slint
    {
        let window_weak = window.as_weak();
        window.on_show_toast(move |msg, kind| {
            if let Some(win) = window_weak.upgrade() {
                show_toast(&win, msg.as_str(), kind);
            }
        });
    }

    // New version check and installation
    let update_handle = update_adapter::install(&window, updates_dir);

    window.run()?;
    terminal_adapter.borrow_mut().manager.close_all();
    sftp_adapter::unregister();
    unregister_ui_server_context();
    unregister_ui_terminal_adapter();
    update_handle.restart_if_updated();
    Ok(())
}

pub(crate) fn apply_snapshot(window: &MainWindow, snapshot: &AppSnapshot) {
    let section = snapshot.active_section;
    let active_index = i32::try_from(section.index()).unwrap_or(0);

    window.set_app_title(snapshot.app_name.into());
    // Release builds show their exact release, since builds share the crate version.
    window.set_app_version(match updater::current_version() {
        Some(version) => version.to_string().into(),
        None => snapshot.app_version.into(),
    });
    window.set_platform_label(snapshot.platform_label.into());
    window.set_config_dir(snapshot.config_dir.clone().into());
    window.set_active_section_index(active_index);
    window.set_section_title(section.label().into());
    window.set_secret_store_label(snapshot.secret_store_label.clone().into());
    window.set_secret_store_available(snapshot.secret_store_available);
    window.set_default_terminal_size(
        format!(
            "{}x{}",
            snapshot.default_terminal_size.cols, snapshot.default_terminal_size.rows
        )
        .into(),
    );
}

/// Converts a cell index of the terminal page, which is never negative.
fn grid_cell(index: i32) -> u16 {
    u16::try_from(index.max(0)).unwrap_or(u16::MAX)
}

fn sync_keys_ui(window: &MainWindow, controller: &AppController, ui_state: &KeyUiState) {
    let backend_label = controller
        .secret_store_backend()
        .map_or("Not configured", |b| b.display_name());
    let available = controller.is_secret_store_available();

    window.set_secret_store_label(backend_label.into());
    window.set_secret_store_available(available);
    window.set_uses_encrypted_vault(controller.uses_encrypted_vault_fallback());
    window.set_encrypted_vault_exists(controller.encrypted_vault_exists());

    let keys = controller.list_keys().unwrap_or_default();
    let hosts = controller
        .list_hosts(HostSort::default())
        .unwrap_or_default();

    let ui_keys: Vec<SshKeyItem> = keys
        .iter()
        .map(|k| {
            let count = hosts
                .iter()
                .filter(|h| h.key_id.as_ref().is_some_and(|kid| kid.0 == k.id.0))
                .count();
            key_metadata_to_ui(k, backend_label, count)
        })
        .collect();

    let selected_id = ui_state
        .selected_key_id
        .as_deref()
        .or_else(|| keys.first().map(|k| k.id.0.as_str()));

    if let Some(sel_id) = selected_id
        && let Some(selected_ui) = ui_keys.iter().find(|k| k.id.as_str() == sel_id)
    {
        window.set_selected_key(selected_ui.clone());
        let links: Vec<KeyHostLinkItem> = hosts
            .iter()
            .map(|h| KeyHostLinkItem {
                host_id: h.id.0.clone().into(),
                host_name: h.name.clone().into(),
                endpoint: format!("{}@{}:{}", h.username, h.hostname, h.port).into(),
                associated: h.key_id.as_ref().is_some_and(|kid| kid.0 == sel_id),
            })
            .collect();
        window.set_selected_key_hosts(ModelRc::new(VecModel::from(links)));
    } else {
        window.set_selected_key(SshKeyItem::default());
        window.set_selected_key_hosts(ModelRc::new(VecModel::default()));
    }

    window.set_ssh_keys(ModelRc::new(VecModel::from(ui_keys)));
}

fn key_metadata_to_ui(meta: &KeyMetadata, backend_label: &str, host_count: usize) -> SshKeyItem {
    SshKeyItem {
        id: meta.id.0.clone().into(),
        name: meta.label.clone().into(),
        algorithm: meta.algorithm.badge_label().into(),
        algorithm_full: meta.algorithm.display_name().into(),
        bits: format!("{}-bit", meta.key_bits).into(),
        fingerprint: meta.fingerprint.clone().into(),
        public_key: meta.public_key.clone().into(),
        comment: meta.comment.clone().into(),
        created_at: format_unix_date(meta.created_at).into(),
        has_private_key: meta.has_private_key,
        passphrase_protected: meta.passphrase_protected,
        storage_backend: backend_label.into(),
        host_count: i32::try_from(host_count).unwrap_or(0),
    }
}

pub(crate) fn show_toast(window: &MainWindow, message: &str, kind: i32) {
    window.set_toast_message(message.into());
    window.set_toast_kind(kind);
    window.set_toast_visible(true);
    window.set_toast_serial(window.get_toast_serial().wrapping_add(1));
}

const MAX_IMPORT_KEY_FILE_BYTES: u64 = 1024 * 1024;

fn read_key_file_for_import(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|err| format!("Failed to read file: {err}"))?;
    if !meta.is_file() {
        return Err("Selected path is not a regular file.".to_owned());
    }
    if meta.len() > MAX_IMPORT_KEY_FILE_BYTES {
        return Err(format!(
            "Key file is too large ({} bytes; maximum supported size is 1 MiB).",
            meta.len()
        ));
    }
    fs::read_to_string(path).map_err(|err| format!("Failed to read file: {err}"))
}

fn load_key_file_into_dialog(win: &MainWindow, path: &Path) {
    match read_key_file_for_import(path) {
        Ok(contents) => {
            win.set_import_key_file_path(path.display().to_string().into());
            win.set_import_key_content(contents.into());
            win.set_import_key_error("".into());
            if win.get_import_key_name().is_empty()
                && let Some(stem) = path.file_name().and_then(|s| s.to_str())
            {
                win.set_import_key_name(stem.into());
            }
            show_toast(win, "Loaded key file for import", 0);
        }
        Err(err) => {
            win.set_import_key_error(err.into());
        }
    }
}

fn default_ssh_key_browse_dir(current_path: &str) -> Option<PathBuf> {
    let trimmed = current_path.trim();
    if !trimmed.is_empty() {
        let candidate = Path::new(trimmed);
        if candidate.is_dir() {
            return Some(candidate.to_path_buf());
        }
        if let Some(parent) = candidate.parent()
            && !parent.as_os_str().is_empty()
            && parent.is_dir()
        {
            return Some(parent.to_path_buf());
        }
    }

    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let ssh_dir = home.join(".ssh");
    if ssh_dir.is_dir() {
        Some(ssh_dir)
    } else if home.is_dir() {
        Some(home)
    } else {
        None
    }
}

fn build_import_key_file_dialog(mode: i32, current_path: &str) -> rfd::AsyncFileDialog {
    let title = match mode {
        1 => "Select SSH Public Key",
        2 => "Select Terbax Encrypted Key Backup",
        _ => "Select SSH Private Key",
    };

    let mut dialog = rfd::AsyncFileDialog::new()
        .set_title(title)
        .set_show_hidden_files(true);

    if let Some(dir) = default_ssh_key_browse_dir(current_path) {
        dialog = dialog.set_directory(dir);
    }

    // Private SSH keys commonly have no file extension (e.g. `id_ed25519`, `id_rsa`), so keep
    // mode 0 unfiltered.
    match mode {
        1 => dialog
            .add_filter("SSH Public Keys (*.pub)", &["pub"])
            .add_filter("All Files", &["*"]),
        2 => dialog
            .add_filter("Terbax Key Backups (*.tbxkey)", &["tbxkey"])
            .add_filter("All Files", &["*"]),
        _ => dialog,
    }
}

/// Writes a new file. An existing one is never replaced: the path is typed by hand, and
/// it could be the user's only copy of another key.
fn write_exported_file(path: &Path, bytes: &[u8], sensitive: bool) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| format!("failed to create directory: {err}"))?;
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if sensitive {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = sensitive;

    let mut file = options.open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            format!("`{}` already exists; choose another name", path.display())
        } else {
            format!("failed to open `{}` for writing: {err}", path.display())
        }
    })?;
    file.write_all(bytes)
        .map_err(|err| format!("failed to write `{}`: {err}", path.display()))?;
    file.sync_all()
        .map_err(|err| format!("failed to sync `{}`: {err}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_key_file_for_import_reads_regular_file_and_rejects_oversized_or_dir() {
        let dir = env::temp_dir().join(format!("terbax_key_import_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let key_path = dir.join("id_ed25519.pub");
        let sample = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host\n";
        fs::write(&key_path, sample).expect("write sample key");

        assert_eq!(
            read_key_file_for_import(&key_path).expect("read key"),
            sample
        );
        assert!(read_key_file_for_import(&dir).is_err());

        let big_path = dir.join("huge.key");
        let big_file = fs::File::create(&big_path).expect("create big file");
        big_file
            .set_len(MAX_IMPORT_KEY_FILE_BYTES + 1)
            .expect("extend big file");
        assert!(
            read_key_file_for_import(&big_path)
                .expect_err("reject >1MiB file")
                .contains("too large")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exported_files_are_private_and_never_replace_others() {
        let dir = env::temp_dir().join(format!("terbax_export_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("keys").join("id_ed25519");

        write_exported_file(&path, b"first", true).expect("export");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let err = write_exported_file(&path, b"second", true).expect_err("must not replace");
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(fs::read(&path).expect("read"), b"first");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_ssh_key_browse_dir_prefers_existing_path_or_parent() {
        let dir = env::temp_dir().join(format!("terbax_browse_dir_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let file = dir.join("id_ed25519");
        fs::write(&file, "dummy").expect("write file");

        assert_eq!(
            default_ssh_key_browse_dir(&dir.to_string_lossy()).as_deref(),
            Some(dir.as_path())
        );
        assert_eq!(
            default_ssh_key_browse_dir(&file.to_string_lossy()).as_deref(),
            Some(dir.as_path())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
