//! Terbax Mobile Shell for Android.
//!
//! Reuses the exact same Rust core crates (`app-core`, `ssh-core`, `ssh-keys`,
//! `terminal-core`, `storage`, `backup`, `crypto`, `platform`) with a dedicated
//! touch-first Slint mobile UI and native Android platform bridges.

#[cfg(target_os = "android")]
pub mod android_bridge;
mod backup_adapter;
pub mod device;
mod interactive_auth;
mod keys;
mod profiles;
pub mod runtime_events;
mod sftp;
mod shell;
mod snippets;
mod terminal_adapter;
mod text_tools;
mod updates;

use app_core::{
    AppController, AppServices, ConnectPreparation, CredentialPromptReason,
    MOBILE_DEFAULT_SCROLLBACK_LIMIT, MobileLifecycleCoordinator, MobileResourcePolicy,
    ServerFormInput, format_tags_csv, format_tags_display, parse_tags_input,
};
use backup_adapter::MobileBackupState;
use crypto::SecretBytes;
use device::{DeviceBridge, PreviewDevice};
use platform::{
    AppLifecycleState, ClipboardService, DocumentFilter, DocumentPicker, EncryptedFileSecretStore,
    InMemoryClipboard, MemoryPressureLevel, PlatformContext, ShareService,
    UnsupportedDocumentPicker, UnsupportedShareService, ensure_app_directories,
    platform_secure_secret_store,
};
use runtime_events::{
    MobileRuntimeEvent, register_runtime_event_sink, unregister_runtime_event_sink,
};
use shell::{Shell, run_in_background, with_shell};
use slint::{ComponentHandle, ModelRc, VecModel};
use ssh_core::{
    AuthCredentials, ChannelHostKeyPromptHandler, ChannelInteractiveAuthHandler, SshSession,
};
use ssh_keys::{
    GenerateKeyRequest, ImportEncryptedBackupRequest, ImportKeyRequest, ImportPublicKeyRequest,
    KeyAlgorithm, KeyId as SshKeyId,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use storage::{
    AuthenticationMethod, GroupId, HostId, HostQuery, HostSort, KeyId as StorageKeyId,
    SqliteStorage, SshHost, ThemePreference,
};
use terminal_adapter::{
    MobileTerminalAdapter, SOFT_INPUT_SENTINEL, dispatch_ui_host_key_prompt,
    register_ui_terminal_adapter, unregister_ui_terminal_adapter,
};
use terminal_core::{KeyModifiers, MouseAction, MouseButton, MouseEvent, SearchDirection};

#[allow(missing_debug_implementations)]
pub(crate) mod ui {
    slint::include_modules!();
}

use ui::{
    ConfirmUi, MobileGroupItem, MobileHostItem, MobileKeyItem, MobileWindow, TerminalSearchUi,
    Theme,
};

// Values of `MobileWindow.active-section` used from Rust.
const SECTION_HOSTS: i32 = 0;
const SECTION_TERMINAL: i32 = 3;
const SECTION_SETTINGS: i32 = 4;
const SECTION_SFTP: i32 = 5;
const SECTION_SNIPPETS: i32 = 6;
const SECTION_PROFILES: i32 = 7;

/// Native platform services supplied by Android (`android_bridge`)
/// or the desktop mobile preview runner.
pub struct MobilePlatformBundle {
    /// Resolved sandboxed application directories & platform kind.
    pub platform_context: PlatformContext,
    /// Native OS clipboard adapter (Android `ClipboardManager`).
    pub clipboard: Arc<dyn ClipboardService>,
    /// Native OS document picker (Android SAF).
    pub document_picker: Arc<dyn DocumentPicker>,
    /// Native OS share sheet (Android `Intent.ACTION_SEND`).
    pub share_service: Arc<dyn ShareService>,
    /// Pickers, downloads, updates and notifications.
    pub device: Arc<dyn DeviceBridge>,
}

impl std::fmt::Debug for MobilePlatformBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobilePlatformBundle")
            .field("platform_context", &self.platform_context)
            .field("share_supported", &self.share_service.is_supported())
            .finish_non_exhaustive()
    }
}

impl MobilePlatformBundle {
    /// Creates a fallback bundle using in-memory clipboard and unsupported pickers
    /// (useful for tests or headless checks).
    #[must_use]
    pub fn minimal(platform_context: PlatformContext) -> Self {
        Self {
            platform_context,
            clipboard: Arc::new(InMemoryClipboard::new()),
            document_picker: Arc::new(UnsupportedDocumentPicker),
            share_service: Arc::new(UnsupportedShareService),
            device: Arc::new(PreviewDevice),
        }
    }
}

/// What to open once the user has entered a password or passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum AuthPurpose {
    #[default]
    Terminal,
    Sftp,
}

#[derive(Debug, Default)]
struct MobileUiState {
    search_query: String,
    filter_mode: i32,
    group_filter_id: String,
    group_filter_name: String,
    pending_auth_purpose: AuthPurpose,
    pending_auth_host_id: Option<HostId>,
    pending_auth_mode: i32,
    pending_auth_key_id: Option<StorageKeyId>,
}

/// Launches the shared mobile Slint UI shell with real core crates and platform adapters.
pub fn run_mobile_app(bundle: MobilePlatformBundle) -> Result<(), Box<dyn std::error::Error>> {
    let _ = ensure_app_directories(bundle.platform_context.directories());
    let data_dir = bundle.platform_context.directories().data_dir.clone();
    let cache_dir = bundle.platform_context.directories().cache_dir.clone();
    let db_path = data_dir.join("terbax.db");
    let vault_path = data_dir.join("secrets.tbxvault");

    let mut startup_warning: Option<String> = None;

    let services = match SqliteStorage::open(&db_path) {
        Ok(storage) => {
            let storage = Arc::new(storage);
            match platform_secure_secret_store() {
                Ok(secret_store) => AppServices::with_sqlite_and_keys(
                    bundle.platform_context,
                    storage,
                    secret_store,
                    Some(Arc::clone(&bundle.clipboard)),
                ),
                Err(err) => {
                    startup_warning = Some(format!(
                        "OS keystore unavailable ({err}); unlock the encrypted vault with a passphrase to manage private keys"
                    ));
                    let fallback = Arc::new(EncryptedFileSecretStore::new(vault_path));
                    AppServices::with_sqlite_and_encrypted_vault(
                        bundle.platform_context,
                        storage,
                        fallback,
                        Some(Arc::clone(&bundle.clipboard)),
                    )
                }
            }
        }
        Err(err) => {
            startup_warning = Some(format!(
                "Local database unavailable ({err}); running in temporary in-memory mode"
            ));
            AppServices::in_memory(bundle.platform_context)
        }
    };

    let (host_key_handler, mut host_key_rx) = ChannelHostKeyPromptHandler::new(32);
    let (interactive_handler, interactive_rx) = ChannelInteractiveAuthHandler::new(32);
    let services = services
        .with_host_key_prompt_handler(Arc::new(host_key_handler))
        .with_interactive_auth_handler(Arc::new(interactive_handler))
        .with_document_picker(Arc::clone(&bundle.document_picker))
        .with_share_service(Arc::clone(&bundle.share_service));

    let controller = Rc::new(RefCell::new(AppController::new(services)));
    let ui_state = Rc::new(RefCell::new(MobileUiState::default()));
    let backup_state = Rc::new(RefCell::new(MobileBackupState::default()));

    let policy = MobileResourcePolicy::default();
    let initial_settings = controller.borrow().load_settings().unwrap_or_default();
    let mobile_scrollback = policy.clamp_scrollback(initial_settings.scrollback_limit as usize);

    let lifecycle = Rc::new(RefCell::new(MobileLifecycleCoordinator::new(policy)));
    let terminal_adapter = Rc::new(RefCell::new(MobileTerminalAdapter::new(mobile_scrollback)));

    let window = MobileWindow::new()?;
    terminal_adapter.borrow().bind_row_model(&window);
    register_ui_terminal_adapter(Rc::clone(&terminal_adapter));

    let terminal_notifier = MobileTerminalAdapter::build_notifier(window.as_weak());

    shell::install(Shell {
        controller: Rc::clone(&controller),
        terminals: Rc::clone(&terminal_adapter),
        ui_state: Rc::clone(&ui_state),
        lifecycle: Rc::clone(&lifecycle),
        backup: Rc::clone(&backup_state),
        device: Arc::clone(&bundle.device),
        cache_dir,
        reported_sessions: std::cell::Cell::new(0),
    });

    // Route questions from SSH connections onto the Slint UI event loop.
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

    // Wire mobile OS lifecycle, network, memory-pressure, and keyboard-metrics events onto the UI thread.
    {
        let win_weak = window.as_weak();
        let ctrl_thread = Rc::clone(&controller);
        let term_thread = Rc::clone(&terminal_adapter);
        let life_thread = Rc::clone(&lifecycle);
        let ui_state_thread = Rc::clone(&ui_state);

        // Store UI-thread handler inside a thread_local so any background/JNI thread can invoke it.
        register_ui_lifecycle_handler(Box::new(move |win, event| {
            // These call back into the window, so nothing may stay borrowed.
            match event {
                MobileRuntimeEvent::BackPressed => {
                    if !win.invoke_go_back() {
                        with_shell(|shell| shell.device.move_to_background());
                    }
                    return;
                }
                MobileRuntimeEvent::DocumentOpened => {
                    open_document(win);
                    return;
                }
                _ => {}
            }
            handle_runtime_event(
                win,
                event,
                &ctrl_thread.borrow(),
                &mut term_thread.borrow_mut(),
                &mut life_thread.borrow_mut(),
                &ui_state_thread.borrow(),
            );
        }));

        register_runtime_event_sink(Arc::new(move |event| {
            let win_weak = win_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = win_weak.upgrade() {
                    dispatch_ui_lifecycle_event(&win, event);
                }
            });
        }));
    }

    // Initialize UI properties from real core state
    let light_theme = matches!(initial_settings.theme, ThemePreference::Light);
    window.global::<Theme>().set_dark_mode(!light_theme);
    window.set_terminal_font_size(i32::from(initial_settings.terminal_font_size.clamp(10, 22)));
    window.set_terminal_scrollback_limit(
        i32::try_from(mobile_scrollback).unwrap_or(MOBILE_DEFAULT_SCROLLBACK_LIMIT as i32),
    );
    window.set_keepalive_enabled(initial_settings.keepalive_interval_secs > 0);
    window.set_auto_reconnect(initial_settings.auto_reconnect);
    terminal_adapter
        .borrow_mut()
        .manager
        .set_auto_reconnect(initial_settings.auto_reconnect);
    window.set_share_sheet_supported(bundle.share_service.is_supported());
    window.set_terminal_soft_input_buffer(SOFT_INPUT_SENTINEL.into());
    text_tools::register(&window);

    sync_all_views(
        &window,
        &controller.borrow(),
        &mut terminal_adapter.borrow_mut(),
        &ui_state.borrow(),
        &lifecycle.borrow(),
    );

    if let Some(warning) = startup_warning {
        show_toast(&window, &warning, 2);
    }

    sftp::install(&window);
    snippets::install(&window);
    profiles::install(&window);
    keys::install(&window);
    updates::install(&window);
    open_document(&window);

    {
        let win_weak = window.as_weak();
        window.global::<ConfirmUi>().on_accepted(move |kind, id| {
            if let Some(win) = win_weak.upgrade() {
                delete_confirmed(&win, &kind, &id);
            }
        });
    }

    // ========================================================================
    // Navigation
    // ========================================================================
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        let lifecycle = Rc::clone(&lifecycle);
        window.on_select_section(move |idx| {
            if let Some(win) = win_weak.upgrade() {
                win.set_active_section(idx);
                // Pause terminal redraw notifications when Terminal tab is not visible.
                lifecycle.borrow_mut().set_terminal_visible(
                    idx == SECTION_TERMINAL,
                    &terminal_adapter.borrow().manager,
                );
                match idx {
                    SECTION_TERMINAL => terminal_adapter.borrow_mut().sync_ui(&win, true),
                    SECTION_SFTP => sftp::on_shown(&win),
                    SECTION_SNIPPETS => snippets::refresh(&win),
                    SECTION_PROFILES => profiles::refresh(&win),
                    _ => sync_all_views(
                        &win,
                        &controller.borrow(),
                        &mut terminal_adapter.borrow_mut(),
                        &ui_state.borrow(),
                        &lifecycle.borrow(),
                    ),
                }
            }
        });
    }

    // ========================================================================
    // Hosts: Search, Filter, Editor, Connect, Delete
    // ========================================================================
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_search_changed(move |query| {
            ui_state.borrow_mut().search_query = query.to_string();
            if let Some(win) = win_weak.upgrade() {
                sync_hosts_and_groups(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &ui_state.borrow(),
                );
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_host_filter_changed(move |mode| {
            {
                let mut st = ui_state.borrow_mut();
                st.filter_mode = mode;
                if mode == 0 {
                    st.group_filter_id.clear();
                    st.group_filter_name.clear();
                }
            }
            if let Some(win) = win_weak.upgrade() {
                sync_hosts_and_groups(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &ui_state.borrow(),
                );
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_clear_group_filter(move || {
            {
                let mut st = ui_state.borrow_mut();
                st.group_filter_id.clear();
                st.group_filter_name.clear();
            }
            if let Some(win) = win_weak.upgrade() {
                sync_hosts_and_groups(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &ui_state.borrow(),
                );
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_add_host_clicked(move || {
            if let Some(win) = win_weak.upgrade() {
                reset_host_form(&win);
                win.set_hosts_subview(1);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_edit_host(move |host_id| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let ctrl = controller.borrow();
            let id = HostId(host_id.to_string());
            match ctrl.get_host(&id) {
                Ok(Some(host)) => {
                    win.set_host_form_editing_id(host.id.0.clone().into());
                    win.set_host_form_name(host.name.into());
                    win.set_host_form_hostname(host.hostname.into());
                    win.set_host_form_port(host.port.to_string().into());
                    win.set_host_form_username(host.username.into());
                    win.set_host_form_auth_method(auth_method_to_code(host.authentication_method));
                    win.set_host_form_password("".into());
                    win.set_host_form_has_saved_password(ctrl.has_host_password(&id));
                    win.set_host_form_clear_saved_password(false);
                    win.set_host_form_key_id(host.key_id.map(|k| k.0).unwrap_or_default().into());
                    win.set_host_form_group_id(
                        host.group_id.map(|g| g.0).unwrap_or_default().into(),
                    );
                    win.set_host_form_tags(format_tags_csv(&host.tags).into());
                    win.set_host_form_notes(host.notes.into());
                    win.set_host_form_favorite(host.favorite);
                    win.set_host_form_error("".into());
                    win.set_hosts_subview(1);
                }
                Ok(None) => show_toast(&win, "Host not found", 3),
                Err(err) => show_toast(&win, &err.to_string(), 3),
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_cancel_host_editor(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_hosts_subview(0);
                win.set_host_form_password("".into());
                win.set_host_form_error("".into());
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_save_host(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let editing_id = win.get_host_form_editing_id().to_string();
            // Only a computer can run or edit it, but saving here must not erase it.
            let proxy_command = controller
                .borrow()
                .get_connection_profile(&HostId(editing_id.clone()))
                .ok()
                .and_then(|profile| profile.proxy_command)
                .unwrap_or_default();
            let raw_pw = win.get_host_form_password().to_string();
            let raw_key = win.get_host_form_key_id().to_string();
            let raw_grp = win.get_host_form_group_id().to_string();
            let input = ServerFormInput {
                name: win.get_host_form_name().to_string(),
                hostname: win.get_host_form_hostname().to_string(),
                port: win.get_host_form_port().to_string(),
                username: win.get_host_form_username().to_string(),
                authentication_method: code_to_auth_method(win.get_host_form_auth_method()),
                key_id: if raw_key.trim().is_empty() {
                    None
                } else {
                    Some(StorageKeyId(raw_key))
                },
                password: if raw_pw.is_empty() {
                    None
                } else {
                    Some(SecretBytes::from_string(raw_pw))
                },
                clear_saved_password: win.get_host_form_clear_saved_password(),
                group_id: if raw_grp.trim().is_empty() {
                    None
                } else {
                    Some(GroupId(raw_grp))
                },
                tags: parse_tags_input(&win.get_host_form_tags()),
                notes: win.get_host_form_notes().to_string(),
                favorite: win.get_host_form_favorite(),
                proxy_command,
            };
            let ctrl = controller.borrow();
            let res = if editing_id.is_empty() {
                ctrl.add_server(input)
            } else {
                ctrl.edit_server(&HostId(editing_id), input)
            };
            match res {
                Ok(saved) => {
                    win.set_host_form_password("".into());
                    win.set_host_form_error("".into());
                    win.set_hosts_subview(0);
                    sync_hosts_and_groups(
                        &win,
                        &ctrl,
                        &terminal_adapter.borrow(),
                        &ui_state.borrow(),
                    );
                    show_toast(&win, &format!("Saved host `{}`", saved.name), 1);
                }
                Err(err) => {
                    win.set_host_form_error(err.to_string().into());
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_browse_files(move |host_id| {
            if let Some(win) = win_weak.upgrade() {
                with_shell(|shell| {
                    let host_id = HostId(host_id.to_string());
                    win.invoke_select_section(SECTION_SFTP);
                    sftp::connect_host(&win, shell, &host_id, None);
                });
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_open_connection_options(move |host_id| {
            if let Some(win) = win_weak.upgrade() {
                win.set_profile_return_section(SECTION_HOSTS);
                win.set_active_section(SECTION_PROFILES);
                profiles::open(&win, &host_id);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_duplicate_host(move |host_id| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let result = with_shell(|shell| {
                let result = shell
                    .controller
                    .borrow()
                    .duplicate_server(&HostId(host_id.to_string()));
                sync_shell(&win, shell);
                result
            });
            match result {
                Some(Ok(copy)) => {
                    show_toast(&win, &format!("Created `{}`", copy.name), 1);
                    win.invoke_edit_host(copy.id.0.into());
                }
                Some(Err(err)) => show_toast(&win, &err.to_string(), 3),
                None => {}
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_forget_host_key(move |host_id| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let ctrl = controller.borrow();
            let Ok(Some(host)) = ctrl.get_host(&HostId(host_id.to_string())) else {
                return;
            };
            match ctrl.remove_known_host_endpoint(&host.hostname, host.port) {
                Ok(()) => show_toast(
                    &win,
                    "Trusted key removed. The next connection asks to verify the new one.",
                    1,
                ),
                Err(err) => show_toast(&win, &err.to_string(), 3),
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_toggle_favorite(move |host_id| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let ctrl = controller.borrow();
            let _ = ctrl.toggle_host_favorite(&HostId(host_id.to_string()));
            sync_hosts_and_groups(&win, &ctrl, &terminal_adapter.borrow(), &ui_state.borrow());
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        let lifecycle = Rc::clone(&lifecycle);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_connect_host(move |host_id| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            connect_saved_host(
                &win,
                &HostId(host_id.to_string()),
                None,
                &controller.borrow(),
                &mut terminal_adapter.borrow_mut(),
                &mut ui_state.borrow_mut(),
                &mut lifecycle.borrow_mut(),
                Arc::clone(&notifier),
            );
        });
    }

    // ========================================================================
    // Groups: List, Drill-Down, Create, Edit, Delete
    // ========================================================================
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_open_group_hosts(move |gid, gname| {
            {
                let mut st = ui_state.borrow_mut();
                st.group_filter_id = gid.to_string();
                st.group_filter_name = gname.to_string();
                st.filter_mode = 0;
            }
            if let Some(win) = win_weak.upgrade() {
                win.set_active_section(0);
                win.set_hosts_subview(0);
                sync_hosts_and_groups(
                    &win,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &ui_state.borrow(),
                );
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_create_group_clicked(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_group_form_editing_id("".into());
                win.set_group_form_name("".into());
                win.set_group_form_description("".into());
                win.set_group_form_error("".into());
                win.set_groups_subview(1);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_edit_group_clicked(move |gid| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            if let Ok(Some(grp)) = controller.borrow().get_group(&GroupId(gid.to_string())) {
                win.set_group_form_editing_id(grp.id.0.into());
                win.set_group_form_name(grp.name.into());
                win.set_group_form_description(grp.description.into());
                win.set_group_form_error("".into());
                win.set_groups_subview(1);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_cancel_group_editor(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_groups_subview(0);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        window.on_save_group(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let editing_id = win.get_group_form_editing_id().to_string();
            let name = win.get_group_form_name().to_string();
            let desc = win.get_group_form_description().to_string();
            let ctrl = controller.borrow();
            let res = if editing_id.is_empty() {
                ctrl.create_server_group(&name, &desc)
            } else {
                ctrl.update_server_group(&GroupId(editing_id), &name, &desc)
            };
            match res {
                Ok(grp) => {
                    win.set_groups_subview(0);
                    win.set_group_form_error("".into());
                    sync_hosts_and_groups(
                        &win,
                        &ctrl,
                        &terminal_adapter.borrow(),
                        &ui_state.borrow(),
                    );
                    show_toast(&win, &format!("Saved group `{}`", grp.name), 1);
                }
                Err(err) => win.set_group_form_error(err.to_string().into()),
            }
        });
    }

    // ========================================================================
    // Keys: Generate, Import (File Picker or Paste), Copy Public, Delete
    // ========================================================================
    {
        let win_weak = window.as_weak();
        window.on_open_generate_key(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_gen_key_error("".into());
                win.set_gen_key_passphrase("".into());
                win.set_keys_subview(1);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_open_import_key(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_import_key_error("".into());
                win.set_import_key_pem("".into());
                win.set_import_key_passphrase("".into());
                win.set_keys_subview(2);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_pick_key_file(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let Some(picker) = controller.borrow().services().document_picker.clone() else {
                win.set_import_key_error("The system file picker is not available".into());
                return;
            };
            run_in_background(
                &win,
                move || picker.pick_open(&DocumentFilter::ssh_key()),
                |win, picked| match picked {
                    Ok(Some(doc)) => match String::from_utf8(doc.bytes) {
                        Ok(text) => {
                            if win.get_import_key_name().trim().is_empty() {
                                win.set_import_key_name(doc.display_name.into());
                            }
                            win.set_import_key_mode(guess_key_kind(&text));
                            win.set_import_key_pem(text.into());
                            win.set_import_key_error("".into());
                        }
                        Err(_) => {
                            win.set_import_key_error("The file is not a text key file".into());
                        }
                    },
                    Ok(None) => {}
                    Err(err) => win.set_import_key_error(err.to_string().into()),
                },
            );
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_submit_generate_key(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let alg = match win.get_gen_key_algorithm() {
                1 => KeyAlgorithm::EcdsaP256,
                2 => KeyAlgorithm::Rsa4096,
                _ => KeyAlgorithm::Ed25519,
            };
            let pass_text = win.get_gen_key_passphrase().to_string();
            let req = GenerateKeyRequest {
                label: win.get_gen_key_name().to_string(),
                algorithm: alg,
                comment: win.get_gen_key_comment().to_string(),
                passphrase: if pass_text.is_empty() {
                    None
                } else {
                    Some(SecretBytes::from_string(pass_text))
                },
            };
            let ctrl = controller.borrow();
            match ctrl.generate_ssh_key(req) {
                Ok(meta) => {
                    win.set_gen_key_passphrase("".into());
                    win.set_gen_key_error("".into());
                    win.set_keys_subview(0);
                    sync_keys(&win, &ctrl);
                    show_toast(&win, &format!("Generated key `{}`", meta.label), 1);
                }
                Err(err) => win.set_gen_key_error(err.to_string().into()),
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_submit_import_key(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let name = win.get_import_key_name().to_string();
            let material = win.get_import_key_pem().to_string();
            let pass_text = win.get_import_key_passphrase().to_string();
            let ctrl = controller.borrow();
            let res = match win.get_import_key_mode() {
                KEY_KIND_PUBLIC => ctrl.import_public_key(ImportPublicKeyRequest {
                    label: name,
                    public_key_openssh: material,
                }),
                KEY_KIND_BACKUP => ctrl.import_key_encrypted_backup(ImportEncryptedBackupRequest {
                    armored_backup: material,
                    backup_passphrase: SecretBytes::from_string(pass_text),
                    key_passphrase: None,
                    label_override: (!name.trim().is_empty()).then_some(name),
                }),
                _ => ctrl.import_private_key(ImportKeyRequest {
                    label: name,
                    private_key_material: SecretBytes::from_string(material),
                    passphrase: if pass_text.is_empty() {
                        None
                    } else {
                        Some(SecretBytes::from_string(pass_text))
                    },
                }),
            };
            match res {
                Ok(meta) => {
                    win.set_import_key_name("".into());
                    win.set_import_key_pem("".into());
                    win.set_import_key_passphrase("".into());
                    win.set_import_key_error("".into());
                    win.set_keys_subview(0);
                    sync_keys(&win, &ctrl);
                    show_toast(&win, &format!("Imported key `{}`", meta.label), 1);
                }
                Err(err) => win.set_import_key_error(err.to_string().into()),
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_copy_public_key(move |key_id| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let ctrl = controller.borrow();
            match ctrl.export_public_key(&SshKeyId(key_id.to_string())) {
                Ok(pub_key) => {
                    if let Some(clip) = ctrl.services().clipboard.as_ref() {
                        match clip.write_text(&pub_key) {
                            Ok(()) => show_toast(&win, "Public key copied to clipboard", 1),
                            Err(err) => show_toast(&win, &format!("Clipboard error: {err}"), 3),
                        }
                    }
                }
                Err(err) => show_toast(&win, &err.to_string(), 3),
            }
        });
    }

    // ========================================================================
    // Mobile Terminal Input, Special Key Toolbar, Touch Scroll & Selection
    // ========================================================================
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_tab_selected(move |idx| {
            if let (Some(win), Ok(i)) = (win_weak.upgrade(), usize::try_from(idx)) {
                let mut adapter = terminal_adapter.borrow_mut();
                if adapter.manager.select_tab(i) {
                    adapter.sync_ui(&win, true);
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_tab_closed(move |idx| {
            if let (Some(win), Ok(i)) = (win_weak.upgrade(), usize::try_from(idx)) {
                let mut adapter = terminal_adapter.borrow_mut();
                adapter.manager.close_tab(i);
                adapter.sync_ui(&win, true);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_special_key_pressed(move |key_id| {
            if let Some(win) = win_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .handle_special_key(&win, &key_id);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_soft_input_edited(move |text, preedit| {
            if let Some(win) = win_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .handle_soft_input(&win, &text, &preedit);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_hardware_key_pressed(move |text, ctrl, alt, shift, meta| {
            if let Some(win) = win_weak.upgrade()
                && let Some(msg) = terminal_adapter.borrow_mut().handle_hardware_key(
                    &win,
                    &controller.borrow(),
                    &text,
                    KeyModifiers {
                        ctrl,
                        alt,
                        shift,
                        meta,
                    },
                )
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_resized(move |cols, rows| {
            if let Some(win) = win_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .handle_viewport_resize(&win, cols, rows);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_scrolled(move |lines, col, row| {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                if let Some(active) = adapter.manager.active_session() {
                    active.scroll_at(
                        lines,
                        col.max(0) as u16,
                        row.max(0) as u16,
                        KeyModifiers::default(),
                    );
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_tapped(move |col, row| {
            if let Some(active) = terminal_adapter.borrow().manager.active_session() {
                for action in [
                    MouseAction::Press(MouseButton::Left),
                    MouseAction::Release(MouseButton::Left),
                ] {
                    active.send_mouse(MouseEvent {
                        action,
                        col: col.max(0) as u16,
                        row: row.max(0) as u16,
                        modifiers: KeyModifiers::default(),
                    });
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_scroll_bottom(move || {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                if let Some(active) = adapter.manager.active_session() {
                    active.scroll_to_bottom();
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_selection_changed(move |sc, sr, ec, er| {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                if let Some(active) = adapter.manager.active_session() {
                    active.set_viewport_selection(
                        sc.max(0) as u16,
                        sr.max(0) as u16,
                        ec.max(0) as u16,
                        er.max(0) as u16,
                    );
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_terminal_selection_cleared(move || {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                if let Some(active) = adapter.manager.active_session() {
                    active.clear_selection();
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_toggle_selection_mode(move || {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                let enabled = adapter.input.toggle_selection_mode();
                win.set_terminal_selection_mode(enabled);
                if !enabled && let Some(active) = adapter.manager.active_session() {
                    active.clear_selection();
                    adapter.sync_ui(&win, false);
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_copy_clicked(move || {
            if let Some(win) = win_weak.upgrade()
                && let Some(msg) = terminal_adapter
                    .borrow()
                    .copy_selection(&controller.borrow())
            {
                show_toast(&win, &msg, 1);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_paste_clicked(move || {
            if let Some(win) = win_weak.upgrade()
                && let Some(msg) = terminal_adapter
                    .borrow()
                    .paste_clipboard(&controller.borrow())
            {
                show_toast(&win, &msg, 0);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_clear_clicked(move || {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                if let Some(active) = adapter.manager.active_session() {
                    active.clear_terminal();
                    adapter.sync_ui(&win, true);
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let lifecycle = Rc::clone(&lifecycle);
        window.on_reconnect_clicked(move || {
            if let Some(win) = win_weak.upgrade() {
                if !lifecycle.borrow().network_state().is_online() {
                    show_toast(&win, "Device is offline; reconnect once network returns", 2);
                    return;
                }
                let mut adapter = terminal_adapter.borrow_mut();
                if let Some(active) = adapter.manager.active_session() {
                    active.reconnect();
                    adapter.sync_ui(&win, false);
                    show_toast(&win, "Reconnecting SSH session...", 0);
                }
            }
        });
    }
    {
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_stop_reconnecting_clicked(move || {
            if let Some(active) = terminal_adapter.borrow().manager.active_session() {
                active.disconnect();
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.global::<TerminalSearchUi>().on_updated(move || {
            if let Some(win) = win_weak.upgrade() {
                terminal_adapter.borrow_mut().update_search(&win);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.global::<TerminalSearchUi>().on_step(move |older| {
            let direction = if older {
                SearchDirection::Older
            } else {
                SearchDirection::Newer
            };
            if let Some(win) = win_weak.upgrade() {
                terminal_adapter.borrow_mut().search_step(&win, direction);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_close_session_clicked(move || {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                adapter.manager.close_active_tab();
                adapter.sync_ui(&win, true);
            }
        });
    }

    // ========================================================================
    // Quick Connect, Auth Prompt, Host Key Verification & Vault Unlock Modals
    // ========================================================================
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let lifecycle = Rc::clone(&lifecycle);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_submit_quick_connect(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let hostname = win.get_qc_hostname().trim().to_owned();
            let username = win.get_qc_username().trim().to_owned();
            let port: u16 = match win.get_qc_port().trim().parse() {
                Ok(p) if p > 0 => p,
                _ => {
                    win.set_qc_error("Port must be between 1 and 65535".into());
                    return;
                }
            };
            if hostname.is_empty() || username.is_empty() {
                win.set_qc_error("Hostname and username are required".into());
                return;
            }
            let creds = if win.get_qc_auth_mode() == 1 {
                let kid = win.get_qc_key_id().trim().to_owned();
                if kid.is_empty() {
                    win.set_qc_error("Select an SSH key first".into());
                    return;
                }
                let pp = win.get_qc_passphrase().to_string();
                AuthCredentials::ManagedKey {
                    key_id: SshKeyId(kid),
                    passphrase: if pp.is_empty() {
                        None
                    } else {
                        Some(SecretBytes::from_string(pp))
                    },
                }
            } else {
                let pw = win.get_qc_password().to_string();
                if pw.is_empty() {
                    win.set_qc_error("Password is required".into());
                    return;
                }
                AuthCredentials::Password(SecretBytes::from_string(pw))
            };

            let mut adapter = terminal_adapter.borrow_mut();
            if !lifecycle
                .borrow()
                .prepare_for_new_session(&mut adapter.manager)
            {
                win.set_qc_error(
                    "Maximum concurrent mobile sessions reached; close an existing tab first"
                        .into(),
                );
                return;
            }
            let size = adapter.viewport_size();
            let label = format!("{username}@{hostname}");
            match controller.borrow().open_endpoint_terminal_tab(
                &mut adapter.manager,
                label,
                hostname,
                port,
                username,
                creds,
                size,
                Some(Arc::clone(&notifier)),
            ) {
                Ok(_) => {
                    win.set_qc_password("".into());
                    win.set_qc_passphrase("".into());
                    win.set_qc_error("".into());
                    win.set_quick_connect_open(false);
                    win.set_active_section(3);
                    lifecycle
                        .borrow_mut()
                        .set_terminal_visible(true, &adapter.manager);
                    adapter.sync_ui(&win, true);
                }
                Err(err) => win.set_qc_error(err.to_string().into()),
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_respond_host_key(move |accept| {
            if let Some(win) = win_weak.upgrade() {
                terminal_adapter
                    .borrow_mut()
                    .respond_host_key_prompt(&win, accept);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        let lifecycle = Rc::clone(&lifecycle);
        let notifier = Arc::clone(&terminal_notifier);
        window.on_submit_auth_prompt(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let secret_str = win.get_auth_prompt_secret().to_string();
            if secret_str.is_empty() {
                win.set_auth_prompt_error("Credential cannot be empty".into());
                return;
            }
            let (purpose, host_id, mode, key_id) = {
                let st = ui_state.borrow();
                (
                    st.pending_auth_purpose,
                    st.pending_auth_host_id.clone(),
                    st.pending_auth_mode,
                    st.pending_auth_key_id.clone(),
                )
            };
            let Some(host_id) = host_id else {
                win.set_auth_prompt_open(false);
                return;
            };
            let secret = SecretBytes::from_string(secret_str);
            let ctrl = controller.borrow();
            let creds = if mode == 1 {
                let Some(kid) = key_id else {
                    win.set_auth_prompt_error("Missing key identifier".into());
                    return;
                };
                AuthCredentials::ManagedKey {
                    key_id: SshKeyId(kid.0),
                    passphrase: Some(secret),
                }
            } else {
                if win.get_auth_prompt_save() {
                    let _ = ctrl.set_host_password(&host_id, &secret);
                }
                AuthCredentials::Password(secret)
            };
            win.set_auth_prompt_secret("".into());
            win.set_auth_prompt_open(false);
            if purpose == AuthPurpose::Sftp {
                drop(ctrl);
                with_shell(|shell| sftp::connect_host(&win, shell, &host_id, Some(creds)));
                return;
            }
            connect_saved_host(
                &win,
                &host_id,
                Some(creds),
                &ctrl,
                &mut terminal_adapter.borrow_mut(),
                &mut ui_state.borrow_mut(),
                &mut lifecycle.borrow_mut(),
                Arc::clone(&notifier),
            );
        });
    }
    {
        let win_weak = window.as_weak();
        let ui_state = Rc::clone(&ui_state);
        window.on_cancel_auth_prompt(move || {
            ui_state.borrow_mut().pending_auth_host_id = None;
            if let Some(win) = win_weak.upgrade() {
                win.set_auth_prompt_secret("".into());
                win.set_auth_prompt_open(false);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        let lifecycle = Rc::clone(&lifecycle);
        window.on_submit_unlock_vault(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let pass = win.get_unlock_vault_passphrase().to_string();
            let ctrl = controller.borrow();
            match ctrl.unlock_or_initialize_encrypted_vault(&SecretBytes::from_string(pass)) {
                Ok(()) => {
                    win.set_unlock_vault_passphrase("".into());
                    win.set_unlock_vault_error("".into());
                    win.set_unlock_vault_open(false);
                    sync_all_views(
                        &win,
                        &ctrl,
                        &mut terminal_adapter.borrow_mut(),
                        &ui_state.borrow(),
                        &lifecycle.borrow(),
                    );
                    show_toast(&win, "Encrypted vault unlocked", 1);
                }
                Err(err) => win.set_unlock_vault_error(err.to_string().into()),
            }
        });
    }

    // ========================================================================
    // Settings, Backup Import/Export & Resource Optimization Controls
    // ========================================================================
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_toggle_dark_mode(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let next_dark = !win.global::<Theme>().get_dark_mode();
            win.global::<Theme>().set_dark_mode(next_dark);
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.theme = if next_dark {
                    ThemePreference::Dark
                } else {
                    ThemePreference::Light
                };
                let _ = ctrl.save_settings(&settings);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_font_size_delta(move |delta| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let next = (win.get_terminal_font_size() + delta).clamp(10, 22);
            win.set_terminal_font_size(next);
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.terminal_font_size = next as u16;
                let _ = ctrl.save_settings(&settings);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let lifecycle = Rc::clone(&lifecycle);
        window.on_set_scrollback_limit(move |limit| {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let clamped = lifecycle
                .borrow()
                .policy()
                .clamp_scrollback(limit.max(100) as usize);
            win.set_terminal_scrollback_limit(clamped as i32);
            terminal_adapter
                .borrow_mut()
                .manager
                .set_scrollback_limit(clamped);
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.scrollback_limit = clamped as u32;
                let _ = ctrl.save_settings(&settings);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_toggle_keepalive(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let next = !win.get_keepalive_enabled();
            win.set_keepalive_enabled(next);
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.keepalive_interval_secs = if next { 30 } else { 0 };
                let _ = ctrl.save_settings(&settings);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_toggle_auto_reconnect(move || {
            let Some(win) = win_weak.upgrade() else {
                return;
            };
            let next = !win.get_auto_reconnect();
            win.set_auto_reconnect(next);
            terminal_adapter
                .borrow_mut()
                .manager
                .set_auto_reconnect(next);
            let ctrl = controller.borrow();
            if let Ok(mut settings) = ctrl.load_settings() {
                settings.auto_reconnect = next;
                let _ = ctrl.save_settings(&settings);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_export_backup_to_picker(move || {
            if let Some(win) = win_weak.upgrade() {
                MobileBackupState::export_via_picker(&controller.borrow(), &win);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_share_backup_sheet(move || {
            if let Some(win) = win_weak.upgrade() {
                MobileBackupState::export_via_share_sheet(&controller.borrow(), &win);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_pick_import_backup(move || {
            if let Some(win) = win_weak.upgrade() {
                MobileBackupState::pick_import_archive(&controller.borrow(), &win);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        window.on_import_ssh_config(move || {
            if let Some(win) = win_weak.upgrade() {
                backup_adapter::import_ssh_config(&controller.borrow(), &win);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let backup_state = Rc::clone(&backup_state);
        window.on_inspect_picked_backup(move || {
            if let Some(win) = win_weak.upgrade() {
                backup_state
                    .borrow_mut()
                    .preview_picked_archive(&controller.borrow(), &win);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let controller = Rc::clone(&controller);
        let terminal_adapter = Rc::clone(&terminal_adapter);
        let ui_state = Rc::clone(&ui_state);
        let lifecycle = Rc::clone(&lifecycle);
        let backup_state = Rc::clone(&backup_state);
        window.on_restore_picked_backup(move || {
            if let Some(win) = win_weak.upgrade() {
                let ctrl = controller.borrow();
                if backup_state
                    .borrow_mut()
                    .restore_picked_archive(&ctrl, &win)
                {
                    if let Ok(settings) = ctrl.load_settings() {
                        win.set_auto_reconnect(settings.auto_reconnect);
                        terminal_adapter
                            .borrow_mut()
                            .manager
                            .set_auto_reconnect(settings.auto_reconnect);
                    }
                    sync_all_views(
                        &win,
                        &ctrl,
                        &mut terminal_adapter.borrow_mut(),
                        &ui_state.borrow(),
                        &lifecycle.borrow(),
                    );
                }
            }
        });
    }
    {
        let win_weak = window.as_weak();
        let terminal_adapter = Rc::clone(&terminal_adapter);
        window.on_prune_idle_sessions(move || {
            if let Some(win) = win_weak.upgrade() {
                let mut adapter = terminal_adapter.borrow_mut();
                let pruned = adapter.manager.prune_inactive_sessions();
                adapter.sync_ui(&win, false);
                show_toast(&win, &format!("Closed {pruned} idle session(s)"), 0);
            }
        });
    }
    {
        let win_weak = window.as_weak();
        window.on_dismiss_toast(move || {
            if let Some(win) = win_weak.upgrade() {
                win.set_toast_visible(false);
            }
        });
    }

    let run_result = window.run();

    // Clean teardown on exit
    unregister_runtime_event_sink();
    unregister_ui_lifecycle_handler();
    unregister_ui_terminal_adapter();
    sftp::shut_down();
    terminal_adapter.borrow_mut().manager.close_all();
    bundle.device.set_active_sessions(0);
    shell::uninstall();

    run_result?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn connect_saved_host(
    window: &MobileWindow,
    host_id: &HostId,
    supplied_credentials: Option<AuthCredentials>,
    controller: &AppController,
    terminal_adapter: &mut MobileTerminalAdapter,
    ui_state: &mut MobileUiState,
    lifecycle: &mut MobileLifecycleCoordinator,
    notifier: app_core::TerminalNotifyFn,
) {
    if !lifecycle.network_state().is_online() {
        show_toast(window, "Device is offline; connect once back online", 2);
        return;
    }

    if needs_ssh_agent(window, controller, host_id) {
        return;
    }

    // Reuse already-open tab for this host if present
    if let Some(existing_idx) = terminal_adapter.manager.find_tab_index_by_host_id(host_id) {
        terminal_adapter.manager.select_tab(existing_idx);
        window.set_active_section(3);
        lifecycle.set_terminal_visible(true, &terminal_adapter.manager);
        terminal_adapter.sync_ui(window, true);
        return;
    }

    let prep = if let Some(creds) = supplied_credentials {
        let size = terminal_adapter.viewport_size();
        match controller.open_host_terminal_tab(
            &mut terminal_adapter.manager,
            host_id,
            Some(creds),
            size,
            Some(notifier),
        ) {
            Ok(tab) => {
                let session = Arc::clone(tab.ssh_session());
                let _ = controller.record_host_connected(host_id);
                window.set_active_section(3);
                lifecycle.set_terminal_visible(true, &terminal_adapter.manager);
                terminal_adapter.sync_ui(window, true);
                auto_forward_later(window, session, host_id.clone());
                return;
            }
            Err(err) => {
                show_toast(window, &format!("Connect failed: {err}"), 3);
                return;
            }
        }
    } else {
        match controller.prepare_host_connection(host_id, None) {
            Ok(prep) => prep,
            Err(err) => {
                show_toast(window, &err.to_string(), 3);
                return;
            }
        }
    };

    match prep {
        ConnectPreparation::Ready(mut prepared) => {
            prepared.config = prepared
                .config
                .with_terminal_size(terminal_adapter.viewport_size());
            if !lifecycle.prepare_for_new_session(&mut terminal_adapter.manager) {
                show_toast(
                    window,
                    "Maximum concurrent mobile sessions reached; close a tab first",
                    2,
                );
                return;
            }
            let Some(ssh_mgr) = controller.services().ssh_manager.as_ref() else {
                show_toast(window, "SSH subsystem unavailable", 3);
                return;
            };
            let host_name = prepared.host.name.clone();
            let host_id_done = prepared.host.id.clone();
            match prepared.create_session(ssh_mgr) {
                Ok((_, ssh_session)) => {
                    let session = Arc::clone(&ssh_session);
                    terminal_adapter.manager.attach_ssh_session(
                        ssh_session,
                        ssh_mgr.runtime(),
                        host_name,
                        terminal_adapter.viewport_size(),
                        Some(notifier),
                    );
                    let _ = controller.record_host_connected(&host_id_done);
                    window.set_active_section(3);
                    lifecycle.set_terminal_visible(true, &terminal_adapter.manager);
                    terminal_adapter.sync_ui(window, true);
                    auto_forward_later(window, session, host_id_done);
                }
                Err(err) => show_toast(window, &format!("SSH session error: {err}"), 3),
            }
        }
        ConnectPreparation::NeedsCredentials { host, reason } => {
            prompt_for_credentials(window, ui_state, &host, reason, AuthPurpose::Terminal);
        }
    }
}

/// Starts automatic tunnels after the caller has released the shared state.
fn auto_forward_later(window: &MobileWindow, session: Arc<SshSession>, host_id: HostId) {
    let _ = window.as_weak().upgrade_in_event_loop(move |win| {
        with_shell(|shell| profiles::start_auto_forwards(&win, shell, session, &host_id));
    });
}

/// Explains why a host that logs in with an SSH agent cannot be opened. Such hosts come
/// from a computer, in an imported OpenSSH config or a backup.
fn needs_ssh_agent(window: &MobileWindow, controller: &AppController, host_id: &HostId) -> bool {
    let Ok(Some(host)) = controller.get_host(host_id) else {
        return false;
    };
    let preferred = controller
        .get_connection_profile(host_id)
        .map(|profile| profile.preferred_auth)
        .unwrap_or_default();
    let agent = app_core::effective_auth_method(host.authentication_method, preferred)
        == AuthenticationMethod::Agent;
    if agent {
        let message = "This host uses an SSH agent, which phones do not have. Edit the host and choose a key or a password.";
        show_toast(window, message, 2);
    }
    agent
}

/// Asks for what is missing to connect to `host`, and then opens it for `purpose`.
fn prompt_for_credentials(
    window: &MobileWindow,
    ui_state: &mut MobileUiState,
    host: &SshHost,
    reason: CredentialPromptReason,
    purpose: AuthPurpose,
) {
    let (mode, key_id) = match reason {
        CredentialPromptReason::SecretStoreLocked => {
            window.set_unlock_vault_error("".into());
            window.set_unlock_vault_open(true);
            return;
        }
        CredentialPromptReason::KeyMissing => {
            let message = "This host has no SSH key. Edit the host to choose one.";
            show_toast(window, message, 2);
            return;
        }
        CredentialPromptReason::PasswordRequired => (0, None),
        CredentialPromptReason::KeyPassphraseRequired { key_id, .. } => (1, Some(key_id)),
    };
    ui_state.pending_auth_purpose = purpose;
    ui_state.pending_auth_host_id = Some(host.id.clone());
    ui_state.pending_auth_mode = mode;
    ui_state.pending_auth_key_id = key_id;
    window.set_auth_prompt_server(host.name.clone().into());
    window.set_auth_prompt_endpoint(
        format!("{}@{}:{}", host.username, host.hostname, host.port).into(),
    );
    window.set_auth_prompt_mode(mode);
    window.set_auth_prompt_secret("".into());
    window.set_auth_prompt_save(false);
    window.set_auth_prompt_error("".into());
    window.set_auth_prompt_open(true);
}

/// Deletes an item after the user confirmed it in the `ConfirmUi` sheet.
fn delete_confirmed(window: &MobileWindow, kind: &str, id: &str) {
    match kind {
        "snippet" => return snippets::delete(window, id),
        "rule" => return profiles::delete_rule(window, id),
        _ => {}
    }
    with_shell(|shell| {
        let result = {
            let ctrl = shell.controller.borrow();
            match kind {
                "host" => ctrl.delete_server(&HostId(id.to_owned())),
                "group" => ctrl.delete_server_group(&GroupId(id.to_owned())),
                "key" => ctrl.delete_ssh_key(&SshKeyId(id.to_owned())),
                _ => return,
            }
        };
        if let Err(err) = result {
            show_toast(window, &err.to_string(), 3);
            return;
        }
        let message = match kind {
            "host" => {
                window.set_hosts_subview(0);
                "Host deleted"
            }
            "group" => {
                window.set_groups_subview(0);
                let mut state = shell.ui_state.borrow_mut();
                if state.group_filter_id == id {
                    state.group_filter_id.clear();
                    state.group_filter_name.clear();
                }
                "Group deleted"
            }
            _ => {
                window.set_keys_subview(0);
                "Key deleted"
            }
        };
        sync_shell(window, shell);
        show_toast(window, message, 1);
    });
}

/// Loads a backup that another app opened in Terbax, if there is one.
fn open_document(window: &MobileWindow) {
    with_shell(|shell| {
        if let Some(doc) = shell.device.take_opened_document() {
            window.invoke_select_section(SECTION_SETTINGS);
            shell
                .backup
                .borrow_mut()
                .load_archive(&shell.controller.borrow(), window, doc);
            show_toast(
                window,
                "Backup opened. Enter its password under Restore.",
                0,
            );
        }
    });
}

const KEY_KIND_PRIVATE: i32 = 0;
const KEY_KIND_PUBLIC: i32 = 1;
const KEY_KIND_BACKUP: i32 = 2;

/// Chooses the import mode for the text of a key file.
fn guess_key_kind(text: &str) -> i32 {
    let text = text.trim_start();
    if text.starts_with(ssh_keys::BACKUP_ARMOR_BEGIN) {
        KEY_KIND_BACKUP
    } else if ["ssh-", "ecdsa-", "sk-"]
        .iter()
        .any(|p| text.starts_with(p))
    {
        KEY_KIND_PUBLIC
    } else {
        KEY_KIND_PRIVATE
    }
}

fn handle_runtime_event(
    window: &MobileWindow,
    event: MobileRuntimeEvent,
    controller: &AppController,
    terminal_adapter: &mut MobileTerminalAdapter,
    lifecycle: &mut MobileLifecycleCoordinator,
    ui_state: &MobileUiState,
) {
    let vault = controller.services().encrypted_vault.as_deref();
    match event {
        MobileRuntimeEvent::Lifecycle(state) => {
            let report =
                lifecycle.handle_lifecycle_change(state, &mut terminal_adapter.manager, vault);
            if let Some(notice) = report.user_notice {
                show_toast(window, &notice, 2);
            }
            // Android reports low memory but not its end, so new output gets the chosen
            // scrollback again once the user is back.
            if state == AppLifecycleState::Foreground
                && lifecycle.memory_pressure() != MemoryPressureLevel::Normal
            {
                let manager = &mut terminal_adapter.manager;
                lifecycle.handle_memory_pressure(MemoryPressureLevel::Normal, manager);
                manager.set_scrollback_limit(
                    usize::try_from(window.get_terminal_scrollback_limit())
                        .unwrap_or(MOBILE_DEFAULT_SCROLLBACK_LIMIT),
                );
                window.set_memory_pressure_label(MemoryPressureLevel::Normal.label().into());
            }
            if !report.rendering_paused {
                terminal_adapter.sync_ui(window, true);
                sync_hosts_and_groups(window, controller, terminal_adapter, ui_state);
            }
        }
        MobileRuntimeEvent::Network(net) => {
            let report = lifecycle.handle_network_change(net, &mut terminal_adapter.manager);
            window.set_network_label(net.label().into());
            window.set_network_offline(!net.is_online());
            if let Some(notice) = report.user_notice {
                show_toast(window, &notice, if net.is_online() { 1 } else { 2 });
            }
            terminal_adapter.sync_ui(window, false);
        }
        MobileRuntimeEvent::MemoryPressure(level) => {
            let report = lifecycle.handle_memory_pressure(level, &mut terminal_adapter.manager);
            window.set_memory_pressure_label(level.label().into());
            if let Some(notice) = report.user_notice {
                show_toast(window, &notice, 2);
            }
            terminal_adapter.sync_ui(window, false);
        }
        MobileRuntimeEvent::KeyboardMetrics(kb) => {
            terminal_adapter.input.set_keyboard_metrics(kb);
            window.set_native_keyboard_height(if kb.visible { kb.height_dp } else { 0.0 });
        }
        // Handled by the caller.
        MobileRuntimeEvent::BackPressed | MobileRuntimeEvent::DocumentOpened => {}
    }
}

/// [`sync_all_views`] for page modules. Nothing in `shell` may be borrowed.
fn sync_shell(window: &MobileWindow, shell: &Shell) {
    sync_all_views(
        window,
        &shell.controller.borrow(),
        &mut shell.terminals.borrow_mut(),
        &shell.ui_state.borrow(),
        &shell.lifecycle.borrow(),
    );
}

fn sync_all_views(
    window: &MobileWindow,
    controller: &AppController,
    terminal_adapter: &mut MobileTerminalAdapter,
    ui_state: &MobileUiState,
    lifecycle: &MobileLifecycleCoordinator,
) {
    if let Ok(snap) = controller.snapshot() {
        let version = updater::current_version()
            .map_or_else(|| snap.app_version.to_string(), |v| v.to_string());
        window.set_app_version(version.into());
        window.set_platform_label(snap.platform_label.into());
        window.set_secret_store_label(snap.secret_store_label.into());
        window.set_secret_store_available(snap.secret_store_available);
        window.set_uses_encrypted_vault(controller.uses_encrypted_vault_fallback());
        window.set_encrypted_vault_exists(controller.encrypted_vault_exists());
    }
    window.set_network_label(lifecycle.network_state().label().into());
    window.set_network_offline(!lifecycle.network_state().is_online());
    window.set_memory_pressure_label(lifecycle.memory_pressure().label().into());

    sync_keys(window, controller);
    sync_hosts_and_groups(window, controller, terminal_adapter, ui_state);
    terminal_adapter.sync_ui(window, false);
}

fn sync_hosts_and_groups(
    window: &MobileWindow,
    controller: &AppController,
    terminal_adapter: &MobileTerminalAdapter,
    ui_state: &MobileUiState,
) {
    let all_hosts = controller
        .list_hosts(HostSort::default())
        .unwrap_or_default();
    let groups = controller.list_groups().unwrap_or_default();
    let keys = controller.list_keys().unwrap_or_default();

    let group_names: HashMap<&str, &str> = groups
        .iter()
        .map(|g| (g.id.0.as_str(), g.name.as_str()))
        .collect();
    let key_names: HashMap<&str, &str> = keys
        .iter()
        .map(|k| (k.id.0.as_str(), k.label.as_str()))
        .collect();

    // Map live terminal statuses by host_id
    let mut host_status: HashMap<HostId, (i32, String)> = HashMap::new();
    for session in terminal_adapter.manager.sessions() {
        if let Some(hid) = session.host_id() {
            let st = session.status();
            let code = st.ui_status_code();
            let entry = host_status
                .entry(hid.clone())
                .or_insert_with(|| (code, st.label()));
            if code == 1 {
                *entry = (1, st.label());
            }
        }
    }

    let query = HostQuery {
        search: if ui_state.search_query.trim().is_empty() {
            None
        } else {
            Some(ui_state.search_query.trim().to_owned())
        },
        group_id: if ui_state.group_filter_id.is_empty() {
            None
        } else {
            Some(GroupId(ui_state.group_filter_id.clone()))
        },
        favorite_only: ui_state.filter_mode == 1,
        sort: HostSort::default(),
        ..HostQuery::default()
    };

    let mut filtered = controller.search_hosts(&query).unwrap_or_default();
    if ui_state.filter_mode == 2 {
        filtered.retain(|h| {
            host_status
                .get(&h.id)
                .is_some_and(|(c, _)| *c == 1 || *c == 2)
        });
    }

    let host_items: Vec<MobileHostItem> = filtered
        .into_iter()
        .map(|h| {
            let (st_code, st_label) = host_status
                .get(&h.id)
                .cloned()
                .unwrap_or_else(|| (0, "Idle".to_owned()));
            let grp_id = h.group_id.as_ref().map(|g| g.0.clone()).unwrap_or_default();
            let grp_name = h
                .group_id
                .as_ref()
                .and_then(|g| group_names.get(g.0.as_str()).copied())
                .unwrap_or("")
                .to_owned();
            let key_id = h.key_id.as_ref().map(|k| k.0.clone()).unwrap_or_default();
            let key_name = h
                .key_id
                .as_ref()
                .and_then(|k| key_names.get(k.0.as_str()).copied())
                .unwrap_or("")
                .to_owned();
            MobileHostItem {
                id: h.id.0.clone().into(),
                name: h.name.into(),
                hostname: h.hostname.into(),
                port: i32::from(h.port),
                username: h.username.into(),
                group_id: grp_id.into(),
                group_name: grp_name.into(),
                tags: format_tags_display(&h.tags).into(),
                auth_code: auth_method_to_code(h.authentication_method),
                auth_label: auth_method_label(h.authentication_method).into(),
                key_id: key_id.into(),
                key_name: key_name.into(),
                has_saved_password: controller.has_host_password(&h.id),
                status: st_code,
                status_label: st_label.into(),
                favorite: h.favorite,
                notes: h.notes.into(),
            }
        })
        .collect();

    let mut unassigned = 0i32;
    let mut per_group_counts: HashMap<&str, (i32, i32)> = HashMap::new();
    for h in &all_hosts {
        let online = i32::from(host_status.get(&h.id).is_some_and(|(c, _)| *c == 1));
        if let Some(gid) = &h.group_id {
            let entry = per_group_counts.entry(gid.0.as_str()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += online;
        } else {
            unassigned += 1;
        }
    }

    let group_items: Vec<MobileGroupItem> = groups
        .iter()
        .map(|g| {
            let (total, online) = per_group_counts
                .get(g.id.0.as_str())
                .copied()
                .unwrap_or((0, 0));
            MobileGroupItem {
                id: g.id.0.clone().into(),
                name: g.name.clone().into(),
                description: g.description.clone().into(),
                host_count: total,
                online_count: online,
            }
        })
        .collect();

    window.set_total_host_count(all_hosts.len() as i32);
    window.set_active_group_filter_name(ui_state.group_filter_name.clone().into());
    window.set_hosts(ModelRc::new(VecModel::from(host_items)));
    window.set_groups(ModelRc::new(VecModel::from(group_items)));
    window.set_unassigned_host_count(unassigned);
}

fn sync_keys(window: &MobileWindow, controller: &AppController) {
    let keys = controller.list_keys().unwrap_or_default();
    let backend = controller
        .secret_store_backend()
        .map(|b| b.display_name().to_owned())
        .unwrap_or_else(|| "OS Secure Storage".to_owned());

    let items: Vec<MobileKeyItem> = keys
        .into_iter()
        .map(|k| {
            let linked = controller
                .list_hosts_using_key(&StorageKeyId(k.id.0.clone()), HostSort::default())
                .map(|v| v.len() as i32)
                .unwrap_or(0);
            MobileKeyItem {
                id: k.id.0.into(),
                name: k.label.into(),
                algorithm: k.algorithm.display_name().into(),
                bits: format!("{}b", k.key_bits).into(),
                fingerprint: k.fingerprint.into(),
                public_key: k.public_key.into(),
                comment: k.comment.into(),
                has_private_key: k.has_private_key,
                passphrase_protected: k.passphrase_protected,
                storage_backend: backend.clone().into(),
                host_count: linked,
            }
        })
        .collect();
    window.set_keys(ModelRc::new(VecModel::from(items)));
}

fn reset_host_form(window: &MobileWindow) {
    window.set_host_form_editing_id("".into());
    window.set_host_form_name("".into());
    window.set_host_form_hostname("".into());
    window.set_host_form_port("22".into());
    window.set_host_form_username("".into());
    window.set_host_form_auth_method(1);
    window.set_host_form_password("".into());
    window.set_host_form_has_saved_password(false);
    window.set_host_form_clear_saved_password(false);
    window.set_host_form_key_id("".into());
    window.set_host_form_group_id("".into());
    window.set_host_form_tags("".into());
    window.set_host_form_notes("".into());
    window.set_host_form_favorite(false);
    window.set_host_form_error("".into());
}

fn show_toast(window: &MobileWindow, message: &str, kind: i32) {
    window.set_toast_message(message.into());
    window.set_toast_kind(kind);
    window.set_toast_visible(true);
    window.set_toast_serial(window.get_toast_serial().wrapping_add(1));
}

const fn auth_method_to_code(method: AuthenticationMethod) -> i32 {
    match method {
        AuthenticationMethod::Password => 0,
        AuthenticationMethod::PublicKey => 1,
        AuthenticationMethod::Agent => 2,
        AuthenticationMethod::KeyboardInteractive => 3,
    }
}

const fn code_to_auth_method(code: i32) -> AuthenticationMethod {
    match code {
        0 => AuthenticationMethod::Password,
        2 => AuthenticationMethod::Agent,
        3 => AuthenticationMethod::KeyboardInteractive,
        _ => AuthenticationMethod::PublicKey,
    }
}

const fn auth_method_label(method: AuthenticationMethod) -> &'static str {
    match method {
        AuthenticationMethod::Password => "Password",
        AuthenticationMethod::PublicKey => "SSH Key",
        AuthenticationMethod::Agent => "SSH Agent",
        AuthenticationMethod::KeyboardInteractive => "Keyboard-Interactive",
    }
}

// ============================================================================
// UI-Thread Lifecycle Handler Slot
// ============================================================================

type UiLifecycleHandler = Box<dyn Fn(&MobileWindow, MobileRuntimeEvent)>;

thread_local! {
    static UI_LIFECYCLE_HANDLER: RefCell<Option<UiLifecycleHandler>> = const { RefCell::new(None) };
}

fn register_ui_lifecycle_handler(handler: UiLifecycleHandler) {
    UI_LIFECYCLE_HANDLER.with(|slot| {
        *slot.borrow_mut() = Some(handler);
    });
}

fn unregister_ui_lifecycle_handler() {
    UI_LIFECYCLE_HANDLER.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn dispatch_ui_lifecycle_event(window: &MobileWindow, event: MobileRuntimeEvent) {
    UI_LIFECYCLE_HANDLER.with(|slot| {
        if let Some(handler) = slot.borrow().as_ref() {
            handler(window, event);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::AndroidPlatformPaths;

    #[test]
    fn mobile_platform_bundle_constructs_for_android_paths() {
        let tmp = std::env::temp_dir().join("terbax-mobile-unit-test");
        let android_ctx = AndroidPlatformPaths::new(tmp.join("files"), tmp.join("cache"))
            .resolve_context("terbax")
            .expect("android ctx");
        let android_bundle = MobilePlatformBundle::minimal(android_ctx);
        assert!(android_bundle.platform_context.kind().is_mobile());
        assert!(!android_bundle.share_service.is_supported());
    }

    #[test]
    fn key_files_are_recognized() {
        let backup = format!("\n{}\nabc", ssh_keys::BACKUP_ARMOR_BEGIN);
        assert_eq!(guess_key_kind(&backup), KEY_KIND_BACKUP);
        assert_eq!(guess_key_kind("ssh-ed25519 AAAA me"), KEY_KIND_PUBLIC);
        assert_eq!(
            guess_key_kind("-----BEGIN OPENSSH PRIVATE KEY-----"),
            KEY_KIND_PRIVATE
        );
    }
}
