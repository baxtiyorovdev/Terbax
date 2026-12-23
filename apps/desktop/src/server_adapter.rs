//! Real-storage & async-SSH Slint UI adapter for the Phase 7 Server Manager.
//!
//! Replaces all mock host/group state with 100% real SQLite persistence,
//! `SecureSecretStore` password retrieval, and non-blocking async SSH connection
//! orchestration that opens a terminal tab only after successful authentication.

use crate::terminal_adapter::DesktopTerminalAdapter;
use crate::ui::{ActiveSessionItem, GroupItem, HostItem, MainWindow};
use app_core::{
    AppController, AppError, ConnectPreparation, ConnectionFailureKind, CredentialPromptReason,
    DEFAULT_SSH_PORT, ServerFormInput, TerminalNotifyFn, classify_connection_error,
    classify_ssh_error, format_tags_csv, format_tags_display, parse_tags_input,
};
use crypto::SecretBytes;
use slint::{ModelRc, VecModel, Weak};
use ssh_core::{AuthCredentials, ConnectionState, SshError, SshSession};
use ssh_keys::KeyId as SshKeyId;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use storage::{
    AuthenticationMethod, GroupId, HostId, HostQuery, HostSort, HostSortField, KeyId,
    SortDirection, SshHost, now_unix_timestamp,
};

/// Sentinel group filter / selection ID representing hosts not assigned to any group.
pub const UNASSIGNED_GROUP_SENTINEL: &str = "__unassigned__";

/// Destructive deletion awaiting explicit confirmation in `ConfirmationDialog`.
#[derive(Debug, Clone)]
pub enum PendingDeletion {
    Host(HostId),
    Group(GroupId),
    Key(String),
}

/// Active asynchronous SSH connection attempt (before terminal tab is opened).
pub struct InFlightConnection {
    pub host_id: HostId,
    pub host_name: String,
    pub endpoint: String,
    pub stage: String,
    pub session: Arc<SshSession>,
}

impl std::fmt::Debug for InFlightConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightConnection")
            .field("host_id", &self.host_id)
            .field("host_name", &self.host_name)
            .field("endpoint", &self.endpoint)
            .field("stage", &self.stage)
            .finish()
    }
}

/// Desktop UI state for the Server Manager (search, filters, sorting, selection,
/// pending confirmations, and in-flight async SSH connections).
#[derive(Debug, Default)]
pub struct ServerUiState {
    pub search_query: String,
    /// `0` = all, `1` = active sessions, `2` = favorites, `3` = recent
    pub host_filter_mode: i32,
    /// `""` = all groups, `"__unassigned__"` = unassigned, or a real `GroupId`
    pub group_filter_id: String,
    /// `0`=Name ASC, `1`=Name DESC, `2`=Recent DESC, `3`=Updated DESC, `4`=Hostname ASC, `5`=Port ASC
    pub sort_mode: i32,
    pub selected_host_id: Option<HostId>,
    pub selected_group_id: String,
    pub pending_confirmation: Option<PendingDeletion>,
    /// In-flight one-click SSH connection attempts (non-blocking).
    pub in_flight: Vec<InFlightConnection>,
}

impl ServerUiState {
    /// Returns the list of host IDs currently connecting asynchronously.
    #[must_use]
    pub fn connecting_host_ids(&self) -> Vec<HostId> {
        self.in_flight.iter().map(|c| c.host_id.clone()).collect()
    }

    /// Maps the UI `sort_mode` integer into a [`HostSort`] specification.
    #[must_use]
    pub const fn host_sort(&self) -> HostSort {
        match self.sort_mode {
            1 => HostSort::new(HostSortField::Name, SortDirection::Descending),
            2 => HostSort::new(HostSortField::LastConnected, SortDirection::Descending),
            3 => HostSort::new(HostSortField::UpdatedAt, SortDirection::Descending),
            4 => HostSort::new(HostSortField::Hostname, SortDirection::Ascending),
            5 => HostSort::new(HostSortField::Port, SortDirection::Ascending),
            _ => HostSort::new(HostSortField::Name, SortDirection::Ascending),
        }
    }
}

/// Synchronizes all Server Manager & Dashboard Slint properties strictly from
/// real SQLite storage, `SecureSecretStore`, and live active terminal sessions.
pub fn sync_server_ui(
    window: &MainWindow,
    controller: &AppController,
    terminal_adapter: &DesktopTerminalAdapter,
    state: &mut ServerUiState,
) {
    let connecting_ids = state.connecting_host_ids();
    let Ok(summary) = controller.dashboard_summary(&terminal_adapter.manager, &connecting_ids)
    else {
        return;
    };

    // Build lookup maps for group names and SSH key labels.
    let group_names: HashMap<String, String> = summary
        .groups
        .iter()
        .map(|g| (g.group.id.0.clone(), g.group.name.clone()))
        .collect();
    let key_names: HashMap<String, String> = controller
        .list_key_metadata()
        .unwrap_or_default()
        .into_iter()
        .map(|k| (k.id.0, k.name))
        .collect();

    let to_ui = |host: &SshHost| {
        host_to_ui(
            host,
            &group_names,
            &key_names,
            &summary.host_statuses,
            controller,
        )
    };

    // 1. Dashboard stats & collections
    window.set_total_host_count(i32::try_from(summary.total_servers).unwrap_or(0));
    window.set_active_session_count(i32::try_from(summary.active_session_count).unwrap_or(0));
    window.set_connected_session_count(i32::try_from(summary.connected_session_count).unwrap_or(0));

    let favorite_ui: Vec<HostItem> = summary.favorite_servers.iter().map(&to_ui).collect();
    window.set_favorite_hosts(ModelRc::new(VecModel::from(favorite_ui)));

    let recent_ui: Vec<HostItem> = summary.recent_servers.iter().map(&to_ui).collect();
    window.set_recent_hosts(ModelRc::new(VecModel::from(recent_ui)));

    let active_sessions_ui: Vec<ActiveSessionItem> = summary
        .active_sessions
        .iter()
        .map(|s| ActiveSessionItem {
            tab_index: i32::try_from(s.tab_index).unwrap_or(0),
            session_id: s.session_id.clone().into(),
            host_id: s
                .host_id
                .as_ref()
                .map(|h| h.0.clone())
                .unwrap_or_default()
                .into(),
            title: s.title.clone().into(),
            endpoint: s.endpoint.clone().into(),
            status: s.status_code,
            status_label: s.status_label.clone().into(),
        })
        .collect();
    window.set_active_session_items(ModelRc::new(VecModel::from(active_sessions_ui)));

    // 2. Filtered & sorted Server List from SQLite
    let query_group =
        if state.group_filter_id.is_empty() || state.group_filter_id == UNASSIGNED_GROUP_SENTINEL {
            None
        } else {
            Some(GroupId(state.group_filter_id.clone()))
        };
    let query = HostQuery {
        search: if state.search_query.trim().is_empty() {
            None
        } else {
            Some(state.search_query.clone())
        },
        group_id: query_group,
        tag: None,
        favorite_only: state.host_filter_mode == 2,
        auth_method: None,
        sort: state.host_sort(),
    };
    let mut filtered_hosts = controller.search_hosts(&query).unwrap_or_default();

    if state.group_filter_id == UNASSIGNED_GROUP_SENTINEL {
        filtered_hosts.retain(|h| h.group_id.is_none());
    }
    if state.host_filter_mode == 1 {
        filtered_hosts.retain(|h| {
            summary
                .host_statuses
                .get(&h.id)
                .is_some_and(|st| st.status_code == 1 || st.status_code == 2)
        });
    } else if state.host_filter_mode == 3 {
        filtered_hosts.retain(|h| h.last_connected_at.is_some());
        filtered_hosts.sort_by(|a, b| {
            b.last_connected_at
                .unwrap_or(0)
                .cmp(&a.last_connected_at.unwrap_or(0))
        });
    }

    let list_ui: Vec<HostItem> = filtered_hosts.iter().map(&to_ui).collect();
    window.set_hosts(ModelRc::new(VecModel::from(list_ui)));

    // 3. Selected server details
    let selected_host = state
        .selected_host_id
        .as_ref()
        .and_then(|id| controller.get_host(id).ok().flatten());
    if let Some(host) = selected_host {
        window.set_selected_host(to_ui(&host));
    } else {
        state.selected_host_id = None;
        window.set_selected_host(HostItem::default());
    }

    // 4. Groups page & Unassigned bucket
    let groups_ui: Vec<GroupItem> = summary
        .groups
        .iter()
        .map(|g| GroupItem {
            id: g.group.id.0.clone().into(),
            name: g.group.name.clone().into(),
            description: g.group.description.clone().into(),
            host_count: i32::try_from(g.host_count).unwrap_or(0),
            online_count: i32::try_from(g.active_count).unwrap_or(0),
        })
        .collect();

    let all_hosts = controller
        .list_hosts(HostSort::default())
        .unwrap_or_default();
    let unassigned_hosts: Vec<SshHost> = all_hosts
        .iter()
        .filter(|h| h.group_id.is_none())
        .cloned()
        .collect();
    window.set_unassigned_host_count(i32::try_from(unassigned_hosts.len()).unwrap_or(0));

    // Keep selected_group_id valid
    if state.selected_group_id != UNASSIGNED_GROUP_SENTINEL
        && !summary
            .groups
            .iter()
            .any(|g| g.group.id.0 == state.selected_group_id)
    {
        if let Some(first) = summary.groups.first() {
            state.selected_group_id = first.group.id.0.clone();
        } else if !unassigned_hosts.is_empty() {
            state.selected_group_id = UNASSIGNED_GROUP_SENTINEL.to_owned();
        } else {
            state.selected_group_id.clear();
        }
    }

    let (selected_group_name, group_member_hosts): (String, Vec<SshHost>) =
        if state.selected_group_id == UNASSIGNED_GROUP_SENTINEL {
            ("Unassigned Servers".to_owned(), unassigned_hosts)
        } else if let Some(grp) = summary
            .groups
            .iter()
            .find(|g| g.group.id.0 == state.selected_group_id)
        {
            let members = controller
                .list_hosts_in_group(&grp.group.id, HostSort::default())
                .unwrap_or_default();
            (grp.group.name.clone(), members)
        } else {
            (String::new(), Vec::new())
        };

    window.set_groups(ModelRc::new(VecModel::from(groups_ui)));
    window.set_selected_group_id(state.selected_group_id.clone().into());
    window.set_selected_group_name(selected_group_name.into());
    window.set_group_hosts(ModelRc::new(VecModel::from(
        group_member_hosts.iter().map(&to_ui).collect::<Vec<_>>(),
    )));

    // 5. Non-blocking Connecting Banner
    if let Some(active_conn) = state.in_flight.last() {
        window.set_connecting_banner_active(true);
        window.set_connecting_banner_server(active_conn.host_name.clone().into());
        window.set_connecting_banner_endpoint(active_conn.endpoint.clone().into());
        window.set_connecting_banner_stage(active_conn.stage.clone().into());
    } else {
        window.set_connecting_banner_active(false);
        window.set_connecting_banner_server("".into());
        window.set_connecting_banner_endpoint("".into());
        window.set_connecting_banner_stage("Connecting...".into());
    }
}

/// Resets the Add/Edit Server form in Slint for creating a new server (default SSH port: 22).
pub fn prepare_add_server_form(
    window: &MainWindow,
    controller: &AppController,
    default_group_id: &str,
) {
    let default_port = controller
        .load_settings()
        .map(|s| s.default_port)
        .unwrap_or(DEFAULT_SSH_PORT);
    let first_private_key = controller
        .list_keys()
        .ok()
        .and_then(|keys| keys.into_iter().find(|k| k.has_private_key))
        .map(|k| k.id.0)
        .unwrap_or_default();

    window.set_server_form_editing_id("".into());
    window.set_server_form_name("".into());
    window.set_server_form_hostname("".into());
    window.set_server_form_port(default_port.to_string().into());
    window.set_server_form_username("".into());
    window.set_server_form_auth_method(if first_private_key.is_empty() { 0 } else { 1 });
    window.set_server_form_password("".into());
    window.set_server_form_has_saved_password(false);
    window.set_server_form_clear_saved_password(false);
    window.set_server_form_key_id(first_private_key.into());
    window.set_server_form_group_id(default_group_id.into());
    window.set_server_form_tags("".into());
    window.set_server_form_notes("".into());
    window.set_server_form_favorite(false);
    window.set_server_form_proxy_command("".into());
    window.set_server_form_error("".into());
    window.set_hosts_subview(2);
}

/// Populates the Add/Edit Server form in Slint from an existing persisted [`SshHost`].
pub fn prepare_edit_server_form(
    window: &MainWindow,
    controller: &AppController,
    host_id: &HostId,
) -> bool {
    let Ok(Some(host)) = controller.get_host(host_id) else {
        return false;
    };
    let has_saved_pw = controller.has_host_password(&host.id);
    let proxy_command = controller
        .get_connection_profile(&host.id)
        .ok()
        .and_then(|p| p.proxy_command)
        .unwrap_or_default();

    window.set_server_form_editing_id(host.id.0.clone().into());
    window.set_server_form_name(host.name.into());
    window.set_server_form_hostname(host.hostname.into());
    window.set_server_form_port(host.port.to_string().into());
    window.set_server_form_username(host.username.into());
    window.set_server_form_auth_method(auth_method_to_code(host.authentication_method));
    window.set_server_form_password("".into());
    window.set_server_form_has_saved_password(has_saved_pw);
    window.set_server_form_clear_saved_password(false);
    window.set_server_form_key_id(host.key_id.map(|k| k.0).unwrap_or_default().into());
    window.set_server_form_group_id(host.group_id.map(|g| g.0).unwrap_or_default().into());
    window.set_server_form_tags(format_tags_csv(&host.tags).into());
    window.set_server_form_notes(host.notes.into());
    window.set_server_form_favorite(host.favorite);
    window.set_server_form_proxy_command(proxy_command.into());
    window.set_server_form_error("".into());
    window.set_hosts_subview(2);
    true
}

/// Reads the Add/Edit Server form properties from Slint, immediately scrubs the password
/// field from Slint UI state, and returns a [`ServerFormInput`] + optional editing `HostId`.
pub fn take_server_form_input(window: &MainWindow) -> (Option<HostId>, ServerFormInput) {
    let editing_raw = window.get_server_form_editing_id().to_string();
    let editing_id = if editing_raw.trim().is_empty() {
        None
    } else {
        Some(HostId(editing_raw))
    };

    let raw_pw = window.get_server_form_password().to_string();
    // Immediately clear password buffer from Slint property.
    window.set_server_form_password("".into());

    let auth_method = code_to_auth_method(window.get_server_form_auth_method());
    let key_raw = window.get_server_form_key_id().to_string();
    let group_raw = window.get_server_form_group_id().to_string();
    let tags_raw = window.get_server_form_tags().to_string();

    let input = ServerFormInput {
        name: window.get_server_form_name().to_string(),
        hostname: window.get_server_form_hostname().to_string(),
        port: window.get_server_form_port().to_string(),
        username: window.get_server_form_username().to_string(),
        authentication_method: auth_method,
        key_id: if key_raw.trim().is_empty() {
            None
        } else {
            Some(KeyId(key_raw))
        },
        password: if raw_pw.is_empty() {
            None
        } else {
            Some(SecretBytes::from_string(raw_pw))
        },
        clear_saved_password: window.get_server_form_clear_saved_password(),
        group_id: if group_raw.trim().is_empty() {
            None
        } else {
            Some(GroupId(group_raw))
        },
        tags: parse_tags_input(&tags_raw),
        notes: window.get_server_form_notes().to_string(),
        favorite: window.get_server_form_favorite(),
        proxy_command: window.get_server_form_proxy_command().to_string(),
    };

    (editing_id, input)
}

/// Initiates the full one-click asynchronous connection workflow for a saved server:
/// 1. Validates configuration.
/// 2. Retrieves required credentials securely (or prompts user via `AuthCredentialDialog`).
/// 3. Starts SSH connection asynchronously on the shared Tokio runtime (non-blocking).
/// 4. Runs host key verification (`HostKeyVerifyDialog` on unknown/changed host key).
/// 5. Opens a terminal tab ONLY AFTER successful connection and records `last_connected_at`.
/// 6. Displays structured `AuthCredentialDialog` or `ConnectionFailureDialog` on failure.
#[allow(clippy::too_many_arguments)]
pub fn start_one_click_connect(
    window: &MainWindow,
    window_weak: Weak<MainWindow>,
    controller: &Rc<RefCell<AppController>>,
    terminal_adapter: &Rc<RefCell<DesktopTerminalAdapter>>,
    server_state: &Rc<RefCell<ServerUiState>>,
    terminal_notifier: &TerminalNotifyFn,
    host_id: HostId,
    override_credentials: Option<AuthCredentials>,
    force_new_session: bool,
) {
    // If not forcing a new tab and a connected tab already exists for this host, focus it.
    if !force_new_session && override_credentials.is_none() {
        let existing_idx = terminal_adapter
            .borrow()
            .manager
            .find_tab_index_by_host_id(&host_id);
        if let Some(idx) = existing_idx
            && terminal_adapter
                .borrow()
                .manager
                .sessions()
                .get(idx)
                .is_some_and(|s| s.status().is_connected())
        {
            terminal_adapter.borrow_mut().manager.select_tab(idx);
            let snap = {
                let mut ctrl = controller.borrow_mut();
                ctrl.select_section_by_index(3);
                ctrl.snapshot()
            };
            window.set_terminal_subview(0);
            if let Ok(snap) = snap {
                crate::apply_snapshot(window, &snap);
            }
            terminal_adapter.borrow_mut().sync_ui(window, true);
            sync_server_ui(
                window,
                &controller.borrow(),
                &terminal_adapter.borrow(),
                &mut server_state.borrow_mut(),
            );
            return;
        }
    }

    // Avoid duplicate simultaneous handshakes for the exact same host.
    if server_state
        .borrow()
        .in_flight
        .iter()
        .any(|c| c.host_id == host_id)
    {
        crate::show_toast(
            window,
            "Connection to this server is already in progress",
            0,
        );
        return;
    }

    // Steps 1 & 2: Validate configuration & retrieve credentials securely.
    let prep = controller
        .borrow()
        .prepare_host_connection(&host_id, override_credentials);

    match prep {
        Err(err) => {
            let host_opt = controller.borrow().get_host(&host_id).ok().flatten();
            present_connection_error(window, host_opt.as_ref(), &err);
        }
        Ok(ConnectPreparation::NeedsCredentials { host, reason }) => {
            present_credential_prompt(window, &controller.borrow(), &host, reason, None);
        }
        Ok(ConnectPreparation::Ready(prepared)) => {
            let ssh_manager = match controller.borrow().services().ssh_manager.clone() {
                Some(m) => m,
                None => {
                    present_connection_error(
                        window,
                        Some(&prepared.host),
                        &AppError::ServiceUnavailable("SSH connection manager"),
                    );
                    return;
                }
            };
            let fallback_host = prepared.host.clone();
            let (host, session) = match prepared.create_session(&ssh_manager) {
                Ok(pair) => pair,
                Err(err) => {
                    let app_err = AppError::Ssh(err);
                    present_connection_error(window, Some(&fallback_host), &app_err);
                    return;
                }
            };

            let endpoint = format!("{}@{}:{}", host.username, host.hostname, host.port);
            let host_id_for_task = host.id.clone();
            let host_name_for_task = host.name.clone();
            let session_for_task = Arc::clone(&session);
            let runtime = ssh_manager.runtime().clone();
            let notifier = Arc::clone(terminal_notifier);

            server_state
                .borrow_mut()
                .in_flight
                .push(InFlightConnection {
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    endpoint,
                    stage: "Connecting...".to_owned(),
                    session: Arc::clone(&session),
                });

            sync_server_ui(
                window,
                &controller.borrow(),
                &terminal_adapter.borrow(),
                &mut server_state.borrow_mut(),
            );

            // Step 3 & 4: Run async SSH handshake + host key verification + auth on Tokio runtime.
            ssh_manager.runtime().spawn(async move {
                let result: Result<(), SshError> = {
                    let mut state_rx = session_for_task.subscribe_state();
                    let connect_fut = session_for_task.connect();
                    tokio::pin!(connect_fut);

                    loop {
                        tokio::select! {
                            res = &mut connect_fut => break res,
                            changed = state_rx.changed() => {
                                if changed.is_ok() {
                                    let st = state_rx.borrow().clone();
                                    let stage = match st {
                                        ConnectionState::Connecting => "Connecting...",
                                        ConnectionState::VerifyingHostKey(_) => "Verifying host key...",
                                        ConnectionState::Authenticating => "Authenticating...",
                                        ConnectionState::Connected => "Opening terminal...",
                                        _ => "Connecting...",
                                    };
                                    let stage_str = stage.to_owned();
                                    let hid = host_id_for_task.clone();
                                    let win_weak = window_weak.clone();
                                    let _ = slint::invoke_from_event_loop(move || {
                                        if let Some(win) = win_weak.upgrade() {
                                            update_in_flight_stage(&win, &hid, stage_str);
                                        }
                                    });
                                }
                            }
                        }
                    }
                };

                // Step 5 or 6: Deliver completion back onto the Slint UI thread.
                let win_weak = window_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(win) = win_weak.upgrade() {
                        complete_in_flight_connection(
                            &win,
                            host_id_for_task,
                            host_name_for_task,
                            session_for_task,
                            runtime,
                            notifier,
                            result,
                        );
                    }
                });
            });
        }
    }
}

/// Opens the credential prompt modal (or Vault Unlock dialog when vault is locked).
pub fn present_credential_prompt(
    window: &MainWindow,
    controller: &AppController,
    host: &SshHost,
    reason: CredentialPromptReason,
    error_message: Option<String>,
) {
    if reason == CredentialPromptReason::SecretStoreLocked
        && controller.uses_encrypted_vault_fallback()
    {
        window.set_unlock_vault_passphrase("".into());
        window.set_unlock_vault_passphrase_confirm("".into());
        window.set_unlock_vault_error(
            error_message
                .unwrap_or_else(|| "Unlock the encrypted vault to access saved credentials.".into())
                .into(),
        );
        window.set_unlock_vault_modal_open(true);
        return;
    }

    let endpoint = format!("{}@{}:{}", host.username, host.hostname, host.port);
    window.set_auth_prompt_host_id(host.id.0.clone().into());
    window.set_auth_prompt_server(host.name.clone().into());
    window.set_auth_prompt_endpoint(endpoint.into());
    window.set_auth_prompt_secret("".into());
    window.set_auth_prompt_save_password(false);
    window.set_auth_prompt_error(error_message.unwrap_or_default().into());

    match reason {
        CredentialPromptReason::PasswordRequired | CredentialPromptReason::SecretStoreLocked => {
            window.set_auth_prompt_mode(0);
            window.set_auth_prompt_key_label("".into());
            window.set_auth_prompt_key_id("".into());
        }
        CredentialPromptReason::KeyPassphraseRequired { key_id, key_label } => {
            window.set_auth_prompt_mode(1);
            window.set_auth_prompt_key_label(key_label.into());
            window.set_auth_prompt_key_id(key_id.0.into());
        }
        CredentialPromptReason::KeyMissing => {
            let first_private_key = controller
                .list_keys()
                .ok()
                .and_then(|keys| keys.into_iter().find(|k| k.has_private_key))
                .map(|k| k.id.0)
                .unwrap_or_default();
            window.set_auth_prompt_mode(2);
            window.set_auth_prompt_key_label("".into());
            window.set_auth_prompt_key_id(first_private_key.into());
        }
    }

    window.set_auth_prompt_open(true);
}

/// How `host` logs in, if a different password or key passphrase could help. Agent keys and
/// questions from the server are not entered in Terbax beforehand.
fn credential_method(controller: &AppController, host: &SshHost) -> Option<AuthenticationMethod> {
    let preferred = controller
        .get_connection_profile(&host.id)
        .map(|profile| profile.preferred_auth)
        .unwrap_or_default();
    match app_core::effective_auth_method(host.authentication_method, preferred) {
        AuthenticationMethod::Agent | AuthenticationMethod::KeyboardInteractive => None,
        method => Some(method),
    }
}

/// Presents either `AuthCredentialDialog` (on auth failure) or `ConnectionFailureDialog`
/// (on network / host-key / configuration errors).
pub fn present_connection_error(window: &MainWindow, host: Option<&SshHost>, err: &AppError) {
    let details = classify_connection_error(err);
    if details.kind == ConnectionFailureKind::Cancelled {
        crate::show_toast(window, "Connection cancelled", 0);
        return;
    }

    let (host_id, server_name, endpoint) = match host {
        Some(h) => (
            h.id.0.clone(),
            h.name.clone(),
            format!("{}@{}:{}", h.username, h.hostname, h.port),
        ),
        None => (String::new(), "SSH Server".to_owned(), String::new()),
    };

    let category = match details.kind {
        ConnectionFailureKind::Authentication => "Authentication",
        ConnectionFailureKind::UnknownHost => "Unknown Host",
        ConnectionFailureKind::HostKeyChanged => "Host Key Changed",
        ConnectionFailureKind::Network => "Network",
        ConnectionFailureKind::Configuration => "Configuration",
        ConnectionFailureKind::Cancelled => "Cancelled",
    };

    window.set_connection_failure_host_id(host_id.into());
    window.set_connection_failure_server(server_name.into());
    window.set_connection_failure_endpoint(endpoint.into());
    window.set_connection_failure_title(details.title.into());
    window.set_connection_failure_category(category.into());
    window.set_connection_failure_message(details.message.into());
    window.set_connection_failure_hint(details.hint.into());
    window.set_connection_failure_host_key_changed(
        details.kind == ConnectionFailureKind::HostKeyChanged,
    );
    window.set_connection_failure_open(true);
}

// ============================================================================
// UI-Thread Registry for Event-Driven Async Connection Completions & Refresh
// ============================================================================

struct UiServerContext {
    controller: Rc<RefCell<AppController>>,
    terminal_adapter: Rc<RefCell<DesktopTerminalAdapter>>,
    server_state: Rc<RefCell<ServerUiState>>,
}

thread_local! {
    static UI_SERVER_CONTEXT: RefCell<Option<UiServerContext>> = const { RefCell::new(None) };
}

/// Registers UI-thread handles so background SSH handshakes and terminal status changes
/// can refresh Server Manager state without polling.
pub fn register_ui_server_context(
    controller: Rc<RefCell<AppController>>,
    terminal_adapter: Rc<RefCell<DesktopTerminalAdapter>>,
    server_state: Rc<RefCell<ServerUiState>>,
) {
    UI_SERVER_CONTEXT.with(|slot| {
        *slot.borrow_mut() = Some(UiServerContext {
            controller,
            terminal_adapter,
            server_state,
        });
    });
}

/// Clears UI-thread server context on window shutdown.
pub fn unregister_ui_server_context() {
    UI_SERVER_CONTEXT.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

/// Refreshes Dashboard / Server List active-session statuses whenever terminal state changes.
pub fn dispatch_ui_server_refresh(window: &MainWindow) {
    UI_SERVER_CONTEXT.with(|slot| {
        if let Some(ctx) = slot.borrow().as_ref()
            && let (Ok(ctrl), Ok(term), Ok(mut state)) = (
                ctx.controller.try_borrow(),
                ctx.terminal_adapter.try_borrow(),
                ctx.server_state.try_borrow_mut(),
            )
        {
            sync_server_ui(window, &ctrl, &term, &mut state);
        }
    });
}

fn update_in_flight_stage(window: &MainWindow, host_id: &HostId, stage: String) {
    UI_SERVER_CONTEXT.with(|slot| {
        if let Some(ctx) = slot.borrow().as_ref()
            && let (Ok(ctrl), Ok(term), Ok(mut state)) = (
                ctx.controller.try_borrow(),
                ctx.terminal_adapter.try_borrow(),
                ctx.server_state.try_borrow_mut(),
            )
        {
            if let Some(entry) = state.in_flight.iter_mut().find(|c| &c.host_id == host_id) {
                entry.stage = stage;
            }
            sync_server_ui(window, &ctrl, &term, &mut state);
        }
    });
}

fn complete_in_flight_connection(
    window: &MainWindow,
    host_id: HostId,
    host_name: String,
    session: Arc<SshSession>,
    runtime: ssh_core::SharedRuntime,
    notifier: TerminalNotifyFn,
    result: Result<(), SshError>,
) {
    UI_SERVER_CONTEXT.with(|slot| {
        let Some(ctx) = slot.borrow().as_ref().map(|c| {
            (
                Rc::clone(&c.controller),
                Rc::clone(&c.terminal_adapter),
                Rc::clone(&c.server_state),
            )
        }) else {
            return;
        };
        let (controller, terminal_adapter, server_state) = ctx;

        // Remove from in-flight tracking first.
        server_state
            .borrow_mut()
            .in_flight
            .retain(|c| c.host_id != host_id);

        match result {
            Ok(()) => {
                // Step 5: Record last_connected_at and open terminal tab ONLY after SSH connected.
                let _ = controller.borrow().record_host_connected(&host_id);

                let viewport = terminal_adapter.borrow().viewport_size();
                let session_for_forwards = Arc::clone(&session);
                terminal_adapter.borrow_mut().manager.attach_ssh_session(
                    session,
                    &runtime,
                    host_name.clone(),
                    viewport,
                    Some(notifier),
                );

                let snap = {
                    let mut ctrl = controller.borrow_mut();
                    ctrl.select_section_by_index(3);
                    ctrl.snapshot()
                };
                if let Ok(snap) = snap {
                    crate::apply_snapshot(window, &snap);
                }

                terminal_adapter.borrow_mut().sync_ui(window, true);
                sync_server_ui(
                    window,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );
                crate::show_toast(window, &format!("Connected to `{host_name}`"), 1);
                window.set_terminal_subview(0);
                // Only rules the user marked auto-start; nothing runs otherwise.
                crate::advanced_adapter::start_auto_forwards(
                    window,
                    session_for_forwards,
                    &host_id,
                );
            }
            Err(ssh_err) => {
                // Step 6: Display meaningful error (Auth error dialog vs Connection failure dialog).
                let details = classify_ssh_error(&ssh_err);
                let host_opt = controller.borrow().get_host(&host_id).ok().flatten();

                sync_server_ui(
                    window,
                    &controller.borrow(),
                    &terminal_adapter.borrow(),
                    &mut server_state.borrow_mut(),
                );

                if details.kind == ConnectionFailureKind::Cancelled {
                    crate::show_toast(window, &format!("Cancelled connection to `{host_name}`"), 0);
                    return;
                }

                if details.kind == ConnectionFailureKind::Authentication
                    && details.can_retry_credentials
                    && let Some(host) = host_opt.as_ref()
                    && let Some(method) = credential_method(&controller.borrow(), host)
                {
                    let reason = match method {
                        AuthenticationMethod::PublicKey => {
                            if let Some(kid) = host.key_id.clone() {
                                let label = controller
                                    .borrow()
                                    .get_key(&SshKeyId(kid.0.clone()))
                                    .ok()
                                    .flatten()
                                    .map(|k| k.label)
                                    .unwrap_or_else(|| "SSH Key".to_owned());
                                CredentialPromptReason::KeyPassphraseRequired {
                                    key_id: kid,
                                    key_label: label,
                                }
                            } else {
                                CredentialPromptReason::KeyMissing
                            }
                        }
                        _ => CredentialPromptReason::PasswordRequired,
                    };
                    present_credential_prompt(
                        window,
                        &controller.borrow(),
                        host,
                        reason,
                        Some(format!("{} {}", details.message, details.hint)),
                    );
                    return;
                }

                let app_err = AppError::Ssh(ssh_err);
                present_connection_error(window, host_opt.as_ref(), &app_err);
            }
        }
    });
}

// ============================================================================
// Formatting & Mapping Helpers
// ============================================================================

fn host_to_ui(
    host: &SshHost,
    group_names: &HashMap<String, String>,
    key_names: &HashMap<String, String>,
    statuses: &HashMap<HostId, app_core::HostActiveStatus>,
    controller: &AppController,
) -> HostItem {
    let group_id = host
        .group_id
        .as_ref()
        .map(|g| g.0.clone())
        .unwrap_or_default();
    let group_label = host
        .group_id
        .as_ref()
        .and_then(|g| group_names.get(&g.0))
        .cloned()
        .unwrap_or_else(|| "Unassigned".to_owned());
    let key_id = host
        .key_id
        .as_ref()
        .map(|k| k.0.clone())
        .unwrap_or_default();
    let key_name = host
        .key_id
        .as_ref()
        .and_then(|k| key_names.get(&k.0))
        .cloned()
        .unwrap_or_default();
    let status = statuses.get(&host.id).cloned().unwrap_or_default();
    let has_saved_password = host.authentication_method == AuthenticationMethod::Password
        && controller.has_host_password(&host.id);
    let proxy_command = controller
        .get_connection_profile(&host.id)
        .ok()
        .and_then(|p| p.proxy_command)
        .unwrap_or_default();

    HostItem {
        id: host.id.0.clone().into(),
        name: host.name.clone().into(),
        hostname: host.hostname.clone().into(),
        port: i32::from(host.port),
        username: host.username.clone().into(),
        group_id: group_id.into(),
        group: group_label.into(),
        tags: format_tags_display(&host.tags).into(),
        tags_csv: format_tags_csv(&host.tags).into(),
        auth_code: auth_method_to_code(host.authentication_method),
        auth_type: auth_method_label(host.authentication_method).into(),
        key_id: key_id.into(),
        key_name: key_name.into(),
        has_saved_password,
        status: status.status_code,
        status_label: status.status_label.into(),
        active_sessions: i32::try_from(status.active_sessions).unwrap_or(0),
        last_connected: format_relative_timestamp(host.last_connected_at).into(),
        created_at: app_core::format_unix_date(host.created_at).into(),
        updated_at: app_core::format_unix_date(host.updated_at).into(),
        notes: host.notes.clone().into(),
        favorite: host.favorite,
        proxy_command: proxy_command.into(),
    }
}

pub const fn auth_method_to_code(method: AuthenticationMethod) -> i32 {
    match method {
        AuthenticationMethod::Password => 0,
        AuthenticationMethod::PublicKey => 1,
        AuthenticationMethod::Agent => 2,
        AuthenticationMethod::KeyboardInteractive => 3,
    }
}

pub const fn code_to_auth_method(code: i32) -> AuthenticationMethod {
    match code {
        0 => AuthenticationMethod::Password,
        2 => AuthenticationMethod::Agent,
        3 => AuthenticationMethod::KeyboardInteractive,
        _ => AuthenticationMethod::PublicKey,
    }
}

pub const fn auth_method_label(method: AuthenticationMethod) -> &'static str {
    match method {
        AuthenticationMethod::Password => "Password",
        AuthenticationMethod::PublicKey => "SSH Key",
        AuthenticationMethod::Agent => "SSH Agent",
        AuthenticationMethod::KeyboardInteractive => "Keyboard",
    }
}

fn format_relative_timestamp(ts: Option<i64>) -> String {
    let Some(timestamp) = ts else {
        return "Never".to_owned();
    };
    let now = now_unix_timestamp();
    let diff = now.saturating_sub(timestamp);
    if diff < 60 {
        "Just now".to_owned()
    } else if diff < 3_600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3_600)
    } else if diff < 7 * 86_400 {
        format!("{}d ago", diff / 86_400)
    } else {
        app_core::format_unix_date(timestamp)
    }
}
