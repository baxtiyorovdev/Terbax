//! Tunnels, jump hosts and connection options of a saved host.

use crate::shell::{Shell, model, with_shell};
use crate::show_toast;
use crate::ui::{ActiveForwardItem, ForwardRuleItem, MobileWindow, ProfileHostItem, ProfileUi};
use app_core::{
    ForwardingRuleInput, InteractiveTerminalSession, TerminalSessionStatus, format_environment,
    forward_spec_from_rule, parse_environment_input,
};
use sftp_core::format_size;
use slint::{ComponentHandle, SharedString};
use ssh_core::{
    ConnectionState, ForwardId, ForwardKind, ForwardSpec, ForwardState, ForwardStatus, SshSession,
};
use std::cell::RefCell;
use std::sync::Arc;
use std::time::Duration;
use storage::{ConnectionProfile, HostId, HostSort, PreferredAuthentication, SshHost};

/// How long tunnels wait for a new session, which may be asking for a host key.
const CONNECT_WAIT: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Selection {
    host: Option<HostId>,
    /// Edited chain; stored when the profile is saved.
    jump_chain: Vec<HostId>,
}

thread_local! {
    static SELECTION: RefCell<Selection> = RefCell::default();
}

fn selected_host() -> Option<HostId> {
    SELECTION.with(|s| s.borrow().host.clone())
}

pub(crate) fn install(window: &MobileWindow) {
    let ui = window.global::<ProfileUi>();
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

    bind!(on_select_host, |win, shell, id| {
        select(win, shell, HostId(id.to_string()));
        win.global::<ProfileUi>().set_subview(1);
    });
    bind!(on_add_jump, |win, shell, id| add_jump(
        win,
        shell,
        HostId(id.to_string())
    ));
    bind!(on_remove_jump, |win, shell, index| {
        edit_chain(
            |chain, i| {
                if i < chain.len() {
                    chain.remove(i);
                }
            },
            index,
        );
        render_jump_chain(win, shell);
    });
    bind!(on_move_jump_up, |win, shell, index| {
        edit_chain(
            |chain, i| {
                if i > 0 && i < chain.len() {
                    chain.swap(i - 1, i);
                }
            },
            index,
        );
        render_jump_chain(win, shell);
    });
    bind!(on_save_options, |win, shell| save(win, shell, false));
    bind!(on_reset_options, |win, shell| save(win, shell, true));
    bind!(on_add_rule, |win, shell| add_rule(win, shell));
    bind!(on_start_rule, |win, shell, id| start_rule(win, shell, &id));
    bind!(on_stop_forward, |win, shell, id| stop_forward(
        win,
        shell,
        ForwardId(id.to_string())
    ));
    bind!(on_refresh_forwards, |win, shell| render_forwards(
        win, shell
    ));
}

/// Updates the host list, and the selected host if its page is open.
pub(crate) fn refresh(window: &MobileWindow) {
    with_shell(|shell| {
        let hosts = shell
            .controller
            .borrow()
            .list_hosts(HostSort::default())
            .unwrap_or_default();
        let ui = window.global::<ProfileUi>();
        ui.set_hosts(model(hosts.iter().map(host_item).collect()));
        if ui.get_subview() == 1 {
            render_forwards(window, shell);
        }
    });
}

/// Opens the page of `host_id`.
pub(crate) fn open(window: &MobileWindow, host_id: &str) {
    refresh(window);
    window
        .global::<ProfileUi>()
        .invoke_select_host(host_id.into());
}

pub(crate) fn delete_rule(window: &MobileWindow, rule_id: &str) {
    with_shell(|shell| {
        let Some(host_id) = selected_host() else {
            return;
        };
        let result = shell
            .controller
            .borrow()
            .delete_forwarding_rule(&host_id, rule_id);
        if let Err(err) = result {
            notice(window, &err.to_string(), 2);
        }
        render_rules(window, shell);
    });
}

fn notice(window: &MobileWindow, text: &str, kind: i32) {
    let ui = window.global::<ProfileUi>();
    ui.set_notice(text.into());
    ui.set_notice_kind(kind);
}

fn host_item(host: &SshHost) -> ProfileHostItem {
    ProfileHostItem {
        id: host.id.0.clone().into(),
        name: host.name.clone().into(),
        endpoint: format!("{}@{}:{}", host.username, host.hostname, host.port).into(),
    }
}

fn select(window: &MobileWindow, shell: &Shell, host_id: HostId) {
    let ui = window.global::<ProfileUi>();
    notice(window, "", 0);
    ui.set_rule_error(SharedString::new());
    ui.set_rule_form_open(false);
    let (host, profile) = {
        let ctrl = shell.controller.borrow();
        (
            ctrl.get_host(&host_id).ok().flatten(),
            ctrl.get_connection_profile(&host_id),
        )
    };
    let profile = profile.unwrap_or_else(|err| {
        notice(window, &format!("Could not load the options: {err}"), 2);
        ConnectionProfile::new(host_id.clone())
    });

    ui.set_host_id(host_id.0.clone().into());
    ui.set_host_name(host.map(|h| h.name).unwrap_or_default().into());
    let seconds = |value: Option<u32>| value.map(|n| n.to_string()).unwrap_or_default();
    ui.set_connect_timeout(seconds(profile.connect_timeout_secs).into());
    ui.set_keepalive(seconds(profile.keepalive_interval_secs).into());
    ui.set_preferred_auth(match profile.preferred_auth {
        PreferredAuthentication::PublicKey => 1,
        PreferredAuthentication::Password => 2,
        // Android has no SSH agent, but the choice made on a computer is kept.
        PreferredAuthentication::HostDefault | PreferredAuthentication::Agent => 0,
    });
    ui.set_terminal_type(profile.terminal_type.clone().into());
    ui.set_compression(profile.compression);
    ui.set_environment(format_environment(&profile.environment).into());
    ui.set_has_proxy_command(profile.proxy_command.is_some());
    SELECTION.with(|s| {
        *s.borrow_mut() = Selection {
            host: Some(host_id),
            jump_chain: profile.jump_host_ids,
        };
    });
    render_jump_chain(window, shell);
    render_rules(window, shell);
}

// ---- Jump hosts ----------------------------------------------------------

fn edit_chain(edit: impl FnOnce(&mut Vec<HostId>, usize), index: i32) {
    if let Ok(index) = usize::try_from(index) {
        SELECTION.with(|s| edit(&mut s.borrow_mut().jump_chain, index));
    }
}

fn add_jump(window: &MobileWindow, shell: &Shell, id: HostId) {
    let problem = SELECTION.with(|s| {
        let chain = &mut s.borrow_mut().jump_chain;
        if chain.contains(&id) {
            return Some("That host is already in the chain".to_owned());
        }
        if chain.len() >= ssh_core::MAX_JUMP_HOSTS {
            return Some(format!(
                "At most {} jump hosts are supported",
                ssh_core::MAX_JUMP_HOSTS
            ));
        }
        chain.push(id);
        None
    });
    notice(window, problem.as_deref().unwrap_or_default(), 2);
    render_jump_chain(window, shell);
}

fn render_jump_chain(window: &MobileWindow, shell: &Shell) {
    let ctrl = shell.controller.borrow();
    let chain = SELECTION.with(|s| s.borrow().jump_chain.clone());
    let rows = chain
        .iter()
        .map(|id| {
            ctrl.get_host(id).ok().flatten().map_or_else(
                || ProfileHostItem {
                    id: id.0.clone().into(),
                    name: "Missing host".into(),
                    endpoint: "Remove this hop".into(),
                },
                |host| host_item(&host),
            )
        })
        .collect();
    window.global::<ProfileUi>().set_jump_chain(model(rows));
}

// ---- Options -------------------------------------------------------------

fn save(window: &MobileWindow, shell: &Shell, reset: bool) {
    let Some(host_id) = selected_host() else {
        return;
    };
    let result = (|| -> Result<(), String> {
        let ctrl = shell.controller.borrow();
        let mut profile = ctrl
            .get_connection_profile(&host_id)
            .map_err(|err| err.to_string())?;
        if reset {
            // Tunnels are edited separately, and ProxyCommand only on a computer.
            profile = ConnectionProfile {
                forwarding_rules: profile.forwarding_rules,
                proxy_command: profile.proxy_command,
                ..ConnectionProfile::new(host_id.clone())
            };
        } else {
            apply_form(window, &mut profile)?;
        }
        ctrl.save_connection_profile(profile)
            .map(|_| ())
            .map_err(|err| err.to_string())
    })();
    match result {
        Ok(()) => {
            select(window, shell, host_id);
            let text = if reset {
                "Options reset. They apply to the next connection."
            } else {
                "Saved. The options apply to the next connection."
            };
            notice(window, text, 1);
        }
        Err(err) => notice(window, &err, 2),
    }
}

fn apply_form(window: &MobileWindow, profile: &mut ConnectionProfile) -> Result<(), String> {
    let ui = window.global::<ProfileUi>();
    profile.connect_timeout_secs = parse_seconds("Timeout", &ui.get_connect_timeout())?;
    profile.keepalive_interval_secs = parse_seconds("Keepalive", &ui.get_keepalive())?;
    profile.preferred_auth = match (ui.get_preferred_auth(), profile.preferred_auth) {
        (1, _) => PreferredAuthentication::PublicKey,
        (2, _) => PreferredAuthentication::Password,
        (_, PreferredAuthentication::Agent) => PreferredAuthentication::Agent,
        _ => PreferredAuthentication::HostDefault,
    };
    let terminal_type = ui.get_terminal_type().trim().to_owned();
    profile.terminal_type = if terminal_type.is_empty() {
        ConnectionProfile::DEFAULT_TERMINAL_TYPE.to_owned()
    } else {
        terminal_type
    };
    profile.compression = ui.get_compression();
    profile.environment =
        parse_environment_input(&ui.get_environment()).map_err(|err| err.to_string())?;
    profile.jump_host_ids = SELECTION.with(|s| s.borrow().jump_chain.clone());
    Ok(())
}

fn parse_seconds(field: &str, text: &str) -> Result<Option<u32>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| format!("{field} must be a whole number of seconds"))
}

// ---- Tunnels -------------------------------------------------------------

fn render_rules(window: &MobileWindow, shell: &Shell) {
    let Some(host_id) = selected_host() else {
        return;
    };
    if let Ok(profile) = shell.controller.borrow().get_connection_profile(&host_id) {
        let rows = profile
            .forwarding_rules
            .iter()
            .map(|rule| {
                let spec = forward_spec_from_rule(rule);
                ForwardRuleItem {
                    id: rule.id.clone().into(),
                    label: rule.label.clone().into(),
                    kind: match spec.kind {
                        ForwardKind::Local => 0,
                        ForwardKind::Remote => 1,
                        ForwardKind::Dynamic => 2,
                    },
                    listen: endpoint(&spec.bind_address, spec.bind_port).into(),
                    destination: match spec.kind {
                        ForwardKind::Dynamic => "any host".into(),
                        _ => endpoint(&spec.target_host, spec.target_port).into(),
                    },
                    auto_start: rule.auto_start,
                    public_bind: !ssh_core::parse_bind_address(&spec.bind_address)
                        .is_some_and(|ip| ip.is_loopback()),
                }
            })
            .collect();
        window.global::<ProfileUi>().set_rules(model(rows));
    }
    render_forwards(window, shell);
}

fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn add_rule(window: &MobileWindow, shell: &Shell) {
    let ui = window.global::<ProfileUi>();
    let Some(host_id) = selected_host() else {
        return;
    };
    let input = ForwardingRuleInput {
        id: String::new(),
        label: ui.get_rule_label().into(),
        kind: match ui.get_rule_kind() {
            1 => "remote",
            2 => "dynamic",
            _ => "local",
        }
        .to_owned(),
        bind_address: ui.get_rule_bind_address().into(),
        bind_port: ui.get_rule_bind_port().into(),
        target_host: ui.get_rule_target_host().into(),
        target_port: ui.get_rule_target_port().into(),
        allow_non_loopback: ui.get_rule_allow_public(),
        auto_start: ui.get_rule_auto_start(),
    };
    let result = shell
        .controller
        .borrow()
        .upsert_forwarding_rule(&host_id, &input);
    match result {
        Ok(_) => {
            ui.set_rule_error(SharedString::new());
            ui.set_rule_label(SharedString::new());
            ui.set_rule_bind_address(ssh_core::DEFAULT_FORWARD_BIND_ADDRESS.into());
            ui.set_rule_bind_port(SharedString::new());
            ui.set_rule_target_host(SharedString::new());
            ui.set_rule_target_port(SharedString::new());
            ui.set_rule_allow_public(false);
            ui.set_rule_auto_start(false);
            ui.set_rule_form_open(false);
            notice(window, "", 0);
            render_rules(window, shell);
        }
        Err(err) => ui.set_rule_error(err.to_string().into()),
    }
}

/// The SSH session of a connected terminal tab of `host_id`, preferring the open tab.
fn live_session(shell: &Shell, host_id: &HostId) -> Option<Arc<SshSession>> {
    let matches = |tab: &Arc<InteractiveTerminalSession>| {
        tab.host_id() == Some(host_id) && tab.status() == TerminalSessionStatus::Connected
    };
    let terminals = shell.terminals.borrow();
    terminals
        .manager
        .active_session()
        .filter(matches)
        .or_else(|| {
            terminals
                .manager
                .sessions()
                .iter()
                .find(|tab| matches(tab))
                .cloned()
        })
        .map(|tab| Arc::clone(tab.ssh_session()))
}

fn render_forwards(window: &MobileWindow, shell: &Shell) {
    let session = selected_host().and_then(|id| live_session(shell, &id));
    let ui = window.global::<ProfileUi>();
    ui.set_has_session(session.is_some());
    let rows = session
        .map(|s| s.list_forwards().iter().map(forward_item).collect())
        .unwrap_or_default();
    ui.set_forwards(model(rows));
}

fn forward_item(status: &ForwardStatus) -> ActiveForwardItem {
    let (state, label) = match &status.state {
        ForwardState::Active => (0, "Active".to_owned()),
        ForwardState::Stopped => (1, "Stopped".to_owned()),
        ForwardState::Failed(reason) => (2, format!("Failed: {reason}")),
    };
    let mut stats = format!(
        "{} open, {} total, {} sent, {} received",
        status.active_connections,
        status.total_connections,
        format_size(status.bytes_sent),
        format_size(status.bytes_received)
    );
    if let Some(err) = &status.last_error {
        stats.push_str(&format!(". Last error: {err}"));
    }
    ActiveForwardItem {
        id: status.id.0.clone().into(),
        summary: status.describe().into(),
        state,
        state_label: label.into(),
        stats: stats.into(),
    }
}

fn start_rule(window: &MobileWindow, shell: &Shell, rule_id: &str) {
    let Some(host_id) = selected_host() else {
        return;
    };
    let Some(session) = live_session(shell, &host_id) else {
        notice(window, "Connect a terminal to this host first", 2);
        render_forwards(window, shell);
        return;
    };
    let rule = shell
        .controller
        .borrow()
        .get_connection_profile(&host_id)
        .ok()
        .and_then(|p| p.forwarding_rules.into_iter().find(|r| r.id == rule_id));
    let (Some(rule), Some(runtime)) = (rule, shell.runtime()) else {
        return;
    };
    let spec = forward_spec_from_rule(&rule);
    let weak = window.as_weak();
    runtime.spawn(async move {
        let label = spec.describe();
        let (text, kind) = match session.start_forward(spec).await {
            Ok(_) => (format!("Started {label}"), 1),
            Err(err) => (format!("Could not start {label}: {err}"), 2),
        };
        let _ = weak.upgrade_in_event_loop(move |win| forwards_changed(&win, &text, kind));
    });
}

fn stop_forward(window: &MobileWindow, shell: &Shell, id: ForwardId) {
    let session = selected_host().and_then(|host| live_session(shell, &host));
    let (Some(session), Some(runtime)) = (session, shell.runtime()) else {
        render_forwards(window, shell);
        return;
    };
    let weak = window.as_weak();
    runtime.spawn(async move {
        let (text, kind) = match session.stop_forward(&id).await {
            Ok(_) => ("Tunnel stopped".to_owned(), 1),
            Err(err) => (format!("Could not stop the tunnel: {err}"), 2),
        };
        let _ = weak.upgrade_in_event_loop(move |win| forwards_changed(&win, &text, kind));
    });
}

fn forwards_changed(window: &MobileWindow, text: &str, kind: i32) {
    with_shell(|shell| render_forwards(window, shell));
    notice(window, text, kind);
}

/// Starts the tunnels marked "start after connecting" once `session` is connected.
pub(crate) fn start_auto_forwards(
    window: &MobileWindow,
    shell: &Shell,
    session: Arc<SshSession>,
    host_id: &HostId,
) {
    let specs: Vec<ForwardSpec> = shell
        .controller
        .borrow()
        .get_connection_profile(host_id)
        .map(|profile| {
            profile
                .forwarding_rules
                .iter()
                .filter(|rule| rule.auto_start)
                .map(forward_spec_from_rule)
                .collect()
        })
        .unwrap_or_default();
    let Some(runtime) = shell.runtime().filter(|_| !specs.is_empty()) else {
        return;
    };
    let weak = window.as_weak();
    runtime.spawn(async move {
        let mut state = session.subscribe_state();
        let settled = state
            .wait_for(|s| matches!(s, ConnectionState::Connected | ConnectionState::Failed(_)));
        // The limit covers a tab closed before it was connected.
        let connected = tokio::time::timeout(CONNECT_WAIT, settled)
            .await
            .is_ok_and(|s| s.is_ok_and(|s| matches!(*s, ConnectionState::Connected)));
        if !connected {
            return;
        }
        let total = specs.len();
        let mut failures = Vec::new();
        for spec in specs {
            let label = spec.describe();
            if let Err(err) = session.start_forward(spec).await {
                failures.push(format!("{label}: {err}"));
            }
        }
        let _ = weak.upgrade_in_event_loop(move |win| {
            if failures.is_empty() {
                show_toast(&win, &format!("Tunnels started: {total}"), 1);
            } else {
                show_toast(&win, &format!("Tunnel failed. {}", failures.join("; ")), 3);
            }
            with_shell(|shell| render_forwards(&win, shell));
        });
    });
}
