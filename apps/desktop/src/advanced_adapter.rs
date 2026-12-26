//! Desktop adapter for the Snippets and Profiles & Forwarding pages (Terminal section).
//!
//! Translates `SnippetsUi` / `ProfileUi` callbacks into `app-core` calls and pushes
//! view models back to Slint. Nothing here runs in the background: forward status is
//! refreshed only after an action or when the user presses *Refresh*, and snippets are
//! only ever sent to a terminal after an explicit *Run* click (plus confirmation for
//! commands that look destructive).

use crate::show_toast;
use crate::terminal_adapter::DesktopTerminalAdapter;
use crate::ui::{
    ActiveForwardRow, ForwardRuleRow, MainWindow, ProfileHostItem, ProfileUi, SnippetRow,
    SnippetsUi,
};
use app_core::{
    AppController, AppError, ForwardingRuleInput, InteractiveTerminalSession, SnippetExecutionPlan,
    SnippetInput, TerminalSessionStatus, format_environment, format_unix_date,
    forward_spec_from_rule, parse_environment_input,
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use ssh_core::{
    ForwardId, ForwardKind, ForwardSpec, ForwardState, ForwardStatus, SharedRuntime, SshSession,
};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use storage::{
    ConnectionProfile, HostId, HostSort, PreferredAuthentication, Snippet, SnippetId, SnippetQuery,
};

#[derive(Default)]
struct AdvancedState {
    /// Snippet plan awaiting destructive-command confirmation, with its target tab.
    pending_run: Option<(SnippetExecutionPlan, Arc<InteractiveTerminalSession>)>,
    /// Snippet ID armed for deletion (second click deletes).
    delete_armed: Option<String>,
    /// Server whose profile is shown.
    selected_host: Option<HostId>,
    /// Jump chain being edited (saved with the profile).
    jump_chain: Vec<HostId>,
}

struct Ctx {
    controller: Rc<RefCell<AppController>>,
    terminals: Rc<RefCell<DesktopTerminalAdapter>>,
    state: RefCell<AdvancedState>,
}

thread_local! {
    static ADVANCED_CTX: RefCell<Option<Rc<Ctx>>> = const { RefCell::new(None) };
}

fn with_ctx(f: impl FnOnce(&Rc<Ctx>)) {
    let ctx = ADVANCED_CTX.with(|slot| slot.borrow().clone());
    if let Some(ctx) = ctx {
        f(&ctx);
    }
}

fn shared(text: impl Into<SharedString>) -> SharedString {
    text.into()
}

fn model<T: Clone + 'static>(rows: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(rows))
}

/// Installs Snippets and Profiles & Forwarding callbacks on `window` and loads the
/// saved snippets.
pub fn install(
    window: &MainWindow,
    controller: Rc<RefCell<AppController>>,
    terminals: Rc<RefCell<DesktopTerminalAdapter>>,
) {
    let ctx = Rc::new(Ctx {
        controller,
        terminals,
        state: RefCell::new(AdvancedState::default()),
    });
    ADVANCED_CTX.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&ctx)));

    let snippets = window.global::<SnippetsUi>();
    let profiles = window.global::<ProfileUi>();

    macro_rules! bind {
        ($global:ident . $setter:ident, |$win:ident, $ctx:ident $(, $arg:ident : $ty:ty)*| $body:block) => {{
            let weak = window.as_weak();
            let ctx = Rc::clone(&ctx);
            $global.$setter(move |$($arg: $ty),*| {
                if let Some($win) = weak.upgrade() {
                    let $ctx = &ctx;
                    $body
                }
            });
        }};
    }

    // ---- Navigation -------------------------------------------------------
    {
        let weak = window.as_weak();
        window.on_terminal_subview_changed(move |index| {
            if let Some(win) = weak.upgrade() {
                on_subview_shown(&win, index);
            }
        });
    }

    // ---- Snippets ---------------------------------------------------------
    bind!(snippets.on_filter_changed, |win, ctx| {
        refresh_snippets(&win, ctx);
    });
    bind!(snippets.on_new_clicked, |win, ctx| {
        let ui = win.global::<SnippetsUi>();
        ui.set_form_editing_id(shared(""));
        ui.set_form_name(shared(""));
        ui.set_form_description(shared(""));
        ui.set_form_command(shared(""));
        ui.set_form_category(ui.get_category_filter());
        ui.set_form_tags(shared(""));
        ui.set_form_error(shared(""));
        ui.set_form_open(true);
        let _ = ctx;
    });
    bind!(snippets.on_edit_clicked, |win, ctx, id: SharedString| {
        let ui = win.global::<SnippetsUi>();
        match ctx
            .controller
            .borrow()
            .get_snippet(&SnippetId(id.to_string()))
        {
            Ok(s) => {
                let input = SnippetInput::from_snippet(&s);
                ui.set_form_editing_id(id);
                ui.set_form_name(input.name.into());
                ui.set_form_description(input.description.into());
                ui.set_form_command(input.command.into());
                ui.set_form_category(input.category.into());
                ui.set_form_tags(input.tags.into());
                ui.set_form_error(shared(""));
                ui.set_form_open(true);
            }
            Err(err) => set_snippet_notice(&win, &format!("Could not load snippet: {err}"), 2),
        }
    });
    bind!(snippets.on_cancel_form, |win, ctx| {
        win.global::<SnippetsUi>().set_form_open(false);
        let _ = ctx;
    });
    bind!(snippets.on_save_form, |win, ctx| {
        let ui = win.global::<SnippetsUi>();
        let input = SnippetInput {
            name: ui.get_form_name().to_string(),
            description: ui.get_form_description().to_string(),
            command: ui.get_form_command().to_string(),
            category: ui.get_form_category().to_string(),
            tags: ui.get_form_tags().to_string(),
        };
        let editing = ui.get_form_editing_id().to_string();
        let result = {
            let ctrl = ctx.controller.borrow();
            if editing.is_empty() {
                ctrl.create_snippet(&input)
            } else {
                ctrl.update_snippet(&SnippetId(editing), &input)
            }
        };
        match result {
            Ok(saved) => {
                ui.set_form_open(false);
                set_snippet_notice(&win, &format!("Saved snippet `{}`", saved.name), 1);
                refresh_snippets(&win, ctx);
            }
            Err(err) => ui.set_form_error(err.to_string().into()),
        }
    });
    bind!(snippets.on_delete_clicked, |win, ctx, id: SharedString| {
        let id = id.to_string();
        let armed = ctx.state.borrow().delete_armed.clone();
        if armed.as_deref() == Some(id.as_str()) {
            ctx.state.borrow_mut().delete_armed = None;
            match ctx.controller.borrow().delete_snippet(&SnippetId(id)) {
                Ok(()) => set_snippet_notice(&win, "Snippet deleted", 1),
                Err(err) => set_snippet_notice(&win, &format!("Delete failed: {err}"), 2),
            }
        } else {
            ctx.state.borrow_mut().delete_armed = Some(id);
        }
        refresh_snippets(&win, ctx);
    });
    bind!(snippets.on_copy_clicked, |win, ctx, id: SharedString| {
        match ctx
            .controller
            .borrow()
            .copy_snippet_command(&SnippetId(id.to_string()))
        {
            Ok(()) => show_toast(&win, "Command copied to clipboard", 1),
            Err(err) => show_toast(&win, &format!("Copy failed: {err}"), 2),
        }
    });
    bind!(snippets.on_run_clicked, |win, ctx, id: SharedString| {
        run_snippet(&win, ctx, &SnippetId(id.to_string()));
    });
    bind!(snippets.on_confirm_run, |win, ctx| {
        let pending = ctx.state.borrow_mut().pending_run.take();
        win.global::<SnippetsUi>().set_confirm_open(false);
        if let Some((plan, tab)) = pending {
            let result = ctx.controller.borrow().execute_snippet(&tab, &plan, true);
            report_run(&win, &plan, &tab, result);
        }
    });
    bind!(snippets.on_cancel_run, |win, ctx| {
        ctx.state.borrow_mut().pending_run = None;
        win.global::<SnippetsUi>().set_confirm_open(false);
    });

    // ---- Profiles & forwarding -------------------------------------------
    bind!(profiles.on_select_host, |win, ctx, id: SharedString| {
        select_host(&win, ctx, Some(HostId(id.to_string())));
    });
    bind!(profiles.on_add_jump, |win, ctx, id: SharedString| {
        {
            let mut state = ctx.state.borrow_mut();
            let id = HostId(id.to_string());
            if state.jump_chain.contains(&id) {
                drop(state);
                set_profile_error(&win, "That server is already in the jump chain");
                return;
            }
            if state.jump_chain.len() >= ssh_core::MAX_JUMP_HOSTS {
                drop(state);
                set_profile_error(
                    &win,
                    &format!(
                        "At most {} jump hosts are supported",
                        ssh_core::MAX_JUMP_HOSTS
                    ),
                );
                return;
            }
            state.jump_chain.push(id);
        }
        render_jump_chain(&win, ctx);
    });
    bind!(profiles.on_remove_jump, |win, ctx, index: i32| {
        if let Ok(i) = usize::try_from(index) {
            let mut state = ctx.state.borrow_mut();
            if i < state.jump_chain.len() {
                state.jump_chain.remove(i);
            }
        }
        render_jump_chain(&win, ctx);
    });
    bind!(profiles.on_move_jump_up, |win, ctx, index: i32| {
        if let Ok(i) = usize::try_from(index) {
            let mut state = ctx.state.borrow_mut();
            if i > 0 && i < state.jump_chain.len() {
                state.jump_chain.swap(i - 1, i);
            }
        }
        render_jump_chain(&win, ctx);
    });
    bind!(profiles.on_save_profile, |win, ctx| {
        save_profile(&win, ctx, false);
    });
    bind!(profiles.on_reset_profile, |win, ctx| {
        save_profile(&win, ctx, true);
    });
    bind!(profiles.on_add_rule, |win, ctx| {
        add_rule(&win, ctx);
    });
    bind!(profiles.on_delete_rule, |win, ctx, id: SharedString| {
        let Some(host_id) = ctx.state.borrow().selected_host.clone() else {
            return;
        };
        if let Err(err) = ctx
            .controller
            .borrow()
            .delete_forwarding_rule(&host_id, id.as_str())
        {
            win.global::<ProfileUi>()
                .set_rule_error(err.to_string().into());
        }
        render_profile(&win, ctx);
    });
    bind!(profiles.on_start_rule, |win, ctx, id: SharedString| {
        start_rule(&win, ctx, id.as_str());
    });
    bind!(profiles.on_stop_forward, |win, ctx, id: SharedString| {
        stop_forward(&win, ctx, ForwardId(id.to_string()));
    });
    bind!(profiles.on_refresh_forwards, |win, ctx| {
        render_forwards(&win, ctx);
    });

    // The sidebar count and the Terminal page panel show snippets before the Snippets
    // page is ever opened.
    refresh_snippets(window, &ctx);
}

/// Refreshes a Terminal sub-page when it becomes visible.
fn on_subview_shown(window: &MainWindow, index: i32) {
    with_ctx(|ctx| match index {
        1 => refresh_snippets(window, ctx),
        2 => refresh_profiles(window, ctx),
        _ => {}
    });
}

// ===========================================================================
// Snippets
// ===========================================================================

fn set_snippet_notice(window: &MainWindow, text: &str, kind: i32) {
    let ui = window.global::<SnippetsUi>();
    ui.set_notice(text.into());
    ui.set_notice_kind(kind);
}

fn connected_active_tab(ctx: &Ctx) -> Option<Arc<InteractiveTerminalSession>> {
    ctx.terminals
        .borrow()
        .active_session()
        .filter(|tab| tab.status() == TerminalSessionStatus::Connected)
}

fn snippet_row(snippet: &Snippet) -> SnippetRow {
    SnippetRow {
        id: snippet.id.0.clone().into(),
        name: snippet.name.clone().into(),
        description: snippet.description.clone().into(),
        command: snippet.command.clone().into(),
        category: snippet.category.clone().into(),
        tags: snippet.tags.join(", ").into(),
        created: format_unix_date(snippet.created_at).into(),
        risky: app_core::assess_command_risk(&snippet.command).requires_confirmation(),
    }
}

fn refresh_snippets(window: &MainWindow, ctx: &Ctx) {
    let ui = window.global::<SnippetsUi>();
    let ctrl = ctx.controller.borrow();
    let category = ui.get_category_filter().to_string();
    let query = SnippetQuery {
        text: ui.get_search_text().to_string(),
        category: (!category.is_empty()).then_some(category),
        tag: None,
    };
    let total = ctrl.list_snippets().map(|v| v.len()).unwrap_or(0);
    match ctrl.search_snippets(&query) {
        Ok(found) => ui.set_items(model(found.iter().map(snippet_row).collect())),
        Err(err) => set_snippet_notice(window, &format!("Could not load snippets: {err}"), 2),
    }
    let categories = ctrl.list_snippet_categories().unwrap_or_default();
    ui.set_categories(model(
        categories.into_iter().map(SharedString::from).collect(),
    ));
    ui.set_total_count(i32::try_from(total).unwrap_or(i32::MAX));
    ui.set_delete_armed_id(
        ctx.state
            .borrow()
            .delete_armed
            .clone()
            .unwrap_or_default()
            .into(),
    );
    match connected_active_tab(ctx) {
        Some(tab) => {
            ui.set_run_target(format!("{} ({})", tab.host_label(), tab.endpoint()).into());
            ui.set_run_target_connected(true);
        }
        None => {
            ui.set_run_target(shared(""));
            ui.set_run_target_connected(false);
        }
    }
}

fn run_snippet(window: &MainWindow, ctx: &Ctx, id: &SnippetId) {
    let Some(tab) = connected_active_tab(ctx) else {
        set_snippet_notice(window, "Connect a terminal tab first", 2);
        refresh_snippets(window, ctx);
        return;
    };
    let plan = match ctx.controller.borrow().prepare_snippet_execution(id) {
        Ok(plan) => plan,
        Err(err) => {
            set_snippet_notice(window, &err.to_string(), 2);
            return;
        }
    };
    if plan.requires_confirmation() {
        let ui = window.global::<SnippetsUi>();
        ui.set_confirm_title(format!("Run `{}`?", plan.snippet.name).into());
        ui.set_confirm_reasons(plan.risk.reasons.join(", ").into());
        ui.set_confirm_command(plan.snippet.command.clone().into());
        ui.set_confirm_target(format!("{} ({})", tab.host_label(), tab.endpoint()).into());
        ui.set_confirm_open(true);
        ctx.state.borrow_mut().pending_run = Some((plan, tab));
        return;
    }
    let result = ctx.controller.borrow().execute_snippet(&tab, &plan, false);
    report_run(window, &plan, &tab, result);
}

fn report_run(
    window: &MainWindow,
    plan: &SnippetExecutionPlan,
    tab: &InteractiveTerminalSession,
    result: Result<(), AppError>,
) {
    match result {
        Ok(()) => {
            show_toast(
                window,
                &format!("Sent `{}` to {}", plan.snippet.name, tab.host_label()),
                1,
            );
            set_snippet_notice(window, "", 0);
        }
        Err(err) => set_snippet_notice(window, &err.to_string(), 2),
    }
}

// ===========================================================================
// Profiles
// ===========================================================================

fn host_item(host: &storage::SshHost) -> ProfileHostItem {
    ProfileHostItem {
        id: host.id.0.clone().into(),
        name: host.name.clone().into(),
        endpoint: format!("{}@{}:{}", host.username, host.hostname, host.port).into(),
    }
}

fn refresh_profiles(window: &MainWindow, ctx: &Ctx) {
    let hosts = ctx
        .controller
        .borrow()
        .list_hosts(HostSort::default())
        .unwrap_or_default();
    window
        .global::<ProfileUi>()
        .set_hosts(model(hosts.iter().map(host_item).collect()));

    // Keep the current selection; otherwise prefer the active terminal's server.
    let current = ctx.state.borrow().selected_host.clone();
    let preferred = current
        .filter(|id| hosts.iter().any(|h| &h.id == id))
        .or_else(|| {
            ctx.terminals
                .borrow()
                .active_session()
                .and_then(|t| t.host_id().cloned())
        })
        .or_else(|| hosts.first().map(|h| h.id.clone()));
    select_host(window, ctx, preferred);
}

fn select_host(window: &MainWindow, ctx: &Ctx, host_id: Option<HostId>) {
    let ui = window.global::<ProfileUi>();
    ui.set_profile_error(shared(""));
    ui.set_profile_notice(shared(""));
    ui.set_rule_error(shared(""));
    ui.set_forward_notice(shared(""));
    let host = host_id
        .as_ref()
        .and_then(|id| ctx.controller.borrow().get_host(id).ok().flatten());
    let Some(host) = host else {
        ctx.state.borrow_mut().selected_host = None;
        ui.set_selected_host_id(shared(""));
        ui.set_selected_host_name(shared(""));
        return;
    };
    ui.set_selected_host_id(host.id.0.clone().into());
    ui.set_selected_host_name(host.name.clone().into());
    ctx.state.borrow_mut().selected_host = Some(host.id.clone());

    let profile = match ctx.controller.borrow().get_connection_profile(&host.id) {
        Ok(p) => p,
        Err(err) => {
            set_profile_error(window, &format!("Could not load profile: {err}"));
            ConnectionProfile::new(host.id.clone())
        }
    };
    let opt = |v: Option<u32>| v.map(|n| n.to_string()).unwrap_or_default();
    ui.set_connect_timeout(opt(profile.connect_timeout_secs).into());
    ui.set_keepalive(opt(profile.keepalive_interval_secs).into());
    ui.set_preferred_auth(match profile.preferred_auth {
        PreferredAuthentication::HostDefault => 0,
        PreferredAuthentication::PublicKey => 1,
        PreferredAuthentication::Password => 2,
        PreferredAuthentication::Agent => 3,
    });
    ui.set_terminal_type(profile.terminal_type.clone().into());
    ui.set_compression(profile.compression);
    ui.set_environment(format_environment(&profile.environment).into());
    ui.set_proxy_command(profile.proxy_command.clone().unwrap_or_default().into());
    ctx.state.borrow_mut().jump_chain = profile.jump_host_ids.clone();
    render_jump_chain(window, ctx);
    render_rules(window, &profile);
    render_forwards(window, ctx);
}

fn render_profile(window: &MainWindow, ctx: &Ctx) {
    let Some(host_id) = ctx.state.borrow().selected_host.clone() else {
        return;
    };
    if let Ok(profile) = ctx.controller.borrow().get_connection_profile(&host_id) {
        render_rules(window, &profile);
    }
    render_forwards(window, ctx);
}

fn set_profile_error(window: &MainWindow, text: &str) {
    let ui = window.global::<ProfileUi>();
    ui.set_profile_notice(shared(""));
    ui.set_profile_error(text.into());
}

fn render_jump_chain(window: &MainWindow, ctx: &Ctx) {
    let ctrl = ctx.controller.borrow();
    let rows = ctx
        .state
        .borrow()
        .jump_chain
        .iter()
        .map(|id| match ctrl.get_host(id).ok().flatten() {
            Some(h) => host_item(&h),
            None => ProfileHostItem {
                id: id.0.clone().into(),
                name: "Missing server".into(),
                endpoint: "Remove this hop".into(),
            },
        })
        .collect();
    window.global::<ProfileUi>().set_jump_chain(model(rows));
}

fn parse_optional_u32(field: &str, text: &str) -> Result<Option<u32>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<u32>()
        .map(Some)
        .map_err(|_| format!("{field} must be a whole number of seconds"))
}

fn save_profile(window: &MainWindow, ctx: &Ctx, reset: bool) {
    let ui = window.global::<ProfileUi>();
    let Some(host_id) = ctx.state.borrow().selected_host.clone() else {
        return;
    };
    let ctrl = ctx.controller.borrow();
    let mut profile = match ctrl.get_connection_profile(&host_id) {
        Ok(p) => p,
        Err(err) => {
            set_profile_error(window, &err.to_string());
            return;
        }
    };
    if reset {
        // Keep forwarding rules: resetting options must not silently drop them.
        let rules = std::mem::take(&mut profile.forwarding_rules);
        profile = ConnectionProfile::new(host_id.clone());
        profile.forwarding_rules = rules;
    } else {
        let parsed = (|| -> Result<(), String> {
            profile.connect_timeout_secs =
                parse_optional_u32("Connection timeout", &ui.get_connect_timeout())?;
            profile.keepalive_interval_secs =
                parse_optional_u32("Keepalive interval", &ui.get_keepalive())?;
            Ok(())
        })();
        if let Err(msg) = parsed {
            set_profile_error(window, &msg);
            return;
        }
        profile.preferred_auth = match ui.get_preferred_auth() {
            1 => PreferredAuthentication::PublicKey,
            2 => PreferredAuthentication::Password,
            3 => PreferredAuthentication::Agent,
            _ => PreferredAuthentication::HostDefault,
        };
        let terminal_type = ui.get_terminal_type().trim().to_owned();
        profile.terminal_type = if terminal_type.is_empty() {
            ConnectionProfile::DEFAULT_TERMINAL_TYPE.to_owned()
        } else {
            terminal_type
        };
        profile.compression = ui.get_compression();
        profile.environment = match parse_environment_input(&ui.get_environment()) {
            Ok(env) => env,
            Err(err) => {
                set_profile_error(window, &err.to_string());
                return;
            }
        };
        profile.jump_host_ids = ctx.state.borrow().jump_chain.clone();
        profile.proxy_command =
            ssh_core::normalize_proxy_command(Some(ui.get_proxy_command().to_string()));
    }
    match ctrl.save_connection_profile(profile) {
        Ok(_) => {
            drop(ctrl);
            select_host(window, ctx, Some(host_id));
            ui.set_profile_notice(
                if reset {
                    "Options reset to defaults. Applies to the next connection."
                } else {
                    "Profile saved. Applies to the next connection."
                }
                .into(),
            );
        }
        Err(err) => set_profile_error(window, &err.to_string()),
    }
}

fn render_rules(window: &MainWindow, profile: &ConnectionProfile) {
    let rows = profile
        .forwarding_rules
        .iter()
        .map(|rule| {
            let spec = forward_spec_from_rule(rule);
            let summary = spec.describe();
            // `describe()` is "<K> <listen> → <destination>" or "D <listen> (SOCKS5)".
            let body = summary.get(2..).unwrap_or_default();
            let (listen, destination) = match body.split_once(" → ") {
                Some((listen, destination)) => (listen.to_owned(), destination.to_owned()),
                None => (
                    body.trim_end_matches(" (SOCKS5)").to_owned(),
                    "Any host (SOCKS5)".to_owned(),
                ),
            };
            ForwardRuleRow {
                id: rule.id.clone().into(),
                label: rule.label.clone().into(),
                kind: match spec.kind {
                    ForwardKind::Local => 0,
                    ForwardKind::Remote => 1,
                    ForwardKind::Dynamic => 2,
                },
                listen: listen.into(),
                destination: destination.into(),
                summary: summary.into(),
                auto_start: rule.auto_start,
                public_bind: !spec_is_loopback(&spec),
            }
        })
        .collect();
    window.global::<ProfileUi>().set_rules(model(rows));
}

fn spec_is_loopback(spec: &ForwardSpec) -> bool {
    ssh_core::parse_bind_address(&spec.bind_address).is_some_and(|ip| ip.is_loopback())
}

fn add_rule(window: &MainWindow, ctx: &Ctx) {
    let ui = window.global::<ProfileUi>();
    let Some(host_id) = ctx.state.borrow().selected_host.clone() else {
        return;
    };
    let input = ForwardingRuleInput {
        id: String::new(),
        label: ui.get_rule_label().to_string(),
        kind: match ui.get_rule_kind() {
            1 => "remote",
            2 => "dynamic",
            _ => "local",
        }
        .to_owned(),
        bind_address: ui.get_rule_bind_address().to_string(),
        bind_port: ui.get_rule_bind_port().to_string(),
        target_host: ui.get_rule_target_host().to_string(),
        target_port: ui.get_rule_target_port().to_string(),
        allow_non_loopback: ui.get_rule_allow_public(),
        auto_start: ui.get_rule_auto_start(),
    };
    let result = ctx
        .controller
        .borrow()
        .upsert_forwarding_rule(&host_id, &input);
    match result {
        Ok(_) => {
            ui.set_rule_error(shared(""));
            ui.set_rule_label(shared(""));
            ui.set_rule_bind_port(shared(""));
            ui.set_rule_target_host(shared(""));
            ui.set_rule_target_port(shared(""));
            ui.set_rule_allow_public(false);
            ui.set_rule_auto_start(false);
            ui.set_rule_bind_address(ssh_core::DEFAULT_FORWARD_BIND_ADDRESS.into());
            render_profile(window, ctx);
        }
        Err(err) => ui.set_rule_error(err.to_string().into()),
    }
}

// ===========================================================================
// Live forwards
// ===========================================================================

/// The connected SSH session of a terminal tab for `host_id` (active tab preferred).
fn live_session_for(ctx: &Ctx, host_id: &HostId) -> Option<(Arc<SshSession>, String)> {
    let terminals = ctx.terminals.borrow();
    let matches = |tab: &Arc<InteractiveTerminalSession>| {
        tab.host_id() == Some(host_id) && tab.status() == TerminalSessionStatus::Connected
    };
    terminals
        .active_session()
        .filter(matches)
        .or_else(|| {
            terminals
                .manager
                .sessions()
                .iter()
                .find(|t| matches(t))
                .cloned()
        })
        .map(|tab| {
            (
                Arc::clone(tab.ssh_session()),
                format!("{} ({})", tab.host_label(), tab.endpoint()),
            )
        })
}

fn runtime(ctx: &Ctx) -> Option<SharedRuntime> {
    ctx.controller
        .borrow()
        .services()
        .ssh_manager
        .as_ref()
        .map(|m| m.runtime().clone())
}

fn forward_row(status: &ForwardStatus) -> ActiveForwardRow {
    let (state, label) = match &status.state {
        ForwardState::Active => (0, "Active".to_owned()),
        ForwardState::Stopped => (1, "Stopped".to_owned()),
        ForwardState::Failed(reason) => (2, format!("Failed: {reason}")),
    };
    let mut stats = format!(
        "{} open · {} total · ↑{} ↓{}",
        status.active_connections,
        status.total_connections,
        human_bytes(status.bytes_sent),
        human_bytes(status.bytes_received)
    );
    if status.rejected_connections > 0 {
        stats.push_str(&format!(" · {} rejected", status.rejected_connections));
    }
    if let Some(err) = &status.last_error {
        stats.push_str(&format!(" · last error: {err}"));
    }
    ActiveForwardRow {
        id: status.id.0.clone().into(),
        summary: status.describe().into(),
        state,
        state_label: label.into(),
        stats: stats.into(),
    }
}

#[allow(clippy::cast_precision_loss)]
fn human_bytes(bytes: u64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} B"),
        b if b < 1024 * 1024 => format!("{:.1} KiB", b as f64 / 1024.0),
        b => format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0)),
    }
}

fn render_forwards(window: &MainWindow, ctx: &Ctx) {
    let ui = window.global::<ProfileUi>();
    let host_id = ctx.state.borrow().selected_host.clone();
    match host_id.and_then(|id| live_session_for(ctx, &id)) {
        Some((session, label)) => {
            ui.set_has_session(true);
            ui.set_session_label(label.into());
            ui.set_forwards(model(
                session.list_forwards().iter().map(forward_row).collect(),
            ));
        }
        None => {
            ui.set_has_session(false);
            ui.set_session_label(shared(""));
            ui.set_forwards(model(Vec::new()));
        }
    }
}

fn set_forward_notice(window: &MainWindow, text: &str, kind: i32) {
    let ui = window.global::<ProfileUi>();
    ui.set_forward_notice(text.into());
    ui.set_forward_notice_kind(kind);
}

/// Re-renders the forward list on the UI thread once a background action finished.
fn finish_forward_action(window: &slint::Weak<MainWindow>, notice: String, kind: i32) {
    let _ = window.upgrade_in_event_loop(move |win| {
        with_ctx(|ctx| render_forwards(&win, ctx));
        set_forward_notice(&win, &notice, kind);
    });
}

fn start_rule(window: &MainWindow, ctx: &Ctx, rule_id: &str) {
    let Some(host_id) = ctx.state.borrow().selected_host.clone() else {
        return;
    };
    let Some((session, _)) = live_session_for(ctx, &host_id) else {
        set_forward_notice(window, "Connect a terminal to this server first", 2);
        render_forwards(window, ctx);
        return;
    };
    let profile = match ctx.controller.borrow().get_connection_profile(&host_id) {
        Ok(p) => p,
        Err(err) => {
            set_forward_notice(window, &err.to_string(), 2);
            return;
        }
    };
    let Some(rule) = profile.forwarding_rules.iter().find(|r| r.id == rule_id) else {
        set_forward_notice(window, "That rule no longer exists", 2);
        return;
    };
    let Some(rt) = runtime(ctx) else {
        set_forward_notice(window, "SSH runtime unavailable", 2);
        return;
    };
    let spec = forward_spec_from_rule(rule);
    let weak = window.as_weak();
    set_forward_notice(window, &format!("Starting {}…", spec.describe()), 0);
    rt.spawn(async move {
        let (notice, kind) = match session.start_forward(spec).await {
            Ok(status) => (format!("Started {}", status.describe()), 1),
            Err(err) => (format!("Could not start forward: {err}"), 2),
        };
        finish_forward_action(&weak, notice, kind);
    });
}

fn stop_forward(window: &MainWindow, ctx: &Ctx, forward_id: ForwardId) {
    let Some(host_id) = ctx.state.borrow().selected_host.clone() else {
        return;
    };
    let (Some((session, _)), Some(rt)) = (live_session_for(ctx, &host_id), runtime(ctx)) else {
        render_forwards(window, ctx);
        return;
    };
    let weak = window.as_weak();
    rt.spawn(async move {
        let (notice, kind) = match session.stop_forward(&forward_id).await {
            Ok(status) => (format!("Stopped {}", status.describe()), 1),
            Err(err) => (format!("Could not stop forward: {err}"), 2),
        };
        finish_forward_action(&weak, notice, kind);
    });
}

/// Refreshes both Snippets and Profiles views from storage (e.g. after a backup restore).
pub fn dispatch_ui_refresh(window: &MainWindow) {
    with_ctx(|ctx| {
        refresh_snippets(window, ctx);
        refresh_profiles(window, ctx);
    });
}

/// Starts the rules of `host_id` explicitly marked *auto-start* on a freshly connected
/// session. Does nothing when there are none. Failures are reported in a toast.
pub fn start_auto_forwards(window: &MainWindow, session: Arc<SshSession>, host_id: &HostId) {
    with_ctx(|ctx| {
        let Ok(profile) = ctx.controller.borrow().get_connection_profile(host_id) else {
            return;
        };
        let specs: Vec<ForwardSpec> = profile
            .forwarding_rules
            .iter()
            .filter(|r| r.auto_start)
            .map(forward_spec_from_rule)
            .collect();
        if specs.is_empty() {
            return;
        }
        let Some(rt) = runtime(ctx) else {
            return;
        };
        let weak = window.as_weak();
        rt.spawn(async move {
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
                    show_toast(&win, &format!("Started {total} port forward(s)"), 1);
                } else {
                    show_toast(
                        &win,
                        &format!("Port forwarding failed — {}", failures.join("; ")),
                        2,
                    );
                }
                with_ctx(|ctx| render_forwards(&win, ctx));
            });
        });
    });
}
