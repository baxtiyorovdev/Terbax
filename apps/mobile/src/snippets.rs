//! Snippets page: saved commands sent to the open terminal.

use crate::shell::{Shell, model, with_shell};
use crate::show_toast;
use crate::ui::{MobileWindow, SnippetItem, SnippetsUi};
use app_core::{InteractiveTerminalSession, SnippetExecutionPlan, SnippetInput};
use slint::{ComponentHandle, SharedString};
use std::cell::RefCell;
use std::sync::Arc;
use storage::{Snippet, SnippetId, SnippetQuery};

thread_local! {
    /// A destructive command waiting for confirmation, with the tab it was meant for.
    static PENDING_RUN: RefCell<Option<(SnippetExecutionPlan, Arc<InteractiveTerminalSession>)>> =
        const { RefCell::new(None) };
}

pub(crate) fn install(window: &MobileWindow) {
    let ui = window.global::<SnippetsUi>();
    let weak = window.as_weak();
    ui.on_filter_changed(move || {
        if let Some(win) = weak.upgrade() {
            refresh(&win);
        }
    });
    let weak = window.as_weak();
    ui.on_new_clicked(move || {
        if let Some(win) = weak.upgrade() {
            let category = win.global::<SnippetsUi>().get_category_filter();
            open_form(
                &win,
                "",
                SnippetInput {
                    category: category.into(),
                    ..SnippetInput::default()
                },
            );
        }
    });
    let weak = window.as_weak();
    ui.on_edit_clicked(move |id| {
        let Some(win) = weak.upgrade() else { return };
        with_shell(|shell| {
            let found = shell
                .controller
                .borrow()
                .get_snippet(&SnippetId(id.to_string()));
            match found {
                Ok(snippet) => open_form(&win, &id, SnippetInput::from_snippet(&snippet)),
                Err(err) => show_toast(&win, &err.to_string(), 3),
            }
        });
    });
    let weak = window.as_weak();
    ui.on_save_form(move || {
        if let Some(win) = weak.upgrade() {
            save_form(&win);
        }
    });
    let weak = window.as_weak();
    ui.on_copy_clicked(move |id| {
        let Some(win) = weak.upgrade() else { return };
        with_shell(|shell| {
            match shell
                .controller
                .borrow()
                .copy_snippet_command(&SnippetId(id.to_string()))
            {
                Ok(()) => show_toast(&win, "Command copied", 1),
                Err(err) => show_toast(&win, &format!("Copy failed: {err}"), 3),
            }
        });
    });
    let weak = window.as_weak();
    ui.on_run_clicked(move |id| {
        if let Some(win) = weak.upgrade() {
            with_shell(|shell| run(&win, shell, &SnippetId(id.to_string())));
        }
    });
    let weak = window.as_weak();
    ui.on_respond_run(move |accepted| {
        let Some(win) = weak.upgrade() else { return };
        win.global::<SnippetsUi>().set_confirm_open(false);
        let pending = PENDING_RUN.with(|slot| slot.borrow_mut().take());
        if let (true, Some((plan, tab))) = (accepted, pending) {
            with_shell(|shell| execute(&win, shell, &tab, &plan, true));
        }
    });
}

pub(crate) fn refresh(window: &MobileWindow) {
    with_shell(|shell| {
        let ui = window.global::<SnippetsUi>();
        let ctrl = shell.controller.borrow();
        let categories = ctrl.list_snippet_categories().unwrap_or_default();
        let mut category = ui.get_category_filter().to_string();
        // Its last snippet may have been deleted or moved.
        if !category.is_empty() && !categories.contains(&category) {
            category.clear();
            ui.set_category_filter(SharedString::new());
        }
        let query = SnippetQuery {
            text: ui.get_search_text().to_string(),
            category: (!category.is_empty()).then_some(category),
            tag: None,
        };
        match ctrl.search_snippets(&query) {
            Ok(found) => ui.set_items(model(found.iter().map(item).collect())),
            Err(err) => show_toast(window, &err.to_string(), 3),
        }
        let total = ctrl.list_snippets().map_or(0, |all| all.len());
        ui.set_total_count(i32::try_from(total).unwrap_or(i32::MAX));
        ui.set_categories(model(
            categories.into_iter().map(SharedString::from).collect(),
        ));
        let target = shell.connected_tab().map(|tab| tab.host_label().to_owned());
        ui.set_run_target(target.unwrap_or_default().into());
    });
}

pub(crate) fn delete(window: &MobileWindow, id: &str) {
    with_shell(|shell| {
        let result = shell
            .controller
            .borrow()
            .delete_snippet(&SnippetId(id.to_owned()));
        match result {
            Ok(()) => show_toast(window, "Snippet deleted", 1),
            Err(err) => show_toast(window, &format!("Delete failed: {err}"), 3),
        }
    });
    refresh(window);
}

fn item(snippet: &Snippet) -> SnippetItem {
    SnippetItem {
        id: snippet.id.0.clone().into(),
        name: snippet.name.clone().into(),
        description: snippet.description.clone().into(),
        command: snippet.command.clone().into(),
        category: snippet.category.clone().into(),
        tags: snippet.tags.join(", ").into(),
        risky: app_core::assess_command_risk(&snippet.command).requires_confirmation(),
    }
}

fn open_form(window: &MobileWindow, editing_id: &str, input: SnippetInput) {
    let ui = window.global::<SnippetsUi>();
    ui.set_form_editing_id(editing_id.into());
    ui.set_form_name(input.name.into());
    ui.set_form_description(input.description.into());
    ui.set_form_command(input.command.into());
    ui.set_form_category(input.category.into());
    ui.set_form_tags(input.tags.into());
    ui.set_form_error(SharedString::new());
    ui.set_subview(1);
}

fn save_form(window: &MobileWindow) {
    let ui = window.global::<SnippetsUi>();
    let input = SnippetInput {
        name: ui.get_form_name().into(),
        description: ui.get_form_description().into(),
        command: ui.get_form_command().into(),
        category: ui.get_form_category().into(),
        tags: ui.get_form_tags().into(),
    };
    let editing = ui.get_form_editing_id().to_string();
    let result = with_shell(|shell| {
        let ctrl = shell.controller.borrow();
        if editing.is_empty() {
            ctrl.create_snippet(&input)
        } else {
            ctrl.update_snippet(&SnippetId(editing), &input)
        }
    });
    match result {
        Some(Ok(saved)) => {
            ui.set_subview(0);
            refresh(window);
            show_toast(window, &format!("Saved `{}`", saved.name), 1);
        }
        Some(Err(err)) => ui.set_form_error(err.to_string().into()),
        None => {}
    }
}

fn run(window: &MobileWindow, shell: &Shell, id: &SnippetId) {
    let Some(tab) = shell.connected_tab() else {
        show_toast(window, "Connect a terminal first", 2);
        return;
    };
    let plan = match shell.controller.borrow().prepare_snippet_execution(id) {
        Ok(plan) => plan,
        Err(err) => {
            show_toast(window, &err.to_string(), 3);
            return;
        }
    };
    if !plan.requires_confirmation() {
        execute(window, shell, &tab, &plan, false);
        return;
    }
    let ui = window.global::<SnippetsUi>();
    ui.set_confirm_title(format!("Run `{}`?", plan.snippet.name).into());
    ui.set_confirm_reasons(plan.risk.reasons.join(", ").into());
    ui.set_confirm_command(plan.snippet.command.clone().into());
    ui.set_confirm_target(format!("{} ({})", tab.host_label(), tab.endpoint()).into());
    PENDING_RUN.with(|slot| *slot.borrow_mut() = Some((plan, tab)));
    ui.set_confirm_open(true);
}

/// Sends the command and shows the terminal, so that its output is visible.
fn execute(
    window: &MobileWindow,
    shell: &Shell,
    tab: &InteractiveTerminalSession,
    plan: &SnippetExecutionPlan,
    confirmed: bool,
) {
    let result = shell
        .controller
        .borrow()
        .execute_snippet(tab, plan, confirmed);
    match result {
        Ok(()) => window.invoke_select_section(crate::SECTION_TERMINAL),
        Err(err) => show_toast(window, &err.to_string(), 3),
    }
}
