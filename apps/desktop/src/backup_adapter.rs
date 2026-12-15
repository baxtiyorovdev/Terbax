//! Desktop adapter for the Backup & Restore page.
//!
//! Translates `BackupUi` callbacks into `app-core` backup calls and pushes immutable
//! view models back to Slint. All validation, cryptography, and storage logic lives in
//! the `backup` crate; this module only manages UI selection state and file paths.

use crate::format_unix_date;
use crate::ui::{BackupPickItem, BackupUi, MainWindow};
use app_core::{
    AppController, AppError, default_ssh_config_path, default_system_username,
    parse_ssh_config_file,
};
use backup::{
    ArchiveLimits, BackupArchive, BackupError, BackupPassword, ConflictResolution, ExportKind,
    ExportOptions, GroupConflict, HostConflict, ImportPreview, KeyConflict,
    PrivateKeyExportConfirmation, ProfileConflict, RestoreSelection, SnippetConflict,
    read_backup_file, validate_backup_file_name, write_backup_file,
};
use crypto::SecretBytes;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use storage::{GroupId, HostId, HostSort, KeyId, SnippetId, now_unix_timestamp};

/// Callback used to refresh the rest of the UI after data was restored.
pub type DataChangedFn = Rc<dyn Fn(&MainWindow)>;

#[derive(Debug, Clone)]
struct ExportRow<Id> {
    id: Id,
    title: String,
    subtitle: String,
    selected: bool,
}

#[derive(Debug, Clone)]
struct ImportRow<Id> {
    id: Id,
    title: String,
    subtitle: String,
    selected: bool,
    badge: String,
    badge_kind: i32,
    /// Allowed resolutions (empty = not applicable); the first is the default.
    allowed: Vec<ConflictResolution>,
    resolution: ConflictResolution,
}

#[derive(Debug)]
struct Loaded {
    archive: BackupArchive,
    hosts: Vec<ImportRow<HostId>>,
    groups: Vec<ImportRow<GroupId>>,
    keys: Vec<ImportRow<KeyId>>,
    snippets: Vec<ImportRow<SnippetId>>,
}

#[derive(Debug, Default)]
struct BackupUiState {
    export_hosts: Vec<ExportRow<HostId>>,
    export_groups: Vec<ExportRow<GroupId>>,
    loaded: Option<Loaded>,
}

struct Ctx {
    controller: Rc<RefCell<AppController>>,
    state: RefCell<BackupUiState>,
    on_data_changed: DataChangedFn,
}

/// Installs Backup & Restore callbacks on `window`.
pub fn install(
    window: &MainWindow,
    controller: Rc<RefCell<AppController>>,
    on_data_changed: DataChangedFn,
) {
    let ctx = Rc::new(Ctx {
        controller,
        state: RefCell::new(BackupUiState::default()),
        on_data_changed,
    });
    let ui = window.global::<BackupUi>();
    ui.set_export_path(default_export_path().into());
    if let Some(cfg_path) = default_ssh_config_path() {
        ui.set_ssh_config_path(cfg_path.display().to_string().into());
    }
    refresh_export_lists(window, &ctx);

    macro_rules! bind {
        ($setter:ident, |$win:ident, $ctx:ident $(, $arg:ident : $ty:ty)*| $body:block) => {{
            let weak = window.as_weak();
            let ctx = Rc::clone(&ctx);
            ui.$setter(move |$($arg: $ty),*| {
                if let Some($win) = weak.upgrade() {
                    let $ctx = &ctx;
                    $body
                }
            });
        }};
    }

    bind!(on_refresh_export_lists, |win, ctx| {
        refresh_export_lists(&win, ctx);
    });
    bind!(on_toggle_export_host, |win, ctx, index: i32| {
        if let Ok(i) = usize::try_from(index)
            && let Some(row) = ctx.state.borrow_mut().export_hosts.get_mut(i)
        {
            row.selected = !row.selected;
        }
        render_export_lists(&win, &ctx.state.borrow());
    });
    bind!(on_toggle_export_group, |win, ctx, index: i32| {
        if let Ok(i) = usize::try_from(index)
            && let Some(row) = ctx.state.borrow_mut().export_groups.get_mut(i)
        {
            row.selected = !row.selected;
        }
        render_export_lists(&win, &ctx.state.borrow());
    });
    bind!(on_select_all_export, |win, ctx, kind: i32, on: bool| {
        {
            let mut state = ctx.state.borrow_mut();
            if kind == 0 {
                state.export_hosts.iter_mut().for_each(|r| r.selected = on);
            } else {
                state.export_groups.iter_mut().for_each(|r| r.selected = on);
            }
        }
        render_export_lists(&win, &ctx.state.borrow());
    });
    bind!(on_export_clicked, |win, ctx, overwrite: bool| {
        export_backup(&win, ctx, overwrite);
    });
    {
        let weak = window.as_weak();
        let dialog_open = Rc::new(Cell::new(false));
        ui.on_browse_export_path(move || {
            if dialog_open.replace(true) {
                return;
            }
            let current = weak
                .upgrade()
                .map(|w| expand_path(&w.global::<BackupUi>().get_export_path()))
                .unwrap_or_else(|| expand_path(&default_export_path()));
            let mut dialog = rfd::AsyncFileDialog::new()
                .set_title("Save Terbax Backup")
                .add_filter("Terbax Backup (*.sshx)", &["sshx"]);
            if let Some(parent) = current.parent().filter(|p| p.is_dir()) {
                dialog = dialog.set_directory(parent);
            }
            if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
                dialog = dialog.set_file_name(name);
            }
            let weak = weak.clone();
            let done = Rc::clone(&dialog_open);
            if slint::spawn_local(async move {
                let picked = dialog.save_file().await;
                done.set(false);
                if let Some(handle) = picked
                    && let Some(win) = weak.upgrade()
                {
                    let mut chosen = handle.path().to_path_buf();
                    if chosen
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_none_or(|e| !e.eq_ignore_ascii_case("sshx"))
                    {
                        chosen.set_extension("sshx");
                    }
                    let ui = win.global::<BackupUi>();
                    ui.set_export_path(chosen.display().to_string().into());
                    ui.set_export_overwrite_pending(false);
                }
            })
            .is_err()
            {
                dialog_open.set(false);
            }
        });
    }
    {
        let weak = window.as_weak();
        let dialog_open = Rc::new(Cell::new(false));
        ui.on_browse_import_path(move || {
            if dialog_open.replace(true) {
                return;
            }
            let current = weak
                .upgrade()
                .map(|w| expand_path(&w.global::<BackupUi>().get_import_path()))
                .unwrap_or_default();
            let mut dialog = rfd::AsyncFileDialog::new()
                .set_title("Open Terbax Backup")
                .add_filter("Terbax Backup (*.sshx)", &["sshx"]);
            if let Some(dir) = current
                .parent()
                .filter(|p| p.is_dir())
                .map(PathBuf::from)
                .or_else(home_dir)
            {
                dialog = dialog.set_directory(dir);
            }
            let weak = weak.clone();
            let done = Rc::clone(&dialog_open);
            if slint::spawn_local(async move {
                let picked = dialog.pick_file().await;
                done.set(false);
                if let Some(handle) = picked
                    && let Some(win) = weak.upgrade()
                {
                    let ui = win.global::<BackupUi>();
                    ui.set_import_path(handle.path().display().to_string().into());
                }
            })
            .is_err()
            {
                dialog_open.set(false);
            }
        });
    }

    bind!(on_open_backup_clicked, |win, ctx| {
        open_backup(&win, ctx);
    });
    bind!(on_clear_import, |win, ctx| {
        ctx.state.borrow_mut().loaded = None;
        let ui = win.global::<BackupUi>();
        ui.set_import_loaded(false);
        ui.set_import_needs_password(false);
        ui.set_import_password(SharedString::new());
        ui.set_import_error(SharedString::new());
        ui.set_import_notice(SharedString::new());
        ui.set_restore_result(SharedString::new());
        ui.set_restore_error(SharedString::new());
        ui.set_restore_confirm_pending(false);
    });
    bind!(on_toggle_import_item, |win, ctx, kind: i32, index: i32| {
        if let Some(loaded) = ctx.state.borrow_mut().loaded.as_mut()
            && let Ok(i) = usize::try_from(index)
        {
            match kind {
                0 => toggle(&mut loaded.hosts, i),
                1 => toggle(&mut loaded.groups, i),
                2 => toggle(&mut loaded.keys, i),
                _ => toggle(&mut loaded.snippets, i),
            }
        }
        clear_pending_confirmation(&win);
        render_import_lists(&win, &ctx.state.borrow());
    });
    bind!(on_cycle_resolution, |win, ctx, kind: i32, index: i32| {
        if let Some(loaded) = ctx.state.borrow_mut().loaded.as_mut()
            && let Ok(i) = usize::try_from(index)
        {
            match kind {
                0 => cycle(&mut loaded.hosts, i),
                1 => cycle(&mut loaded.groups, i),
                2 => cycle(&mut loaded.keys, i),
                _ => cycle(&mut loaded.snippets, i),
            }
        }
        clear_pending_confirmation(&win);
        render_import_lists(&win, &ctx.state.borrow());
    });
    bind!(on_select_all_import, |win, ctx, kind: i32, on: bool| {
        if let Some(loaded) = ctx.state.borrow_mut().loaded.as_mut() {
            match kind {
                0 => loaded.hosts.iter_mut().for_each(|r| r.selected = on),
                1 => loaded.groups.iter_mut().for_each(|r| r.selected = on),
                2 => loaded.keys.iter_mut().for_each(|r| r.selected = on),
                _ => loaded.snippets.iter_mut().for_each(|r| r.selected = on),
            }
        }
        clear_pending_confirmation(&win);
        render_import_lists(&win, &ctx.state.borrow());
    });
    bind!(on_cancel_restore_confirm, |win, _ctx| {
        clear_pending_confirmation(&win);
    });
    bind!(on_restore_clicked, |win, ctx, confirmed: bool| {
        restore_backup(&win, ctx, confirmed);
    });
    {
        let weak = window.as_weak();
        let dialog_open = Rc::new(Cell::new(false));
        ui.on_browse_ssh_config_path(move || {
            if dialog_open.replace(true) {
                return;
            }
            let current = weak
                .upgrade()
                .map(|w| expand_path(&w.global::<BackupUi>().get_ssh_config_path()))
                .unwrap_or_default();
            let mut dialog = rfd::AsyncFileDialog::new().set_title("Select OpenSSH Config");
            if let Some(dir) = current
                .parent()
                .filter(|p| p.is_dir())
                .map(PathBuf::from)
                .or_else(|| default_ssh_config_path().and_then(|p| p.parent().map(PathBuf::from)))
                .or_else(home_dir)
            {
                dialog = dialog.set_directory(dir);
            }
            let weak = weak.clone();
            let done = Rc::clone(&dialog_open);
            if slint::spawn_local(async move {
                let picked = dialog.pick_file().await;
                done.set(false);
                if let Some(handle) = picked
                    && let Some(win) = weak.upgrade()
                {
                    let ui = win.global::<BackupUi>();
                    ui.set_ssh_config_path(handle.path().display().to_string().into());
                }
            })
            .is_err()
            {
                dialog_open.set(false);
            }
        });
    }
    bind!(on_import_ssh_config_clicked, |win, ctx| {
        import_ssh_config(&win, ctx);
    });
}

fn toggle<T>(rows: &mut [ImportRow<T>], index: usize) {
    if let Some(row) = rows.get_mut(index) {
        row.selected = !row.selected;
    }
}

fn cycle<T>(rows: &mut [ImportRow<T>], index: usize) {
    if let Some(row) = rows.get_mut(index)
        && !row.allowed.is_empty()
    {
        let pos = row
            .allowed
            .iter()
            .position(|r| *r == row.resolution)
            .unwrap_or(0);
        row.resolution = row.allowed[(pos + 1) % row.allowed.len()];
        row.selected = true;
    }
}

fn clear_pending_confirmation(win: &MainWindow) {
    let ui = win.global::<BackupUi>();
    ui.set_restore_confirm_pending(false);
    ui.set_restore_confirm_message(SharedString::new());
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

fn expand_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    if trimmed == "~"
        && let Some(home) = home_dir()
    {
        return home;
    }
    PathBuf::from(trimmed)
}

fn default_export_path() -> String {
    let date = format_unix_date(now_unix_timestamp());
    format!("~/terbax-backup-{date}.sshx")
}

fn pick_item<T>(row: &ImportRow<T>) -> BackupPickItem {
    let resolution = if row.allowed.is_empty() {
        -1
    } else {
        match row.resolution {
            ConflictResolution::Skip => 0,
            ConflictResolution::Overwrite => 1,
            ConflictResolution::KeepBoth => 2,
        }
    };
    BackupPickItem {
        id: SharedString::new(),
        title: row.title.clone().into(),
        subtitle: row.subtitle.clone().into(),
        selected: row.selected,
        badge: row.badge.clone().into(),
        badge_kind: row.badge_kind,
        resolution,
    }
}

fn export_item<T>(row: &ExportRow<T>) -> BackupPickItem {
    BackupPickItem {
        id: SharedString::new(),
        title: row.title.clone().into(),
        subtitle: row.subtitle.clone().into(),
        selected: row.selected,
        badge: SharedString::new(),
        badge_kind: 0,
        resolution: -1,
    }
}

// ============================================================================
// Export
// ============================================================================

fn refresh_export_lists(win: &MainWindow, ctx: &Ctx) {
    let controller = ctx.controller.borrow();
    let hosts = controller
        .list_hosts(HostSort::default())
        .unwrap_or_default();
    let groups = controller.list_groups().unwrap_or_default();
    {
        let mut state = ctx.state.borrow_mut();
        let was_selected = |id: &HostId| {
            state
                .export_hosts
                .iter()
                .find(|r| &r.id == id)
                .is_some_and(|r| r.selected)
        };
        let new_hosts: Vec<ExportRow<HostId>> = hosts
            .iter()
            .map(|h| ExportRow {
                id: h.id.clone(),
                title: h.name.clone(),
                subtitle: format!("{}@{}:{}", h.username, h.hostname, h.port),
                selected: was_selected(&h.id),
            })
            .collect();
        let group_selected = |id: &GroupId| {
            state
                .export_groups
                .iter()
                .find(|r| &r.id == id)
                .is_some_and(|r| r.selected)
        };
        let new_groups: Vec<ExportRow<GroupId>> = groups
            .iter()
            .map(|g| {
                let members = hosts
                    .iter()
                    .filter(|h| h.group_id.as_ref() == Some(&g.id))
                    .count();
                ExportRow {
                    id: g.id.clone(),
                    title: g.name.clone(),
                    subtitle: format!("{members} server(s)"),
                    selected: group_selected(&g.id),
                }
            })
            .collect();
        state.export_hosts = new_hosts;
        state.export_groups = new_groups;
    }
    render_export_lists(win, &ctx.state.borrow());
}

fn render_export_lists(win: &MainWindow, state: &BackupUiState) {
    let ui = win.global::<BackupUi>();
    let hosts: Vec<BackupPickItem> = state.export_hosts.iter().map(export_item).collect();
    let groups: Vec<BackupPickItem> = state.export_groups.iter().map(export_item).collect();
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    ui.set_export_selected_hosts(count(
        state.export_hosts.iter().filter(|r| r.selected).count(),
    ));
    ui.set_export_selected_groups(count(
        state.export_groups.iter().filter(|r| r.selected).count(),
    ));
    ui.set_export_hosts(ModelRc::new(VecModel::from(hosts)));
    ui.set_export_groups(ModelRc::new(VecModel::from(groups)));
}

fn export_backup(win: &MainWindow, ctx: &Ctx, overwrite_confirmed: bool) {
    let ui = win.global::<BackupUi>();
    ui.set_export_error(SharedString::new());
    ui.set_export_result(SharedString::new());

    let fail = |msg: String| {
        ui.set_export_error(msg.into());
    };

    let path = expand_path(&ui.get_export_path());
    if let Err(err) = validate_backup_file_name(&path) {
        fail(err.to_string());
        return;
    }
    if path.exists() && !overwrite_confirmed {
        ui.set_export_overwrite_pending(true);
        fail(format!(
            "`{}` already exists. Choose another name or confirm replacing it.",
            path.display()
        ));
        return;
    }

    let state = ctx.state.borrow();
    let mut options = match ui.get_export_mode() {
        1 => ExportOptions::all_servers(),
        2 => {
            let ids: Vec<HostId> = state
                .export_hosts
                .iter()
                .filter(|r| r.selected)
                .map(|r| r.id.clone())
                .collect();
            if ids.is_empty() {
                fail("Select at least one server to export.".to_owned());
                return;
            }
            ExportOptions::selected_servers(ids)
        }
        3 => {
            let ids: Vec<GroupId> = state
                .export_groups
                .iter()
                .filter(|r| r.selected)
                .map(|r| r.id.clone())
                .collect();
            if ids.is_empty() {
                fail("Select at least one group to export.".to_owned());
                return;
            }
            ExportOptions::groups(ids)
        }
        4 => ExportOptions::ssh_keys(),
        5 => ExportOptions::settings(),
        6 => ExportOptions::snippets(),
        _ => ExportOptions::full(),
    };
    drop(state);

    if !matches!(ui.get_export_mode(), 5 | 6) && ui.get_include_private_keys() {
        options = options.with_private_keys(if ui.get_private_key_consent() {
            PrivateKeyExportConfirmation::ExplicitlyConfirmed
        } else {
            PrivateKeyExportConfirmation::NotConfirmed
        });
    }
    if ui.get_encrypt() {
        let password = SecretBytes::from_string(ui.get_export_password().to_string());
        let confirmation = SecretBytes::from_string(ui.get_export_password_confirm().to_string());
        match BackupPassword::new(password, &confirmation) {
            Ok(pw) => options = options.encrypted(pw),
            Err(err) => {
                fail(err.to_string());
                return;
            }
        }
    }

    let exported = match ctx.controller.borrow().export_backup(&options) {
        Ok(exported) => exported,
        Err(err) => {
            fail(err.to_string());
            return;
        }
    };
    if let Err(err) = write_backup_file(&path, &exported.bytes, overwrite_confirmed) {
        fail(err.to_string());
        return;
    }

    ui.set_export_overwrite_pending(false);
    ui.set_export_password(SharedString::new());
    ui.set_export_password_confirm(SharedString::new());
    ui.set_private_key_consent(false);

    let s = exported.summary;
    let mut parts = Vec::new();
    if s.hosts > 0 {
        parts.push(format!("{} server(s)", s.hosts));
    }
    if s.groups > 0 {
        parts.push(format!("{} group(s)", s.groups));
    }
    if s.keys > 0 {
        parts.push(format!("{} key(s)", s.keys));
    }
    if s.private_keys > 0 {
        parts.push(format!("{} private key(s)", s.private_keys));
    }
    if s.known_hosts > 0 {
        parts.push(format!("{} known host(s)", s.known_hosts));
    }
    if s.profiles > 0 {
        parts.push(format!("{} profile(s)", s.profiles));
    }
    if s.snippets > 0 {
        parts.push(format!("{} snippet(s)", s.snippets));
    }
    if s.preferences {
        parts.push("settings".to_owned());
    }
    let mut message = format!(
        "Saved {} {}backup ({}) to {}.",
        s.kind.label().to_lowercase(),
        if exported.encrypted { "encrypted " } else { "" },
        if parts.is_empty() {
            "empty".to_owned()
        } else {
            parts.join(", ")
        },
        path.display()
    );
    if !exported.encrypted {
        message.push_str(" This file is not password-protected.");
    }
    for warning in &exported.warnings {
        message.push(' ');
        message.push_str(warning);
    }
    ui.set_export_result(message.into());
    crate::show_toast(win, "Backup exported", 0);
}

// ============================================================================
// Import
// ============================================================================

fn open_backup(win: &MainWindow, ctx: &Ctx) {
    let ui = win.global::<BackupUi>();
    ui.set_import_error(SharedString::new());
    ui.set_import_notice(SharedString::new());
    ui.set_restore_result(SharedString::new());
    ui.set_restore_error(SharedString::new());
    clear_pending_confirmation(win);

    let path = expand_path(&ui.get_import_path());
    let bytes = match read_backup_file(&path, &ArchiveLimits::default()) {
        Ok(bytes) => bytes,
        Err(err) => {
            ui.set_import_error(err.to_string().into());
            return;
        }
    };

    let controller = ctx.controller.borrow();
    let info = match controller.inspect_backup(&bytes) {
        Ok(info) => info,
        Err(err) => {
            ui.set_import_error(err.to_string().into());
            return;
        }
    };
    let password = if info.encrypted {
        let typed = ui.get_import_password().to_string();
        if typed.is_empty() {
            ui.set_import_needs_password(true);
            ui.set_import_notice(
                "This backup is password-protected. Enter its password to preview it.".into(),
            );
            return;
        }
        Some(SecretBytes::from_string(typed))
    } else {
        None
    };

    let archive = match controller.open_backup(&bytes, password.as_ref()) {
        Ok(archive) => archive,
        Err(err) => {
            if matches!(err, AppError::Backup(BackupError::WrongPassword)) {
                ui.set_import_password(SharedString::new());
            }
            ui.set_import_error(err.to_string().into());
            return;
        }
    };
    let preview = match controller.preview_backup(&archive) {
        Ok(preview) => preview,
        Err(err) => {
            ui.set_import_error(err.to_string().into());
            return;
        }
    };
    drop(controller);

    ui.set_import_password(SharedString::new());
    ui.set_import_needs_password(info.encrypted);
    load_preview(win, ctx, archive, &preview);
}

fn load_preview(win: &MainWindow, ctx: &Ctx, archive: BackupArchive, preview: &ImportPreview) {
    let ui = win.global::<BackupUi>();
    let contents = archive.contents();

    let title = {
        let mut parts = Vec::new();
        if contents.hosts > 0 {
            parts.push(format!("{} server(s)", contents.hosts));
        }
        if contents.groups > 0 {
            parts.push(format!("{} group(s)", contents.groups));
        }
        if contents.keys > 0 {
            parts.push(format!("{} SSH key(s)", contents.keys));
        }
        if contents.profiles > 0 {
            parts.push(format!("{} profile(s)", contents.profiles));
        }
        if contents.snippets > 0 {
            parts.push(format!("{} snippet(s)", contents.snippets));
        }
        if contents.preferences {
            parts.push("settings".to_owned());
        }
        let kind = if contents.kind == ExportKind::Unknown {
            "Backup"
        } else {
            contents.kind.label()
        };
        if parts.is_empty() {
            kind.to_owned()
        } else {
            format!("{kind} · {}", parts.join(" · "))
        }
    };
    let details = format!(
        "Created {} by {} · {} · format v{}",
        format_unix_date(archive.info.created_at),
        if archive.info.generator.trim().is_empty() {
            "unknown app"
        } else {
            archive.info.generator.as_str()
        },
        if archive.info.encrypted {
            "encrypted (Argon2id + XChaCha20-Poly1305)"
        } else {
            "not encrypted"
        },
        archive.info.format_version
    );

    let hosts = preview
        .hosts
        .iter()
        .map(|p| {
            let mut subtitle = format!("{}@{}:{}", p.host.username, p.host.hostname, p.host.port);
            if let Some(g) = &p.group_name {
                subtitle.push_str(&format!(" · {g}"));
            }
            if let Some(k) = &p.key_name {
                subtitle.push_str(&format!(" · key {k}"));
            }
            let (badge, kind, allowed) = match &p.conflict {
                None => (String::new(), 0, vec![]),
                Some(HostConflict::SameId {
                    identical: true, ..
                }) => ("Already present".to_owned(), 1, vec![]),
                Some(HostConflict::SameId { existing, .. }) => (
                    format!("Duplicate ID · local “{}”", existing.name),
                    2,
                    vec![
                        ConflictResolution::Skip,
                        ConflictResolution::Overwrite,
                        ConflictResolution::KeepBoth,
                    ],
                ),
                Some(HostConflict::SameConfiguration { existing }) => (
                    format!("Duplicate server · local “{}”", existing.name),
                    2,
                    vec![
                        ConflictResolution::Skip,
                        ConflictResolution::Overwrite,
                        ConflictResolution::KeepBoth,
                    ],
                ),
            };
            ImportRow {
                id: p.host.id.clone(),
                title: p.host.name.clone(),
                subtitle,
                selected: true,
                badge,
                badge_kind: kind,
                allowed,
                resolution: ConflictResolution::Skip,
            }
        })
        .collect();

    let groups = preview
        .groups
        .iter()
        .map(|p| {
            let (badge, kind, allowed) = match &p.conflict {
                None => (String::new(), 0, vec![]),
                Some(GroupConflict::SameId {
                    identical: true, ..
                }) => ("Already present".to_owned(), 1, vec![]),
                Some(GroupConflict::SameId { existing, .. }) => (
                    format!("Duplicate ID · local “{}”", existing.name),
                    2,
                    vec![
                        ConflictResolution::Skip,
                        ConflictResolution::Overwrite,
                        ConflictResolution::KeepBoth,
                    ],
                ),
                Some(GroupConflict::SameName { .. }) => (
                    "Same name · merged".to_owned(),
                    1,
                    vec![
                        ConflictResolution::Skip,
                        ConflictResolution::Overwrite,
                        ConflictResolution::KeepBoth,
                    ],
                ),
            };
            ImportRow {
                id: p.group.id.clone(),
                title: p.group.name.clone(),
                subtitle: format!("{} server(s) in backup", p.member_count),
                selected: true,
                badge,
                badge_kind: kind,
                allowed,
                resolution: ConflictResolution::Skip,
            }
        })
        .collect();

    let keys = preview
        .keys
        .iter()
        .map(|p| {
            let mut subtitle = p.key.fingerprint.clone();
            if p.includes_private_key {
                subtitle.push_str(" · includes private key");
            } else if p.private_key_omitted {
                subtitle.push_str(" · public key only");
            }
            let (badge, kind, allowed) = match &p.conflict {
                None if p.includes_private_key => ("Private key".to_owned(), 3, vec![]),
                None => (String::new(), 0, vec![]),
                Some(KeyConflict::SameFingerprint { existing }) => (
                    format!("Already present · “{}”", existing.name),
                    1,
                    vec![ConflictResolution::Skip, ConflictResolution::Overwrite],
                ),
                Some(KeyConflict::SameIdDifferentKey { .. }) => (
                    "ID in use by another key".to_owned(),
                    2,
                    vec![ConflictResolution::Skip, ConflictResolution::KeepBoth],
                ),
            };
            ImportRow {
                id: p.key.id.clone(),
                title: p.key.name.clone(),
                subtitle,
                selected: true,
                badge,
                badge_kind: kind,
                allowed,
                resolution: ConflictResolution::Skip,
            }
        })
        .collect();

    let snippets = preview
        .snippets
        .iter()
        .map(|p| {
            let mut subtitle = if p.snippet.category.is_empty() {
                p.snippet.command.lines().next().unwrap_or("").to_owned()
            } else {
                format!(
                    "{} · {}",
                    p.snippet.category,
                    p.snippet.command.lines().next().unwrap_or("")
                )
            };
            if subtitle.chars().count() > 72 {
                subtitle = format!("{}…", subtitle.chars().take(71).collect::<String>());
            }
            let (badge, kind, allowed) = match &p.conflict {
                None => (String::new(), 0, vec![]),
                Some(SnippetConflict::SameId {
                    identical: true, ..
                }) => ("Already present".to_owned(), 1, vec![]),
                Some(SnippetConflict::SameId { existing, .. }) => (
                    format!("Duplicate ID · local “{}”", existing.name),
                    2,
                    vec![
                        ConflictResolution::Skip,
                        ConflictResolution::Overwrite,
                        ConflictResolution::KeepBoth,
                    ],
                ),
                Some(SnippetConflict::SameName { existing }) => (
                    format!("Same name · local “{}”", existing.name),
                    2,
                    vec![
                        ConflictResolution::Skip,
                        ConflictResolution::Overwrite,
                        ConflictResolution::KeepBoth,
                    ],
                ),
            };
            ImportRow {
                id: p.snippet.id.clone(),
                title: p.snippet.name.clone(),
                subtitle,
                selected: true,
                badge,
                badge_kind: kind,
                allowed,
                resolution: ConflictResolution::Skip,
            }
        })
        .collect();

    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    ui.set_import_title(title.into());
    ui.set_import_details(details.into());
    ui.set_import_warnings(preview.warnings.join(" ").into());
    ui.set_import_conflict_count(count(preview.conflict_count()));
    ui.set_import_profiles_count(count(preview.profiles.len()));
    ui.set_import_profiles_conflicts(count(
        preview
            .profiles
            .iter()
            .filter(|p| {
                matches!(
                    p.conflict,
                    Some(ProfileConflict::Existing {
                        identical: false,
                        ..
                    })
                )
            })
            .count(),
    ));
    ui.set_import_profiles(!preview.profiles.is_empty());
    ui.set_import_profiles_overwrite(false);
    ui.set_import_known_hosts_count(count(preview.known_hosts.len()));
    ui.set_import_known_hosts_conflicts(count(
        preview
            .known_hosts
            .iter()
            .filter(|k| k.conflicting_fingerprint.is_some())
            .count(),
    ));
    ui.set_import_known_hosts(!preview.known_hosts.is_empty());
    ui.set_import_has_settings(preview.settings.is_some());
    ui.set_import_settings_differ(preview.settings.as_ref().is_some_and(|s| s.differs));
    ui.set_import_settings(false);
    ui.set_import_private_key_count(count(
        preview
            .keys
            .iter()
            .filter(|k| k.includes_private_key)
            .count(),
    ));
    ui.set_import_private_keys(true);

    ctx.state.borrow_mut().loaded = Some(Loaded {
        archive,
        hosts,
        groups,
        keys,
        snippets,
    });
    ui.set_import_loaded(true);
    render_import_lists(win, &ctx.state.borrow());
}

fn render_import_lists(win: &MainWindow, state: &BackupUiState) {
    let ui = win.global::<BackupUi>();
    let Some(loaded) = &state.loaded else {
        return;
    };
    ui.set_import_hosts(ModelRc::new(VecModel::from(
        loaded.hosts.iter().map(pick_item).collect::<Vec<_>>(),
    )));
    ui.set_import_groups(ModelRc::new(VecModel::from(
        loaded.groups.iter().map(pick_item).collect::<Vec<_>>(),
    )));
    ui.set_import_keys(ModelRc::new(VecModel::from(
        loaded.keys.iter().map(pick_item).collect::<Vec<_>>(),
    )));
    ui.set_import_snippets(ModelRc::new(VecModel::from(
        loaded.snippets.iter().map(pick_item).collect::<Vec<_>>(),
    )));
}

fn build_selection(win: &MainWindow, loaded: &Loaded, confirmed: bool) -> RestoreSelection {
    let ui = win.global::<BackupUi>();
    let mut selection = RestoreSelection {
        import_private_keys: ui.get_import_private_keys(),
        known_hosts: ui.get_import_known_hosts(),
        settings: ui.get_import_settings(),
        profiles: ui.get_import_profiles(),
        profile_resolution: if ui.get_import_profiles_overwrite() {
            ConflictResolution::Overwrite
        } else {
            ConflictResolution::Skip
        },
        overwrite_confirmed: confirmed,
        ..RestoreSelection::default()
    };
    for row in loaded.hosts.iter().filter(|r| r.selected) {
        selection.hosts.insert(row.id.clone());
        selection
            .host_resolutions
            .insert(row.id.clone(), row.resolution);
    }
    for row in loaded.groups.iter().filter(|r| r.selected) {
        selection.groups.insert(row.id.clone());
        selection
            .group_resolutions
            .insert(row.id.clone(), row.resolution);
    }
    for row in loaded.keys.iter().filter(|r| r.selected) {
        selection.keys.insert(row.id.clone());
        selection
            .key_resolutions
            .insert(row.id.clone(), row.resolution);
    }
    for row in loaded.snippets.iter().filter(|r| r.selected) {
        selection.snippets.insert(row.id.clone());
        selection
            .snippet_resolutions
            .insert(row.id.clone(), row.resolution);
    }
    selection
}

fn restore_backup(win: &MainWindow, ctx: &Ctx, confirmed: bool) {
    let ui = win.global::<BackupUi>();
    ui.set_restore_error(SharedString::new());
    ui.set_restore_result(SharedString::new());

    let result = {
        let state = ctx.state.borrow();
        let Some(loaded) = &state.loaded else {
            ui.set_restore_error("Open a backup first.".into());
            return;
        };
        let selection = build_selection(win, loaded, confirmed);
        ctx.controller
            .borrow()
            .restore_backup(&loaded.archive, &selection)
    };

    match result {
        Ok(report) => {
            clear_pending_confirmation(win);
            let mut message = format!("Restore complete: {}.", report.summary());
            for warning in &report.warnings {
                message.push(' ');
                message.push_str(warning);
            }
            (ctx.on_data_changed)(win);
            refresh_export_lists(win, ctx);

            // Re-preview so badges reflect the new local state.
            let loaded = ctx.state.borrow_mut().loaded.take();
            if let Some(loaded) = loaded {
                let preview = ctx.controller.borrow().preview_backup(&loaded.archive);
                match preview {
                    Ok(preview) => load_preview(win, ctx, loaded.archive, &preview),
                    Err(_) => ctx.state.borrow_mut().loaded = Some(loaded),
                }
            }
            ui.set_restore_result(message.into());
            crate::show_toast(win, "Backup restored", 0);
        }
        Err(AppError::Backup(BackupError::ConfirmationRequired(what))) => {
            ui.set_restore_confirm_message(what.into());
            ui.set_restore_confirm_pending(true);
        }
        Err(err) => {
            clear_pending_confirmation(win);
            ui.set_restore_error(format!("Nothing was changed: {err}").into());
        }
    }
}

fn import_ssh_config(win: &MainWindow, ctx: &Ctx) {
    let ui = win.global::<BackupUi>();
    ui.set_ssh_config_error(SharedString::new());
    ui.set_ssh_config_result(SharedString::new());

    let raw_path = ui.get_ssh_config_path().to_string();
    if raw_path.trim().is_empty() {
        ui.set_ssh_config_error("Enter the path to an OpenSSH config file.".into());
        return;
    }
    let path = expand_path(&raw_path);
    let default_user = default_system_username();
    let parsed = match parse_ssh_config_file(&path, &default_user) {
        Ok(parsed) => parsed,
        Err(err) => {
            ui.set_ssh_config_error(err.into());
            return;
        }
    };

    if parsed.hosts.is_empty() {
        ui.set_ssh_config_result(
            format!(
                "No concrete Host entries were found in {}.",
                path.display()
            )
            .into(),
        );
        return;
    }

    let report = match ctx.controller.borrow().import_ssh_config_hosts(&parsed.hosts) {
        Ok(report) => report,
        Err(err) => {
            ui.set_ssh_config_error(format!("Import failed: {err}").into());
            return;
        }
    };

    let mut message = format!("SSH config import: {}.", report.summary());
    for warning in parsed.warnings.iter().chain(report.warnings.iter()) {
        message.push(' ');
        message.push_str(warning);
    }
    if report.imported > 0 || report.profiles_saved > 0 {
        (ctx.on_data_changed)(win);
        refresh_export_lists(win, ctx);
        crate::show_toast(
            win,
            &format!("Imported {} server(s) from SSH config", report.imported),
            0,
        );
    } else {
        crate::show_toast(win, "No new servers to import from SSH config", 1);
    }
    ui.set_ssh_config_result(message.into());
}
