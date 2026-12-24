//! Slint UI adapter for the interactive SSH terminal emulator.
//!
//! Keeps Slint rendering strictly separated from SSH transport and VT parsing:
//! - Maintains a persistent `VecModel<TerminalRowItem>` so only dirty rows returned by
//!   `terminal_core::RenderUpdate` are patched via `set_row_data`.
//! - Uses event-driven `slint::invoke_from_event_loop` wakeups (coalesced per batch)
//!   with zero high-frequency UI polling.

use crate::ui::{MainWindow, TabItem, TerminalRowItem, TerminalSearchUi, TerminalSpanItem};
use app_core::{
    AppController, InteractiveTerminalSession, TerminalNotifyFn, TerminalSessionId,
    TerminalSessionManager, TerminalSessionStatus,
};
use slint::{Color, ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use ssh_core::{HostKeyDecision, HostKeyStatus, PendingHostKeyPrompt};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use terminal_core::{
    CursorStyle, KeyInputEncoder, KeyModifiers, RenderUpdate, RenderedRow, RenderedSpan, RgbColor,
    SearchDirection, TerminalKey, TerminalKeyAction, TerminalSize,
};

/// Curated monospace font families available in the quick font switcher.
pub const TERMINAL_FONTS: [&str; 5] = [
    "JetBrains Mono",
    "Consolas",
    "Cascadia Mono",
    "Fira Code",
    "Courier New",
];

/// Minimum and maximum interactive terminal font sizes in pixels.
pub const MIN_TERMINAL_FONT_SIZE: u16 = 8;
pub const MAX_TERMINAL_FONT_SIZE: u16 = 32;
pub const DEFAULT_TERMINAL_FONT_SIZE: u16 = 13;

/// Desktop Slint adapter state coordinating live interactive terminal tabs,
/// incremental dirty-row model patching, and pending SSH host-key prompts.
pub struct DesktopTerminalAdapter {
    pub manager: TerminalSessionManager,
    /// Persistent Slint row model for the currently displayed terminal tab.
    row_model: Rc<VecModel<TerminalRowItem>>,
    /// ID of the tab currently bound to `row_model` (triggers full redraw on tab switch).
    rendered_session_id: Option<TerminalSessionId>,
    /// Last measured viewport grid dimensions from Slint.
    viewport_size: TerminalSize,
    /// Pending host-key verification prompts awaiting explicit user confirmation.
    pending_host_keys: VecDeque<PendingHostKeyPrompt>,
    /// Active prompt currently displayed in `HostKeyVerifyDialog`.
    active_host_key: Option<PendingHostKeyPrompt>,
}

impl std::fmt::Debug for DesktopTerminalAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopTerminalAdapter")
            .field("manager", &self.manager)
            .field("viewport_size", &self.viewport_size)
            .field("rendered_session_id", &self.rendered_session_id)
            .field("pending_host_keys", &self.pending_host_keys.len())
            .finish_non_exhaustive()
    }
}

impl DesktopTerminalAdapter {
    /// Initializes the terminal adapter with persisted scrollback limit from `AppSettings`.
    #[must_use]
    pub fn new(scrollback_limit: usize) -> Self {
        Self {
            manager: TerminalSessionManager::new(scrollback_limit),
            row_model: Rc::new(VecModel::default()),
            rendered_session_id: None,
            viewport_size: TerminalSize::default(),
            pending_host_keys: VecDeque::new(),
            active_host_key: None,
        }
    }

    /// Binds the persistent `VecModel<TerminalRowItem>` once to `window`.
    pub fn bind_row_model(&self, window: &MainWindow) {
        window.set_terminal_rows(ModelRc::from(Rc::clone(&self.row_model)));
    }

    /// Returns the most recently measured viewport [`TerminalSize`].
    #[must_use]
    pub const fn viewport_size(&self) -> TerminalSize {
        self.viewport_size
    }

    /// Builds an event-driven [`TerminalNotifyFn`] that coalesces updates onto the Slint UI loop.
    #[must_use]
    pub fn build_notifier(
        window_weak: Weak<MainWindow>,
        adapter: Rc<RefCell<Self>>,
    ) -> TerminalNotifyFn {
        // Slint's Weak<MainWindow> is Send + Sync; invoke_from_event_loop runs on the UI thread.
        // We store a thread-safe wakeup that upgrades MainWindow on the UI thread and drives sync.
        // Because `Rc<RefCell<Self>>` is UI-thread-only, we route through a thread-local hook
        // or store the adapter in a UI-thread channel? Wait: Slint callbacks run on the UI thread,
        // and `invoke_from_event_loop` takes `FnOnce() + Send`. So we hold a UI-thread slot!
        let _ = adapter;
        Arc::new(move |_session_id: &TerminalSessionId| {
            let win_weak = window_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = win_weak.upgrade() {
                    dispatch_ui_terminal_refresh(&win);
                }
            });
        })
    }

    /// Updates viewport dimensions when the Slint terminal container or font size resizes.
    pub fn handle_viewport_resize(&mut self, window: &MainWindow, cols: i32, rows: i32) {
        let Ok(c) = u16::try_from(cols.clamp(10, 500)) else {
            return;
        };
        let Ok(r) = u16::try_from(rows.clamp(4, 200)) else {
            return;
        };
        let Ok(new_size) = TerminalSize::new(c, r) else {
            return;
        };
        if new_size == self.viewport_size {
            return;
        }
        self.viewport_size = new_size;
        window.set_default_terminal_size(format!("{}x{}", new_size.cols, new_size.rows).into());
        if let Some(active) = self.manager.active_session() {
            active.resize(new_size);
        }
        self.sync_ui(window, false);
    }

    /// Synchronizes tab bar metadata, toolbar status, and incremental dirty rows to `window`.
    pub fn sync_ui(&mut self, window: &MainWindow, force_full: bool) {
        let summaries = self.manager.summaries();
        let tab_items: Vec<TabItem> = summaries
            .iter()
            .map(|s| TabItem {
                id: s.id.0.clone().into(),
                label: s.title.clone().into(),
                subtitle: s.endpoint.clone().into(),
                status: s.status.ui_status_code(),
                closable: true,
            })
            .collect();

        window.set_terminal_tabs(ModelRc::new(VecModel::from(tab_items)));
        window.set_active_terminal_tab(i32::try_from(self.manager.active_index()).unwrap_or(0));

        let Some(active) = self.manager.active_session() else {
            self.rendered_session_id = None;
            self.row_model.set_vec(Vec::new());
            window.set_active_terminal_title("".into());
            window.set_active_terminal_endpoint("".into());
            window.set_active_terminal_status(0);
            window.set_active_terminal_status_label("No active session".into());
            window.set_terminal_cursor_visible(false);
            window.set_terminal_scroll_offset(0);
            window.set_terminal_scrollback_len(0);
            window.set_terminal_has_selection(false);
            window.set_terminal_mouse_reporting(false);
            window.set_active_terminal_reconnecting(false);
            window.global::<TerminalSearchUi>().set_open(false);
            return;
        };

        let summary = active.summary();
        window.set_active_terminal_title(summary.title.into());
        window.set_active_terminal_endpoint(summary.endpoint.into());
        window.set_active_terminal_status(summary.status.ui_status_code());
        window.set_active_terminal_status_label(summary.status.label().into());
        window.set_active_terminal_reconnecting(matches!(
            summary.status,
            TerminalSessionStatus::Reconnecting(_)
        ));
        window.set_terminal_mouse_reporting(active.mouse_reporting());
        window.set_default_terminal_size(
            format!("{}x{}", summary.size.cols, summary.size.rows).into(),
        );

        let switched_tab = self.rendered_session_id.as_ref() != Some(active.id());
        if switched_tab {
            let previous = self.rendered_session_id.replace(active.id().clone());
            let search = window.global::<TerminalSearchUi>();
            if search.get_open() {
                // The search moves to the new tab, but does not scroll it.
                if let Some(previous) = previous.and_then(|id| self.manager.get(&id)) {
                    previous.set_search("", false, false);
                }
                active.set_search(&search.get_query(), search.get_case_sensitive(), false);
            }
            // Ensure newly selected tab matches current viewport dimensions.
            active.resize(self.viewport_size);
        }

        if let Some(update) = active.take_render_update(force_full || switched_tab) {
            self.apply_render_update(window, update);
        }
    }

    fn apply_render_update(&self, window: &MainWindow, update: RenderUpdate) {
        let target_rows = usize::from(update.rows);
        let current_rows = self.row_model.row_count();

        if current_rows != target_rows || update.full_redraw {
            let mut rows = vec![TerminalRowItem::default(); target_rows];
            for rendered in update.dirty_rows {
                let idx = usize::from(rendered.row_index);
                if idx < rows.len() {
                    rows[idx] = to_ui_row(rendered);
                }
            }
            self.row_model.set_vec(rows);
        } else {
            // Incremental update: ONLY patch dirty rows — untouched rows are never rebuilt!
            for rendered in update.dirty_rows {
                let idx = usize::from(rendered.row_index);
                if idx < current_rows {
                    self.row_model.set_row_data(idx, to_ui_row(rendered));
                }
            }
        }

        window.set_terminal_grid_cols(i32::from(update.cols));
        window.set_terminal_grid_rows(i32::from(update.rows));
        window.set_terminal_cursor_visible(update.cursor.visible);
        window.set_terminal_cursor_col(i32::from(update.cursor.col));
        window.set_terminal_cursor_row(i32::from(update.cursor.row));
        window.set_terminal_cursor_style(match update.cursor.style {
            CursorStyle::Block => 0,
            CursorStyle::Underline => 1,
            CursorStyle::Bar => 2,
        });
        let mut cursor_buf = [0u8; 4];
        let cursor_str = update.cursor.cell_char.encode_utf8(&mut cursor_buf);
        window.set_terminal_cursor_char(SharedString::from(&*cursor_str));
        window.set_terminal_cursor_bg(rgb_to_slint_color(update.cursor.bg));
        window.set_terminal_cursor_fg(rgb_to_slint_color(update.cursor.fg));

        window.set_terminal_scroll_offset(i32::try_from(update.scroll_offset).unwrap_or(0));
        window.set_terminal_scrollback_len(i32::try_from(update.scrollback_len).unwrap_or(0));
        window
            .set_terminal_scrollback_limit(i32::try_from(update.scrollback_limit).unwrap_or(5000));
        window.set_terminal_has_selection(update.has_selection);

        let matches = update.search.unwrap_or_default();
        let search = window.global::<TerminalSearchUi>();
        search.set_current(i32::try_from(matches.current).unwrap_or(i32::MAX));
        search.set_total(i32::try_from(matches.total).unwrap_or(i32::MAX));
        search.set_limited(matches.limited);
    }

    /// Searches the active tab for the text in the search bar, or ends the search if the bar
    /// is closed.
    pub fn update_search(&mut self, window: &MainWindow) {
        let search = window.global::<TerminalSearchUi>();
        let query = if search.get_open() {
            search.get_query()
        } else {
            SharedString::default()
        };
        if let Some(active) = self.manager.active_session() {
            active.set_search(&query, search.get_case_sensitive(), true);
            self.sync_ui(window, false);
        }
    }

    /// Goes to the next match in the active tab.
    pub fn search_step(&mut self, window: &MainWindow, direction: SearchDirection) {
        if let Some(active) = self.manager.active_session() {
            active.search_step(direction);
            self.sync_ui(window, false);
        }
    }

    /// Processes a keyboard event from Slint's `FocusScope` and executes the encoded action.
    pub fn handle_key_event(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
        text: &str,
        modifiers: KeyModifiers,
    ) -> Option<String> {
        let active = self.manager.active_session()?;

        let action = if let Some(key) = KeyInputEncoder::from_slint_text(text) {
            active.encode_key(key, modifiers)
        } else if text.chars().count() > 1 && !modifiers.ctrl && !modifiers.alt && !modifiers.meta {
            // Multi-character IME composition text
            TerminalKeyAction::SendBytes(text.as_bytes().to_vec())
        } else {
            TerminalKeyAction::Ignore
        };

        match action {
            TerminalKeyAction::SendBytes(bytes) => {
                active.clear_selection();
                active.send_bytes(bytes);
                self.sync_ui(window, false);
                None
            }
            TerminalKeyAction::Copy => self.copy_active_selection(controller),
            TerminalKeyAction::Paste => self.paste_into_active(window, controller),
            TerminalKeyAction::ScrollPageUp => {
                let page = usize::from(self.viewport_size.rows.saturating_sub(2).max(1));
                active.scroll_up(page);
                self.sync_ui(window, false);
                None
            }
            TerminalKeyAction::ScrollPageDown => {
                let page = usize::from(self.viewport_size.rows.saturating_sub(2).max(1));
                active.scroll_down(page);
                self.sync_ui(window, false);
                None
            }
            TerminalKeyAction::ZoomIn => self.adjust_font_size(window, controller, 1),
            TerminalKeyAction::ZoomOut => self.adjust_font_size(window, controller, -1),
            TerminalKeyAction::ZoomReset => {
                self.set_font_size(window, controller, DEFAULT_TERMINAL_FONT_SIZE)
            }
            TerminalKeyAction::Ignore => None,
        }
    }

    /// Sends a touch accessory key press (compact/mobile bar) as real VT escape bytes.
    pub fn handle_touch_key(&mut self, window: &MainWindow, label: &str) {
        let Some(active) = self.manager.active_session() else {
            return;
        };
        let action = match label {
            "ESC" => active.encode_key(TerminalKey::Escape, KeyModifiers::NONE),
            "TAB" => active.encode_key(TerminalKey::Tab, KeyModifiers::NONE),
            "^C" => active.encode_key(
                TerminalKey::Char('c'),
                KeyModifiers {
                    ctrl: true,
                    ..KeyModifiers::NONE
                },
            ),
            "^D" => active.encode_key(
                TerminalKey::Char('d'),
                KeyModifiers {
                    ctrl: true,
                    ..KeyModifiers::NONE
                },
            ),
            "↑" => active.encode_key(TerminalKey::Up, KeyModifiers::NONE),
            "↓" => active.encode_key(TerminalKey::Down, KeyModifiers::NONE),
            "←" => active.encode_key(TerminalKey::Left, KeyModifiers::NONE),
            "→" => active.encode_key(TerminalKey::Right, KeyModifiers::NONE),
            "HOME" => active.encode_key(TerminalKey::Home, KeyModifiers::NONE),
            "END" => active.encode_key(TerminalKey::End, KeyModifiers::NONE),
            _ => TerminalKeyAction::Ignore,
        };
        if let TerminalKeyAction::SendBytes(bytes) = action {
            active.send_bytes(bytes);
            self.sync_ui(window, false);
        }
    }

    /// Copies the active terminal selection (if any) to the OS clipboard.
    pub fn copy_active_selection(&self, controller: &AppController) -> Option<String> {
        let active = self.manager.active_session()?;
        let selected = active.selected_text()?;
        match controller.copy_to_clipboard(&selected) {
            Ok(()) => Some("Copied selection to clipboard".to_owned()),
            Err(err) => Some(format!("Copy failed: {err}")),
        }
    }

    /// Reads text from the OS clipboard and pastes it into the active SSH PTY.
    pub fn paste_into_active(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
    ) -> Option<String> {
        let active = self.manager.active_session()?;
        match controller.read_from_clipboard() {
            Ok(Some(text)) if !text.is_empty() => {
                active.clear_selection();
                active.send_paste(&text);
                self.sync_ui(window, false);
                None
            }
            Ok(_) => None,
            Err(err) => Some(format!("Paste failed: {err}")),
        }
    }

    /// Cycles to the next monospace font family and persists it in `AppSettings`.
    pub fn cycle_font_family(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
    ) -> Option<String> {
        let current = window.get_terminal_font_family().to_string();
        let next_idx = TERMINAL_FONTS
            .iter()
            .position(|f| *f == current)
            .map_or(0, |i| (i + 1) % TERMINAL_FONTS.len());
        self.set_font_family(window, controller, TERMINAL_FONTS[next_idx])
    }

    /// Updates and persists the terminal font family.
    pub fn set_font_family(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
        font_family: &str,
    ) -> Option<String> {
        let trimmed = font_family.trim();
        if trimmed.is_empty() {
            return None;
        }
        window.set_terminal_font_family(trimmed.into());
        if let Ok(mut settings) = controller.load_settings() {
            settings.terminal_font = trimmed.to_owned();
            let _ = controller.save_settings(&settings);
        }
        self.sync_ui(window, true);
        Some(format!("Terminal font set to {trimmed}"))
    }

    /// Adjusts terminal font size by `delta` pixels and persists it in `AppSettings`.
    pub fn adjust_font_size(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
        delta: i32,
    ) -> Option<String> {
        let current = window.get_terminal_font_size();
        let next = (current + delta).clamp(
            i32::from(MIN_TERMINAL_FONT_SIZE),
            i32::from(MAX_TERMINAL_FONT_SIZE),
        );
        if next == current {
            return None;
        }
        let next_u16 = u16::try_from(next).unwrap_or(DEFAULT_TERMINAL_FONT_SIZE);
        self.set_font_size(window, controller, next_u16)
    }

    /// Sets terminal font size to `size` pixels and persists it in `AppSettings`.
    pub fn set_font_size(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
        size: u16,
    ) -> Option<String> {
        let clamped = size.clamp(MIN_TERMINAL_FONT_SIZE, MAX_TERMINAL_FONT_SIZE);
        window.set_terminal_font_size(i32::from(clamped));
        if let Ok(mut settings) = controller.load_settings() {
            settings.terminal_font_size = clamped;
            let _ = controller.save_settings(&settings);
        }
        self.sync_ui(window, true);
        Some(format!("Terminal font size set to {clamped}px"))
    }

    /// Updates and persists the bounded scrollback limit across all open tabs.
    pub fn set_scrollback_limit(
        &mut self,
        window: &MainWindow,
        controller: &AppController,
        limit: u32,
    ) -> Option<String> {
        let clamped = limit.clamp(100, 1_000_000);
        self.manager.set_scrollback_limit(clamped as usize);
        window.set_terminal_scrollback_limit(i32::try_from(clamped).unwrap_or(5000));
        if let Ok(mut settings) = controller.load_settings() {
            settings.scrollback_limit = clamped;
            let _ = controller.save_settings(&settings);
        }
        self.sync_ui(window, false);
        Some(format!("Terminal scrollback limit set to {clamped} lines"))
    }

    /// Queues an incoming SSH host-key verification prompt and shows the modal if idle.
    pub fn enqueue_host_key_prompt(&mut self, window: &MainWindow, prompt: PendingHostKeyPrompt) {
        self.pending_host_keys.push_back(prompt);
        if self.active_host_key.is_none() {
            self.present_next_host_key_prompt(window);
        }
    }

    /// Resolves the currently displayed SSH host-key verification prompt (`0`=Reject, `1`=Once, `2`=Save).
    pub fn resolve_host_key_decision(&mut self, window: &MainWindow, decision_code: i32) {
        if let Some(prompt) = self.active_host_key.take() {
            let decision = match decision_code {
                1 => HostKeyDecision::TrustOnce,
                2 => HostKeyDecision::TrustAndRemember,
                _ => HostKeyDecision::Reject,
            };
            prompt.respond(decision);
        }
        window.set_host_key_modal_open(false);
        self.present_next_host_key_prompt(window);
    }

    fn present_next_host_key_prompt(&mut self, window: &MainWindow) {
        let Some(prompt) = self.pending_host_keys.pop_front() else {
            return;
        };
        let req = &prompt.request;
        let warning = &req.warning;
        let changed = matches!(warning.status, HostKeyStatus::Changed { .. });
        let expected_fp = warning.expected_fingerprint.clone().unwrap_or_default();
        window.set_host_key_pattern(warning.host_pattern.clone().into());
        window.set_host_key_algorithm(warning.algorithm.clone().into());
        window.set_host_key_fingerprint(warning.presented_fingerprint.clone().into());
        window.set_host_key_expected_fingerprint(expected_fp.into());
        window.set_host_key_warning_message(warning.message.clone().into());
        window.set_host_key_changed(changed);
        window.set_host_key_modal_open(true);
        self.active_host_key = Some(prompt);
    }

    /// Convenience accessor for the active interactive terminal session.
    #[must_use]
    pub fn active_session(&self) -> Option<Arc<InteractiveTerminalSession>> {
        self.manager.active_session()
    }
}

thread_local! {
    static UI_TERMINAL_ADAPTER: RefCell<Option<Rc<RefCell<DesktopTerminalAdapter>>>> = const { RefCell::new(None) };
}

/// Registers the UI-thread terminal adapter so coalesced `invoke_from_event_loop`
/// notifications can incrementally flush dirty terminal rows without polling.
pub fn register_ui_terminal_adapter(adapter: Rc<RefCell<DesktopTerminalAdapter>>) {
    UI_TERMINAL_ADAPTER.with(|slot| {
        *slot.borrow_mut() = Some(adapter);
    });
}

/// Unregisters the UI-thread terminal adapter on window shutdown.
pub fn unregister_ui_terminal_adapter() {
    UI_TERMINAL_ADAPTER.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

fn dispatch_ui_terminal_refresh(window: &MainWindow) {
    UI_TERMINAL_ADAPTER.with(|slot| {
        if let Some(adapter) = slot.borrow().as_ref()
            && let Ok(mut guard) = adapter.try_borrow_mut()
        {
            guard.sync_ui(window, false);
        }
    });
    crate::server_adapter::dispatch_ui_server_refresh(window);
}

/// Delivers a host-key verification prompt from Tokio onto the UI thread modal.
pub fn dispatch_ui_host_key_prompt(window: &MainWindow, prompt: PendingHostKeyPrompt) {
    UI_TERMINAL_ADAPTER.with(|slot| {
        if let Some(adapter) = slot.borrow().as_ref()
            && let Ok(mut guard) = adapter.try_borrow_mut()
        {
            guard.enqueue_host_key_prompt(window, prompt);
        } else {
            prompt.respond(HostKeyDecision::Reject);
        }
    });
}

fn to_ui_row(row: RenderedRow) -> TerminalRowItem {
    let spans: Vec<TerminalSpanItem> = row.spans.into_iter().map(to_ui_span).collect();
    TerminalRowItem {
        spans: ModelRc::new(VecModel::from(spans)),
    }
}

fn to_ui_span(span: RenderedSpan) -> TerminalSpanItem {
    TerminalSpanItem {
        text: span.text.into(),
        start_col: i32::from(span.start_col),
        col_len: i32::from(span.col_len),
        fg: rgb_to_slint_color(span.fg),
        bg: rgb_to_slint_color(span.bg),
        has_bg: span.has_bg,
        bold: span.bold,
        italic: span.italic,
        underline: span.underline,
        strikethrough: span.strikethrough,
    }
}

fn rgb_to_slint_color(rgb: RgbColor) -> Color {
    Color::from_rgb_u8(rgb.r, rgb.g, rgb.b)
}
