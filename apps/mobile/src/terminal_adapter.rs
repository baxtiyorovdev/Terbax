//! Mobile Slint terminal adapter bridging `TerminalSessionManager` and
//! `MobileTerminalInputController` with incremental dirty-row updates,
//! soft keyboard sentinel input, sticky `Ctrl`/`Alt` modifiers, touch scrolling,
//! touch selection, and host-key verification prompts.

use crate::shell::with_shell;
use crate::ui::{MobileTabItem, MobileTerminalRowItem, MobileTerminalSpanItem, MobileWindow};
use app_core::{
    AppController, MobileSpecialKey, MobileTerminalInputController, TerminalNotifyFn,
    TerminalSessionId, TerminalSessionManager,
};
use slint::{Color, Model, ModelRc, SharedString, VecModel, Weak};
use ssh_core::{HostKeyDecision, HostKeyStatus, PendingHostKeyPrompt};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use terminal_core::{
    CursorStyle, KeyInputEncoder, KeyModifiers, RenderUpdate, RenderedRow, RenderedSpan, RgbColor,
    TerminalKeyAction, TerminalSize,
};

/// Sentinel zero-width space kept inside the mobile soft-keyboard `TextInput`
/// so soft-keyboard Backspace reliably produces an empty-string edit diff on
/// Android IMEs.
pub const SOFT_INPUT_SENTINEL: &str = "\u{200B}";

/// Mobile terminal adapter state bound to `MobileWindow`.
pub struct MobileTerminalAdapter {
    pub manager: TerminalSessionManager,
    pub input: MobileTerminalInputController,
    row_model: Rc<VecModel<MobileTerminalRowItem>>,
    rendered_session_id: Option<TerminalSessionId>,
    viewport_size: TerminalSize,
    pending_host_keys: VecDeque<PendingHostKeyPrompt>,
    active_host_key: Option<PendingHostKeyPrompt>,
}

impl std::fmt::Debug for MobileTerminalAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileTerminalAdapter")
            .field("manager", &self.manager)
            .field("viewport_size", &self.viewport_size)
            .field("pending_host_keys", &self.pending_host_keys.len())
            .finish_non_exhaustive()
    }
}

impl MobileTerminalAdapter {
    /// Creates a new mobile terminal adapter capped at `scrollback_limit`.
    #[must_use]
    pub fn new(scrollback_limit: usize) -> Self {
        Self {
            manager: TerminalSessionManager::new(scrollback_limit),
            input: MobileTerminalInputController::new(),
            row_model: Rc::new(VecModel::default()),
            rendered_session_id: None,
            viewport_size: TerminalSize::new(48, 24).unwrap_or_default(),
            pending_host_keys: VecDeque::new(),
            active_host_key: None,
        }
    }

    /// Binds the persistent `VecModel<MobileTerminalRowItem>` once to `window`.
    pub fn bind_row_model(&self, window: &MobileWindow) {
        window.set_terminal_rows(ModelRc::from(Rc::clone(&self.row_model)));
    }

    /// Returns the most recently measured mobile viewport grid dimensions.
    #[must_use]
    pub const fn viewport_size(&self) -> TerminalSize {
        self.viewport_size
    }

    /// Builds a coalesced UI wakeup notifier for background SSH session output.
    #[must_use]
    pub fn build_notifier(window_weak: Weak<MobileWindow>) -> TerminalNotifyFn {
        Arc::new(move |_session_id: &TerminalSessionId| {
            let win_weak = window_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = win_weak.upgrade() {
                    dispatch_ui_terminal_refresh(&win);
                }
            });
        })
    }

    /// Handles dynamic viewport resize (e.g. device rotation or soft keyboard open/close).
    pub fn handle_viewport_resize(&mut self, window: &MobileWindow, cols: i32, rows: i32) {
        let Ok(c) = u16::try_from(cols.clamp(16, 240)) else {
            return;
        };
        let Ok(r) = u16::try_from(rows.clamp(4, 120)) else {
            return;
        };
        let Ok(new_size) = TerminalSize::new(c, r) else {
            return;
        };
        if new_size == self.viewport_size {
            return;
        }
        self.viewport_size = new_size;
        if let Some(active) = self.manager.active_session() {
            active.resize(new_size);
        }
        self.sync_ui(window, false);
    }

    /// Synchronizes tabs, sticky modifiers, and incremental dirty rows to `window`.
    pub fn sync_ui(&mut self, window: &MobileWindow, force_full: bool) {
        window.set_terminal_ctrl_state(self.input.ctrl_state().ui_code());
        window.set_terminal_alt_state(self.input.alt_state().ui_code());
        window.set_terminal_selection_mode(self.input.selection_mode());

        let summaries = self.manager.summaries();
        let tab_items: Vec<MobileTabItem> = summaries
            .iter()
            .map(|s| MobileTabItem {
                id: s.id.0.clone().into(),
                label: s.title.clone().into(),
                endpoint: s.endpoint.clone().into(),
                status: s.status.ui_status_code(),
                status_label: s.status.label().into(),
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
            return;
        };

        let summary = active.summary();
        window.set_active_terminal_title(summary.title.into());
        window.set_active_terminal_endpoint(summary.endpoint.into());
        window.set_active_terminal_status(summary.status.ui_status_code());
        window.set_active_terminal_status_label(summary.status.label().into());

        let switched_tab = self.rendered_session_id.as_ref() != Some(active.id());
        if switched_tab {
            self.rendered_session_id = Some(active.id().clone());
            active.resize(self.viewport_size);
        }

        if let Some(update) = active.take_render_update(force_full || switched_tab) {
            self.apply_render_update(window, update);
        }
    }

    fn apply_render_update(&self, window: &MobileWindow, update: RenderUpdate) {
        let target_rows = usize::from(update.rows);
        let current_rows = self.row_model.row_count();

        if current_rows != target_rows || update.full_redraw {
            let mut rows = vec![MobileTerminalRowItem::default(); target_rows];
            for rendered in update.dirty_rows {
                let idx = usize::from(rendered.row_index);
                if idx < rows.len() {
                    rows[idx] = to_ui_row(rendered);
                }
            }
            self.row_model.set_vec(rows);
        } else {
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
        window.set_terminal_has_selection(update.has_selection);
    }

    /// Processes a press on the mobile special-key toolbar (`ESC`, `TAB`, `CTRL`, `ALT`, `^C`, `^D`, arrows).
    pub fn handle_special_key(&mut self, window: &MobileWindow, key_id: &str) {
        let Some(special) = MobileSpecialKey::from_id(key_id) else {
            return;
        };
        if let Some(active) = self.manager.active_session() {
            if let Some(bytes) = self.input.handle_special_key(special, &active) {
                active.send_bytes(bytes);
            }
        } else {
            match special {
                MobileSpecialKey::Ctrl => {
                    self.input.tap_ctrl();
                }
                MobileSpecialKey::Alt => {
                    self.input.tap_alt();
                }
                _ => {}
            }
        }
        window.set_terminal_ctrl_state(self.input.ctrl_state().ui_code());
        window.set_terminal_alt_state(self.input.alt_state().ui_code());
    }

    /// Handles text committed by the Android soft keyboard via the sentinel `TextInput`.
    pub fn handle_soft_input_edited(&mut self, window: &MobileWindow, raw_text: &str) {
        if raw_text == SOFT_INPUT_SENTINEL {
            return;
        }
        // Reset sentinel immediately so future keypresses and backspaces keep diffing cleanly.
        window.set_terminal_soft_input_buffer(SOFT_INPUT_SENTINEL.into());

        let Some(active) = self.manager.active_session() else {
            return;
        };

        if raw_text.is_empty() {
            // Sentinel was deleted -> user pressed Backspace on the soft keyboard!
            let bytes = self.input.encode_soft_backspace(&active);
            active.send_bytes(bytes);
        } else {
            let committed = raw_text
                .strip_prefix(SOFT_INPUT_SENTINEL)
                .or_else(|| raw_text.strip_suffix(SOFT_INPUT_SENTINEL))
                .unwrap_or(raw_text);
            if !committed.is_empty() {
                let bytes = self.input.encode_soft_keyboard_text(committed, &active);
                active.send_bytes(bytes);
            }
        }

        window.set_terminal_ctrl_state(self.input.ctrl_state().ui_code());
        window.set_terminal_alt_state(self.input.alt_state().ui_code());
    }

    /// Handles Return/Enter pressed on the mobile soft keyboard.
    pub fn handle_soft_input_enter(&mut self, window: &MobileWindow) {
        window.set_terminal_soft_input_buffer(SOFT_INPUT_SENTINEL.into());
        if let Some(active) = self.manager.active_session()
            && let Some(bytes) = self
                .input
                .handle_special_key(MobileSpecialKey::Enter, &active)
        {
            active.send_bytes(bytes);
        }
        window.set_terminal_ctrl_state(self.input.ctrl_state().ui_code());
        window.set_terminal_alt_state(self.input.alt_state().ui_code());
    }

    /// Handles optional hardware/Bluetooth keyboard shortcuts attached to a mobile device.
    pub fn handle_hardware_key(
        &mut self,
        window: &MobileWindow,
        controller: &AppController,
        text: &str,
        base_mods: KeyModifiers,
    ) -> Option<String> {
        let active = self.manager.active_session()?;
        let mods = self.input.effective_modifiers(base_mods);
        let action = if let Some(key) = KeyInputEncoder::from_slint_text(text) {
            active.encode_key(key, mods)
        } else {
            TerminalKeyAction::Ignore
        };
        if !matches!(action, TerminalKeyAction::Ignore) {
            self.input.clear_modifiers();
            window.set_terminal_ctrl_state(0);
            window.set_terminal_alt_state(0);
        }
        match action {
            TerminalKeyAction::SendBytes(bytes) => {
                active.send_bytes(bytes);
                None
            }
            TerminalKeyAction::Copy => self.copy_selection(controller),
            TerminalKeyAction::Paste => self.paste_clipboard(controller),
            TerminalKeyAction::ScrollPageUp => {
                active.scroll_up(usize::from(
                    self.viewport_size.rows.saturating_sub(2).max(1),
                ));
                self.sync_ui(window, false);
                None
            }
            TerminalKeyAction::ScrollPageDown => {
                active.scroll_down(usize::from(
                    self.viewport_size.rows.saturating_sub(2).max(1),
                ));
                self.sync_ui(window, false);
                None
            }
            _ => None,
        }
    }

    /// Copies currently selected terminal text to the mobile OS clipboard.
    pub fn copy_selection(&self, controller: &AppController) -> Option<String> {
        let active = self.manager.active_session()?;
        let selected = active.selected_text()?;
        if selected.is_empty() {
            return None;
        }
        match controller.services().clipboard.as_ref() {
            Some(clip) => match clip.write_text(&selected) {
                Ok(()) => Some("Copied selection to clipboard".to_owned()),
                Err(err) => Some(format!("Copy failed: {err}")),
            },
            None => Some("Clipboard service unavailable".to_owned()),
        }
    }

    /// Pastes text from the mobile OS clipboard into the active SSH PTY.
    pub fn paste_clipboard(&self, controller: &AppController) -> Option<String> {
        let active = self.manager.active_session()?;
        match controller.services().clipboard.as_ref() {
            Some(clip) => match clip.read_text() {
                Ok(Some(text)) if !text.is_empty() => {
                    active.send_paste(&text);
                    None
                }
                Ok(_) => Some("Clipboard is empty".to_owned()),
                Err(err) => Some(format!("Paste failed: {err}")),
            },
            None => Some("Clipboard service unavailable".to_owned()),
        }
    }

    /// Enqueues a host-key verification prompt and opens the modal if idle.
    pub fn enqueue_host_key_prompt(&mut self, window: &MobileWindow, prompt: PendingHostKeyPrompt) {
        self.pending_host_keys.push_back(prompt);
        if self.active_host_key.is_none() {
            self.present_next_host_key_prompt(window);
        }
    }

    /// Responds to the active host-key verification prompt (`accept = true` trusts & saves).
    pub fn respond_host_key_prompt(&mut self, window: &MobileWindow, accept: bool) {
        if let Some(prompt) = self.active_host_key.take() {
            let decision = if accept {
                HostKeyDecision::TrustAndRemember
            } else {
                HostKeyDecision::Reject
            };
            prompt.respond(decision);
        }
        self.present_next_host_key_prompt(window);
    }

    fn present_next_host_key_prompt(&mut self, window: &MobileWindow) {
        let Some(prompt) = self.pending_host_keys.pop_front() else {
            window.set_host_key_modal_open(false);
            return;
        };
        let warning = &prompt.request.warning;
        window.set_host_key_pattern(warning.host_pattern.clone().into());
        window.set_host_key_algorithm(warning.algorithm.clone().into());
        window.set_host_key_fingerprint(warning.presented_fingerprint.clone().into());
        window.set_host_key_warning(warning.message.clone().into());
        window.set_host_key_changed(matches!(warning.status, HostKeyStatus::Changed { .. }));
        window.set_host_key_modal_open(true);
        self.active_host_key = Some(prompt);
    }
}

fn to_ui_row(row: RenderedRow) -> MobileTerminalRowItem {
    let spans: Vec<MobileTerminalSpanItem> = row.spans.into_iter().map(to_ui_span).collect();
    MobileTerminalRowItem {
        spans: ModelRc::new(VecModel::from(spans)),
    }
}

fn to_ui_span(span: RenderedSpan) -> MobileTerminalSpanItem {
    MobileTerminalSpanItem {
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

// ============================================================================
// UI-Thread Dispatch Slot for Async SSH Output & Host Key Prompts
// ============================================================================

thread_local! {
    static UI_MOBILE_TERMINAL: RefCell<Option<Rc<RefCell<MobileTerminalAdapter>>>> =
        const { RefCell::new(None) };
}

/// Registers the UI-thread mobile terminal adapter for event-loop wakeups.
pub fn register_ui_terminal_adapter(adapter: Rc<RefCell<MobileTerminalAdapter>>) {
    UI_MOBILE_TERMINAL.with(|slot| {
        *slot.borrow_mut() = Some(adapter);
    });
}

/// Unregisters the UI-thread mobile terminal adapter on teardown.
pub fn unregister_ui_terminal_adapter() {
    UI_MOBILE_TERMINAL.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

/// Refreshes dirty terminal rows on the Slint UI thread.
pub fn dispatch_ui_terminal_refresh(window: &MobileWindow) {
    UI_MOBILE_TERMINAL.with(|slot| {
        if let Some(adapter) = slot.borrow().as_ref() {
            adapter.borrow_mut().sync_ui(window, false);
        }
    });
    with_shell(|shell| shell.report_active_sessions());
}

/// Enqueues an incoming SSH host-key verification prompt on the Slint UI thread.
pub fn dispatch_ui_host_key_prompt(window: &MobileWindow, prompt: PendingHostKeyPrompt) {
    UI_MOBILE_TERMINAL.with(|slot| {
        if let Some(adapter) = slot.borrow().as_ref() {
            adapter.borrow_mut().enqueue_host_key_prompt(window, prompt);
        }
    });
}
