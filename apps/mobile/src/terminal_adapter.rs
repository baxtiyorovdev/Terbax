//! Mobile Slint terminal adapter bridging `TerminalSessionManager` and
//! `MobileTerminalInputController` with incremental dirty-row updates,
//! soft keyboard sentinel input, sticky `Ctrl`/`Alt` modifiers, touch scrolling,
//! touch selection, and host-key verification prompts.

use crate::shell::with_shell;
use crate::ui::{
    MobileTabItem, MobileTerminalRowItem, MobileTerminalSpanItem, MobileWindow, TerminalSearchUi,
};
use app_core::{
    AppController, MobileSpecialKey, MobileTerminalInputController, TerminalNotifyFn,
    TerminalSessionId, TerminalSessionManager, TerminalSessionStatus,
};
use slint::{Color, ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use ssh_core::{HostKeyDecision, HostKeyStatus, PendingHostKeyPrompt};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use terminal_core::{
    CursorStyle, KeyInputEncoder, KeyModifiers, RenderUpdate, RenderedRow, RenderedSpan, RgbColor,
    SearchDirection, TerminalKeyAction, TerminalSize,
};

/// Zero-width spaces kept in front of the text in the soft-keyboard `TextInput`, so that
/// Backspace always has something to delete. Several of them, because a held Backspace can
/// delete the next one before the buffer is refilled.
pub const SOFT_INPUT_SENTINEL: &str =
    "\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}\u{200B}";
const SENTINEL_CHAR: char = '\u{200B}';
/// The buffer is refilled when fewer placeholder characters are left.
const SOFT_INPUT_MIN_SENTINELS: usize = 4;
/// The buffer is emptied when it gets longer than this many bytes.
const SOFT_INPUT_MAX_LEN: usize = 256;

/// What the soft keyboard changed: characters deleted at the end, then text added.
#[derive(Debug, PartialEq, Eq)]
struct SoftInputDelta {
    backspaces: usize,
    added: String,
}

impl SoftInputDelta {
    fn between(old: &str, new: &str) -> Self {
        let common: usize = old
            .chars()
            .zip(new.chars())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum();
        let added: String = new[common..]
            .chars()
            .filter(|&ch| ch != SENTINEL_CHAR)
            .collect();
        // Enter may replace the word being composed. It must not delete what was typed.
        let backspaces = if added.starts_with('\n') {
            0
        } else {
            old[common..].chars().count()
        };
        Self { backspaces, added }
    }
}

/// Copy of the soft-keyboard buffer as last sent to the terminal.
///
/// Keyboards compose whole words and may rewrite them (autocorrection, swiping), so the
/// terminal gets the difference between two states of the buffer instead of single keys.
#[derive(Debug)]
struct SoftInputMirror {
    text: String,
    composing: bool,
    /// The text before the last reset. The keyboard may still report changes to it.
    before_reset: Option<String>,
}

impl SoftInputMirror {
    fn new() -> Self {
        Self {
            text: SOFT_INPUT_SENTINEL.to_owned(),
            composing: false,
            before_reset: None,
        }
    }

    fn update(&mut self, text: &str, preedit: &str) -> SoftInputDelta {
        let current = format!("{text}{preedit}");
        self.composing = !preedit.is_empty();
        if current == self.text {
            return SoftInputDelta::between("", "");
        }
        let base = match self.before_reset.take() {
            Some(old) if current.starts_with(&old) => old,
            _ => std::mem::take(&mut self.text),
        };
        let delta = SoftInputDelta::between(&base, &current);
        self.text = current;
        delta
    }

    /// Changing the buffer while a word is being composed would confuse the keyboard.
    fn needs_reset(&self) -> bool {
        let sentinels = self
            .text
            .chars()
            .take_while(|&ch| ch == SENTINEL_CHAR)
            .count();
        !self.composing
            && (sentinels < SOFT_INPUT_MIN_SENTINELS
                || self.text.contains('\n')
                || self.text.len() > SOFT_INPUT_MAX_LEN)
    }

    fn reset(&mut self) {
        let old = std::mem::replace(&mut self.text, SOFT_INPUT_SENTINEL.to_owned());
        // Only text that cannot be typed again after the reset tells the two apart.
        self.before_reset = (old.contains('\n') || old.len() > SOFT_INPUT_MAX_LEN).then_some(old);
    }
}

/// Mobile terminal adapter state bound to `MobileWindow`.
pub struct MobileTerminalAdapter {
    pub manager: TerminalSessionManager,
    pub input: MobileTerminalInputController,
    row_model: Rc<VecModel<MobileTerminalRowItem>>,
    rendered_session_id: Option<TerminalSessionId>,
    viewport_size: TerminalSize,
    pending_host_keys: VecDeque<PendingHostKeyPrompt>,
    active_host_key: Option<PendingHostKeyPrompt>,
    soft_input: SoftInputMirror,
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
            soft_input: SoftInputMirror::new(),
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

        let matches = update.search.unwrap_or_default();
        let search = window.global::<TerminalSearchUi>();
        search.set_current(i32::try_from(matches.current).unwrap_or(i32::MAX));
        search.set_total(i32::try_from(matches.total).unwrap_or(i32::MAX));
        search.set_limited(matches.limited);
    }

    /// Searches the active tab for the text in the search bar, or ends the search if the bar
    /// is closed.
    pub fn update_search(&mut self, window: &MobileWindow) {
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
    pub fn search_step(&mut self, window: &MobileWindow, direction: SearchDirection) {
        if let Some(active) = self.manager.active_session() {
            active.search_step(direction);
            self.sync_ui(window, false);
        }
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

    /// Sends what changed in the soft-keyboard buffer: `text` is committed, `preedit` is the
    /// word still being composed.
    pub fn handle_soft_input(&mut self, window: &MobileWindow, text: &str, preedit: &str) {
        let delta = self.soft_input.update(text, preedit);
        if let Some(active) = self.manager.active_session() {
            for _ in 0..delta.backspaces {
                active.send_bytes(self.input.encode_soft_backspace(&active));
            }
            if !delta.added.is_empty() {
                let bytes = self.input.encode_soft_keyboard_text(&delta.added, &active);
                active.send_bytes(bytes);
            }
        }
        window.set_terminal_ctrl_state(self.input.ctrl_state().ui_code());
        window.set_terminal_alt_state(self.input.alt_state().ui_code());

        if self.soft_input.needs_reset() {
            // Later, because Slint is still applying this change to the input.
            let window = window.as_weak();
            slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                if let Some(window) = window.upgrade() {
                    with_ui_terminal_adapter(|adapter| adapter.reset_soft_input(&window));
                }
            });
        }
    }

    fn reset_soft_input(&mut self, window: &MobileWindow) {
        if self.soft_input.needs_reset() {
            self.soft_input.reset();
            window.set_terminal_soft_input_buffer(SOFT_INPUT_SENTINEL.into());
            let resets = window.get_terminal_soft_input_resets();
            window.set_terminal_soft_input_resets(resets.wrapping_add(1));
        }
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

fn with_ui_terminal_adapter(f: impl FnOnce(&mut MobileTerminalAdapter)) {
    UI_MOBILE_TERMINAL.with(|slot| {
        if let Some(adapter) = slot.borrow().as_ref() {
            f(&mut adapter.borrow_mut());
        }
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

#[cfg(test)]
mod tests {
    use super::{SOFT_INPUT_SENTINEL, SoftInputMirror};

    /// Feeds buffer states behind the placeholder and returns what the terminal receives,
    /// with `<` for Backspace.
    fn typed(states: &[(&str, &str)]) -> String {
        let mut mirror = SoftInputMirror::new();
        let mut out = String::new();
        for (text, preedit) in states {
            let delta = mirror.update(&format!("{SOFT_INPUT_SENTINEL}{text}"), preedit);
            out.push_str(&"<".repeat(delta.backspaces));
            out.push_str(&delta.added);
        }
        out
    }

    #[test]
    fn composed_words_are_sent_letter_by_letter() {
        assert_eq!(
            typed(&[("", "l"), ("", "ls"), ("ls", ""), ("ls ", "")]),
            "ls "
        );
        assert_eq!(typed(&[("", "д"), ("", "до"), ("", "д"), ("", "")]), "до<<");
    }

    #[test]
    fn a_corrected_word_replaces_only_its_end() {
        assert_eq!(typed(&[("", "gti"), ("git ", "")]), "gti<<it ");
    }

    #[test]
    fn repeated_reports_send_nothing() {
        assert_eq!(typed(&[("", "a"), ("", "a"), ("a", ""), ("a", "")]), "a");
    }

    #[test]
    fn enter_never_deletes_the_composed_word() {
        assert_eq!(typed(&[("", "ls"), ("\n", "")]), "ls\n");
        assert_eq!(typed(&[("", "ls"), ("ls\n", "")]), "ls\n");
    }

    #[test]
    fn backspace_works_on_an_empty_line() {
        let mut mirror = SoftInputMirror::new();
        let mut left = SOFT_INPUT_SENTINEL.to_owned();
        for _ in 0..5 {
            left.pop();
            assert_eq!(mirror.update(&left, "").backspaces, 1);
        }
        assert!(mirror.needs_reset());
        mirror.reset();
        assert!(!mirror.needs_reset());
        assert_eq!(mirror.update(SOFT_INPUT_SENTINEL, "").backspaces, 0);
    }

    #[test]
    fn a_late_change_after_enter_does_not_repeat_the_command() {
        let mut mirror = SoftInputMirror::new();
        let sent = format!("{SOFT_INPUT_SENTINEL}ls\n");
        mirror.update(&sent, "");
        mirror.reset();
        assert_eq!(mirror.update(SOFT_INPUT_SENTINEL, "").added, "");
        assert_eq!(mirror.update(&sent, "p").added, "p");

        let mut mirror = SoftInputMirror::new();
        mirror.update(&sent, "");
        mirror.reset();
        assert_eq!(mirror.update(SOFT_INPUT_SENTINEL, "ls").added, "ls");
    }
}
