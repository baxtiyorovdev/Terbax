//! Touch-first mobile terminal input state machine and viewport resize math.
//!
//! Designed for Android devices where no hardware keyboard is assumed:
//! - Sticky one-shot / locked `Ctrl` and `Alt` modifier toggles
//! - Special key toolbar encoding (`Esc`, `Tab`, `Ctrl+C`, `Ctrl+D`, arrows, etc.)
//!   delegated through `terminal-core`'s VT100/xterm `KeyInputEncoder`
//! - Native soft keyboard UTF-8 / IME text commit handling
//! - Dynamic terminal grid recalculation when the soft keyboard opens or closes

use crate::terminal_session::InteractiveTerminalSession;
use platform::SoftKeyboardMetrics;
use terminal_core::{KeyModifiers, TerminalKey, TerminalKeyAction, TerminalSize};

/// Sticky modifier toggle state for touch keyboards (`Ctrl` and `Alt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StickyModifierState {
    /// Modifier inactive.
    #[default]
    Off,
    /// Modifier armed for the next key press, then automatically returns to [`Self::Off`].
    OneShot,
    /// Modifier locked on until explicitly tapped again.
    Locked,
}

impl StickyModifierState {
    /// Returns `true` when the modifier applies to the next key event.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Cycles `Off -> OneShot -> Locked -> Off` on repeated taps.
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::Off => Self::OneShot,
            Self::OneShot => Self::Locked,
            Self::Locked => Self::Off,
        }
    }

    /// Consumes a single key press (`OneShot` resets to `Off`; `Locked` stays `Locked`).
    #[must_use]
    pub const fn consume(self) -> Self {
        match self {
            Self::OneShot => Self::Off,
            other => other,
        }
    }

    /// Numeric UI state code (`0` = off, `1` = one-shot, `2` = locked).
    #[must_use]
    pub const fn ui_code(self) -> i32 {
        match self {
            Self::Off => 0,
            Self::OneShot => 1,
            Self::Locked => 2,
        }
    }
}

/// Special touch-toolbar keys exposed above the mobile soft keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobileSpecialKey {
    /// Escape (`0x1B`).
    Escape,
    /// Tab (`0x09`).
    Tab,
    /// Sticky `Ctrl` modifier toggle.
    Ctrl,
    /// Sticky `Alt` modifier toggle.
    Alt,
    /// Direct interrupt shortcut (`Ctrl+C`, `0x03`).
    CtrlC,
    /// Direct EOF shortcut (`Ctrl+D`, `0x04`).
    CtrlD,
    /// Arrow Up (honors VT application cursor mode).
    Up,
    /// Arrow Down (honors VT application cursor mode).
    Down,
    /// Arrow Left (honors VT application cursor mode).
    Left,
    /// Arrow Right (honors VT application cursor mode).
    Right,
    /// Home key.
    Home,
    /// End key.
    End,
    /// Page Up.
    PageUp,
    /// Page Down.
    PageDown,
    /// Literal pipe `|`.
    Pipe,
    /// Literal forward slash `/`.
    Slash,
    /// Literal dash `-`.
    Dash,
    /// Literal tilde `~`.
    Tilde,
    /// Literal backslash `\`.
    Backslash,
    /// Return / Enter (`\r` or `\r\n` depending on LNM).
    Enter,
    /// Backspace (`0x7F` or `0x08` with Ctrl).
    Backspace,
}

impl MobileSpecialKey {
    /// Parses a toolbar action identifier emitted from Slint mobile UI.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_uppercase().as_str() {
            "ESC" | "ESCAPE" => Some(Self::Escape),
            "TAB" => Some(Self::Tab),
            "CTRL" => Some(Self::Ctrl),
            "ALT" => Some(Self::Alt),
            "^C" | "CTRL+C" | "CTRL-C" => Some(Self::CtrlC),
            "^D" | "CTRL+D" | "CTRL-D" => Some(Self::CtrlD),
            "UP" | "↑" => Some(Self::Up),
            "DOWN" | "↓" => Some(Self::Down),
            "LEFT" | "←" => Some(Self::Left),
            "RIGHT" | "→" => Some(Self::Right),
            "HOME" => Some(Self::Home),
            "END" => Some(Self::End),
            "PGUP" | "PAGEUP" => Some(Self::PageUp),
            "PGDN" | "PAGEDOWN" => Some(Self::PageDown),
            "|" | "PIPE" => Some(Self::Pipe),
            "/" | "SLASH" => Some(Self::Slash),
            "-" | "DASH" => Some(Self::Dash),
            "~" | "TILDE" => Some(Self::Tilde),
            "\\" | "BACKSLASH" => Some(Self::Backslash),
            "ENTER" | "RETURN" => Some(Self::Enter),
            "BS" | "BACKSPACE" => Some(Self::Backspace),
            _ => None,
        }
    }
}

/// Manages sticky modifiers, touch selection mode, and soft-keyboard metrics for mobile terminals.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct MobileTerminalInputController {
    ctrl: StickyModifierState,
    alt: StickyModifierState,
    selection_mode: bool,
    keyboard: SoftKeyboardMetrics,
}

impl MobileTerminalInputController {
    /// Creates a fresh input controller with all modifiers off.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current sticky `Ctrl` modifier state.
    #[must_use]
    pub const fn ctrl_state(&self) -> StickyModifierState {
        self.ctrl
    }

    /// Current sticky `Alt` modifier state.
    #[must_use]
    pub const fn alt_state(&self) -> StickyModifierState {
        self.alt
    }

    /// Whether touch drag gestures currently select text (`true`) or scroll scrollback (`false`).
    #[must_use]
    pub const fn selection_mode(&self) -> bool {
        self.selection_mode
    }

    /// Enables or disables touch text-selection mode.
    pub fn set_selection_mode(&mut self, enabled: bool) {
        self.selection_mode = enabled;
    }

    /// Toggles touch text-selection mode and returns the new value.
    pub fn toggle_selection_mode(&mut self) -> bool {
        self.selection_mode = !self.selection_mode;
        self.selection_mode
    }

    /// Updates reported soft keyboard metrics.
    pub fn set_keyboard_metrics(&mut self, metrics: SoftKeyboardMetrics) {
        self.keyboard = metrics;
    }

    /// Returns the most recently reported soft keyboard metrics.
    #[must_use]
    pub const fn keyboard_metrics(&self) -> SoftKeyboardMetrics {
        self.keyboard
    }

    /// Cycles the sticky `Ctrl` modifier (`Off -> OneShot -> Locked -> Off`).
    pub fn tap_ctrl(&mut self) -> StickyModifierState {
        self.ctrl = self.ctrl.cycle();
        self.ctrl
    }

    /// Cycles the sticky `Alt` modifier (`Off -> OneShot -> Locked -> Off`).
    pub fn tap_alt(&mut self) -> StickyModifierState {
        self.alt = self.alt.cycle();
        self.alt
    }

    /// Resets both sticky modifiers to `Off`.
    pub fn clear_modifiers(&mut self) {
        self.ctrl = StickyModifierState::Off;
        self.alt = StickyModifierState::Off;
    }

    /// Builds [`KeyModifiers`] combining hardware modifiers (if any) with sticky touch modifiers.
    #[must_use]
    pub const fn effective_modifiers(&self, base: KeyModifiers) -> KeyModifiers {
        KeyModifiers {
            ctrl: base.ctrl || self.ctrl.is_active(),
            alt: base.alt || self.alt.is_active(),
            shift: base.shift,
            meta: base.meta,
        }
    }

    fn consume_one_shot(&mut self) {
        self.ctrl = self.ctrl.consume();
        self.alt = self.alt.consume();
    }

    /// Handles a touch special-key toolbar press.
    ///
    /// Returns bytes to send to the SSH PTY, or `None` when the press only toggled
    /// sticky modifier state (`Ctrl` / `Alt`).
    pub fn handle_special_key(
        &mut self,
        key: MobileSpecialKey,
        session: &InteractiveTerminalSession,
    ) -> Option<Vec<u8>> {
        match key {
            MobileSpecialKey::Ctrl => {
                self.tap_ctrl();
                return None;
            }
            MobileSpecialKey::Alt => {
                self.tap_alt();
                return None;
            }
            MobileSpecialKey::CtrlC => {
                self.clear_modifiers();
                return Some(vec![0x03]);
            }
            MobileSpecialKey::CtrlD => {
                self.clear_modifiers();
                return Some(vec![0x04]);
            }
            _ => {}
        }

        let term_key = match key {
            MobileSpecialKey::Escape => TerminalKey::Escape,
            MobileSpecialKey::Tab => TerminalKey::Tab,
            MobileSpecialKey::Up => TerminalKey::Up,
            MobileSpecialKey::Down => TerminalKey::Down,
            MobileSpecialKey::Left => TerminalKey::Left,
            MobileSpecialKey::Right => TerminalKey::Right,
            MobileSpecialKey::Home => TerminalKey::Home,
            MobileSpecialKey::End => TerminalKey::End,
            MobileSpecialKey::PageUp => TerminalKey::PageUp,
            MobileSpecialKey::PageDown => TerminalKey::PageDown,
            MobileSpecialKey::Pipe => TerminalKey::Char('|'),
            MobileSpecialKey::Slash => TerminalKey::Char('/'),
            MobileSpecialKey::Dash => TerminalKey::Char('-'),
            MobileSpecialKey::Tilde => TerminalKey::Char('~'),
            MobileSpecialKey::Backslash => TerminalKey::Char('\\'),
            MobileSpecialKey::Enter => TerminalKey::Enter,
            MobileSpecialKey::Backspace => TerminalKey::Backspace,
            MobileSpecialKey::Ctrl
            | MobileSpecialKey::Alt
            | MobileSpecialKey::CtrlC
            | MobileSpecialKey::CtrlD => return None,
        };

        let mods = self.effective_modifiers(KeyModifiers::NONE);
        let action = session.encode_key(term_key, mods);
        self.consume_one_shot();

        match action {
            TerminalKeyAction::SendBytes(bytes) if !bytes.is_empty() => Some(bytes),
            _ => None,
        }
    }

    /// Encodes text committed by the Android soft keyboard or IME into PTY bytes,
    /// applying active sticky `Ctrl`/`Alt` modifiers to single-character inputs.
    pub fn encode_soft_keyboard_text(
        &mut self,
        committed: &str,
        session: &InteractiveTerminalSession,
    ) -> Vec<u8> {
        if committed.is_empty() {
            return Vec::new();
        }

        let mut chars = committed.chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            let term_key = match ch {
                '\n' | '\r' => TerminalKey::Enter,
                '\t' => TerminalKey::Tab,
                '\u{0008}' | '\u{007F}' => TerminalKey::Backspace,
                '\u{001B}' => TerminalKey::Escape,
                other => TerminalKey::Char(other),
            };
            let mods = self.effective_modifiers(KeyModifiers::NONE);
            let action = session.encode_key(term_key, mods);
            self.consume_one_shot();
            return match action {
                TerminalKeyAction::SendBytes(bytes) => bytes,
                _ => Vec::new(),
            };
        }

        // Multi-character IME commit (swipe typing / autocorrect word / pasted burst):
        // Normalize newlines to CR and forward UTF-8 directly, clearing any one-shot modifier.
        let mut out = Vec::with_capacity(committed.len());
        let mut first = true;
        for ch in committed.chars() {
            if first && (self.ctrl.is_active() || self.alt.is_active()) {
                let mods = self.effective_modifiers(KeyModifiers::NONE);
                if let TerminalKeyAction::SendBytes(bytes) =
                    session.encode_key(TerminalKey::Char(ch), mods)
                {
                    out.extend_from_slice(&bytes);
                }
                self.consume_one_shot();
            } else if ch == '\n' {
                out.push(b'\r');
            } else if ch != '\r' {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            } else {
                out.push(b'\r');
            }
            first = false;
        }
        out
    }

    /// Encodes a soft-keyboard Backspace key with active sticky modifiers.
    pub fn encode_soft_backspace(&mut self, session: &InteractiveTerminalSession) -> Vec<u8> {
        let mods = self.effective_modifiers(KeyModifiers::NONE);
        let action = session.encode_key(TerminalKey::Backspace, mods);
        self.consume_one_shot();
        match action {
            TerminalKeyAction::SendBytes(bytes) => bytes,
            _ => Vec::new(),
        }
    }

    /// Computes safe terminal `(cols, rows)` taking the visible soft keyboard height and
    /// special-key toolbar height into account so the remote PTY resizes smoothly when
    /// the keyboard opens or closes.
    #[must_use]
    pub fn compute_viewport_size(
        viewport_width_dp: f32,
        viewport_height_dp: f32,
        cell_width_dp: f32,
        cell_height_dp: f32,
        keyboard: SoftKeyboardMetrics,
        toolbar_height_dp: f32,
    ) -> TerminalSize {
        let cw = cell_width_dp.max(4.0);
        let ch = cell_height_dp.max(10.0);
        let reserved_bottom = keyboard.effective_bottom_inset_dp() + toolbar_height_dp.max(0.0);
        let usable_w = (viewport_width_dp - 12.0).max(cw * 20.0);
        let usable_h = (viewport_height_dp - reserved_bottom - 8.0).max(ch * 4.0);

        let cols = ((usable_w / cw).floor() as i32).clamp(20, 240) as u16;
        let rows = ((usable_h / ch).floor() as i32).clamp(4, 120) as u16;
        TerminalSize::new(cols, rows).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TerminalSessionManager;
    use ssh_core::{
        AuthCredentials, ConnectionConfig, RejectUnknownHostHandler, SshConnectionManager,
    };
    use std::sync::Arc;
    use storage::InMemoryKnownHostsRepository;

    fn dummy_session() -> Arc<InteractiveTerminalSession> {
        let ssh_mgr = SshConnectionManager::new(
            Arc::new(InMemoryKnownHostsRepository::new()),
            Arc::new(RejectUnknownHostHandler),
        )
        .expect("ssh manager");
        let mut term_mgr = TerminalSessionManager::new(500);
        term_mgr
            .open_ssh_tab(
                &ssh_mgr,
                ConnectionConfig::new("127.0.0.1", 1, "ops"),
                AuthCredentials::Password(crypto::SecretBytes::from_string("pw".to_owned())),
                "mobile-test".to_owned(),
                TerminalSize::new(80, 24).expect("size"),
                None,
            )
            .expect("open tab")
    }

    #[test]
    fn sticky_ctrl_and_alt_apply_to_soft_keyboard_input() {
        let session = dummy_session();
        let mut input = MobileTerminalInputController::new();

        // One-shot Ctrl + 'l' -> 0x0C, then auto-clears
        assert_eq!(
            input.handle_special_key(MobileSpecialKey::Ctrl, &session),
            None
        );
        assert_eq!(input.ctrl_state(), StickyModifierState::OneShot);
        assert_eq!(input.encode_soft_keyboard_text("l", &session), vec![0x0C]);
        assert_eq!(input.ctrl_state(), StickyModifierState::Off);

        // Locked Alt stays active across multiple keys
        input.tap_alt();
        input.tap_alt();
        assert_eq!(input.alt_state(), StickyModifierState::Locked);
        assert_eq!(
            input.encode_soft_keyboard_text("b", &session),
            vec![0x1B, b'b']
        );
        assert_eq!(
            input.encode_soft_keyboard_text("f", &session),
            vec![0x1B, b'f']
        );
        assert_eq!(input.alt_state(), StickyModifierState::Locked);
        input.tap_alt();
        assert_eq!(input.alt_state(), StickyModifierState::Off);

        // Direct shortcuts and special keys
        assert_eq!(
            input.handle_special_key(MobileSpecialKey::CtrlC, &session),
            Some(vec![0x03])
        );
        assert_eq!(
            input.handle_special_key(MobileSpecialKey::CtrlD, &session),
            Some(vec![0x04])
        );
        assert_eq!(
            input.handle_special_key(MobileSpecialKey::Escape, &session),
            Some(vec![0x1B])
        );
        assert_eq!(
            input.handle_special_key(MobileSpecialKey::Tab, &session),
            Some(vec![0x09])
        );
        assert_eq!(
            input.handle_special_key(MobileSpecialKey::Up, &session),
            Some(b"\x1b[A".to_vec())
        );

        // Multi-character IME composition text
        assert_eq!(
            input.encode_soft_keyboard_text("ls -la\n", &session),
            b"ls -la\r".to_vec()
        );
        session.close();
    }

    #[test]
    fn viewport_resizes_when_soft_keyboard_opens() {
        let closed = MobileTerminalInputController::compute_viewport_size(
            390.0,
            720.0,
            7.8,
            16.0,
            SoftKeyboardMetrics {
                visible: false,
                height_dp: 0.0,
                safe_bottom_inset_dp: 24.0,
            },
            48.0,
        );
        let open = MobileTerminalInputController::compute_viewport_size(
            390.0,
            720.0,
            7.8,
            16.0,
            SoftKeyboardMetrics {
                visible: true,
                height_dp: 300.0,
                safe_bottom_inset_dp: 24.0,
            },
            48.0,
        );
        assert_eq!(closed.cols, open.cols);
        assert!(open.rows < closed.rows);
        assert!(open.rows >= 4);
    }
}
