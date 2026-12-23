//! Keyboard input encoding translating UI key events + modifier state + active
//! terminal modes into VT100 / xterm escape byte sequences and terminal actions.

use crate::state::TerminalModes;

/// Modifier keys held during a keyboard event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyModifiers {
    /// Control modifier (`Ctrl`).
    pub ctrl: bool,
    /// Alt / Option modifier.
    pub alt: bool,
    /// Shift modifier.
    pub shift: bool,
    /// Meta / Command / Super modifier.
    pub meta: bool,
}

impl KeyModifiers {
    /// No modifiers pressed.
    pub const NONE: Self = Self {
        ctrl: false,
        alt: false,
        shift: false,
        meta: false,
    };

    /// Computes xterm CSI modifier parameter (`1 + shift(1) + alt(2) + ctrl(4) + meta(8)`),
    /// returning `None` when no modifiers are active.
    #[must_use]
    pub const fn xterm_param(self) -> Option<u8> {
        let mut bits = 0u8;
        if self.shift {
            bits |= 1;
        }
        if self.alt {
            bits |= 2;
        }
        if self.ctrl {
            bits |= 4;
        }
        if self.meta {
            bits |= 8;
        }
        if bits == 0 { None } else { Some(bits + 1) }
    }
}

/// Logical keyboard key independent of UI toolkit (Slint, Android).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalKey {
    /// Unicode character key.
    Char(char),
    /// Enter / Return.
    Enter,
    /// Backspace.
    Backspace,
    /// Tab.
    Tab,
    /// Shift+Tab / Backtab.
    BackTab,
    /// Escape.
    Escape,
    /// Arrow Up.
    Up,
    /// Arrow Down.
    Down,
    /// Arrow Left.
    Left,
    /// Arrow Right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Insert.
    Insert,
    /// Delete.
    Delete,
    /// Page Up.
    PageUp,
    /// Page Down.
    PageDown,
    /// Function key (`1..=12`).
    Function(u8),
}

/// High-level result of encoding a keyboard event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalKeyAction {
    /// Forward raw VT/UTF-8 bytes to the remote SSH shell PTY.
    SendBytes(Vec<u8>),
    /// Copy current terminal selection to the OS clipboard (`Ctrl+Shift+C`).
    Copy,
    /// Paste text from the OS clipboard into the remote PTY (`Ctrl+Shift+V`).
    Paste,
    /// Scroll viewport up one page in scrollback (`Shift+PageUp`).
    ScrollPageUp,
    /// Scroll viewport down one page in scrollback (`Shift+PageDown`).
    ScrollPageDown,
    /// Increase terminal font size (`Ctrl+=` / `Ctrl++`).
    ZoomIn,
    /// Decrease terminal font size (`Ctrl+-`).
    ZoomOut,
    /// Reset terminal font size (`Ctrl+0`).
    ZoomReset,
    /// No terminal action (e.g. standalone modifier key press).
    Ignore,
}

/// Stateless VT100 / xterm keyboard input encoder.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyInputEncoder;

impl KeyInputEncoder {
    /// Encodes a [`TerminalKey`] + [`KeyModifiers`] according to active [`TerminalModes`].
    #[must_use]
    pub fn encode(
        key: TerminalKey,
        modifiers: KeyModifiers,
        modes: &TerminalModes,
    ) -> TerminalKeyAction {
        // Local terminal shortcuts (copy, paste, scrollback, zoom)
        if modifiers.ctrl
            && modifiers.shift
            && !modifiers.alt
            && let TerminalKey::Char(c) = key
        {
            match c.to_ascii_lowercase() {
                'c' => return TerminalKeyAction::Copy,
                'v' => return TerminalKeyAction::Paste,
                '+' | '=' => return TerminalKeyAction::ZoomIn,
                '_' | '-' => return TerminalKeyAction::ZoomOut,
                _ => {}
            }
        }
        if modifiers.ctrl
            && !modifiers.alt
            && !modifiers.shift
            && let TerminalKey::Char(c) = key
        {
            match c {
                '+' | '=' => return TerminalKeyAction::ZoomIn,
                '-' => return TerminalKeyAction::ZoomOut,
                '0' => return TerminalKeyAction::ZoomReset,
                _ => {}
            }
        }
        if modifiers.shift && !modifiers.ctrl && !modifiers.alt {
            match key {
                TerminalKey::PageUp => return TerminalKeyAction::ScrollPageUp,
                TerminalKey::PageDown => return TerminalKeyAction::ScrollPageDown,
                _ => {}
            }
        }

        let app_cursor = modes.application_cursor_keys;

        let bytes = match key {
            TerminalKey::Enter => {
                if modifiers.alt {
                    b"\x1b\r".to_vec()
                } else if modes.linefeed_newline_mode {
                    b"\r\n".to_vec()
                } else {
                    b"\r".to_vec()
                }
            }
            TerminalKey::Backspace => {
                let b = if modifiers.ctrl { 0x08 } else { 0x7F };
                if modifiers.alt {
                    vec![0x1B, b]
                } else {
                    vec![b]
                }
            }
            TerminalKey::Tab => {
                if modifiers.shift {
                    b"\x1b[Z".to_vec()
                } else {
                    vec![0x09]
                }
            }
            TerminalKey::BackTab => b"\x1b[Z".to_vec(),
            TerminalKey::Escape => vec![0x1B],
            TerminalKey::Up => encode_cursor_key(b'A', modifiers, app_cursor),
            TerminalKey::Down => encode_cursor_key(b'B', modifiers, app_cursor),
            TerminalKey::Right => encode_cursor_key(b'C', modifiers, app_cursor),
            TerminalKey::Left => encode_cursor_key(b'D', modifiers, app_cursor),
            TerminalKey::Home => encode_cursor_key(b'H', modifiers, app_cursor),
            TerminalKey::End => encode_cursor_key(b'F', modifiers, app_cursor),
            TerminalKey::Insert => encode_tilde_key(2, modifiers),
            TerminalKey::Delete => encode_tilde_key(3, modifiers),
            TerminalKey::PageUp => encode_tilde_key(5, modifiers),
            TerminalKey::PageDown => encode_tilde_key(6, modifiers),
            TerminalKey::Function(n) => match encode_function_key(n, modifiers) {
                Some(seq) => seq,
                None => return TerminalKeyAction::Ignore,
            },
            TerminalKey::Char(ch) => match encode_char(ch, modifiers) {
                Some(seq) => seq,
                None => return TerminalKeyAction::Ignore,
            },
        };

        TerminalKeyAction::SendBytes(bytes)
    }

    /// Encodes clipboard text for pasting into the remote PTY, normalizing line endings
    /// and wrapping with bracketed paste delimiters when `?2004` is active.
    #[must_use]
    pub fn encode_paste(text: &str, bracketed_paste: bool) -> Vec<u8> {
        if text.is_empty() {
            return Vec::new();
        }
        // Normalize CRLF and LF to CR for remote PTY line discipline.
        let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
        if bracketed_paste {
            // Pasted text must not be able to end the paste and run as a command. Removing
            // the marker alone is not enough, because the rest could form a new one.
            let safe = normalized
                .replace("\x1b[201~", "")
                .replace(['\x1b', '\x03', '\u{9b}'], "");
            let mut out = Vec::with_capacity(safe.len() + 12);
            out.extend_from_slice(b"\x1b[200~");
            out.extend_from_slice(safe.as_bytes());
            out.extend_from_slice(b"\x1b[201~");
            out
        } else {
            normalized.into_bytes()
        }
    }

    /// Maps a Slint `KeyEvent.text` string into a [`TerminalKey`], returning `None` for
    /// standalone modifier keys (`Shift`, `Control`, `Alt`, `Meta`, `CapsLock`).
    #[must_use]
    pub fn from_slint_text(text: &str) -> Option<TerminalKey> {
        let mut chars = text.chars();
        let ch = chars.next()?;
        if chars.next().is_some() {
            // Multi-character IME composition: caller can forward UTF-8 directly.
            return None;
        }
        match ch {
            '\u{0008}' => Some(TerminalKey::Backspace),
            '\u{0009}' => Some(TerminalKey::Tab),
            '\u{000A}' | '\u{000D}' => Some(TerminalKey::Enter),
            '\u{0019}' => Some(TerminalKey::BackTab),
            '\u{001B}' => Some(TerminalKey::Escape),
            '\u{007F}' => Some(TerminalKey::Delete),
            // Slint standalone modifier keycodes (Shift, Control, Alt, AltGr, CapsLock, Meta)
            '\u{0010}'..='\u{0018}' => None,
            // Slint special keys (Apple PUA mapping from i_slint_common::key_codes)
            '\u{F700}' => Some(TerminalKey::Up),
            '\u{F701}' => Some(TerminalKey::Down),
            '\u{F702}' => Some(TerminalKey::Left),
            '\u{F703}' => Some(TerminalKey::Right),
            '\u{F704}' => Some(TerminalKey::Function(1)),
            '\u{F705}' => Some(TerminalKey::Function(2)),
            '\u{F706}' => Some(TerminalKey::Function(3)),
            '\u{F707}' => Some(TerminalKey::Function(4)),
            '\u{F708}' => Some(TerminalKey::Function(5)),
            '\u{F709}' => Some(TerminalKey::Function(6)),
            '\u{F70A}' => Some(TerminalKey::Function(7)),
            '\u{F70B}' => Some(TerminalKey::Function(8)),
            '\u{F70C}' => Some(TerminalKey::Function(9)),
            '\u{F70D}' => Some(TerminalKey::Function(10)),
            '\u{F70E}' => Some(TerminalKey::Function(11)),
            '\u{F70F}' => Some(TerminalKey::Function(12)),
            '\u{F727}' => Some(TerminalKey::Insert),
            '\u{F729}' => Some(TerminalKey::Home),
            '\u{F72B}' => Some(TerminalKey::End),
            '\u{F72C}' => Some(TerminalKey::PageUp),
            '\u{F72D}' => Some(TerminalKey::PageDown),
            // Ignore any other PUA special function keys (e.g. PrintScreen, Pause)
            '\u{F700}'..='\u{F7FF}' => None,
            other => Some(TerminalKey::Char(other)),
        }
    }
}

fn encode_cursor_key(final_byte: u8, modifiers: KeyModifiers, app_cursor: bool) -> Vec<u8> {
    if let Some(m) = modifiers.xterm_param() {
        format!("\x1b[1;{m}{}", final_byte as char).into_bytes()
    } else if app_cursor {
        vec![0x1B, b'O', final_byte]
    } else {
        vec![0x1B, b'[', final_byte]
    }
}

fn encode_tilde_key(code: u8, modifiers: KeyModifiers) -> Vec<u8> {
    if let Some(m) = modifiers.xterm_param() {
        format!("\x1b[{code};{m}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

fn encode_function_key(n: u8, modifiers: KeyModifiers) -> Option<Vec<u8>> {
    let m = modifiers.xterm_param();
    match n {
        1..=4 => {
            let suffix = match n {
                1 => 'P',
                2 => 'Q',
                3 => 'R',
                4 => 'S',
                _ => return None,
            };
            if let Some(m) = m {
                Some(format!("\x1b[1;{m}{suffix}").into_bytes())
            } else {
                Some(format!("\x1bO{suffix}").into_bytes())
            }
        }
        5 => Some(encode_tilde_key(15, modifiers)),
        6 => Some(encode_tilde_key(17, modifiers)),
        7 => Some(encode_tilde_key(18, modifiers)),
        8 => Some(encode_tilde_key(19, modifiers)),
        9 => Some(encode_tilde_key(20, modifiers)),
        10 => Some(encode_tilde_key(21, modifiers)),
        11 => Some(encode_tilde_key(23, modifiers)),
        12 => Some(encode_tilde_key(24, modifiers)),
        _ => None,
    }
}

fn encode_char(ch: char, modifiers: KeyModifiers) -> Option<Vec<u8>> {
    if modifiers.ctrl {
        let ctrl_byte = match ch {
            // Note: on Windows/winit, Ctrl+C may already arrive as '\u{0003}' or 'c'/'C'.
            '\x01'..='\x1A' => Some(ch as u8),
            'a'..='z' => Some((ch as u8) - b'a' + 1),
            'A'..='Z' => Some((ch as u8) - b'A' + 1),
            ' ' | '@' | '2' => Some(0x00),
            '[' | '3' => Some(0x1B),
            '\\' | '4' => Some(0x1C),
            ']' | '5' => Some(0x1D),
            '^' | '6' => Some(0x1E),
            '_' | '/' | '7' => Some(0x1F),
            '?' | '8' => Some(0x7F),
            _ => None,
        }?;
        if modifiers.alt {
            return Some(vec![0x1B, ctrl_byte]);
        }
        return Some(vec![ctrl_byte]);
    }

    let mut buf = [0u8; 4];
    let encoded = ch.encode_utf8(&mut buf);
    if modifiers.alt {
        let mut out = Vec::with_capacity(encoded.len() + 1);
        out.push(0x1B);
        out.extend_from_slice(encoded.as_bytes());
        Some(out)
    } else {
        Some(encoded.as_bytes().to_vec())
    }
}
