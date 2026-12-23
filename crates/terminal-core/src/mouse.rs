//! Mouse reporting: turns pointer events into the escape sequences that programs such as
//! `htop`, `mc`, `tmux` and `vim` ask for with the xterm mouse modes.

use crate::input::{KeyInputEncoder, KeyModifiers, TerminalKey, TerminalKeyAction};
use crate::state::TerminalModes;

/// Lines that one step of the mouse wheel scrolls.
pub const WHEEL_STEP_LINES: usize = 3;

/// Highest number of wheel steps or arrow keys sent for one scroll event.
const MAX_WHEEL_REPEAT: usize = 50;

/// Which pointer events the remote program wants to receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MouseTracking {
    /// Nothing is reported, the mouse selects text and scrolls the history.
    #[default]
    Off,
    /// `?9`: only button presses, without modifiers.
    PressOnly,
    /// `?1000`: button presses, releases and the wheel.
    Buttons,
    /// `?1002`: as [`Self::Buttons`], and movement while a button is held.
    Drag,
    /// `?1003`: as [`Self::Buttons`], and every movement.
    AnyMotion,
}

/// How the reports are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MouseEncoding {
    /// `CSI M` and three bytes. Cannot express columns and rows above 223.
    #[default]
    Legacy,
    /// `?1006`: `CSI < code ; column ; row M`, with a final `m` for a release.
    Sgr,
    /// `?1015`: `CSI code ; column ; row M`.
    Urxvt,
}

/// Mouse button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    /// Primary button.
    Left,
    /// Middle button or a click on the wheel.
    Middle,
    /// Secondary button.
    Right,
}

/// What happened to the pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseAction {
    /// The button was pressed.
    Press(MouseButton),
    /// The button was released.
    Release(MouseButton),
    /// The pointer moved, with the button that is held, if any.
    Move(Option<MouseButton>),
    /// The wheel was turned one step up.
    WheelUp,
    /// The wheel was turned one step down.
    WheelDown,
}

/// Pointer event at a cell of the viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseEvent {
    /// What happened.
    pub action: MouseAction,
    /// 0-based column.
    pub col: u16,
    /// 0-based viewport row.
    pub row: u16,
    /// Modifier keys held during the event.
    pub modifiers: KeyModifiers,
}

/// Encodes `event`, or returns `None` if the program did not ask for such events.
#[must_use]
pub fn encode_mouse(event: MouseEvent, modes: &TerminalModes) -> Option<Vec<u8>> {
    let wanted = match (modes.mouse_tracking, event.action) {
        (MouseTracking::Off, _) => false,
        (MouseTracking::PressOnly, action) => matches!(action, MouseAction::Press(_)),
        (MouseTracking::Buttons, action) => !matches!(action, MouseAction::Move(_)),
        (MouseTracking::Drag, action) => !matches!(action, MouseAction::Move(None)),
        (MouseTracking::AnyMotion, _) => true,
    };
    if !wanted {
        return None;
    }

    const NO_BUTTON: u8 = 3;
    const MOTION: u8 = 32;
    let released = matches!(event.action, MouseAction::Release(_));
    let mut code = match event.action {
        // Only SGR can say which button was released.
        MouseAction::Release(_) if modes.mouse_encoding != MouseEncoding::Sgr => NO_BUTTON,
        MouseAction::Press(button) | MouseAction::Release(button) => button_code(button),
        MouseAction::Move(button) => MOTION + button.map_or(NO_BUTTON, button_code),
        MouseAction::WheelUp => 64,
        MouseAction::WheelDown => 65,
    };
    if modes.mouse_tracking != MouseTracking::PressOnly {
        code += 4 * u8::from(event.modifiers.shift)
            + 8 * u8::from(event.modifiers.alt)
            + 16 * u8::from(event.modifiers.ctrl);
    }

    let col = u32::from(event.col) + 1;
    let row = u32::from(event.row) + 1;
    match modes.mouse_encoding {
        MouseEncoding::Sgr => {
            let end = if released { 'm' } else { 'M' };
            Some(format!("\x1b[<{code};{col};{row}{end}").into_bytes())
        }
        MouseEncoding::Urxvt => Some(format!("\x1b[{};{col};{row}M", code + 32).into_bytes()),
        MouseEncoding::Legacy => {
            let col = u8::try_from(col + 32).ok()?;
            let row = u8::try_from(row + 32).ok()?;
            Some(vec![0x1B, b'[', b'M', code + 32, col, row])
        }
    }
}

/// Encodes scrolling by `lines` (positive is up) for the remote program: as wheel reports, or
/// as arrow keys in full-screen programs that do not use the mouse, such as `less`.
///
/// Returns `None` if the scrolling belongs to the local history.
#[must_use]
pub fn encode_scroll(
    lines: i32,
    col: u16,
    row: u16,
    modifiers: KeyModifiers,
    modes: &TerminalModes,
) -> Option<Vec<u8>> {
    let count = usize::try_from(lines.unsigned_abs()).unwrap_or(MAX_WHEEL_REPEAT);
    if count == 0 {
        return None;
    }

    if modes.mouse_tracking != MouseTracking::Off {
        let event = MouseEvent {
            action: if lines > 0 {
                MouseAction::WheelUp
            } else {
                MouseAction::WheelDown
            },
            col,
            row,
            modifiers,
        };
        let steps = count.div_ceil(WHEEL_STEP_LINES).min(MAX_WHEEL_REPEAT);
        return encode_mouse(event, modes).map(|report| report.repeat(steps));
    }

    if modes.alternate_screen && modes.alternate_scroll {
        let key = if lines > 0 {
            TerminalKey::Up
        } else {
            TerminalKey::Down
        };
        if let TerminalKeyAction::SendBytes(arrow) =
            KeyInputEncoder::encode(key, KeyModifiers::default(), modes)
        {
            return Some(arrow.repeat(count.min(MAX_WHEEL_REPEAT)));
        }
    }
    None
}

const fn button_code(button: MouseButton) -> u8 {
    match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
    }
}
