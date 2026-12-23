//! Raw window events that Slint does not cover: app shortcuts, `Ctrl+letter` on
//! non-Latin keyboard layouts, and files dragged from the system file manager.

use crate::sftp_adapter::{handle_os_drag_hover, handle_os_drag_leave, handle_os_file_dropped};
use crate::shortcuts::{KeyOutcome, Shortcuts};
use crate::ui::MainWindow;
use app_core::{ChordKey, KeyChord};
use slint::ComponentHandle;
use slint::platform::WindowEvent as SlintEvent;
use slint::winit_030::winit::event::{ElementState, KeyEvent, WindowEvent};
use slint::winit_030::winit::keyboard::{Key, KeyCode, ModifiersState, NamedKey, PhysicalKey};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use std::cell::Cell;
use std::rc::Rc;

/// Installs the only winit event handler of the window (a second one would replace it).
pub(crate) fn install(window: &MainWindow, shortcuts: Rc<Shortcuts>) {
    let weak = window.as_weak();
    let modifiers = Cell::new(ModifiersState::empty());
    window
        .window()
        .on_winit_window_event(move |slint_window, event| {
            let Some(win) = weak.upgrade() else {
                return EventResult::Propagate;
            };
            match event {
                WindowEvent::HoveredFile(path) => handle_os_drag_hover(&win, path),
                WindowEvent::HoveredFileCancelled => handle_os_drag_leave(&win),
                WindowEvent::DroppedFile(path) => handle_os_file_dropped(&win, path.clone()),
                WindowEvent::ModifiersChanged(state) => modifiers.set(state.state()),
                WindowEvent::KeyboardInput {
                    event,
                    is_synthetic: false,
                    ..
                } => {
                    let held = modifiers.get();
                    if event.state.is_pressed()
                        && shortcut_pressed(&win, &shortcuts, event, held) == KeyOutcome::Consumed
                    {
                        return EventResult::PreventDefault;
                    }
                    if let Some(letter) =
                        latin_replacement(&event.logical_key, event.physical_key, held)
                    {
                        let text = letter.into();
                        let replacement = match event.state {
                            ElementState::Pressed if event.repeat => {
                                SlintEvent::KeyPressRepeated { text }
                            }
                            ElementState::Pressed => SlintEvent::KeyPressed { text },
                            ElementState::Released => SlintEvent::KeyReleased { text },
                        };
                        slint_window.dispatch_event(replacement);
                        return EventResult::PreventDefault;
                    }
                }
                _ => {}
            }
            EventResult::Propagate
        });
}

fn shortcut_pressed(
    win: &MainWindow,
    shortcuts: &Shortcuts,
    event: &KeyEvent,
    held: ModifiersState,
) -> KeyOutcome {
    match &event.logical_key {
        Key::Named(NamedKey::Escape) => shortcuts.editing_key_pressed(win, false),
        Key::Named(NamedKey::Backspace | NamedKey::Delete) => {
            shortcuts.editing_key_pressed(win, true)
        }
        logical => chord(logical, event.physical_key, held).map_or(KeyOutcome::Forward, |chord| {
            shortcuts.key_pressed(win, chord, event.repeat)
        }),
    }
}

/// The chord of a key press, independent of the keyboard layout where possible.
fn chord(logical: &Key, physical: PhysicalKey, held: ModifiersState) -> Option<KeyChord> {
    let (primary, secondary) = if cfg!(target_os = "macos") {
        (held.super_key(), held.control_key())
    } else {
        (held.control_key(), held.super_key())
    };
    Some(KeyChord {
        primary,
        secondary,
        alt: held.alt_key(),
        shift: held.shift_key(),
        key: chord_key(logical, physical)?,
    })
}

fn chord_key(logical: &Key, physical: PhysicalKey) -> Option<ChordKey> {
    match logical {
        Key::Named(named) => named_key(*named),
        // Letters follow the layout (AZERTY, Dvorak); everything else, such as Cyrillic
        // letters or digits typed with Shift, is taken from the position of the key.
        Key::Character(text) => match text.chars().next() {
            Some(c) if c.is_ascii_alphabetic() => Some(ChordKey::Letter(c.to_ascii_uppercase())),
            Some(c) if c.is_ascii_digit() => Some(ChordKey::Digit(c as u8 - b'0')),
            _ => physical_key(physical),
        },
        // Option+letter on macOS and dead keys have no usable character.
        _ => physical_key(physical),
    }
}

fn named_key(key: NamedKey) -> Option<ChordKey> {
    Some(match key {
        NamedKey::Tab => ChordKey::Tab,
        NamedKey::Enter => ChordKey::Enter,
        NamedKey::Space => ChordKey::Space,
        NamedKey::PageUp => ChordKey::PageUp,
        NamedKey::PageDown => ChordKey::PageDown,
        NamedKey::Home => ChordKey::Home,
        NamedKey::End => ChordKey::End,
        NamedKey::ArrowUp => ChordKey::Up,
        NamedKey::ArrowDown => ChordKey::Down,
        NamedKey::ArrowLeft => ChordKey::Left,
        NamedKey::ArrowRight => ChordKey::Right,
        NamedKey::F1 => ChordKey::Function(1),
        NamedKey::F2 => ChordKey::Function(2),
        NamedKey::F3 => ChordKey::Function(3),
        NamedKey::F4 => ChordKey::Function(4),
        NamedKey::F5 => ChordKey::Function(5),
        NamedKey::F6 => ChordKey::Function(6),
        NamedKey::F7 => ChordKey::Function(7),
        NamedKey::F8 => ChordKey::Function(8),
        NamedKey::F9 => ChordKey::Function(9),
        NamedKey::F10 => ChordKey::Function(10),
        NamedKey::F11 => ChordKey::Function(11),
        NamedKey::F12 => ChordKey::Function(12),
        _ => return None,
    })
}

fn physical_key(key: PhysicalKey) -> Option<ChordKey> {
    let PhysicalKey::Code(code) = key else {
        return None;
    };
    if let Some(letter) = physical_letter(code) {
        return Some(ChordKey::Letter(letter));
    }
    Some(match code {
        KeyCode::Digit0 => ChordKey::Digit(0),
        KeyCode::Digit1 => ChordKey::Digit(1),
        KeyCode::Digit2 => ChordKey::Digit(2),
        KeyCode::Digit3 => ChordKey::Digit(3),
        KeyCode::Digit4 => ChordKey::Digit(4),
        KeyCode::Digit5 => ChordKey::Digit(5),
        KeyCode::Digit6 => ChordKey::Digit(6),
        KeyCode::Digit7 => ChordKey::Digit(7),
        KeyCode::Digit8 => ChordKey::Digit(8),
        KeyCode::Digit9 => ChordKey::Digit(9),
        KeyCode::Comma => ChordKey::Symbol(','),
        KeyCode::Period => ChordKey::Symbol('.'),
        KeyCode::Slash => ChordKey::Symbol('/'),
        KeyCode::Semicolon => ChordKey::Symbol(';'),
        KeyCode::Quote => ChordKey::Symbol('\''),
        KeyCode::BracketLeft => ChordKey::Symbol('['),
        KeyCode::BracketRight => ChordKey::Symbol(']'),
        KeyCode::Backslash => ChordKey::Symbol('\\'),
        KeyCode::Backquote => ChordKey::Symbol('`'),
        _ => return None,
    })
}

fn physical_letter(code: KeyCode) -> Option<char> {
    const LETTERS: [KeyCode; 26] = [
        KeyCode::KeyA,
        KeyCode::KeyB,
        KeyCode::KeyC,
        KeyCode::KeyD,
        KeyCode::KeyE,
        KeyCode::KeyF,
        KeyCode::KeyG,
        KeyCode::KeyH,
        KeyCode::KeyI,
        KeyCode::KeyJ,
        KeyCode::KeyK,
        KeyCode::KeyL,
        KeyCode::KeyM,
        KeyCode::KeyN,
        KeyCode::KeyO,
        KeyCode::KeyP,
        KeyCode::KeyQ,
        KeyCode::KeyR,
        KeyCode::KeyS,
        KeyCode::KeyT,
        KeyCode::KeyU,
        KeyCode::KeyV,
        KeyCode::KeyW,
        KeyCode::KeyX,
        KeyCode::KeyY,
        KeyCode::KeyZ,
    ];
    let index = LETTERS.iter().position(|letter| *letter == code)?;
    Some(char::from(b'A' + u8::try_from(index).ok()?))
}

/// The Latin letter to deliver instead of a letter of another alphabet when it is part
/// of a command, so that e.g. `Ctrl+C` interrupts a program on the Russian layout too.
fn latin_replacement(logical: &Key, physical: PhysicalKey, held: ModifiersState) -> Option<char> {
    let ctrl_or_cmd = held.control_key() || held.super_key();
    let meta = held.alt_key() && !cfg!(target_os = "macos");
    // Windows reports AltGr as Ctrl+Alt, and AltGr types letters such as the Ukrainian ґ.
    let alt_gr = held.control_key() && held.alt_key();
    if alt_gr || !(ctrl_or_cmd || meta) {
        return None;
    }
    let Key::Character(text) = logical else {
        return None;
    };
    let typed = text.chars().next()?;
    let PhysicalKey::Code(code) = physical else {
        return None;
    };
    // Accented Latin letters stay as they are: those layouts have the plain ones too.
    if !typed.is_alphabetic() || (typed as u32) < 0x0370 {
        return None;
    }
    let letter = physical_letter(code)?;
    Some(if held.shift_key() {
        letter
    } else {
        letter.to_ascii_lowercase()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(text: &str) -> Key {
        Key::Character(text.into())
    }

    const CTRL: ModifiersState = ModifiersState::CONTROL;

    #[test]
    fn shortcuts_do_not_depend_on_the_layout() {
        let key = |text: &str, code| chord_key(&typed(text), PhysicalKey::Code(code));
        assert_eq!(key("k", KeyCode::KeyK), Some(ChordKey::Letter('K')));
        assert_eq!(key("л", KeyCode::KeyK), Some(ChordKey::Letter('K')));
        // AZERTY prints A on the key where QWERTY has Q, and digits need Shift.
        assert_eq!(key("a", KeyCode::KeyQ), Some(ChordKey::Letter('A')));
        assert_eq!(key("&", KeyCode::Digit1), Some(ChordKey::Digit(1)));
        assert_eq!(key("<", KeyCode::Comma), Some(ChordKey::Symbol(',')));
        assert_eq!(
            chord_key(
                &Key::Named(NamedKey::Shift),
                PhysicalKey::Code(KeyCode::ShiftLeft)
            ),
            None
        );
    }

    #[test]
    fn modifiers_become_part_of_the_chord() {
        let held = CTRL | ModifiersState::SHIFT;
        let pressed = chord(&typed("T"), PhysicalKey::Code(KeyCode::KeyT), held).unwrap();
        let expected = if cfg!(target_os = "macos") {
            "Mod2+Shift+T"
        } else {
            "Mod+Shift+T"
        };
        assert_eq!(pressed.to_storage(), expected);
    }

    #[test]
    fn commands_get_latin_letters_and_text_does_not() {
        let c = PhysicalKey::Code(KeyCode::KeyC);
        assert_eq!(latin_replacement(&typed("с"), c, CTRL), Some('c'));
        let copy = CTRL | ModifiersState::SHIFT;
        assert_eq!(latin_replacement(&typed("С"), c, copy), Some('C'));
        assert_eq!(
            latin_replacement(&typed("с"), c, ModifiersState::empty()),
            None
        );
        assert_eq!(latin_replacement(&typed("c"), c, CTRL), None);
        let alt_gr = CTRL | ModifiersState::ALT;
        let u = PhysicalKey::Code(KeyCode::KeyU);
        assert_eq!(latin_replacement(&typed("ґ"), u, alt_gr), None);
        assert_eq!(latin_replacement(&typed("ç"), c, CTRL), None);
    }
}
