//! Active keyboard shortcuts of the window and their editor in Settings.

use crate::ui::{MainWindow, ShortcutRow, ShortcutsUi};
use app_core::{AppController, ChordKey, KeyChord, ShortcutAction, ShortcutMap};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

/// What to do with a key press after the shortcuts have seen it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOutcome {
    /// The app used it; nobody else gets it.
    Consumed,
    /// Pass it on to the focused control.
    Forward,
}

/// Where the keyboard input goes at the moment.
#[derive(Debug, Clone, Copy, Default)]
struct InputContext {
    dialog_open: bool,
    terminal_focused: bool,
}

pub(crate) struct Shortcuts {
    controller: Rc<RefCell<AppController>>,
    map: RefCell<ShortcutMap>,
}

/// The action a chord runs in this context.
fn action_in_context(
    map: &ShortcutMap,
    chord: KeyChord,
    context: InputContext,
) -> Option<ShortcutAction> {
    if context.dialog_open || (context.terminal_focused && chord.belongs_to_shell()) {
        return None;
    }
    map.action_for(chord)
}

impl Shortcuts {
    /// Handles a pressed chord. `repeat` is set while the key is held down.
    pub(crate) fn key_pressed(
        &self,
        win: &MainWindow,
        chord: KeyChord,
        repeat: bool,
    ) -> KeyOutcome {
        let ui = win.global::<ShortcutsUi>();
        if let Some(action) = ShortcutAction::from_id(&ui.get_recording()) {
            if !repeat {
                self.record(win, action, chord);
            }
            return KeyOutcome::Consumed;
        }

        let context = InputContext {
            dialog_open: win.get_dialog_open(),
            terminal_focused: win.get_terminal_focused(),
        };
        let Some(action) = action_in_context(&self.map.borrow(), chord, context) else {
            return KeyOutcome::Forward;
        };
        let repeats = matches!(
            action,
            ShortcutAction::NextTab | ShortcutAction::PreviousTab
        );
        if !repeat || repeats {
            win.invoke_run_shortcut(action.id().into());
        }
        KeyOutcome::Consumed
    }

    /// Handles Escape, Backspace and Delete, which can be pressed while recording but
    /// are never part of a chord.
    pub(crate) fn editing_key_pressed(&self, win: &MainWindow, removes: bool) -> KeyOutcome {
        let ui = win.global::<ShortcutsUi>();
        let Some(action) = ShortcutAction::from_id(&ui.get_recording()) else {
            return KeyOutcome::Forward;
        };
        ui.set_recording("".into());
        if removes {
            self.change(win, |map| map.clear(action));
        }
        KeyOutcome::Consumed
    }

    fn record(&self, win: &MainWindow, action: ShortcutAction, chord: KeyChord) {
        let ui = win.global::<ShortcutsUi>();
        // Leave Tab usable, so the keyboard alone is enough to get out of here.
        let plain = !(chord.primary || chord.secondary || chord.alt || chord.shift);
        if chord.key == ChordKey::Tab && plain {
            ui.set_recording("".into());
            return;
        }
        let result = self.map.borrow_mut().assign(action, chord);
        match result {
            Ok(()) => {
                ui.set_recording("".into());
                self.change(win, |_| ());
            }
            // Keep recording, so that another chord can be tried at once.
            Err(error) => set_error(win, action.id(), &format!("{}: {error}", chord.display())),
        }
    }

    /// Changes the shortcuts, saves them and shows the result.
    fn change(&self, win: &MainWindow, edit: impl FnOnce(&mut ShortcutMap)) {
        let overrides = {
            let mut map = self.map.borrow_mut();
            edit(&mut map);
            map.overrides()
        };
        set_error(win, "", "");
        let controller = self.controller.borrow();
        let saved = controller.load_settings().and_then(|mut settings| {
            settings.shortcuts = overrides;
            controller.save_settings(&settings)
        });
        if let Err(error) = saved {
            crate::show_toast(win, &format!("Could not save shortcuts: {error}"), 3);
        }
        self.render(win);
    }

    /// Replaces the shortcuts by stored ones, e.g. after restoring a backup.
    pub(crate) fn load(&self, win: &MainWindow, overrides: &BTreeMap<String, String>) {
        *self.map.borrow_mut() = ShortcutMap::from_overrides(overrides);
        self.render(win);
    }

    fn render(&self, win: &MainWindow) {
        let map = self.map.borrow();
        let keys = |action| {
            map.chord(action)
                .map(KeyChord::display)
                .unwrap_or_default()
                .into()
        };
        let rows: Vec<ShortcutRow> = ShortcutAction::ALL
            .into_iter()
            .map(|action| ShortcutRow {
                id: action.id().into(),
                label: action.label().into(),
                keys: keys(action),
                changed: map.is_changed(action),
            })
            .collect();
        let ui = win.global::<ShortcutsUi>();
        ui.set_rows(ModelRc::new(VecModel::from(rows)));
        ui.set_search_hint(keys(ShortcutAction::Search));
    }
}

fn set_error(win: &MainWindow, id: &str, text: &str) {
    let ui = win.global::<ShortcutsUi>();
    ui.set_error_id(id.into());
    ui.set_error_text(text.into());
}

/// Loads the saved shortcuts and binds the editor in Settings.
pub(crate) fn install(
    window: &MainWindow,
    controller: Rc<RefCell<AppController>>,
) -> Rc<Shortcuts> {
    let settings = controller.borrow().load_settings().unwrap_or_default();
    let shortcuts = Rc::new(Shortcuts {
        controller,
        map: RefCell::default(),
    });
    shortcuts.load(window, &settings.shortcuts);

    let ui = window.global::<ShortcutsUi>();
    let weak = window.as_weak();
    ui.on_record(move |id| {
        if let Some(win) = weak.upgrade() {
            set_error(&win, "", "");
            win.global::<ShortcutsUi>().set_recording(id);
        }
    });
    let weak = window.as_weak();
    ui.on_cancel_recording(move || {
        if let Some(win) = weak.upgrade() {
            set_error(&win, "", "");
            win.global::<ShortcutsUi>().set_recording("".into());
        }
    });
    let (weak, this) = (window.as_weak(), Rc::clone(&shortcuts));
    ui.on_clear(move |id| {
        if let (Some(win), Some(action)) = (weak.upgrade(), ShortcutAction::from_id(&id)) {
            this.change(&win, |map| map.clear(action));
        }
    });
    let (weak, this) = (window.as_weak(), Rc::clone(&shortcuts));
    ui.on_reset(move |id| {
        let (Some(win), Some(action)) = (weak.upgrade(), ShortcutAction::from_id(&id)) else {
            return;
        };
        let mut done = true;
        this.change(&win, |map| done = map.reset(action));
        if !done {
            let text = "The default is used by another action now";
            set_error(&win, action.id(), text);
        }
    });
    let (weak, this) = (window.as_weak(), Rc::clone(&shortcuts));
    ui.on_reset_all(move || {
        if let Some(win) = weak.upgrade() {
            win.global::<ShortcutsUi>().set_recording("".into());
            this.change(&win, |map| *map = ShortcutMap::default());
        }
    });
    shortcuts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialogs_and_the_shell_keep_their_keys() {
        let map = ShortcutMap::default();
        let search = map.chord(ShortcutAction::Search).unwrap();
        let next_tab = map.chord(ShortcutAction::NextTab).unwrap();
        let plain = InputContext::default();
        let terminal = InputContext {
            terminal_focused: true,
            ..plain
        };
        let dialog = InputContext {
            dialog_open: true,
            ..plain
        };

        assert_eq!(
            action_in_context(&map, search, plain),
            Some(ShortcutAction::Search)
        );
        // Ctrl+K belongs to the shell, Cmd+K does not.
        assert_eq!(
            action_in_context(&map, search, terminal).is_some(),
            cfg!(target_os = "macos")
        );
        assert_eq!(
            action_in_context(&map, next_tab, terminal),
            Some(ShortcutAction::NextTab)
        );
        assert_eq!(action_in_context(&map, search, dialog), None);
        assert_eq!(action_in_context(&map, next_tab, dialog), None);
    }
}
