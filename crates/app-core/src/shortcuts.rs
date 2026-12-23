//! Keyboard shortcuts of the desktop app: actions, key chords, defaults and overrides.
//!
//! Chords are stored with a platform-neutral primary modifier (`Mod` is `Cmd` on macOS
//! and `Ctrl` elsewhere), so saved shortcuts and backups work on every system.

use std::collections::BTreeMap;
use std::fmt;

/// Something the user can do from the keyboard anywhere in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShortcutAction {
    Search,
    QuickConnect,
    NewServer,
    CloseTab,
    NextTab,
    PreviousTab,
    ShowHosts,
    ShowTerminal,
    ShowSftp,
    ShowSnippets,
    ShowKeys,
    ShowSettings,
}

impl ShortcutAction {
    /// Every action, in the order shown in Settings.
    pub const ALL: [Self; 12] = [
        Self::Search,
        Self::QuickConnect,
        Self::NewServer,
        Self::CloseTab,
        Self::NextTab,
        Self::PreviousTab,
        Self::ShowHosts,
        Self::ShowTerminal,
        Self::ShowSftp,
        Self::ShowSnippets,
        Self::ShowKeys,
        Self::ShowSettings,
    ];

    /// Stable identifier used in storage and by the interface.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::QuickConnect => "quick_connect",
            Self::NewServer => "new_server",
            Self::CloseTab => "close_tab",
            Self::NextTab => "next_tab",
            Self::PreviousTab => "previous_tab",
            Self::ShowHosts => "show_hosts",
            Self::ShowTerminal => "show_terminal",
            Self::ShowSftp => "show_sftp",
            Self::ShowSnippets => "show_snippets",
            Self::ShowKeys => "show_keys",
            Self::ShowSettings => "show_settings",
        }
    }

    /// Finds an action by its [`Self::id`].
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.id() == id)
    }

    /// Name shown in Settings.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Search => "Search servers",
            Self::QuickConnect => "Quick Connect",
            Self::NewServer => "Add server",
            Self::CloseTab => "Close terminal tab",
            Self::NextTab => "Next terminal tab",
            Self::PreviousTab => "Previous terminal tab",
            Self::ShowHosts => "Go to Hosts",
            Self::ShowTerminal => "Go to Terminal",
            Self::ShowSftp => "Go to SFTP",
            Self::ShowSnippets => "Go to Snippets",
            Self::ShowKeys => "Go to SSH Keys",
            Self::ShowSettings => "Go to Settings",
        }
    }

    fn default_chord(self, mac: bool) -> KeyChord {
        let primary = |key| KeyChord::new(key).with_primary();
        // `Ctrl+T` and `Ctrl+W` belong to the shell, so other systems add Shift.
        let tab_command = |key| {
            if mac {
                primary(key)
            } else {
                primary(key).with_shift()
            }
        };
        // `Cmd+Tab` switches apps on macOS; tabs use `Ctrl+Tab` there too.
        let tab_switch = if mac {
            KeyChord::new(ChordKey::Tab).with_secondary()
        } else {
            primary(ChordKey::Tab)
        };
        match self {
            Self::Search => primary(ChordKey::Letter('K')),
            Self::QuickConnect => tab_command(ChordKey::Letter('T')),
            Self::NewServer => primary(ChordKey::Letter('N')),
            Self::CloseTab => tab_command(ChordKey::Letter('W')),
            Self::NextTab => tab_switch,
            Self::PreviousTab => tab_switch.with_shift(),
            Self::ShowHosts => primary(ChordKey::Digit(1)),
            Self::ShowTerminal => primary(ChordKey::Digit(2)),
            Self::ShowSftp => primary(ChordKey::Digit(3)),
            Self::ShowSnippets => primary(ChordKey::Digit(4)),
            Self::ShowKeys => primary(ChordKey::Digit(5)),
            Self::ShowSettings => primary(ChordKey::Symbol(',')),
        }
    }
}

/// The non-modifier key of a [`KeyChord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChordKey {
    /// `'A'..='Z'`.
    Letter(char),
    /// `0..=9`.
    Digit(u8),
    /// `F1..=F12`.
    Function(u8),
    /// One of [`SYMBOLS`].
    Symbol(char),
    Tab,
    Enter,
    Space,
    PageUp,
    PageDown,
    Home,
    End,
    Up,
    Down,
    Left,
    Right,
}

/// Punctuation keys that can be part of a chord, as printed on a US keyboard.
pub const SYMBOLS: [char; 9] = [',', '.', '/', ';', '\'', '[', ']', '\\', '`'];

const NAMED_KEYS: [(ChordKey, &str); 11] = [
    (ChordKey::Tab, "Tab"),
    (ChordKey::Enter, "Enter"),
    (ChordKey::Space, "Space"),
    (ChordKey::PageUp, "PageUp"),
    (ChordKey::PageDown, "PageDown"),
    (ChordKey::Home, "Home"),
    (ChordKey::End, "End"),
    (ChordKey::Up, "Up"),
    (ChordKey::Down, "Down"),
    (ChordKey::Left, "Left"),
    (ChordKey::Right, "Right"),
];

impl ChordKey {
    fn parse(text: &str) -> Option<Self> {
        if let Some((key, _)) = NAMED_KEYS.iter().find(|(_, name)| *name == text) {
            return Some(*key);
        }
        if let Some(number) = text.strip_prefix('F').and_then(|n| n.parse().ok()) {
            return (1..=12).contains(&number).then_some(Self::Function(number));
        }
        let mut chars = text.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else {
            return None;
        };
        match c {
            'A'..='Z' => Some(Self::Letter(c)),
            '0'..='9' => Some(Self::Digit(c as u8 - b'0')),
            _ => SYMBOLS.contains(&c).then_some(Self::Symbol(c)),
        }
    }
}

impl fmt::Display for ChordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Letter(c) | Self::Symbol(c) => write!(f, "{c}"),
            Self::Digit(n) => write!(f, "{n}"),
            Self::Function(n) => write!(f, "F{n}"),
            named => {
                let name = NAMED_KEYS.iter().find(|(key, _)| key == named);
                f.write_str(name.map_or("", |(_, name)| name))
            }
        }
    }
}

/// A key with its modifiers, e.g. `Ctrl+Shift+T`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyChord {
    /// `Cmd` on macOS, `Ctrl` elsewhere.
    pub primary: bool,
    /// `Ctrl` on macOS, the Windows or Super key elsewhere.
    pub secondary: bool,
    pub alt: bool,
    pub shift: bool,
    pub key: ChordKey,
}

impl KeyChord {
    #[must_use]
    pub const fn new(key: ChordKey) -> Self {
        Self {
            primary: false,
            secondary: false,
            alt: false,
            shift: false,
            key,
        }
    }

    #[must_use]
    pub const fn with_primary(mut self) -> Self {
        self.primary = true;
        self
    }

    #[must_use]
    pub const fn with_secondary(mut self) -> Self {
        self.secondary = true;
        self
    }

    #[must_use]
    pub const fn with_alt(mut self) -> Self {
        self.alt = true;
        self
    }

    #[must_use]
    pub const fn with_shift(mut self) -> Self {
        self.shift = true;
        self
    }

    /// Parses the stored form, e.g. `Mod+Shift+T`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('+').rev();
        let mut chord = Self::new(ChordKey::parse(parts.next()?)?);
        for modifier in parts {
            let flag = match modifier {
                "Mod" => &mut chord.primary,
                "Mod2" => &mut chord.secondary,
                "Alt" => &mut chord.alt,
                "Shift" => &mut chord.shift,
                _ => return None,
            };
            if std::mem::replace(flag, true) {
                return None;
            }
        }
        Some(chord)
    }

    fn write(self, names: [&str; 4]) -> String {
        let mut out = String::new();
        let held = [self.primary, self.secondary, self.alt, self.shift];
        for (name, _) in names.iter().zip(held).filter(|(_, held)| *held) {
            out.push_str(name);
            out.push('+');
        }
        out.push_str(&self.key.to_string());
        out
    }

    /// The platform-neutral form accepted by [`Self::parse`].
    #[must_use]
    pub fn to_storage(self) -> String {
        self.write(["Mod", "Mod2", "Alt", "Shift"])
    }

    /// The form shown to the user on this system.
    #[must_use]
    pub fn display(self) -> String {
        self.display_on(cfg!(target_os = "macos"))
    }

    fn display_on(self, mac: bool) -> String {
        if mac {
            self.write(["Cmd", "Ctrl", "Option", "Shift"])
        } else {
            self.write(["Ctrl", "Super", "Alt", "Shift"])
        }
    }

    /// Whether the chord goes to the remote shell while the terminal has the focus.
    ///
    /// Shells and full-screen programs use `Ctrl+letter`, `Alt+key` and the function
    /// keys, so the app must not take them away.
    #[must_use]
    pub fn belongs_to_shell(self) -> bool {
        self.belongs_to_shell_on(cfg!(target_os = "macos"))
    }

    fn belongs_to_shell_on(self, mac: bool) -> bool {
        let (ctrl, command) = if mac {
            (self.secondary, self.primary)
        } else {
            (self.primary, self.secondary)
        };
        if command {
            return false;
        }
        if !ctrl {
            return true;
        }
        let control_code = matches!(
            self.key,
            ChordKey::Letter(_) | ChordKey::Symbol(_) | ChordKey::Space
        );
        self.alt || (control_code && !self.shift)
    }

    /// Why the user cannot assign this chord, or `Ok` if they can.
    fn check_assignable(self) -> Result<(), ShortcutError> {
        let function_key = matches!(self.key, ChordKey::Function(_));
        if !(self.primary || self.secondary || self.alt || function_key) {
            return Err(ShortcutError::NeedsModifier);
        }
        let editing = matches!(
            self.key,
            ChordKey::Letter('A' | 'C' | 'V' | 'X' | 'Y' | 'Z')
                | ChordKey::Left
                | ChordKey::Right
                | ChordKey::Up
                | ChordKey::Down
                | ChordKey::Home
                | ChordKey::End
                | ChordKey::Digit(0)
        );
        if self.primary && !self.secondary && !self.alt && editing {
            return Err(ShortcutError::Reserved);
        }
        Ok(())
    }
}

/// Why a chord was not assigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShortcutError {
    #[error("Add Ctrl, Alt or Cmd, or use a function key")]
    NeedsModifier,
    #[error("This combination is used for editing text or by the terminal")]
    Reserved,
    #[error("Already used for \u{201c}{}\u{201d}", .0.label())]
    Taken(ShortcutAction),
}

/// The active shortcuts: defaults plus the user's changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutMap {
    chords: BTreeMap<ShortcutAction, KeyChord>,
    mac: bool,
}

impl Default for ShortcutMap {
    fn default() -> Self {
        Self::defaults_on(cfg!(target_os = "macos"))
    }
}

impl ShortcutMap {
    fn defaults_on(mac: bool) -> Self {
        let chords = ShortcutAction::ALL
            .into_iter()
            .map(|action| (action, action.default_chord(mac)))
            .collect();
        Self { chords, mac }
    }

    /// Applies stored overrides (`action id -> chord`, empty for "no shortcut").
    ///
    /// Entries that are unknown, not assignable or in conflict are skipped, because they
    /// can come from a newer version or an edited backup.
    #[must_use]
    pub fn from_overrides(overrides: &BTreeMap<String, String>) -> Self {
        Self::default().with_overrides(overrides)
    }

    fn with_overrides(mut self, overrides: &BTreeMap<String, String>) -> Self {
        let known: Vec<_> = overrides
            .iter()
            .filter_map(|(id, text)| {
                let action = ShortcutAction::from_id(id)?;
                if text.is_empty() {
                    return Some((action, None));
                }
                Some((action, Some(KeyChord::parse(text)?)))
            })
            .collect();
        // Free every changed default first, so that two actions can swap chords.
        for (action, _) in &known {
            self.chords.remove(action);
        }
        for (action, chord) in known {
            if let Some(chord) = chord
                && self.assign(action, chord).is_err()
            {
                self.reset(action);
            }
        }
        self
    }

    /// The changes against the defaults, ready to be stored.
    #[must_use]
    pub fn overrides(&self) -> BTreeMap<String, String> {
        ShortcutAction::ALL
            .into_iter()
            .filter(|action| self.is_changed(*action))
            .map(|action| {
                let chord = self.chord(action).map(KeyChord::to_storage);
                (action.id().to_owned(), chord.unwrap_or_default())
            })
            .collect()
    }

    #[must_use]
    pub fn chord(&self, action: ShortcutAction) -> Option<KeyChord> {
        self.chords.get(&action).copied()
    }

    /// Whether the action has a shortcut other than its default.
    #[must_use]
    pub fn is_changed(&self, action: ShortcutAction) -> bool {
        self.chord(action) != Some(action.default_chord(self.mac))
    }

    /// The action to run for a pressed chord.
    #[must_use]
    pub fn action_for(&self, chord: KeyChord) -> Option<ShortcutAction> {
        self.chords
            .iter()
            .find_map(|(action, assigned)| (*assigned == chord).then_some(*action))
    }

    /// Assigns `chord` to `action`, replacing its current one.
    pub fn assign(&mut self, action: ShortcutAction, chord: KeyChord) -> Result<(), ShortcutError> {
        chord.check_assignable()?;
        match self.action_for(chord) {
            Some(other) if other != action => Err(ShortcutError::Taken(other)),
            _ => {
                self.chords.insert(action, chord);
                Ok(())
            }
        }
    }

    /// Leaves the action without a shortcut.
    pub fn clear(&mut self, action: ShortcutAction) {
        self.chords.remove(&action);
    }

    /// Restores the default, unless another action uses that chord now.
    pub fn reset(&mut self, action: ShortcutAction) -> bool {
        self.assign(action, action.default_chord(self.mac)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overrides(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(id, chord)| ((*id).to_owned(), (*chord).to_owned()))
            .collect()
    }

    #[test]
    fn defaults_are_unique_assignable_and_reach_the_app_from_the_terminal() {
        for mac in [false, true] {
            let map = ShortcutMap::defaults_on(mac);
            for action in ShortcutAction::ALL {
                let chord = map.chord(action).unwrap();
                assert_eq!(map.action_for(chord), Some(action));
                assert_eq!(chord.check_assignable(), Ok(()), "{action:?}");
                assert_eq!(ShortcutAction::from_id(action.id()), Some(action));
                assert!(!map.is_changed(action));
            }
            // Working with tabs must be possible without leaving the terminal.
            for action in [
                ShortcutAction::QuickConnect,
                ShortcutAction::CloseTab,
                ShortcutAction::NextTab,
                ShortcutAction::PreviousTab,
                ShortcutAction::ShowHosts,
            ] {
                assert!(!map.chord(action).unwrap().belongs_to_shell_on(mac));
            }
        }
    }

    #[test]
    fn chords_round_trip_and_reject_garbage() {
        for text in ["Mod+Shift+T", "Mod2+Tab", "Alt+F4", "Mod+,", "F12", "Mod+7"] {
            assert_eq!(KeyChord::parse(text).unwrap().to_storage(), text);
        }
        for text in [
            "",
            "+",
            "Mod",
            "Mod+",
            "Mod+Mod+K",
            "Hyper+K",
            "Mod+k",
            "F13",
        ] {
            assert_eq!(KeyChord::parse(text), None, "{text}");
        }
        let chord = KeyChord::parse("Mod+Alt+K").unwrap();
        assert_eq!(chord.display_on(false), "Ctrl+Alt+K");
        assert_eq!(chord.display_on(true), "Cmd+Option+K");
    }

    #[test]
    fn the_shell_keeps_its_own_keys() {
        let on = |text, mac| KeyChord::parse(text).unwrap().belongs_to_shell_on(mac);
        assert!(on("Mod+K", false), "Ctrl+K kills the line");
        assert!(on("Alt+B", false));
        assert!(on("F10", false));
        assert!(!on("Mod+Shift+K", false));
        assert!(!on("Mod+Tab", false));

        assert!(!on("Mod+K", true), "Cmd+K is not sent to the shell");
        assert!(on("Mod2+K", true));
        assert!(on("Alt+B", true));
    }

    #[test]
    fn assigning_reports_conflicts_and_reserved_chords() {
        let mut map = ShortcutMap::defaults_on(false);
        let parse = |text| KeyChord::parse(text).unwrap();
        assert_eq!(
            map.assign(ShortcutAction::Search, parse("Mod+N")),
            Err(ShortcutError::Taken(ShortcutAction::NewServer))
        );
        assert_eq!(
            map.assign(ShortcutAction::Search, parse("Mod+Shift+C")),
            Err(ShortcutError::Reserved)
        );
        assert_eq!(
            map.assign(ShortcutAction::Search, parse("Shift+K")),
            Err(ShortcutError::NeedsModifier)
        );
        assert_eq!(map.chord(ShortcutAction::Search), Some(parse("Mod+K")));

        map.assign(ShortcutAction::Search, parse("F3")).unwrap();
        map.clear(ShortcutAction::NewServer);
        assert_eq!(
            map.overrides(),
            overrides(&[("search", "F3"), ("new_server", "")])
        );
        assert!(map.reset(ShortcutAction::Search));
        assert_eq!(map.overrides(), overrides(&[("new_server", "")]));
    }

    #[test]
    fn stored_overrides_can_swap_chords_and_ignore_bad_entries() {
        let stored = overrides(&[("search", "Mod+N"), ("new_server", "Mod+K")]);
        let map = ShortcutMap::defaults_on(false).with_overrides(&stored);
        assert_eq!(map.overrides(), stored);

        let bad = overrides(&[
            ("search", "Mod+1"),
            ("close_tab", "nonsense"),
            ("from_the_future", "Mod+J"),
        ]);
        let map = ShortcutMap::defaults_on(false).with_overrides(&bad);
        assert_eq!(map, ShortcutMap::defaults_on(false));
    }
}
