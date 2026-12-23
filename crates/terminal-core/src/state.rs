//! Terminal state model (cursor, saved cursor, pen attributes, DEC/ANSI modes,
//! scroll margins, tab stops, title, and text selection).
//!
//! Strictly separated from ANSI byte parsing, screen buffer storage, and UI rendering.

use crate::color::CellStyle;
use crate::{CursorPosition, TerminalEvent, TerminalSize};

/// Visual cursor rendering shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorStyle {
    /// Solid block cursor (default).
    #[default]
    Block,
    /// Horizontal underline cursor.
    Underline,
    /// Thin vertical bar cursor.
    Bar,
}

/// Character set that can be designated into G0 or G1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Charset {
    /// US ASCII (`B`, default): characters are printed unchanged.
    #[default]
    Ascii,
    /// DEC Special Graphics (`0`): `0x60..=0x7E` print as line-drawing symbols.
    DecSpecialGraphics,
}

impl Charset {
    /// Translates a received character to the Unicode character it displays as.
    #[must_use]
    pub const fn map(self, ch: char) -> char {
        match self {
            Self::Ascii => ch,
            Self::DecSpecialGraphics => match ch {
                '`' => '◆',
                'a' => '▒',
                'b' => '␉',
                'c' => '␌',
                'd' => '␍',
                'e' => '␊',
                'f' => '°',
                'g' => '±',
                'h' => '␤',
                'i' => '␋',
                'j' => '┘',
                'k' => '┐',
                'l' => '┌',
                'm' => '└',
                'n' => '┼',
                'o' => '⎺',
                'p' => '⎻',
                'q' => '─',
                'r' => '⎼',
                's' => '⎽',
                't' => '├',
                'u' => '┤',
                'v' => '┴',
                'w' => '┬',
                'x' => '│',
                'y' => '≤',
                'z' => '≥',
                '{' => 'π',
                '|' => '≠',
                '}' => '£',
                '~' => '·',
                _ => ch,
            },
        }
    }
}

/// Selects one of the two designated character set slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CharsetSlot {
    /// G0, designated by `ESC (` and activated by SI (`0x0F`).
    #[default]
    G0,
    /// G1, designated by `ESC )` and activated by SO (`0x0E`).
    G1,
}

/// Designated G0/G1 character sets and the slot used for printing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CharsetState {
    /// Character set designated into G0.
    pub g0: Charset,
    /// Character set designated into G1.
    pub g1: Charset,
    /// Slot that printed characters are translated through.
    pub active: CharsetSlot,
}

impl CharsetState {
    /// Designates `charset` into `slot` without changing the active slot.
    pub const fn designate(&mut self, slot: CharsetSlot, charset: Charset) {
        match slot {
            CharsetSlot::G0 => self.g0 = charset,
            CharsetSlot::G1 => self.g1 = charset,
        }
    }

    /// Translates `ch` through the character set in the active slot.
    #[must_use]
    pub const fn map(&self, ch: char) -> char {
        match self.active {
            CharsetSlot::G0 => self.g0.map(ch),
            CharsetSlot::G1 => self.g1.map(ch),
        }
    }
}

/// DEC private and ANSI terminal mode flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalModes {
    /// DECCKM (`?1`): Application cursor keys mode (`\x1bOA` vs `\x1b[A`).
    pub application_cursor_keys: bool,
    /// DECOM (`?6`): Origin mode (cursor coordinates relative to scroll margins).
    pub origin_mode: bool,
    /// DECAWM (`?7`): Automatic right-margin wraparound (default `true`).
    pub autowrap: bool,
    /// DECTCEM (`?25`): Cursor visibility (default `true`).
    pub cursor_visible: bool,
    /// IRM (`4`): Insert mode (shift existing characters right on print).
    pub insert_mode: bool,
    /// LNM (`20`): Automatic newline mode (LF implies CR, Enter sends CRLF).
    pub linefeed_newline_mode: bool,
    /// Alternate screen buffer active (`?47` / `?1047` / `?1049`).
    pub alternate_screen: bool,
    /// Bracketed paste mode (`?2004`).
    pub bracketed_paste: bool,
}

impl Default for TerminalModes {
    fn default() -> Self {
        Self {
            application_cursor_keys: false,
            origin_mode: false,
            autowrap: true,
            cursor_visible: true,
            insert_mode: false,
            linefeed_newline_mode: false,
            alternate_screen: false,
            bracketed_paste: false,
        }
    }
}

/// Saved cursor snapshot (DECSC / DECRC / CSI s / CSI u).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SavedCursor {
    /// Saved cursor position.
    pub position: CursorPosition,
    /// Saved pen style.
    pub style: CellStyle,
    /// Saved deferred-wrap state.
    pub wrap_pending: bool,
    /// Saved origin mode flag.
    pub origin_mode: bool,
    /// Saved G0/G1 character sets and active slot.
    pub charsets: CharsetState,
}

/// A point inside the terminal history+viewport grid.
///
/// `line` is an absolute 0-based index from the oldest retained scrollback line
/// (`0..scrollback.len() + rows`). Using absolute coordinates allows selection to
/// remain anchored even while scrolling through history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GridPoint {
    /// Absolute line index across scrollback + active viewport.
    pub line: usize,
    /// 0-based column index.
    pub col: u16,
}

/// Active rectangular/stream text selection in the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSelection {
    /// Selection starting anchor point.
    pub anchor: GridPoint,
    /// Selection moving endpoint.
    pub end: GridPoint,
}

impl TerminalSelection {
    /// Creates a new selection starting and ending at `point`.
    #[must_use]
    pub const fn new(anchor: GridPoint, end: GridPoint) -> Self {
        Self { anchor, end }
    }

    /// Returns `(start, end)` ordered so `start <= end`.
    #[must_use]
    pub fn ordered(&self) -> (GridPoint, GridPoint) {
        if self.anchor <= self.end {
            (self.anchor, self.end)
        } else {
            (self.end, self.anchor)
        }
    }

    /// Returns `true` if cell `(line, col)` falls within the selection range (inclusive).
    #[must_use]
    pub fn contains(&self, line: usize, col: u16) -> bool {
        let (start, end) = self.ordered();
        let point = GridPoint { line, col };
        point >= start && point <= end
    }
}

/// Complete mutable terminal state decoupled from grid storage and parsing.
#[derive(Debug, Clone)]
pub struct TerminalState {
    /// Current logical grid dimensions.
    pub size: TerminalSize,
    /// Current 0-indexed cursor position within the active viewport.
    pub cursor: CursorPosition,
    /// Visual cursor shape.
    pub cursor_style: CursorStyle,
    /// Deferred line wrap flag (VT100 xenl / last-column wrap semantics).
    pub wrap_pending: bool,
    /// Active SGR pen attributes applied to printed characters.
    pub pen: CellStyle,
    /// G0/G1 character sets applied to printed characters.
    pub charsets: CharsetState,
    /// Top row of active scrolling region (0-indexed, inclusive).
    pub scroll_top: u16,
    /// Bottom row of active scrolling region (0-indexed, inclusive).
    pub scroll_bottom: u16,
    /// Active DEC/ANSI terminal modes.
    pub modes: TerminalModes,
    /// Saved cursor for primary screen.
    pub saved_cursor: Option<SavedCursor>,
    /// Saved cursor for alternate screen (`?1049`).
    pub saved_primary_cursor: Option<SavedCursor>,
    /// Horizontal tab stop bitmap (length == `size.cols`).
    pub tab_stops: Vec<bool>,
    /// Most recent OSC 0 / OSC 2 terminal title.
    pub title: Option<String>,
    /// Last printable character (used by CSI `b` / REP).
    pub last_printed_char: Option<char>,
    /// Active user text selection, if any.
    pub selection: Option<TerminalSelection>,
    /// Pending semantic events collected during the current parse batch.
    pub pending_events: Vec<TerminalEvent>,
}

impl TerminalState {
    /// Initializes fresh terminal state for the given viewport `size`.
    #[must_use]
    pub fn new(size: TerminalSize) -> Self {
        let mut state = Self {
            size,
            cursor: CursorPosition::default(),
            cursor_style: CursorStyle::Block,
            wrap_pending: false,
            pen: CellStyle::default(),
            charsets: CharsetState::default(),
            scroll_top: 0,
            scroll_bottom: size.rows.saturating_sub(1),
            modes: TerminalModes::default(),
            saved_cursor: None,
            saved_primary_cursor: None,
            tab_stops: Vec::new(),
            title: None,
            last_printed_char: None,
            selection: None,
            pending_events: Vec::new(),
        };
        state.reset_tab_stops();
        state
    }

    /// Resets horizontal tab stops to standard 8-column intervals.
    pub fn reset_tab_stops(&mut self) {
        let cols = usize::from(self.size.cols);
        self.tab_stops.clear();
        self.tab_stops.resize(cols, false);
        for col in (8..cols).step_by(8) {
            self.tab_stops[col] = true;
        }
    }

    /// Resets terminal state (RIS / `ESC c`) while preserving viewport dimensions.
    pub fn reset(&mut self) {
        let size = self.size;
        *self = Self::new(size);
    }

    /// Resets the G0/G1 character sets to ASCII, including the ones held by saved
    /// cursors, so that a later restore cannot bring an old designation back.
    pub fn reset_charsets(&mut self) {
        self.charsets = CharsetState::default();
        for saved in [&mut self.saved_cursor, &mut self.saved_primary_cursor]
            .into_iter()
            .flatten()
        {
            saved.charsets = CharsetState::default();
        }
    }

    /// Updates viewport dimensions, clamping cursor, scroll region, and tab stops.
    pub fn resize(&mut self, new_size: TerminalSize) {
        let old_cols = usize::from(self.size.cols);
        let new_cols = usize::from(new_size.cols);
        self.size = new_size;

        if new_cols > old_cols {
            self.tab_stops.resize(new_cols, false);
            let start = old_cols.div_ceil(8) * 8;
            for col in (start..new_cols).step_by(8) {
                if col > 0 {
                    self.tab_stops[col] = true;
                }
            }
        } else {
            self.tab_stops.truncate(new_cols);
        }

        self.scroll_top = 0;
        self.scroll_bottom = new_size.rows.saturating_sub(1);
        self.cursor.col = self.cursor.col.min(new_size.cols.saturating_sub(1));
        self.cursor.row = self.cursor.row.min(new_size.rows.saturating_sub(1));
        self.wrap_pending = false;
        self.selection = None;
    }

    /// Saves current cursor position, pen attributes, and character sets (DECSC / CSI s).
    pub fn save_cursor(&mut self) {
        self.saved_cursor = Some(SavedCursor {
            position: self.cursor,
            style: self.pen,
            wrap_pending: self.wrap_pending,
            origin_mode: self.modes.origin_mode,
            charsets: self.charsets,
        });
    }

    /// Restores previously saved cursor position, pen attributes, and character sets
    /// (DECRC / CSI u).
    pub fn restore_cursor(&mut self) {
        if let Some(saved) = self.saved_cursor {
            self.cursor.col = saved.position.col.min(self.size.cols.saturating_sub(1));
            self.cursor.row = saved.position.row.min(self.size.rows.saturating_sub(1));
            self.pen = saved.style;
            self.wrap_pending = saved.wrap_pending;
            self.modes.origin_mode = saved.origin_mode;
            self.charsets = saved.charsets;
        }
    }

    /// Sets vertical scrolling margins (`top..=bottom`, 0-indexed).
    pub fn set_scroll_region(&mut self, top: u16, bottom: u16) {
        let max_row = self.size.rows.saturating_sub(1);
        let clamped_top = top.min(max_row);
        let clamped_bottom = bottom.min(max_row);
        if clamped_top < clamped_bottom {
            self.scroll_top = clamped_top;
            self.scroll_bottom = clamped_bottom;
        } else {
            self.scroll_top = 0;
            self.scroll_bottom = max_row;
        }
        // DECSTBM always homes cursor (respecting origin mode).
        self.move_cursor_to(0, 0);
    }

    /// Moves cursor to `(col, row)` (0-indexed), respecting origin mode if enabled.
    pub fn move_cursor_to(&mut self, col: u16, row: u16) {
        let max_col = self.size.cols.saturating_sub(1);
        let (min_row, max_row) = if self.modes.origin_mode {
            (self.scroll_top, self.scroll_bottom)
        } else {
            (0, self.size.rows.saturating_sub(1))
        };
        let target_row = if self.modes.origin_mode {
            self.scroll_top.saturating_add(row)
        } else {
            row
        };
        self.cursor.col = col.min(max_col);
        self.cursor.row = target_row.clamp(min_row, max_row);
        self.wrap_pending = false;
    }

    /// Finds the next tab stop to the right of the current cursor column.
    #[must_use]
    pub fn next_tab_stop(&self, from_col: u16) -> u16 {
        let max_col = self.size.cols.saturating_sub(1);
        for col in (usize::from(from_col) + 1)..usize::from(self.size.cols) {
            if self.tab_stops.get(col).copied().unwrap_or(false) {
                return u16::try_from(col).unwrap_or(max_col);
            }
        }
        max_col
    }

    /// Finds the previous tab stop to the left of `from_col`.
    #[must_use]
    pub fn prev_tab_stop(&self, from_col: u16) -> u16 {
        for col in (0..usize::from(from_col)).rev() {
            if self.tab_stops.get(col).copied().unwrap_or(false) {
                return u16::try_from(col).unwrap_or(0);
            }
        }
        0
    }

    /// Records a terminal event to be returned to the caller after processing a batch.
    pub fn push_event(&mut self, event: TerminalEvent) {
        if matches!(event, TerminalEvent::Damaged)
            && self
                .pending_events
                .iter()
                .any(|e| matches!(e, TerminalEvent::Damaged))
        {
            return;
        }
        self.pending_events.push(event);
    }

    /// Drains all accumulated events from the current batch.
    pub fn drain_events(&mut self) -> Vec<TerminalEvent> {
        std::mem::take(&mut self.pending_events)
    }
}
