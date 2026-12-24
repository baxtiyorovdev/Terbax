//! Terminal state model (cursor, saved cursor, pen attributes, DEC/ANSI modes,
//! scroll margins, tab stops, title, and text selection).
//!
//! Strictly separated from ANSI byte parsing, screen buffer storage, and UI rendering.

use crate::color::CellStyle;
use crate::mouse::{MouseEncoding, MouseTracking};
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
    /// Pointer events the remote program asked for (`?9` / `?1000` / `?1002` / `?1003`).
    pub mouse_tracking: MouseTracking,
    /// Format of the mouse reports (`?1006` / `?1015`).
    pub mouse_encoding: MouseEncoding,
    /// The wheel sends arrow keys in the alternate screen (`?1007`, default `true`).
    pub alternate_scroll: bool,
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
            mouse_tracking: MouseTracking::Off,
            mouse_encoding: MouseEncoding::Legacy,
            alternate_scroll: true,
        }
    }
}

/// Character set selected with `ESC (` or `ESC )`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Charset {
    /// Characters are printed as received.
    #[default]
    Ascii,
    /// DEC Special Graphics: `_` to `~` draw lines and symbols. Programs use it for frames when
    /// the server has no UTF-8 locale.
    LineDrawing,
}

impl Charset {
    /// Returns the character to print for `ch`.
    #[must_use]
    pub const fn translate(self, ch: char) -> char {
        if matches!(self, Self::Ascii) {
            return ch;
        }
        match ch {
            '_' => ' ',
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
        }
    }
}

/// The character sets G0 and G1, and which of them is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Charsets {
    /// Set by `ESC (`, used after SI (`0x0F`) and at the start.
    pub g0: Charset,
    /// Set by `ESC )`, used after SO (`0x0E`).
    pub g1: Charset,
    /// `true` while G1 is in use.
    pub shifted: bool,
}

impl Charsets {
    /// Returns the character to print for `ch` in the set that is in use.
    #[must_use]
    pub const fn translate(self, ch: char) -> char {
        if self.shifted {
            self.g1.translate(ch)
        } else {
            self.g0.translate(ch)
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
    /// Saved character sets.
    pub charsets: Charsets,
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
    /// Character sets for printed text.
    pub charsets: Charsets,
    /// Viewport `(column, row)` of the last mouse event sent to the remote program.
    pub last_mouse_cell: Option<(u16, u16)>,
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
            scroll_top: 0,
            scroll_bottom: size.rows.saturating_sub(1),
            modes: TerminalModes::default(),
            saved_cursor: None,
            saved_primary_cursor: None,
            tab_stops: Vec::new(),
            title: None,
            last_printed_char: None,
            selection: None,
            charsets: Charsets::default(),
            last_mouse_cell: None,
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

    /// Saves current cursor position and pen attributes (DECSC / CSI s).
    pub fn save_cursor(&mut self) {
        self.saved_cursor = Some(SavedCursor {
            position: self.cursor,
            style: self.pen,
            wrap_pending: self.wrap_pending,
            origin_mode: self.modes.origin_mode,
            charsets: self.charsets,
        });
    }

    /// Restores previously saved cursor position and pen attributes (DECRC / CSI u).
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
