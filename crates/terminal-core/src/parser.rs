//! VT100 / xterm ANSI escape sequence parser powered by Alacritty's `vte` state machine.
//!
//! Strictly separated from SSH transport and UI rendering: feeds raw decoded terminal
//! byte streams and translates them into mutations against [`TerminalState`] and
//! [`ScreenBuffer`].

use crate::TerminalEvent;
use crate::buffer::{ClearLineMode, ClearScreenMode, ScreenBuffer};
use crate::color::{Cell, CellFlags, NamedColor, RgbColor, TerminalColor};
use crate::mouse::{MouseEncoding, MouseTracking};
use crate::state::{Charset, CursorStyle, TerminalState};
use std::fmt;
use unicode_width::UnicodeWidthChar;
use vte::{Params, Parser, Perform};

/// Stateful byte-stream ANSI / VT parser wrapping [`vte::Parser`].
///
/// Correctly preserves partial UTF-8 codepoints and escape sequences split across
/// arbitrary SSH packet boundaries without allocating inside the parser state machine.
pub struct AnsiParser {
    inner: Parser,
}

impl Default for AnsiParser {
    fn default() -> Self {
        Self::new()
    }
}

impl AnsiParser {
    /// Creates a fresh [`AnsiParser`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Parser::new(),
        }
    }

    /// Feeds raw byte output into the VT parser, mutating `state` and `buffer`.
    pub fn advance(&mut self, state: &mut TerminalState, buffer: &mut ScreenBuffer, bytes: &[u8]) {
        let mut performer = TerminalPerformer { state, buffer };
        self.inner.advance(&mut performer, bytes);
    }
}

impl fmt::Debug for AnsiParser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnsiParser").finish_non_exhaustive()
    }
}

struct TerminalPerformer<'a> {
    state: &'a mut TerminalState,
    buffer: &'a mut ScreenBuffer,
}

impl TerminalPerformer<'_> {
    fn line_feed(&mut self) {
        self.state.wrap_pending = false;
        let bg = self.state.pen.bg;
        if self.state.cursor.row == self.state.scroll_bottom {
            self.buffer
                .scroll_up(self.state.scroll_top, self.state.scroll_bottom, 1, bg);
        } else if self.state.cursor.row + 1 < self.state.size.rows {
            self.state.cursor.row += 1;
        }
        if self.state.modes.linefeed_newline_mode {
            self.state.cursor.col = 0;
        }
        self.buffer.mark_cursor_dirty();
        self.state.push_event(TerminalEvent::Damaged);
    }

    fn reverse_index(&mut self) {
        self.state.wrap_pending = false;
        let bg = self.state.pen.bg;
        if self.state.cursor.row == self.state.scroll_top {
            self.buffer
                .scroll_down(self.state.scroll_top, self.state.scroll_bottom, 1, bg);
        } else {
            self.state.cursor.row = self.state.cursor.row.saturating_sub(1);
        }
        self.buffer.mark_cursor_dirty();
        self.state.push_event(TerminalEvent::Damaged);
    }

    fn put_char(&mut self, ch: char) {
        let width = UnicodeWidthChar::width(ch).unwrap_or(0);
        if width == 0 {
            return;
        }
        let cols = self.state.size.cols;
        if cols == 0 {
            return;
        }

        // Perform deferred wrap if previous character filled the right margin.
        if self.state.wrap_pending {
            if self.state.modes.autowrap {
                let prev_row = self.state.cursor.row;
                self.buffer.set_row_wrapped(prev_row, true);
                self.state.cursor.col = 0;
                self.line_feed();
            } else {
                self.state.wrap_pending = false;
            }
        }

        // Wide character at final column wraps to next line first if autowrap is enabled.
        if width == 2 && self.state.cursor.col + 1 >= cols {
            if self.state.modes.autowrap && cols >= 2 {
                let prev_row = self.state.cursor.row;
                self.buffer.set_cell(
                    self.state.cursor.col,
                    prev_row,
                    Cell::blank_with_bg(self.state.pen.bg),
                );
                self.buffer.set_row_wrapped(prev_row, true);
                self.state.cursor.col = 0;
                self.line_feed();
            } else {
                return;
            }
        }

        let row = self.state.cursor.row;
        let col = self.state.cursor.col;

        if self.state.modes.insert_mode {
            self.buffer.insert_cells(col, row, width, self.state.pen.bg);
        }

        let mut cell = Cell::with_style(ch, self.state.pen);
        if width == 2 {
            cell.flags.insert(CellFlags::WIDE_CHAR);
            self.buffer.set_cell(col, row, cell);
            if col + 1 < cols {
                let mut spacer = Cell::with_style(' ', self.state.pen);
                spacer.flags.insert(CellFlags::WIDE_CHAR_SPACER);
                self.buffer.set_cell(col + 1, row, spacer);
            }
        } else {
            self.buffer.set_cell(col, row, cell);
        }

        let next_col = col.saturating_add(u16::try_from(width).unwrap_or(1));
        if next_col >= cols {
            if self.state.modes.autowrap {
                self.state.cursor.col = cols.saturating_sub(1);
                self.state.wrap_pending = true;
            } else {
                self.state.cursor.col = cols.saturating_sub(1);
            }
        } else {
            self.state.cursor.col = next_col;
        }

        self.state.last_printed_char = Some(ch);
        self.buffer.mark_cursor_dirty();
        self.state.push_event(TerminalEvent::Damaged);
    }

    fn apply_sgr(&mut self, params: &Params) {
        if params.is_empty() {
            self.state.pen.reset();
            return;
        }

        let items: Vec<&[u16]> = params.iter().collect();
        let mut idx = 0usize;

        while idx < items.len() {
            let sub = items[idx];
            let code = sub.first().copied().unwrap_or(0);
            match code {
                0 => self.state.pen.reset(),
                1 => self.state.pen.flags.insert(CellFlags::BOLD),
                2 => self.state.pen.flags.insert(CellFlags::DIM),
                3 => self.state.pen.flags.insert(CellFlags::ITALIC),
                4 => {
                    // SGR 4 or 4:1..4:5 enables underline; 4:0 disables underline.
                    if sub.len() > 1 && sub[1] == 0 {
                        self.state.pen.flags.remove(CellFlags::UNDERLINE);
                    } else {
                        self.state.pen.flags.insert(CellFlags::UNDERLINE);
                    }
                }
                5 | 6 => self.state.pen.flags.insert(CellFlags::BLINK),
                7 => self.state.pen.flags.insert(CellFlags::INVERSE),
                8 => self.state.pen.flags.insert(CellFlags::HIDDEN),
                9 => self.state.pen.flags.insert(CellFlags::STRIKETHROUGH),
                21 => self.state.pen.flags.insert(CellFlags::UNDERLINE),
                22 => {
                    self.state.pen.flags.remove(CellFlags::BOLD);
                    self.state.pen.flags.remove(CellFlags::DIM);
                }
                23 => self.state.pen.flags.remove(CellFlags::ITALIC),
                24 => self.state.pen.flags.remove(CellFlags::UNDERLINE),
                25 => self.state.pen.flags.remove(CellFlags::BLINK),
                27 => self.state.pen.flags.remove(CellFlags::INVERSE),
                28 => self.state.pen.flags.remove(CellFlags::HIDDEN),
                29 => self.state.pen.flags.remove(CellFlags::STRIKETHROUGH),
                30..=37 => {
                    if let Some(named) = NamedColor::from_index((code - 30) as u8) {
                        self.state.pen.fg = TerminalColor::Named(named);
                    }
                }
                38 => {
                    if let Some((color, consumed)) = parse_extended_color(&items, idx) {
                        self.state.pen.fg = color;
                        idx += consumed;
                    }
                }
                39 => self.state.pen.fg = TerminalColor::DefaultForeground,
                40..=47 => {
                    if let Some(named) = NamedColor::from_index((code - 40) as u8) {
                        self.state.pen.bg = TerminalColor::Named(named);
                    }
                }
                48 => {
                    if let Some((color, consumed)) = parse_extended_color(&items, idx) {
                        self.state.pen.bg = color;
                        idx += consumed;
                    }
                }
                49 => self.state.pen.bg = TerminalColor::DefaultBackground,
                90..=97 => {
                    if let Some(named) = NamedColor::from_index((code - 90 + 8) as u8) {
                        self.state.pen.fg = TerminalColor::Named(named);
                    }
                }
                100..=107 => {
                    if let Some(named) = NamedColor::from_index((code - 100 + 8) as u8) {
                        self.state.pen.bg = TerminalColor::Named(named);
                    }
                }
                _ => {}
            }
            idx += 1;
        }
    }

    fn set_dec_private_mode(&mut self, mode: u16, enabled: bool) {
        match mode {
            1 => self.state.modes.application_cursor_keys = enabled,
            6 => {
                self.state.modes.origin_mode = enabled;
                self.state.move_cursor_to(0, 0);
                self.buffer.mark_cursor_dirty();
            }
            7 => self.state.modes.autowrap = enabled,
            25 => {
                if self.state.modes.cursor_visible != enabled {
                    self.state.modes.cursor_visible = enabled;
                    self.buffer.mark_cursor_dirty();
                    self.state.push_event(TerminalEvent::Damaged);
                }
            }
            47 | 1047 => {
                if enabled {
                    self.state.modes.alternate_screen = true;
                    self.buffer.enter_alternate_screen(mode == 1047);
                } else {
                    self.state.modes.alternate_screen = false;
                    self.buffer.leave_alternate_screen();
                }
                self.state.push_event(TerminalEvent::Damaged);
            }
            1048 => {
                if enabled {
                    self.state.save_cursor();
                } else {
                    self.state.restore_cursor();
                    self.buffer.mark_cursor_dirty();
                }
            }
            1049 => {
                if enabled {
                    if !self.state.modes.alternate_screen {
                        self.state.saved_primary_cursor = Some(crate::state::SavedCursor {
                            position: self.state.cursor,
                            style: self.state.pen,
                            wrap_pending: self.state.wrap_pending,
                            origin_mode: self.state.modes.origin_mode,
                            charsets: self.state.charsets,
                        });
                        self.state.modes.alternate_screen = true;
                        self.buffer.enter_alternate_screen(true);
                        self.state.cursor = crate::CursorPosition::default();
                        self.state.wrap_pending = false;
                    }
                } else if self.state.modes.alternate_screen {
                    self.state.modes.alternate_screen = false;
                    self.buffer.leave_alternate_screen();
                    if let Some(saved) = self.state.saved_primary_cursor.take() {
                        self.state.cursor.col = saved
                            .position
                            .col
                            .min(self.state.size.cols.saturating_sub(1));
                        self.state.cursor.row = saved
                            .position
                            .row
                            .min(self.state.size.rows.saturating_sub(1));
                        self.state.pen = saved.style;
                        self.state.wrap_pending = saved.wrap_pending;
                        self.state.modes.origin_mode = saved.origin_mode;
                        self.state.charsets = saved.charsets;
                    }
                }
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            2004 => self.state.modes.bracketed_paste = enabled,
            9 => self.set_mouse_tracking(MouseTracking::PressOnly, enabled),
            1000 => self.set_mouse_tracking(MouseTracking::Buttons, enabled),
            1002 => self.set_mouse_tracking(MouseTracking::Drag, enabled),
            1003 => self.set_mouse_tracking(MouseTracking::AnyMotion, enabled),
            1006 => self.set_mouse_encoding(MouseEncoding::Sgr, enabled),
            1007 => self.state.modes.alternate_scroll = enabled,
            1015 => self.set_mouse_encoding(MouseEncoding::Urxvt, enabled),
            _ => {}
        }
    }

    /// Only one tracking mode is active at a time, and turning any of them off ends the tracking.
    fn set_mouse_tracking(&mut self, tracking: MouseTracking, enabled: bool) {
        self.state.modes.mouse_tracking = if enabled {
            tracking
        } else {
            MouseTracking::Off
        };
        self.state.last_mouse_cell = None;
    }

    fn set_mouse_encoding(&mut self, encoding: MouseEncoding, enabled: bool) {
        if enabled {
            self.state.modes.mouse_encoding = encoding;
        } else if self.state.modes.mouse_encoding == encoding {
            self.state.modes.mouse_encoding = MouseEncoding::Legacy;
        }
    }

    fn set_ansi_mode(&mut self, mode: u16, enabled: bool) {
        match mode {
            4 => self.state.modes.insert_mode = enabled,
            20 => self.state.modes.linefeed_newline_mode = enabled,
            _ => {}
        }
    }
}

/// Parses extended SGR 38/48 colors in both colon-subparameter (`38:2::R:G:B`, `38:5:N`)
/// and semicolon-parameter (`38;2;R;G;B`, `38;5;N`) forms.
///
/// Returns `(color, extra_param_groups_consumed)`.
fn parse_extended_color(items: &[&[u16]], idx: usize) -> Option<(TerminalColor, usize)> {
    let sub = items[idx];

    // Colon-separated subparameters inside the same param group:
    // e.g. `38:5:196` or `38:2:colorspace:R:G:B` or `38:2:R:G:B`
    if sub.len() >= 2 {
        match sub[1] {
            5 => {
                let color_idx = *sub.get(2)?;
                return Some((TerminalColor::Indexed(clamp_u8(color_idx)), 0));
            }
            2 => {
                // ITU T.416 allows optional colorspace ID: `38:2:cs:r:g:b` (len >= 6) or `38:2:r:g:b` (len == 5)
                let (r, g, b) = if sub.len() >= 6 {
                    (sub[3], sub[4], sub[5])
                } else if sub.len() >= 5 {
                    (sub[2], sub[3], sub[4])
                } else {
                    return None;
                };
                return Some((
                    TerminalColor::Rgb(RgbColor::new(clamp_u8(r), clamp_u8(g), clamp_u8(b))),
                    0,
                ));
            }
            _ => return None,
        }
    }

    // Semicolon-separated parameters across subsequent param groups:
    // `38;5;N` or `38;2;R;G;B`
    let kind = items.get(idx + 1)?.first().copied()?;
    match kind {
        5 => {
            let color_idx = items.get(idx + 2)?.first().copied()?;
            Some((TerminalColor::Indexed(clamp_u8(color_idx)), 2))
        }
        2 => {
            let r = items.get(idx + 2)?.first().copied()?;
            let g = items.get(idx + 3)?.first().copied()?;
            let b = items.get(idx + 4)?.first().copied()?;
            Some((
                TerminalColor::Rgb(RgbColor::new(clamp_u8(r), clamp_u8(g), clamp_u8(b))),
                4,
            ))
        }
        _ => None,
    }
}

const fn clamp_u8(val: u16) -> u8 {
    if val > 255 { 255 } else { val as u8 }
}

fn csi_param(params: &Params, index: usize, default: u16) -> u16 {
    let val = params
        .iter()
        .nth(index)
        .and_then(|sub| sub.first().copied())
        .unwrap_or(0);
    if val == 0 { default } else { val }
}

fn csi_param_allow_zero(params: &Params, index: usize, default: u16) -> u16 {
    params
        .iter()
        .nth(index)
        .and_then(|sub| sub.first().copied())
        .unwrap_or(default)
}

impl Perform for TerminalPerformer<'_> {
    fn print(&mut self, c: char) {
        self.put_char(self.state.charsets.translate(c));
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x07 => {
                // BEL
                self.state.push_event(TerminalEvent::Bell);
            }
            0x08 => {
                // BS (Backspace)
                if self.state.wrap_pending {
                    self.state.wrap_pending = false;
                } else {
                    self.state.cursor.col = self.state.cursor.col.saturating_sub(1);
                }
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            0x09 => {
                // HT (Horizontal Tab)
                self.state.wrap_pending = false;
                self.state.cursor.col = self.state.next_tab_stop(self.state.cursor.col);
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            0x0A..=0x0C => {
                // LF, VT, FF
                self.line_feed();
            }
            // SO and SI switch between the character sets G1 and G0.
            0x0E => self.state.charsets.shifted = true,
            0x0F => self.state.charsets.shifted = false,
            0x0D => {
                // CR (Carriage Return)
                self.state.wrap_pending = false;
                self.state.cursor.col = 0;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            _ => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        if params.len() < 2 {
            return;
        }
        let cmd = params[0];
        if cmd == b"0" || cmd == b"2" {
            let title = String::from_utf8_lossy(params[1]).into_owned();
            if self.state.title.as_deref() != Some(title.as_str()) {
                self.state.title = Some(title.clone());
                self.state.push_event(TerminalEvent::TitleChanged(title));
            }
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        if ignore {
            return;
        }

        let private = intermediates.first().copied();
        let bg = self.state.pen.bg;

        match (private, action) {
            // Cursor Up (CUU)
            (None, 'A') => {
                let n = csi_param(params, 0, 1);
                let top = if self.state.cursor.row >= self.state.scroll_top {
                    self.state.scroll_top
                } else {
                    0
                };
                self.state.cursor.row = self.state.cursor.row.saturating_sub(n).max(top);
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Down (CUD)
            (None, 'B') | (None, 'e') => {
                let n = csi_param(params, 0, 1);
                let bottom = if self.state.cursor.row <= self.state.scroll_bottom {
                    self.state.scroll_bottom
                } else {
                    self.state.size.rows.saturating_sub(1)
                };
                self.state.cursor.row = self.state.cursor.row.saturating_add(n).min(bottom);
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Forward (CUF)
            (None, 'C') | (None, 'a') => {
                let n = csi_param(params, 0, 1);
                let max_col = self.state.size.cols.saturating_sub(1);
                self.state.cursor.col = self.state.cursor.col.saturating_add(n).min(max_col);
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Backward (CUB)
            (None, 'D') => {
                let n = csi_param(params, 0, 1);
                self.state.cursor.col = self.state.cursor.col.saturating_sub(n);
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Next Line (CNL)
            (None, 'E') => {
                let n = csi_param(params, 0, 1);
                let bottom = self.state.scroll_bottom;
                self.state.cursor.row = self.state.cursor.row.saturating_add(n).min(bottom);
                self.state.cursor.col = 0;
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Previous Line (CPL)
            (None, 'F') => {
                let n = csi_param(params, 0, 1);
                let top = self.state.scroll_top;
                self.state.cursor.row = self.state.cursor.row.saturating_sub(n).max(top);
                self.state.cursor.col = 0;
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Horizontal Absolute (CHA / HPA)
            (None, 'G') | (None, '`') => {
                let col = csi_param(params, 0, 1).saturating_sub(1);
                self.state.cursor.col = col.min(self.state.size.cols.saturating_sub(1));
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Position (CUP / HVP)
            (None, 'H') | (None, 'f') => {
                let row = csi_param(params, 0, 1).saturating_sub(1);
                let col = csi_param(params, 1, 1).saturating_sub(1);
                self.state.move_cursor_to(col, row);
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Vertical Position Absolute (VPA)
            (None, 'd') => {
                let row = csi_param(params, 0, 1).saturating_sub(1);
                let col = self.state.cursor.col;
                self.state.move_cursor_to(col, row);
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Forward Tabulation (CHT)
            (None, 'I') => {
                let n = csi_param(params, 0, 1);
                for _ in 0..n {
                    self.state.cursor.col = self.state.next_tab_stop(self.state.cursor.col);
                }
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Cursor Backward Tabulation (CBT)
            (None, 'Z') => {
                let n = csi_param(params, 0, 1);
                for _ in 0..n {
                    self.state.cursor.col = self.state.prev_tab_stop(self.state.cursor.col);
                }
                self.state.wrap_pending = false;
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Erase in Display (ED)
            (None, 'J') => {
                let mode = match csi_param_allow_zero(params, 0, 0) {
                    0 => ClearScreenMode::FromCursorToEnd,
                    1 => ClearScreenMode::FromStartToCursor,
                    2 => ClearScreenMode::All,
                    3 => ClearScreenMode::AllAndScrollback,
                    _ => return,
                };
                self.buffer
                    .clear_screen(self.state.cursor.col, self.state.cursor.row, mode, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Erase in Line (EL)
            (None, 'K') => {
                let mode = match csi_param_allow_zero(params, 0, 0) {
                    0 => ClearLineMode::FromCursorToEnd,
                    1 => ClearLineMode::FromStartToCursor,
                    2 => ClearLineMode::All,
                    _ => return,
                };
                self.buffer
                    .clear_line(self.state.cursor.row, self.state.cursor.col, mode, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Insert Blank Characters (ICH)
            (None, '@') => {
                let n = usize::from(csi_param(params, 0, 1));
                self.buffer
                    .insert_cells(self.state.cursor.col, self.state.cursor.row, n, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Delete Characters (DCH)
            (None, 'P') => {
                let n = usize::from(csi_param(params, 0, 1));
                self.buffer
                    .delete_cells(self.state.cursor.col, self.state.cursor.row, n, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Erase Characters (ECH)
            (None, 'X') => {
                let n = usize::from(csi_param(params, 0, 1));
                self.buffer
                    .erase_cells(self.state.cursor.col, self.state.cursor.row, n, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Insert Lines (IL)
            (None, 'L') => {
                let row = self.state.cursor.row;
                if row >= self.state.scroll_top && row <= self.state.scroll_bottom {
                    let n = usize::from(csi_param(params, 0, 1));
                    self.buffer
                        .scroll_down(row, self.state.scroll_bottom, n, bg);
                    self.state.cursor.col = 0;
                    self.state.wrap_pending = false;
                    self.buffer.mark_cursor_dirty();
                    self.state.push_event(TerminalEvent::Damaged);
                }
            }
            // Delete Lines (DL)
            (None, 'M') => {
                let row = self.state.cursor.row;
                if row >= self.state.scroll_top && row <= self.state.scroll_bottom {
                    let n = usize::from(csi_param(params, 0, 1));
                    self.buffer.scroll_up(row, self.state.scroll_bottom, n, bg);
                    self.state.cursor.col = 0;
                    self.state.wrap_pending = false;
                    self.buffer.mark_cursor_dirty();
                    self.state.push_event(TerminalEvent::Damaged);
                }
            }
            // Scroll Up (SU)
            (None, 'S') => {
                let n = usize::from(csi_param(params, 0, 1));
                self.buffer
                    .scroll_up(self.state.scroll_top, self.state.scroll_bottom, n, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Scroll Down (SD)
            (None, 'T') => {
                let n = usize::from(csi_param(params, 0, 1));
                self.buffer
                    .scroll_down(self.state.scroll_top, self.state.scroll_bottom, n, bg);
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Repeat Preceding Graphic Character (REP)
            (None, 'b') => {
                if let Some(ch) = self.state.last_printed_char {
                    let n = csi_param(params, 0, 1).min(self.state.size.cols);
                    for _ in 0..n {
                        self.put_char(ch);
                    }
                }
            }
            // Tab Clear (TBC)
            (None, 'g') => match csi_param_allow_zero(params, 0, 0) {
                0 => {
                    if let Some(slot) = self
                        .state
                        .tab_stops
                        .get_mut(usize::from(self.state.cursor.col))
                    {
                        *slot = false;
                    }
                }
                3 => self.state.tab_stops.fill(false),
                _ => {}
            },
            // Set Mode (SM)
            (None, 'h') => {
                for sub in params.iter() {
                    if let Some(&mode) = sub.first() {
                        self.set_ansi_mode(mode, true);
                    }
                }
            }
            // Reset Mode (RM)
            (None, 'l') => {
                for sub in params.iter() {
                    if let Some(&mode) = sub.first() {
                        self.set_ansi_mode(mode, false);
                    }
                }
            }
            // DEC Private Mode Set (DECSET)
            (Some(b'?'), 'h') => {
                for sub in params.iter() {
                    if let Some(&mode) = sub.first() {
                        self.set_dec_private_mode(mode, true);
                    }
                }
            }
            // DEC Private Mode Reset (DECRST)
            (Some(b'?'), 'l') => {
                for sub in params.iter() {
                    if let Some(&mode) = sub.first() {
                        self.set_dec_private_mode(mode, false);
                    }
                }
            }
            // Select Graphic Rendition (SGR)
            (None, 'm') => {
                self.apply_sgr(params);
            }
            // Device Status Report (DSR)
            (None, 'n') => match csi_param_allow_zero(params, 0, 0) {
                5 => {
                    // Terminal OK
                    self.state
                        .push_event(TerminalEvent::Reply(b"\x1b[0n".to_vec()));
                }
                6 => {
                    // Report Cursor Position (1-indexed)
                    let row = self.state.cursor.row.saturating_add(1);
                    let col = self.state.cursor.col.saturating_add(1);
                    let reply = format!("\x1b[{row};{col}R").into_bytes();
                    self.state.push_event(TerminalEvent::Reply(reply));
                }
                _ => {}
            },
            // Primary Device Attributes (DA1)
            (None, 'c') if csi_param_allow_zero(params, 0, 0) == 0 => {
                // Report VT220 with ANSI color
                self.state
                    .push_event(TerminalEvent::Reply(b"\x1b[?62;22c".to_vec()));
            }
            // Set Scrolling Region (DECSTBM)
            (None, 'r') => {
                let top = csi_param(params, 0, 1).saturating_sub(1);
                let bottom = csi_param(params, 1, self.state.size.rows).saturating_sub(1);
                self.state.set_scroll_region(top, bottom);
                self.buffer.mark_cursor_dirty();
            }
            // Save Cursor Position (SCOSC)
            (None, 's') => {
                self.state.save_cursor();
            }
            // Restore Cursor Position (SCORC)
            (None, 'u') => {
                self.state.restore_cursor();
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            // Set Cursor Style (DECSCUSR): `CSI Ps SP q`
            (Some(b' '), 'q') => {
                let style = match csi_param_allow_zero(params, 0, 0) {
                    0..=2 => CursorStyle::Block,
                    3 | 4 => CursorStyle::Underline,
                    5 | 6 => CursorStyle::Bar,
                    _ => CursorStyle::Block,
                };
                if self.state.cursor_style != style {
                    self.state.cursor_style = style;
                    self.buffer.mark_cursor_dirty();
                    self.state.push_event(TerminalEvent::Damaged);
                }
            }
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if ignore {
            return;
        }
        if !intermediates.is_empty() {
            let charset = if byte == b'0' {
                Charset::LineDrawing
            } else {
                Charset::Ascii
            };
            match intermediates {
                b"(" => self.state.charsets.g0 = charset,
                b")" => self.state.charsets.g1 = charset,
                _ => {}
            }
            return;
        }
        match byte {
            b'7' => {
                // DECSC: Save cursor
                self.state.save_cursor();
            }
            b'8' => {
                // DECRC: Restore cursor
                self.state.restore_cursor();
                self.buffer.mark_cursor_dirty();
                self.state.push_event(TerminalEvent::Damaged);
            }
            b'D' => {
                // IND: Index (move down / scroll up)
                self.line_feed();
            }
            b'E' => {
                // NEL: Next Line
                self.state.cursor.col = 0;
                self.line_feed();
            }
            b'H' => {
                // HTS: Horizontal Tab Set
                if let Some(slot) = self
                    .state
                    .tab_stops
                    .get_mut(usize::from(self.state.cursor.col))
                {
                    *slot = true;
                }
            }
            b'M' => {
                // RI: Reverse Index
                self.reverse_index();
            }
            b'c' => {
                // RIS: Full Terminal Reset
                self.state.reset();
                self.buffer.clear_all_and_scrollback();
                self.state.push_event(TerminalEvent::Damaged);
            }
            _ => {}
        }
    }
}
