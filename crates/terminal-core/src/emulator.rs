//! Concrete headless VT100/xterm terminal emulator composing the 5 separated layers:
//! 1. [`TerminalState`]
//! 2. [`AnsiParser`]
//! 3. [`ScreenBuffer`]
//! 4. [`TerminalRenderer`]
//! 5. [`KeyInputEncoder`]

use crate::buffer::{DEFAULT_SCROLLBACK_LIMIT, ScreenBuffer};
use crate::color::ColorPalette;
use crate::input::{KeyInputEncoder, KeyModifiers, TerminalKey, TerminalKeyAction};
use crate::mouse::{MouseAction, MouseEvent, MouseTracking, encode_mouse, encode_scroll};
use crate::parser::AnsiParser;
use crate::renderer::{RenderUpdate, TerminalRenderer};
use crate::search::{SearchDirection, TerminalSearch};
use crate::state::{Charsets, GridPoint, TerminalModes, TerminalSelection, TerminalState};
use crate::{CursorPosition, TerminalEmulator, TerminalError, TerminalEvent, TerminalSize};

/// Concrete interactive VT100 / xterm-256color terminal emulator.
#[derive(Debug)]
pub struct VtTerminal {
    state: TerminalState,
    parser: AnsiParser,
    buffer: ScreenBuffer,
    renderer: TerminalRenderer,
    search: Option<TerminalSearch>,
}

impl VtTerminal {
    /// Creates a new [`VtTerminal`] with the given viewport `size` and bounded
    /// `scrollback_limit` (defaults to [`DEFAULT_SCROLLBACK_LIMIT`] via [`Self::with_default_scrollback`]).
    #[must_use]
    pub fn new(size: TerminalSize, scrollback_limit: usize) -> Self {
        Self {
            state: TerminalState::new(size),
            parser: AnsiParser::new(),
            buffer: ScreenBuffer::new(size, scrollback_limit),
            renderer: TerminalRenderer::default(),
            search: None,
        }
    }

    /// Creates a new [`VtTerminal`] using [`DEFAULT_SCROLLBACK_LIMIT`] (5,000 lines).
    #[must_use]
    pub fn with_default_scrollback(size: TerminalSize) -> Self {
        Self::new(size, DEFAULT_SCROLLBACK_LIMIT)
    }

    /// Returns an immutable reference to the terminal state layer.
    #[must_use]
    pub const fn state(&self) -> &TerminalState {
        &self.state
    }

    /// Returns an immutable reference to the screen buffer layer.
    #[must_use]
    pub const fn buffer(&self) -> &ScreenBuffer {
        &self.buffer
    }

    /// Returns an immutable reference to the renderer layer.
    #[must_use]
    pub const fn renderer(&self) -> &TerminalRenderer {
        &self.renderer
    }

    /// Updates the color palette and marks the screen for full redraw.
    pub fn set_palette(&mut self, palette: ColorPalette) {
        self.renderer.set_palette(palette);
        self.buffer.mark_all_dirty();
    }

    /// Returns the active terminal modes (e.g. application cursor keys, bracketed paste).
    #[must_use]
    pub const fn modes(&self) -> &TerminalModes {
        &self.state.modes
    }

    /// Returns `true` if the cursor is currently visible (DECTCEM `?25`).
    #[must_use]
    pub const fn cursor_visible(&self) -> bool {
        self.state.modes.cursor_visible
    }

    /// Returns the configured maximum scrollback line count.
    #[must_use]
    pub const fn scrollback_limit(&self) -> usize {
        self.buffer.scrollback_limit()
    }

    /// Updates the maximum scrollback line count at runtime.
    pub fn set_scrollback_limit(&mut self, limit: usize) {
        self.buffer.set_scrollback_limit(limit);
    }

    /// Returns the number of lines currently stored in scrollback.
    #[must_use]
    pub fn scrollback_len(&self) -> usize {
        self.buffer.scrollback_len()
    }

    /// Returns the current viewport scroll offset (`0` = pinned to live bottom).
    #[must_use]
    pub const fn scroll_offset(&self) -> usize {
        self.buffer.scroll_offset()
    }

    /// Scrolls the viewport up into scrollback history by `lines`.
    pub fn scroll_up(&mut self, lines: usize) {
        self.buffer.scroll_view_up(lines);
    }

    /// Scrolls the viewport down toward live output by `lines`.
    pub fn scroll_down(&mut self, lines: usize) {
        self.buffer.scroll_view_down(lines);
    }

    /// Pins the viewport back to the live bottom (`scroll_offset = 0`).
    pub fn scroll_to_bottom(&mut self) {
        self.buffer.scroll_to_bottom();
    }

    /// Clears the visible screen and scrollback history and homes the cursor.
    pub fn clear_terminal(&mut self) {
        self.buffer.clear_all_and_scrollback();
        self.state.cursor = CursorPosition::default();
        self.state.wrap_pending = false;
        self.state.selection = None;
        self.buffer.mark_all_dirty();
    }

    /// Starts or updates a text selection using viewport `(col, row)` coordinates.
    pub fn set_viewport_selection(
        &mut self,
        start_col: u16,
        start_row: u16,
        end_col: u16,
        end_row: u16,
    ) {
        let max_col = self.state.size.cols.saturating_sub(1);
        let max_row = self.state.size.rows.saturating_sub(1);
        let anchor = GridPoint {
            line: self
                .buffer
                .viewport_to_absolute_line(start_row.min(max_row)),
            col: start_col.min(max_col),
        };
        let end = GridPoint {
            line: self.buffer.viewport_to_absolute_line(end_row.min(max_row)),
            col: end_col.min(max_col),
        };
        let new_sel = Some(TerminalSelection::new(anchor, end));
        if self.state.selection != new_sel {
            self.state.selection = new_sel;
            self.buffer.mark_all_dirty();
        }
    }

    /// Clears any active text selection.
    pub fn clear_selection(&mut self) {
        if self.state.selection.take().is_some() {
            self.buffer.mark_all_dirty();
        }
    }

    /// Extracts currently selected text for copying to the clipboard.
    #[must_use]
    pub fn selected_text(&self) -> Option<String> {
        let sel = self.state.selection.as_ref()?;
        self.buffer.extract_selection(sel)
    }

    /// Looks for `query` in the history and on the screen, or ends the search if it is blank.
    ///
    /// The current match becomes the one closest to the previous current match or to the bottom
    /// of the view. With `reveal` the view scrolls to it.
    pub fn set_search(&mut self, query: &str, case_sensitive: bool, reveal: bool) {
        let near = self
            .search
            .take()
            .and_then(|search| search.current())
            .unwrap_or_else(|| {
                let bottom = self.state.size.rows.saturating_sub(1);
                let line = self.buffer.viewport_to_absolute_line(bottom);
                (self.buffer.first_line_number() + line, usize::MAX)
            });
        if let Some(mut search) = TerminalSearch::new(query, case_sensitive) {
            search.refresh(&self.buffer);
            search.select_near(near);
            self.search = Some(search);
            if reveal {
                self.reveal_current_match();
            }
        }
        self.buffer.mark_all_dirty();
    }

    /// Goes to the next match in `direction` and scrolls to it.
    pub fn search_step(&mut self, direction: SearchDirection) {
        let Some(search) = &mut self.search else {
            return;
        };
        search.refresh(&self.buffer);
        search.step(direction);
        self.reveal_current_match();
        self.buffer.mark_all_dirty();
    }

    fn reveal_current_match(&mut self) {
        if let Some(line) = self.search.as_ref().and_then(TerminalSearch::current_line) {
            self.buffer
                .reveal_line(line - self.buffer.first_line_number());
        }
    }

    /// Encodes a keyboard key event into a [`TerminalKeyAction`] using current terminal modes.
    #[must_use]
    pub fn encode_key(&self, key: TerminalKey, modifiers: KeyModifiers) -> TerminalKeyAction {
        KeyInputEncoder::encode(key, modifiers, &self.state.modes)
    }

    /// Encodes clipboard text for pasting into the remote PTY (honoring bracketed paste mode).
    #[must_use]
    pub fn encode_paste(&self, text: &str) -> Vec<u8> {
        KeyInputEncoder::encode_paste(text, self.state.modes.bracketed_paste)
    }

    /// Returns `true` if the remote program wants the mouse events of the visible screen.
    ///
    /// While the history is shown, the cells on screen are not the ones the program knows, so
    /// the mouse keeps working locally.
    #[must_use]
    pub fn mouse_reporting(&self) -> bool {
        self.state.modes.mouse_tracking != MouseTracking::Off && self.scroll_offset() == 0
    }

    /// Encodes a pointer event for the remote program, or returns `None` if it did not ask for
    /// it. Movement inside the same cell is reported once.
    pub fn encode_mouse(&mut self, mut event: MouseEvent) -> Option<Vec<u8>> {
        if !self.mouse_reporting() {
            return None;
        }
        event.col = event.col.min(self.state.size.cols.saturating_sub(1));
        event.row = event.row.min(self.state.size.rows.saturating_sub(1));
        let position = Some((event.col, event.row));
        let same_cell = std::mem::replace(&mut self.state.last_mouse_cell, position) == position;
        if same_cell && matches!(event.action, MouseAction::Move(_)) {
            return None;
        }
        encode_mouse(event, &self.state.modes)
    }

    /// Encodes scrolling by `lines` (positive is up) for the remote program, or returns `None`
    /// if it scrolls the local history.
    #[must_use]
    pub fn encode_scroll(
        &self,
        lines: i32,
        col: u16,
        row: u16,
        modifiers: KeyModifiers,
    ) -> Option<Vec<u8>> {
        if self.scroll_offset() > 0 {
            return None;
        }
        let col = col.min(self.state.size.cols.saturating_sub(1));
        let row = row.min(self.state.size.rows.saturating_sub(1));
        encode_scroll(lines, col, row, modifiers, &self.state.modes)
    }

    /// Prepares the screen for a new shell after a lost connection: leaves the alternate screen
    /// and forgets the modes of the program that was running, but keeps the text and history.
    pub fn reset_modes(&mut self) {
        self.parser
            .advance(&mut self.state, &mut self.buffer, b"\x18\x1b[?1049l\x1b[m");
        // `CSI r` would also move the cursor to the top, over the text that is kept.
        self.state.scroll_top = 0;
        self.state.scroll_bottom = self.state.size.rows.saturating_sub(1);
        self.state.modes = TerminalModes::default();
        self.state.charsets = Charsets::default();
        self.state.last_mouse_cell = None;
        self.buffer.mark_all_dirty();
    }

    /// Produces an incremental [`RenderUpdate`] for UI adapters (updating only dirty rows
    /// unless `force_full` is `true` or full viewport damage occurred).
    pub fn render_update(&mut self, force_full: bool) -> RenderUpdate {
        if self.buffer.has_damage()
            && let Some(search) = &mut self.search
            && search.refresh(&self.buffer)
        {
            // Matches can span lines, so a change can affect lines that are not dirty.
            self.buffer.mark_all_dirty();
        }
        self.renderer.build_update(
            &self.state,
            &mut self.buffer,
            force_full,
            self.search.as_ref(),
        )
    }

    /// Returns all currently visible viewport lines joined with `'\n'`.
    #[must_use]
    pub fn visible_text(&self) -> String {
        self.buffer.visible_text()
    }
}

impl TerminalEmulator for VtTerminal {
    fn process_bytes(&mut self, bytes: &[u8]) -> Result<Vec<TerminalEvent>, TerminalError> {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        self.parser
            .advance(&mut self.state, &mut self.buffer, bytes);
        Ok(self.state.drain_events())
    }

    fn resize(&mut self, size: TerminalSize) -> Result<(), TerminalError> {
        if size.cols == 0 || size.rows == 0 {
            return Err(TerminalError::InvalidSize {
                cols: size.cols,
                rows: size.rows,
            });
        }
        if size == self.state.size {
            return Ok(());
        }
        let old_cursor_row = self.state.cursor.row;
        let cursor_row_delta = self.buffer.resize(size, old_cursor_row);
        self.state.resize(size);
        let adjusted_row = (i32::from(old_cursor_row) + cursor_row_delta)
            .clamp(0, i32::from(size.rows.saturating_sub(1)));
        self.state.cursor.row = u16::try_from(adjusted_row).unwrap_or(0);
        Ok(())
    }

    fn size(&self) -> TerminalSize {
        self.state.size
    }

    fn cursor(&self) -> CursorPosition {
        self.state.cursor
    }

    fn title(&self) -> Option<&str> {
        self.state.title.as_deref()
    }
}
