//! Bounded screen buffer with primary/alternate grids, configurable scrollback
//! ring buffer, dirty-row damage tracking, resize handling, and selection text extraction.

use crate::TerminalSize;
use crate::color::{Cell, CellFlags, TerminalColor};
use crate::state::TerminalSelection;
use std::collections::VecDeque;

/// Default maximum scrollback history retained per terminal session (5,000 lines).
pub const DEFAULT_SCROLLBACK_LIMIT: usize = 5_000;

/// Erase modes for `CSI J` (Erase in Display / Clear Screen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearScreenMode {
    /// Erase from cursor through end of display (`CSI 0 J`).
    FromCursorToEnd,
    /// Erase from start of display through cursor (`CSI 1 J`).
    FromStartToCursor,
    /// Erase entire visible display (`CSI 2 J`).
    All,
    /// Erase entire visible display and scrollback history (`CSI 3 J`).
    AllAndScrollback,
}

/// Erase modes for `CSI K` (Erase in Line / Clear Line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearLineMode {
    /// Erase from cursor through end of line (`CSI 0 K`).
    FromCursorToEnd,
    /// Erase from start of line through cursor (`CSI 1 K`).
    FromStartToCursor,
    /// Erase entire line (`CSI 2 K`).
    All,
}

/// Single row of terminal cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GridRow {
    cells: Vec<Cell>,
    /// True if this row soft-wrapped onto the following line.
    pub wrapped: bool,
}

impl GridRow {
    /// Creates a blank row of `cols` cells.
    #[must_use]
    pub fn blank(cols: u16) -> Self {
        Self {
            cells: vec![Cell::blank(); usize::from(cols)],
            wrapped: false,
        }
    }

    /// Creates a blank row filled with `fill` cell.
    #[must_use]
    pub fn filled(cols: u16, fill: Cell) -> Self {
        Self {
            cells: vec![fill; usize::from(cols)],
            wrapped: false,
        }
    }

    /// Returns the immutable slice of cells in this row.
    #[must_use]
    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }

    /// Returns a mutable slice of cells in this row.
    pub fn cells_mut(&mut self) -> &mut [Cell] {
        &mut self.cells
    }

    /// Returns the number of columns in this row.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    /// Returns `true` when the row has zero cells.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// Clears all cells in the row using `fill` and resets `wrapped`.
    pub fn clear(&mut self, fill: Cell) {
        self.cells.fill(fill);
        self.wrapped = false;
    }

    /// Resizes this row to `new_cols`, padding with blank cells or truncating on the right.
    pub fn resize(&mut self, new_cols: usize) {
        if self.cells.len() != new_cols {
            self.cells.resize(new_cols, Cell::blank());
            // Ensure a wide character isn't orphaned at the right boundary.
            if let Some(last) = self.cells.last_mut()
                && last.flags.contains(CellFlags::WIDE_CHAR)
            {
                *last = Cell::blank();
            }
        }
    }

    /// Extracts trimmed plain text from this row (skipping wide-char spacer cells).
    #[must_use]
    pub fn plain_text_trimmed(&self) -> String {
        let mut out = String::with_capacity(self.cells.len());
        for cell in &self.cells {
            if !cell.flags.contains(CellFlags::WIDE_CHAR_SPACER) {
                out.push(cell.ch);
            }
        }
        let trimmed_len = out.trim_end().len();
        out.truncate(trimmed_len);
        out
    }
}

/// Summary of viewport damage since the previous render pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtySnapshot {
    /// True if every viewport row must be redrawn (resize, scroll, clear, tab switch).
    pub full: bool,
    /// Indices of individual dirty viewport rows (`0..rows`).
    pub rows: Vec<u16>,
    /// True if cursor state or position changed.
    pub cursor_dirty: bool,
}

impl DirtySnapshot {
    /// Returns `true` if there is any visual change to render.
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.full || !self.rows.is_empty() || self.cursor_dirty
    }
}

/// Terminal screen buffer managing the active cell grid, alternate screen,
/// bounded scrollback history, and row-level dirty tracking.
#[derive(Debug, Clone)]
pub struct ScreenBuffer {
    size: TerminalSize,
    /// Active visible viewport rows (`len == size.rows`).
    grid: Vec<GridRow>,
    /// Saved primary screen while alternate screen (`?1049` / `?47` / `?1047`) is active.
    saved_primary_grid: Option<Vec<GridRow>>,
    /// Bounded scrollback history ring buffer (oldest at front, newest at back).
    scrollback: VecDeque<GridRow>,
    /// Maximum number of scrollback lines retained.
    scrollback_limit: usize,
    /// Lines dropped from the start of the history so far.
    evicted_lines: usize,
    /// Viewport scroll offset into scrollback (`0` = pinned to live bottom).
    scroll_offset: usize,
    /// Per-row dirty flags for incremental UI updates (`len == size.rows`).
    dirty_rows: Vec<bool>,
    /// Whether the entire viewport requires redrawing.
    full_dirty: bool,
    /// Whether cursor state changed since last render.
    cursor_dirty: bool,
}

impl ScreenBuffer {
    /// Creates a new [`ScreenBuffer`] with the given `size` and bounded `scrollback_limit`.
    #[must_use]
    pub fn new(size: TerminalSize, scrollback_limit: usize) -> Self {
        let rows = usize::from(size.rows);
        let grid = (0..rows).map(|_| GridRow::blank(size.cols)).collect();
        Self {
            size,
            grid,
            saved_primary_grid: None,
            scrollback: VecDeque::with_capacity(scrollback_limit.min(1024)),
            scrollback_limit,
            evicted_lines: 0,
            scroll_offset: 0,
            dirty_rows: vec![true; rows],
            full_dirty: true,
            cursor_dirty: true,
        }
    }

    /// Returns the current grid dimensions.
    #[must_use]
    pub const fn size(&self) -> TerminalSize {
        self.size
    }

    /// Returns the configured maximum scrollback line count.
    #[must_use]
    pub const fn scrollback_limit(&self) -> usize {
        self.scrollback_limit
    }

    /// Updates the maximum scrollback line count, trimming oldest lines immediately if needed.
    pub fn set_scrollback_limit(&mut self, limit: usize) {
        self.scrollback_limit = limit;
        while self.scrollback.len() > self.scrollback_limit {
            self.scrollback.pop_front();
            self.evicted_lines += 1;
        }
        if self.scroll_offset > self.scrollback.len() {
            self.scroll_offset = self.scrollback.len();
            self.mark_all_dirty();
        }
    }

    /// Returns the current number of lines stored in the scrollback buffer.
    #[must_use]
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Returns `true` if the alternate screen buffer is currently active.
    #[must_use]
    pub fn is_alternate_screen(&self) -> bool {
        self.saved_primary_grid.is_some()
    }

    /// Returns the current viewport scrollback offset (`0` = live bottom).
    #[must_use]
    pub const fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    /// Scrolls the viewport up into scrollback history by `lines`.
    pub fn scroll_view_up(&mut self, lines: usize) {
        if self.is_alternate_screen() || lines == 0 {
            return;
        }
        let new_offset = self
            .scroll_offset
            .saturating_add(lines)
            .min(self.scrollback.len());
        if new_offset != self.scroll_offset {
            self.scroll_offset = new_offset;
            self.mark_all_dirty();
        }
    }

    /// Scrolls the viewport down toward live output by `lines`.
    pub fn scroll_view_down(&mut self, lines: usize) {
        if lines == 0 || self.scroll_offset == 0 {
            return;
        }
        let new_offset = self.scroll_offset.saturating_sub(lines);
        if new_offset != self.scroll_offset {
            self.scroll_offset = new_offset;
            self.mark_all_dirty();
        }
    }

    /// Resets the viewport scroll offset back to the live bottom (`0`).
    pub fn scroll_to_bottom(&mut self) {
        if self.scroll_offset != 0 {
            self.scroll_offset = 0;
            self.mark_all_dirty();
        }
    }

    /// Number of the first retained line, counted from the start of the session.
    ///
    /// Unlike absolute line indices, line numbers stay the same when old lines are dropped.
    /// The alternate screen has no history, and its lines are counted from 0.
    #[must_use]
    pub fn first_line_number(&self) -> usize {
        if self.is_alternate_screen() {
            0
        } else {
            self.evicted_lines
        }
    }

    /// Scrolls the history just enough to show `abs_line`, placing it in the middle. Does
    /// nothing if the line is visible already.
    pub fn reveal_line(&mut self, abs_line: usize) {
        let rows = usize::from(self.size.rows);
        let top = self.viewport_to_absolute_line(0);
        if self.is_alternate_screen() || (top..top + rows).contains(&abs_line) {
            return;
        }
        let new_top = abs_line.saturating_sub(rows / 2);
        self.scroll_offset = self.scrollback.len().saturating_sub(new_top);
        self.mark_all_dirty();
    }

    /// Whether anything changed since the last [`Self::take_dirty`].
    #[must_use]
    pub fn has_damage(&self) -> bool {
        self.full_dirty || self.dirty_rows.contains(&true)
    }

    /// Marks a single viewport row dirty.
    pub fn mark_row_dirty(&mut self, row: u16) {
        if let Some(slot) = self.dirty_rows.get_mut(usize::from(row)) {
            *slot = true;
        }
    }

    /// Marks the entire viewport dirty.
    pub fn mark_all_dirty(&mut self) {
        self.full_dirty = true;
        self.dirty_rows.fill(true);
        self.cursor_dirty = true;
    }

    /// Marks cursor visual state dirty.
    pub fn mark_cursor_dirty(&mut self) {
        self.cursor_dirty = true;
    }

    /// Takes the accumulated dirty snapshot and resets dirty tracking flags.
    pub fn take_dirty(&mut self) -> DirtySnapshot {
        let full = self.full_dirty;
        let cursor_dirty = self.cursor_dirty;
        let mut rows = Vec::new();
        if full {
            rows.reserve(self.dirty_rows.len());
            for idx in 0..self.dirty_rows.len() {
                if let Ok(r) = u16::try_from(idx) {
                    rows.push(r);
                }
            }
        } else {
            for (idx, dirty) in self.dirty_rows.iter().enumerate() {
                if *dirty && let Ok(r) = u16::try_from(idx) {
                    rows.push(r);
                }
            }
        }
        self.full_dirty = false;
        self.cursor_dirty = false;
        self.dirty_rows.fill(false);
        DirtySnapshot {
            full,
            rows,
            cursor_dirty,
        }
    }

    /// Returns a reference to an active grid row (`0..size.rows`), ignoring scrollback offset.
    #[must_use]
    pub fn grid_row(&self, row: u16) -> Option<&GridRow> {
        self.grid.get(usize::from(row))
    }

    /// Returns a reference to the row currently visible at viewport index `viewport_row`
    /// taking [`Self::scroll_offset`] into account.
    #[must_use]
    pub fn visible_row(&self, viewport_row: u16) -> Option<&GridRow> {
        let vp = usize::from(viewport_row);
        if vp >= usize::from(self.size.rows) {
            return None;
        }
        if self.scroll_offset == 0 || self.is_alternate_screen() {
            return self.grid.get(vp);
        }
        let sb_len = self.scrollback.len();
        let abs_line = sb_len.saturating_sub(self.scroll_offset) + vp;
        self.absolute_row(abs_line)
    }

    /// Returns the absolute line index (`0..scrollback_len + rows`) for `viewport_row`.
    #[must_use]
    pub fn viewport_to_absolute_line(&self, viewport_row: u16) -> usize {
        let vp = usize::from(viewport_row);
        if self.is_alternate_screen() {
            return vp;
        }
        self.scrollback
            .len()
            .saturating_sub(self.scroll_offset)
            .saturating_add(vp)
    }

    /// Returns the row at absolute index `abs_line` (`0..scrollback.len() + rows`).
    #[must_use]
    pub fn absolute_row(&self, abs_line: usize) -> Option<&GridRow> {
        if self.is_alternate_screen() {
            return self.grid.get(abs_line);
        }
        let sb_len = self.scrollback.len();
        if abs_line < sb_len {
            self.scrollback.get(abs_line)
        } else {
            self.grid.get(abs_line - sb_len)
        }
    }

    /// Returns the cell at `(col, row)` in the live active grid.
    #[must_use]
    pub fn cell(&self, col: u16, row: u16) -> Option<Cell> {
        self.grid
            .get(usize::from(row))
            .and_then(|r| r.cells.get(usize::from(col)))
            .copied()
    }

    /// Writes a cell at `(col, row)`, properly clearing any displaced wide-character pair.
    pub fn set_cell(&mut self, col: u16, row: u16, cell: Cell) {
        let r_idx = usize::from(row);
        let c_idx = usize::from(col);
        let Some(grid_row) = self.grid.get_mut(r_idx) else {
            return;
        };
        if c_idx >= grid_row.cells.len() {
            return;
        }

        // Clean up any half-overwritten wide character.
        let existing = grid_row.cells[c_idx];
        if existing.flags.contains(CellFlags::WIDE_CHAR_SPACER) && c_idx > 0 {
            grid_row.cells[c_idx - 1] = Cell::blank_with_bg(existing.bg);
        } else if existing.flags.contains(CellFlags::WIDE_CHAR) && c_idx + 1 < grid_row.cells.len()
        {
            grid_row.cells[c_idx + 1] = Cell::blank_with_bg(existing.bg);
        }

        grid_row.cells[c_idx] = cell;
        self.mark_row_dirty(row);
    }

    /// Marks `row` as soft-wrapped onto the following row.
    pub fn set_row_wrapped(&mut self, row: u16, wrapped: bool) {
        if let Some(grid_row) = self.grid.get_mut(usize::from(row)) {
            grid_row.wrapped = wrapped;
        }
    }

    /// Inserts `count` blank cells at `(col, row)`, shifting existing cells right (ICH / IRM).
    pub fn insert_cells(&mut self, col: u16, row: u16, count: usize, bg: TerminalColor) {
        let Some(grid_row) = self.grid.get_mut(usize::from(row)) else {
            return;
        };
        let c_idx = usize::from(col);
        let len = grid_row.cells.len();
        if c_idx >= len || count == 0 {
            return;
        }
        let shift = count.min(len - c_idx);
        grid_row.cells[c_idx..].rotate_right(shift);
        let blank = Cell::blank_with_bg(bg);
        for cell in &mut grid_row.cells[c_idx..c_idx + shift] {
            *cell = blank;
        }
        self.mark_row_dirty(row);
    }

    /// Deletes `count` cells starting at `(col, row)`, shifting remaining cells left (DCH).
    pub fn delete_cells(&mut self, col: u16, row: u16, count: usize, bg: TerminalColor) {
        let Some(grid_row) = self.grid.get_mut(usize::from(row)) else {
            return;
        };
        let c_idx = usize::from(col);
        let len = grid_row.cells.len();
        if c_idx >= len || count == 0 {
            return;
        }
        let shift = count.min(len - c_idx);
        grid_row.cells[c_idx..].rotate_left(shift);
        let blank = Cell::blank_with_bg(bg);
        for cell in &mut grid_row.cells[len - shift..len] {
            *cell = blank;
        }
        self.mark_row_dirty(row);
    }

    /// Erases `count` cells starting at `(col, row)` in place without shifting (ECH).
    pub fn erase_cells(&mut self, col: u16, row: u16, count: usize, bg: TerminalColor) {
        let Some(grid_row) = self.grid.get_mut(usize::from(row)) else {
            return;
        };
        let c_idx = usize::from(col);
        let len = grid_row.cells.len();
        if c_idx >= len || count == 0 {
            return;
        }
        let end = c_idx.saturating_add(count).min(len);
        let blank = Cell::blank_with_bg(bg);
        for cell in &mut grid_row.cells[c_idx..end] {
            *cell = blank;
        }
        self.mark_row_dirty(row);
    }

    /// Erases part or all of a single row (`CSI K`).
    pub fn clear_line(&mut self, row: u16, col: u16, mode: ClearLineMode, bg: TerminalColor) {
        let Some(grid_row) = self.grid.get_mut(usize::from(row)) else {
            return;
        };
        let len = grid_row.cells.len();
        if len == 0 {
            return;
        }
        let blank = Cell::blank_with_bg(bg);
        match mode {
            ClearLineMode::FromCursorToEnd => {
                let start = usize::from(col).min(len);
                grid_row.cells[start..].fill(blank);
                grid_row.wrapped = false;
            }
            ClearLineMode::FromStartToCursor => {
                let end = (usize::from(col) + 1).min(len);
                grid_row.cells[..end].fill(blank);
            }
            ClearLineMode::All => {
                grid_row.clear(blank);
            }
        }
        self.mark_row_dirty(row);
    }

    /// Erases part or all of the visible screen (`CSI J`).
    pub fn clear_screen(&mut self, col: u16, row: u16, mode: ClearScreenMode, bg: TerminalColor) {
        let blank = Cell::blank_with_bg(bg);
        let total_rows = self.grid.len();
        match mode {
            ClearScreenMode::FromCursorToEnd => {
                self.clear_line(row, col, ClearLineMode::FromCursorToEnd, bg);
                for r in (usize::from(row) + 1)..total_rows {
                    self.grid[r].clear(blank);
                    if let Ok(r_u16) = u16::try_from(r) {
                        self.mark_row_dirty(r_u16);
                    }
                }
            }
            ClearScreenMode::FromStartToCursor => {
                for r in 0..usize::from(row).min(total_rows) {
                    self.grid[r].clear(blank);
                    if let Ok(r_u16) = u16::try_from(r) {
                        self.mark_row_dirty(r_u16);
                    }
                }
                self.clear_line(row, col, ClearLineMode::FromStartToCursor, bg);
            }
            ClearScreenMode::All => {
                for grid_row in &mut self.grid {
                    grid_row.clear(blank);
                }
                self.mark_all_dirty();
            }
            ClearScreenMode::AllAndScrollback => {
                for grid_row in &mut self.grid {
                    grid_row.clear(blank);
                }
                self.evicted_lines += self.scrollback.len();
                self.scrollback.clear();
                self.scroll_offset = 0;
                self.mark_all_dirty();
            }
        }
    }

    /// Clears the visible screen and scrollback history (used by UI Clear Terminal action).
    pub fn clear_all_and_scrollback(&mut self) {
        self.clear_screen(
            0,
            0,
            ClearScreenMode::AllAndScrollback,
            TerminalColor::DefaultBackground,
        );
    }

    /// Scrolls the vertical region `top..=bottom` upward by `count` lines, pushing
    /// evicted top lines into the bounded scrollback buffer when scrolling full screen
    /// on the primary buffer.
    pub fn scroll_up(&mut self, top: u16, bottom: u16, count: usize, bg: TerminalColor) {
        let top_idx = usize::from(top);
        let bottom_idx = usize::from(bottom).min(self.grid.len().saturating_sub(1));
        if top_idx > bottom_idx || count == 0 {
            return;
        }
        let region_len = bottom_idx - top_idx + 1;
        let lines = count.min(region_len);
        let push_to_scrollback = top_idx == 0
            && bottom_idx == self.grid.len().saturating_sub(1)
            && !self.is_alternate_screen();

        let blank = Cell::blank_with_bg(bg);
        if push_to_scrollback {
            let limit = self.scrollback_limit;
            for row in self.grid.drain(0..lines) {
                self.evicted_lines += Self::push_scrollback_line(&mut self.scrollback, limit, row);
            }
            for _ in 0..lines {
                self.grid.push(GridRow::filled(self.size.cols, blank));
            }
            // If user is scrolled up viewing history, keep viewport anchored to same content.
            if self.scroll_offset > 0 {
                self.scroll_offset = self
                    .scroll_offset
                    .saturating_add(lines)
                    .min(self.scrollback.len());
            }
            self.mark_all_dirty();
        } else {
            self.grid[top_idx..=bottom_idx].rotate_left(lines);
            for row in &mut self.grid[(bottom_idx + 1 - lines)..=bottom_idx] {
                row.clear(blank);
            }
            for r in top_idx..=bottom_idx {
                if let Ok(r_u16) = u16::try_from(r) {
                    self.mark_row_dirty(r_u16);
                }
            }
        }
    }

    /// Scrolls the vertical region `top..=bottom` downward by `count` lines.
    pub fn scroll_down(&mut self, top: u16, bottom: u16, count: usize, bg: TerminalColor) {
        let top_idx = usize::from(top);
        let bottom_idx = usize::from(bottom).min(self.grid.len().saturating_sub(1));
        if top_idx > bottom_idx || count == 0 {
            return;
        }
        let region_len = bottom_idx - top_idx + 1;
        let lines = count.min(region_len);
        let blank = Cell::blank_with_bg(bg);

        self.grid[top_idx..=bottom_idx].rotate_right(lines);
        for row in &mut self.grid[top_idx..top_idx + lines] {
            row.clear(blank);
        }
        for r in top_idx..=bottom_idx {
            if let Ok(r_u16) = u16::try_from(r) {
                self.mark_row_dirty(r_u16);
            }
        }
    }

    /// Switches into the alternate screen buffer (saving the primary grid).
    pub fn enter_alternate_screen(&mut self, clear_alt: bool) {
        if self.saved_primary_grid.is_some() {
            if clear_alt {
                for row in &mut self.grid {
                    row.clear(Cell::blank());
                }
                self.mark_all_dirty();
            }
            return;
        }
        let rows = usize::from(self.size.rows);
        let alt_grid = (0..rows).map(|_| GridRow::blank(self.size.cols)).collect();
        let primary = std::mem::replace(&mut self.grid, alt_grid);
        self.saved_primary_grid = Some(primary);
        self.scroll_offset = 0;
        self.mark_all_dirty();
    }

    /// Leaves the alternate screen buffer and restores the saved primary grid.
    pub fn leave_alternate_screen(&mut self) {
        if let Some(mut primary) = self.saved_primary_grid.take() {
            // Reconcile primary grid dimensions in case terminal was resized while in alt screen.
            Self::resize_grid_dimensions(&mut primary, self.size);
            self.grid = primary;
            self.mark_all_dirty();
        }
    }

    /// Resizes the screen buffer to `new_size`, preserving content and respecting scrollback bounds.
    ///
    /// Returns the number of top rows pushed to scrollback (positive) or pulled back from
    /// scrollback (negative) so the caller can adjust the cursor row accordingly.
    pub fn resize(&mut self, new_size: TerminalSize, cursor_row: u16) -> i32 {
        if new_size == self.size {
            return 0;
        }

        let new_cols = usize::from(new_size.cols);
        let new_rows = usize::from(new_size.rows);
        let old_rows = self.grid.len();

        for row in &mut self.grid {
            row.resize(new_cols);
        }
        if let Some(primary) = &mut self.saved_primary_grid {
            for row in primary {
                row.resize(new_cols);
            }
        }

        let mut cursor_row_delta: i32 = 0;

        if new_rows < old_rows {
            let excess = old_rows - new_rows;
            // First trim empty trailing rows below the cursor; only push top rows into
            // scrollback if the cursor would otherwise fall off the bottom.
            let rows_below_cursor = old_rows.saturating_sub(usize::from(cursor_row) + 1);
            let trim_bottom = excess.min(rows_below_cursor);
            let push_top = excess - trim_bottom;

            if trim_bottom > 0 {
                self.grid.truncate(old_rows - trim_bottom);
            }
            if push_top > 0 {
                if !self.is_alternate_screen() {
                    let limit = self.scrollback_limit;
                    for row in self.grid.drain(0..push_top) {
                        self.evicted_lines +=
                            Self::push_scrollback_line(&mut self.scrollback, limit, row);
                    }
                } else {
                    self.grid.drain(0..push_top);
                }
                cursor_row_delta = -(i32::try_from(push_top).unwrap_or(0));
            }
        } else if new_rows > old_rows {
            let needed = new_rows - old_rows;
            let mut pulled = 0usize;
            if !self.is_alternate_screen() {
                while pulled < needed {
                    if let Some(mut line) = self.scrollback.pop_back() {
                        line.resize(new_cols);
                        self.grid.insert(0, line);
                        pulled += 1;
                    } else {
                        break;
                    }
                }
            }
            for _ in pulled..needed {
                self.grid.push(GridRow::blank(new_size.cols));
            }
            cursor_row_delta = i32::try_from(pulled).unwrap_or(0);
        }

        self.size = new_size;
        self.scroll_offset = self.scroll_offset.min(self.scrollback.len());
        self.dirty_rows = vec![true; new_rows];
        self.full_dirty = true;
        self.cursor_dirty = true;
        cursor_row_delta
    }

    fn resize_grid_dimensions(grid: &mut Vec<GridRow>, size: TerminalSize) {
        let cols = usize::from(size.cols);
        let rows = usize::from(size.rows);
        for row in grid.iter_mut() {
            row.resize(cols);
        }
        if grid.len() > rows {
            grid.truncate(rows);
        } else {
            while grid.len() < rows {
                grid.push(GridRow::blank(size.cols));
            }
        }
    }

    /// Adds a line to the history and returns how many lines were dropped for it.
    fn push_scrollback_line(
        scrollback: &mut VecDeque<GridRow>,
        scrollback_limit: usize,
        row: GridRow,
    ) -> usize {
        if scrollback_limit == 0 {
            return 1;
        }
        let full = scrollback.len() >= scrollback_limit;
        if full {
            scrollback.pop_front();
        }
        scrollback.push_back(row);
        usize::from(full)
    }

    /// Extracts plain text covered by `selection` across scrollback + viewport.
    #[must_use]
    pub fn extract_selection(&self, selection: &TerminalSelection) -> Option<String> {
        let (start, end) = selection.ordered();
        let mut out = String::new();
        for line_idx in start.line..=end.line {
            let Some(row) = self.absolute_row(line_idx) else {
                continue;
            };
            let cells = row.cells();
            if cells.is_empty() {
                if line_idx < end.line {
                    out.push('\n');
                }
                continue;
            }
            let c_start = if line_idx == start.line {
                usize::from(start.col).min(cells.len())
            } else {
                0
            };
            let c_end = if line_idx == end.line {
                (usize::from(end.col) + 1).min(cells.len())
            } else {
                cells.len()
            };
            if c_start < c_end {
                let mut line_text = String::with_capacity(c_end - c_start);
                for cell in &cells[c_start..c_end] {
                    if !cell.flags.contains(CellFlags::WIDE_CHAR_SPACER) {
                        line_text.push(cell.ch);
                    }
                }
                let trimmed = line_text.trim_end();
                out.push_str(trimmed);
            }
            if line_idx < end.line && !row.wrapped {
                out.push('\n');
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    /// Returns all currently visible viewport lines joined with `'\n'`.
    #[must_use]
    pub fn visible_text(&self) -> String {
        let mut lines = Vec::with_capacity(usize::from(self.size.rows));
        for row_idx in 0..self.size.rows {
            if let Some(row) = self.visible_row(row_idx) {
                lines.push(row.plain_text_trimmed());
            }
        }
        lines.join("\n")
    }
}
