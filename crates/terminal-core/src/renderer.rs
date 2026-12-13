//! UI-independent terminal rendering abstraction compatible with Slint (and future
//! Android/iOS frontends).
//!
//! Produces coalesced styled text runs per dirty row so UI frameworks update only
//! changed viewport regions rather than rebuilding the entire terminal per character.

use crate::buffer::{GridRow, ScreenBuffer};
use crate::color::{Cell, CellFlags, ColorPalette, RgbColor, TerminalColor};
use crate::state::{CursorStyle, TerminalSelection, TerminalState};

/// Coalesced styled run of cells within a single rendered row.
///
/// Adjacent cells sharing the same resolved foreground/background colors and text
/// attributes are merged into one [`RenderedSpan`] to minimize string allocations
/// and Slint UI item count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSpan {
    /// Text content of this run.
    pub text: String,
    /// Starting 0-based column index in the row.
    pub start_col: u16,
    /// Total terminal cell columns occupied by this run.
    pub col_len: u16,
    /// Resolved 24-bit foreground color.
    pub fg: RgbColor,
    /// Resolved 24-bit background color.
    pub bg: RgbColor,
    /// `true` if a non-default background rectangle should be painted behind this span.
    pub has_bg: bool,
    /// Bold text weight.
    pub bold: bool,
    /// Italic slant.
    pub italic: bool,
    /// Underline decoration.
    pub underline: bool,
    /// Strikethrough decoration.
    pub strikethrough: bool,
}

/// Rendered representation of a single viewport row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedRow {
    /// 0-based viewport row index (`0..rows`).
    pub row_index: u16,
    /// Coalesced styled spans across this row.
    pub spans: Vec<RenderedSpan>,
}

/// Visual cursor snapshot for overlay rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorRenderState {
    /// Whether the cursor should be rendered (respects DECTCEM `?25` and scroll offset).
    pub visible: bool,
    /// 0-based cursor column.
    pub col: u16,
    /// 0-based cursor viewport row.
    pub row: u16,
    /// Cursor shape.
    pub style: CursorStyle,
    /// Character currently under the cursor (for inverse block cursor rendering).
    pub cell_char: char,
    /// Cursor text color.
    pub fg: RgbColor,
    /// Cursor fill/accent color.
    pub bg: RgbColor,
}

/// Incremental render frame emitted by [`TerminalRenderer`] for a UI adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderUpdate {
    /// Viewport width in columns.
    pub cols: u16,
    /// Viewport height in rows.
    pub rows: u16,
    /// `true` when every row was regenerated (initial render, resize, clear, scroll, tab switch).
    pub full_redraw: bool,
    /// Only the viewport rows that changed since the previous frame (or all rows on `full_redraw`).
    pub dirty_rows: Vec<RenderedRow>,
    /// Current cursor render state.
    pub cursor: CursorRenderState,
    /// Current scrollback offset (`0` = pinned to live bottom).
    pub scroll_offset: usize,
    /// Total lines currently retained in the bounded scrollback buffer.
    pub scrollback_len: usize,
    /// Configured maximum scrollback capacity.
    pub scrollback_limit: usize,
    /// Whether alternate screen buffer is currently active.
    pub alternate_screen: bool,
    /// Most recent OSC terminal title, if any.
    pub title: Option<String>,
    /// Whether a text selection is currently active.
    pub has_selection: bool,
}

/// Resolved visual style of a single cell used for span coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedCellStyle {
    fg: RgbColor,
    bg: RgbColor,
    has_bg: bool,
    bold: bool,
    italic: bool,
    underline: bool,
    strikethrough: bool,
}

/// Headless terminal renderer converting [`ScreenBuffer`] + [`TerminalState`] damage
/// into incremental [`RenderUpdate`] frames.
#[derive(Debug, Clone)]
pub struct TerminalRenderer {
    palette: ColorPalette,
}

impl Default for TerminalRenderer {
    fn default() -> Self {
        Self::new(ColorPalette::default())
    }
}

impl TerminalRenderer {
    /// Creates a new renderer using the supplied [`ColorPalette`].
    #[must_use]
    pub const fn new(palette: ColorPalette) -> Self {
        Self { palette }
    }

    /// Returns a reference to the active [`ColorPalette`].
    #[must_use]
    pub const fn palette(&self) -> &ColorPalette {
        &self.palette
    }

    /// Replaces the active [`ColorPalette`].
    pub fn set_palette(&mut self, palette: ColorPalette) {
        self.palette = palette;
    }

    /// Generates an incremental [`RenderUpdate`] covering only dirty rows (or the full
    /// viewport when `force_full` is `true` or full damage occurred).
    pub fn build_update(
        &self,
        state: &TerminalState,
        buffer: &mut ScreenBuffer,
        force_full: bool,
    ) -> RenderUpdate {
        let dirty = buffer.take_dirty();
        let full_redraw = force_full || dirty.full;
        let size = buffer.size();

        let target_rows: Vec<u16> = if full_redraw {
            (0..size.rows).collect()
        } else {
            dirty.rows
        };

        let mut dirty_rows = Vec::with_capacity(target_rows.len());
        for row_idx in target_rows {
            if let Some(row) = buffer.visible_row(row_idx) {
                let abs_line = buffer.viewport_to_absolute_line(row_idx);
                let spans = self.render_row_spans(row, abs_line, state.selection.as_ref());
                dirty_rows.push(RenderedRow {
                    row_index: row_idx,
                    spans,
                });
            }
        }

        let cursor_visible = state.modes.cursor_visible && buffer.scroll_offset() == 0;
        let cursor_char = buffer
            .cell(state.cursor.col, state.cursor.row)
            .map_or(' ', |c| {
                if c.flags.contains(CellFlags::WIDE_CHAR_SPACER)
                    || c.flags.contains(CellFlags::HIDDEN)
                {
                    ' '
                } else {
                    c.ch
                }
            });

        let cursor = CursorRenderState {
            visible: cursor_visible,
            col: state.cursor.col,
            row: state.cursor.row,
            style: state.cursor_style,
            cell_char: cursor_char,
            fg: self.palette.cursor_fg,
            bg: self.palette.cursor_bg,
        };

        RenderUpdate {
            cols: size.cols,
            rows: size.rows,
            full_redraw,
            dirty_rows,
            cursor,
            scroll_offset: buffer.scroll_offset(),
            scrollback_len: buffer.scrollback_len(),
            scrollback_limit: buffer.scrollback_limit(),
            alternate_screen: buffer.is_alternate_screen(),
            title: state.title.clone(),
            has_selection: state.selection.is_some(),
        }
    }

    fn render_row_spans(
        &self,
        row: &GridRow,
        abs_line: usize,
        selection: Option<&TerminalSelection>,
    ) -> Vec<RenderedSpan> {
        let cells = row.cells();
        if cells.is_empty() {
            return Vec::new();
        }

        // Trim trailing visually-empty default cells so empty space doesn't emit extra spans.
        let mut last_visible: Option<usize> = None;
        for (idx, cell) in cells.iter().enumerate().rev() {
            let col_u16 = u16::try_from(idx).unwrap_or(u16::MAX);
            let selected = selection.is_some_and(|sel| sel.contains(abs_line, col_u16));
            let is_blank_default = cell.ch == ' '
                && cell.bg.is_default_bg()
                && !cell.flags.contains(CellFlags::INVERSE)
                && !cell.flags.contains(CellFlags::UNDERLINE)
                && !cell.flags.contains(CellFlags::STRIKETHROUGH)
                && !selected;
            if !is_blank_default {
                last_visible = Some(idx);
                break;
            }
        }

        let Some(end_idx) = last_visible else {
            return Vec::new();
        };

        let mut spans: Vec<RenderedSpan> = Vec::with_capacity(4);
        let mut current_style: Option<ResolvedCellStyle> = None;
        let mut start_col: u16 = 0;
        let mut col_len: u16 = 0;
        let mut text = String::new();

        for (idx, cell) in cells[..=end_idx].iter().enumerate() {
            if cell.flags.contains(CellFlags::WIDE_CHAR_SPACER) {
                continue;
            }
            let col_u16 = u16::try_from(idx).unwrap_or(u16::MAX);
            let cell_width: u16 = if cell.flags.contains(CellFlags::WIDE_CHAR) {
                2
            } else {
                1
            };
            let selected = selection.is_some_and(|sel| sel.contains(abs_line, col_u16));
            let resolved = self.resolve_cell_style(cell, selected);
            let display_ch = if cell.flags.contains(CellFlags::HIDDEN) {
                ' '
            } else {
                cell.ch
            };

            match current_style {
                Some(prev) if prev == resolved => {
                    text.push(display_ch);
                    col_len = col_len.saturating_add(cell_width);
                }
                Some(prev) => {
                    spans.push(RenderedSpan {
                        text: std::mem::take(&mut text),
                        start_col,
                        col_len,
                        fg: prev.fg,
                        bg: prev.bg,
                        has_bg: prev.has_bg,
                        bold: prev.bold,
                        italic: prev.italic,
                        underline: prev.underline,
                        strikethrough: prev.strikethrough,
                    });
                    start_col = col_u16;
                    col_len = cell_width;
                    text.push(display_ch);
                    current_style = Some(resolved);
                }
                None => {
                    start_col = col_u16;
                    col_len = cell_width;
                    text.push(display_ch);
                    current_style = Some(resolved);
                }
            }
        }

        if let Some(style) = current_style
            && !text.is_empty()
        {
            spans.push(RenderedSpan {
                text,
                start_col,
                col_len,
                fg: style.fg,
                bg: style.bg,
                has_bg: style.has_bg,
                bold: style.bold,
                italic: style.italic,
                underline: style.underline,
                strikethrough: style.strikethrough,
            });
        }

        spans
    }

    fn resolve_cell_style(&self, cell: &Cell, selected: bool) -> ResolvedCellStyle {
        let bold = cell.flags.contains(CellFlags::BOLD);
        let dim = cell.flags.contains(CellFlags::DIM);
        let italic = cell.flags.contains(CellFlags::ITALIC);
        let underline = cell.flags.contains(CellFlags::UNDERLINE);
        let strikethrough = cell.flags.contains(CellFlags::STRIKETHROUGH);
        let inverse = cell.flags.contains(CellFlags::INVERSE);

        // Bold promotes standard 0..7 named foreground colors to bright counterparts (classic xterm behavior).
        let effective_fg_color = match cell.fg {
            TerminalColor::Named(named) if bold => TerminalColor::Named(named.to_bright()),
            other => other,
        };

        let mut fg = self.palette.resolve(effective_fg_color);
        let mut bg = self.palette.resolve(cell.bg);
        let mut has_bg = !cell.bg.is_default_bg();

        if dim {
            fg = fg.dimmed();
        }

        if inverse {
            std::mem::swap(&mut fg, &mut bg);
            has_bg = true;
        }

        if selected {
            fg = self.palette.selection_fg;
            bg = self.palette.selection_bg;
            has_bg = true;
        }

        ResolvedCellStyle {
            fg,
            bg,
            has_bg,
            bold,
            italic,
            underline,
            strikethrough,
        }
    }
}
