//! UI-independent terminal emulation engine and rendering primitives for Terbax.
//!
//! # Architecture
//! Strictly separates the five terminal emulation layers so the desktop and Android
//! frontends share identical semantics and never parse SSH protocol data directly:
//! 1. **Terminal state** ([`state`]): cursor, modes, pen attributes, scroll margins, title, selection.
//! 2. **ANSI parsing** ([`parser`]): `vte`-powered byte-stream VT100/xterm escape parser.
//! 3. **Screen buffer** ([`buffer`]): primary/alternate cell grids, bounded scrollback ring buffer
//!    (default 5,000 lines, runtime configurable), and per-row dirty tracking.
//! 4. **Rendering** ([`renderer`]): dirty-region styled-span frame generator compatible with Slint.
//! 5. **Input** ([`input`], [`mouse`]): VT100/xterm key + modifier + bracketed-paste byte encoder,
//!    and mouse reports.
//!
//! [`search`] finds text in the screen buffer and marks it for the renderer.

pub mod buffer;
pub mod color;
pub mod emulator;
pub mod input;
pub mod mouse;
pub mod parser;
pub mod renderer;
pub mod search;
pub mod state;

pub use buffer::{
    ClearLineMode, ClearScreenMode, DEFAULT_SCROLLBACK_LIMIT, DirtySnapshot, GridRow, ScreenBuffer,
};
pub use color::{Cell, CellFlags, CellStyle, ColorPalette, NamedColor, RgbColor, TerminalColor};
pub use emulator::VtTerminal;
pub use input::{KeyInputEncoder, KeyModifiers, TerminalKey, TerminalKeyAction};
pub use mouse::{
    MouseAction, MouseButton, MouseEncoding, MouseEvent, MouseTracking, WHEEL_STEP_LINES,
};
pub use parser::AnsiParser;
pub use renderer::{CursorRenderState, RenderUpdate, RenderedRow, RenderedSpan, TerminalRenderer};
pub use search::{SearchDirection, SearchHighlight, SearchStatus, TerminalSearch};
pub use state::{
    Charset, Charsets, CursorStyle, GridPoint, SavedCursor, TerminalModes, TerminalSelection,
    TerminalState,
};

use thiserror::Error;

/// Errors produced by terminal grid or parser operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TerminalError {
    /// Requested terminal dimensions were zero or out of supported bounds.
    #[error("invalid terminal dimensions: {cols}x{rows}")]
    InvalidSize { cols: u16, rows: u16 },

    /// Terminal capability is not yet implemented.
    #[error("terminal operation not yet implemented: {0}")]
    NotImplemented(&'static str),
}

/// Terminal viewport size in character cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    /// Number of columns.
    pub cols: u16,
    /// Number of rows.
    pub rows: u16,
}

impl TerminalSize {
    /// Validates and constructs a non-zero [`TerminalSize`].
    pub fn new(cols: u16, rows: u16) -> Result<Self, TerminalError> {
        if cols == 0 || rows == 0 {
            return Err(TerminalError::InvalidSize { cols, rows });
        }
        Ok(Self { cols, rows })
    }
}

impl Default for TerminalSize {
    fn default() -> Self {
        Self { cols: 80, rows: 24 }
    }
}

/// Logical cursor coordinates (0-indexed from top-left).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CursorPosition {
    /// Column index.
    pub col: u16,
    /// Row index.
    pub row: u16,
}

/// Semantic terminal events emitted from the parser toward the session/UI layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    /// Remote shell requested a window or tab title update (OSC 0 / OSC 2).
    TitleChanged(String),
    /// Remote shell emitted a bell (`BEL`).
    Bell,
    /// Terminal grid contents changed and should be re-rendered.
    Damaged,
    /// Parser generated a VT reply sequence (e.g. DSR cursor position report `CSI 6 n`)
    /// that must be written back to the remote PTY.
    Reply(Vec<u8>),
}

/// Input events forwarded from a platform frontend to a terminal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalInput {
    /// UTF-8 text or raw escape sequence bytes.
    Bytes(Vec<u8>),
    /// Viewport resize notification.
    Resize(TerminalSize),
}

/// Interface for a headless terminal emulator backed by an in-memory screen buffer.
pub trait TerminalEmulator: Send {
    /// Feeds raw remote byte output into the VT parser.
    fn process_bytes(&mut self, bytes: &[u8]) -> Result<Vec<TerminalEvent>, TerminalError>;

    /// Resizes the terminal grid.
    fn resize(&mut self, size: TerminalSize) -> Result<(), TerminalError>;

    /// Returns the current grid dimensions.
    fn size(&self) -> TerminalSize;

    /// Returns the current cursor position.
    fn cursor(&self) -> CursorPosition;

    /// Returns the most recent terminal title set by escape sequences, if any.
    fn title(&self) -> Option<&str>;
}

#[cfg(test)]
mod tests {
    use super::{TerminalError, TerminalSize};

    #[test]
    fn terminal_size_rejects_zero_dimensions() {
        assert_eq!(
            TerminalSize::new(0, 24),
            Err(TerminalError::InvalidSize { cols: 0, rows: 24 })
        );
        assert_eq!(
            TerminalSize::new(120, 40),
            Ok(TerminalSize {
                cols: 120,
                rows: 40
            })
        );
    }
}
