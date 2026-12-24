//! Terminal color models (16-color, 256-color, 24-bit Truecolor), cell attributes,
//! and palette resolution.

/// 24-bit sRGB color value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RgbColor {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

impl RgbColor {
    /// Constructs a new [`RgbColor`].
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Returns a dimmed variant of this color (used for SGR 2 / faint text).
    #[must_use]
    pub const fn dimmed(self) -> Self {
        Self {
            r: (self.r as u16 * 2 / 3) as u8,
            g: (self.g as u16 * 2 / 3) as u8,
            b: (self.b as u16 * 2 / 3) as u8,
        }
    }
}

/// Standard 16 ANSI named terminal colors (normal 0..7 and bright 8..15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NamedColor {
    /// ANSI color 0 (black).
    Black = 0,
    /// ANSI color 1 (red).
    Red = 1,
    /// ANSI color 2 (green).
    Green = 2,
    /// ANSI color 3 (yellow).
    Yellow = 3,
    /// ANSI color 4 (blue).
    Blue = 4,
    /// ANSI color 5 (magenta).
    Magenta = 5,
    /// ANSI color 6 (cyan).
    Cyan = 6,
    /// ANSI color 7 (white / light gray).
    White = 7,
    /// ANSI color 8 (bright black / dark gray).
    BrightBlack = 8,
    /// ANSI color 9 (bright red).
    BrightRed = 9,
    /// ANSI color 10 (bright green).
    BrightGreen = 10,
    /// ANSI color 11 (bright yellow).
    BrightYellow = 11,
    /// ANSI color 12 (bright blue).
    BrightBlue = 12,
    /// ANSI color 13 (bright magenta).
    BrightMagenta = 13,
    /// ANSI color 14 (bright cyan).
    BrightCyan = 14,
    /// ANSI color 15 (bright white).
    BrightWhite = 15,
}

impl NamedColor {
    /// Converts a standard ANSI color index (`0..=15`) into a [`NamedColor`].
    #[must_use]
    pub const fn from_index(idx: u8) -> Option<Self> {
        match idx {
            0 => Some(Self::Black),
            1 => Some(Self::Red),
            2 => Some(Self::Green),
            3 => Some(Self::Yellow),
            4 => Some(Self::Blue),
            5 => Some(Self::Magenta),
            6 => Some(Self::Cyan),
            7 => Some(Self::White),
            8 => Some(Self::BrightBlack),
            9 => Some(Self::BrightRed),
            10 => Some(Self::BrightGreen),
            11 => Some(Self::BrightYellow),
            12 => Some(Self::BrightBlue),
            13 => Some(Self::BrightMagenta),
            14 => Some(Self::BrightCyan),
            15 => Some(Self::BrightWhite),
            _ => None,
        }
    }

    /// Returns the bright counterpart of a normal ANSI color (or self if already bright).
    #[must_use]
    pub const fn to_bright(self) -> Self {
        match self {
            Self::Black => Self::BrightBlack,
            Self::Red => Self::BrightRed,
            Self::Green => Self::BrightGreen,
            Self::Yellow => Self::BrightYellow,
            Self::Blue => Self::BrightBlue,
            Self::Magenta => Self::BrightMagenta,
            Self::Cyan => Self::BrightCyan,
            Self::White => Self::BrightWhite,
            other => other,
        }
    }
}

/// Logical terminal cell color supporting default, 16-color, 256-color, and 24-bit Truecolor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TerminalColor {
    /// Terminal default foreground color.
    #[default]
    DefaultForeground,
    /// Terminal default background color.
    DefaultBackground,
    /// Standard 16 ANSI named color.
    Named(NamedColor),
    /// 256-color xterm indexed palette (`0..=255`).
    Indexed(u8),
    /// 24-bit Truecolor (`rgb(r, g, b)`).
    Rgb(RgbColor),
}

impl TerminalColor {
    /// Returns `true` if this color represents the terminal's default background.
    #[must_use]
    pub const fn is_default_bg(self) -> bool {
        matches!(self, Self::DefaultBackground)
    }
}

/// Terminal color theme palette resolving [`TerminalColor`] values to concrete [`RgbColor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorPalette {
    /// Default foreground color.
    pub foreground: RgbColor,
    /// Default background color.
    pub background: RgbColor,
    /// Cursor block fill color.
    pub cursor_bg: RgbColor,
    /// Cursor text color (when block cursor covers a character).
    pub cursor_fg: RgbColor,
    /// Selection highlight background color.
    pub selection_bg: RgbColor,
    /// Selection highlight foreground color.
    pub selection_fg: RgbColor,
    /// Background color of search matches.
    pub match_bg: RgbColor,
    /// Text color of search matches.
    pub match_fg: RgbColor,
    /// Background color of the current search match.
    pub current_match_bg: RgbColor,
    /// Text color of the current search match.
    pub current_match_fg: RgbColor,
    /// 16 ANSI colors (`0..=15`).
    pub ansi: [RgbColor; 16],
}

impl Default for ColorPalette {
    fn default() -> Self {
        // High-contrast dark palette harmonized with Terbax's `#090c10` terminal surface.
        Self {
            foreground: RgbColor::new(0xd6, 0xe0, 0xec),
            background: RgbColor::new(0x09, 0x0c, 0x10),
            cursor_bg: RgbColor::new(0x38, 0xbd, 0xf8),
            cursor_fg: RgbColor::new(0x09, 0x0c, 0x10),
            selection_bg: RgbColor::new(0x22, 0x4b, 0x73),
            selection_fg: RgbColor::new(0xf1, 0xf5, 0xf9),
            match_bg: RgbColor::new(0x5c, 0x4a, 0x12),
            match_fg: RgbColor::new(0xfe, 0xf3, 0xc7),
            current_match_bg: RgbColor::new(0xf2, 0xc9, 0x4c),
            current_match_fg: RgbColor::new(0x0b, 0x0b, 0x0c),
            ansi: [
                RgbColor::new(0x1e, 0x24, 0x30), // 0 Black
                RgbColor::new(0xf8, 0x71, 0x71), // 1 Red
                RgbColor::new(0x4a, 0xde, 0x80), // 2 Green
                RgbColor::new(0xfa, 0xcc, 0x15), // 3 Yellow
                RgbColor::new(0x60, 0xa5, 0xfa), // 4 Blue
                RgbColor::new(0xc0, 0x84, 0xfc), // 5 Magenta
                RgbColor::new(0x22, 0xd3, 0xee), // 6 Cyan
                RgbColor::new(0xcb, 0xd5, 0xe1), // 7 White
                RgbColor::new(0x64, 0x74, 0x8b), // 8 Bright Black
                RgbColor::new(0xfc, 0xa5, 0xa5), // 9 Bright Red
                RgbColor::new(0x86, 0xef, 0xac), // 10 Bright Green
                RgbColor::new(0xfd, 0xe0, 0x47), // 11 Bright Yellow
                RgbColor::new(0x93, 0xc5, 0xfd), // 12 Bright Blue
                RgbColor::new(0xd8, 0xb4, 0xfe), // 13 Bright Magenta
                RgbColor::new(0x67, 0xe8, 0xf9), // 14 Bright Cyan
                RgbColor::new(0xf8, 0xfa, 0xfc), // 15 Bright White
            ],
        }
    }
}

impl ColorPalette {
    /// Resolves any [`TerminalColor`] into a concrete 24-bit [`RgbColor`].
    #[must_use]
    pub const fn resolve(&self, color: TerminalColor) -> RgbColor {
        match color {
            TerminalColor::DefaultForeground => self.foreground,
            TerminalColor::DefaultBackground => self.background,
            TerminalColor::Named(named) => self.ansi[named as usize],
            TerminalColor::Indexed(idx) => self.resolve_indexed(idx),
            TerminalColor::Rgb(rgb) => rgb,
        }
    }

    /// Resolves an xterm 256-color index (`0..=255`) into an [`RgbColor`].
    #[must_use]
    pub const fn resolve_indexed(&self, idx: u8) -> RgbColor {
        if idx < 16 {
            return self.ansi[idx as usize];
        }
        if idx < 232 {
            // 6x6x6 RGB color cube: indices 16..=231
            const LEVELS: [u8; 6] = [0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff];
            let n = idx - 16;
            let r = LEVELS[(n / 36) as usize];
            let g = LEVELS[((n % 36) / 6) as usize];
            let b = LEVELS[(n % 6) as usize];
            return RgbColor::new(r, g, b);
        }
        // 24-step grayscale ramp: indices 232..=255 -> 8, 18, ..., 238
        let v = 8 + (idx - 232) * 10;
        RgbColor::new(v, v, v)
    }
}

/// Compact bitmask representing text rendering attributes on a terminal cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CellFlags(u16);

impl CellFlags {
    /// No attributes set.
    pub const EMPTY: Self = Self(0);
    /// Bold / bright intensity (SGR 1).
    pub const BOLD: Self = Self(1 << 0);
    /// Faint / dim intensity (SGR 2).
    pub const DIM: Self = Self(1 << 1);
    /// Italic text (SGR 3).
    pub const ITALIC: Self = Self(1 << 2);
    /// Underlined text (SGR 4).
    pub const UNDERLINE: Self = Self(1 << 3);
    /// Blinking text (SGR 5 / 6).
    pub const BLINK: Self = Self(1 << 4);
    /// Swapped foreground and background colors (SGR 7).
    pub const INVERSE: Self = Self(1 << 5);
    /// Concealed / hidden text (SGR 8).
    pub const HIDDEN: Self = Self(1 << 6);
    /// Crossed-out / strikethrough text (SGR 9).
    pub const STRIKETHROUGH: Self = Self(1 << 7);
    /// Leading cell of a double-width Unicode character.
    pub const WIDE_CHAR: Self = Self(1 << 8);
    /// Trailing spacer cell occupied by the second column of a double-width character.
    pub const WIDE_CHAR_SPACER: Self = Self(1 << 9);

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Sets the given flag bits.
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clears the given flag bits.
    pub const fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Returns a copy with the given flag bits set.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns a copy with cell-layout flags (`WIDE_CHAR`, `WIDE_CHAR_SPACER`) stripped,
    /// leaving only visual styling attributes.
    #[must_use]
    pub const fn style_only(self) -> Self {
        Self(self.0 & !(Self::WIDE_CHAR.0 | Self::WIDE_CHAR_SPACER.0))
    }
}

/// Active pen styling attributes applied to newly printed characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellStyle {
    /// Foreground color.
    pub fg: TerminalColor,
    /// Background color.
    pub bg: TerminalColor,
    /// Style flags (bold, italic, underline, inverse, etc.).
    pub flags: CellFlags,
}

impl Default for CellStyle {
    fn default() -> Self {
        Self {
            fg: TerminalColor::DefaultForeground,
            bg: TerminalColor::DefaultBackground,
            flags: CellFlags::EMPTY,
        }
    }
}

impl CellStyle {
    /// Resets pen colors and attributes to defaults (SGR 0).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Single character cell inside the terminal screen buffer.
///
/// Kept compact and `Copy` (zero heap allocations per cell).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    /// Character rendered in this cell (`' '` for blank).
    pub ch: char,
    /// Cell foreground color.
    pub fg: TerminalColor,
    /// Cell background color.
    pub bg: TerminalColor,
    /// Cell attribute flags.
    pub flags: CellFlags,
}

impl Default for Cell {
    fn default() -> Self {
        Self::blank()
    }
}

impl Cell {
    /// Returns an empty cell with default colors and no attributes.
    #[must_use]
    pub const fn blank() -> Self {
        Self {
            ch: ' ',
            fg: TerminalColor::DefaultForeground,
            bg: TerminalColor::DefaultBackground,
            flags: CellFlags::EMPTY,
        }
    }

    /// Returns an empty cell using the given background erase color (BCE).
    #[must_use]
    pub const fn blank_with_bg(bg: TerminalColor) -> Self {
        Self {
            ch: ' ',
            fg: TerminalColor::DefaultForeground,
            bg,
            flags: CellFlags::EMPTY,
        }
    }

    /// Constructs a character cell with the active pen [`CellStyle`].
    #[must_use]
    pub const fn with_style(ch: char, style: CellStyle) -> Self {
        Self {
            ch,
            fg: style.fg,
            bg: style.bg,
            flags: style.flags.style_only(),
        }
    }
}
