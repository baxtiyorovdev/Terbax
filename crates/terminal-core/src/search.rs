//! Text search in the history and on the screen.
//!
//! Lines in the history never change, so each refresh looks only at the lines added since the
//! last one and at the screen itself. This keeps the search current while output arrives.

use crate::buffer::{GridRow, ScreenBuffer};
use crate::color::{Cell, CellFlags};

/// Most characters of a query that are used.
const MAX_QUERY_CHARS: usize = 256;

/// Most matches kept. The oldest ones are dropped first.
const MAX_MATCHES: usize = 100_000;

/// Which match to go to next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchDirection {
    /// Up, towards the start of the history.
    Older,
    /// Down, towards the latest output.
    Newer,
}

/// Position of the search for display, such as "3 of 17".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchStatus {
    /// 1-based number of the current match, or `0` if there is none.
    pub current: usize,
    /// Number of matches.
    pub total: usize,
    /// There were more matches than are kept.
    pub limited: bool,
}

/// How a cell takes part in the search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchHighlight {
    /// Part of a match.
    Match,
    /// Part of the match the user is at.
    Current,
}

/// Line number (see [`ScreenBuffer::first_line_number`]) and column.
type Position = (usize, usize);

/// First and last cell of a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Match {
    start: Position,
    end: Position,
}

/// An active search and its matches, ordered from the oldest and never overlapping.
#[derive(Debug, Clone)]
pub struct TerminalSearch {
    query: Vec<char>,
    case_sensitive: bool,
    matches: Vec<Match>,
    limited: bool,
    /// Matches that start before this line are final.
    settled: usize,
    alternate_screen: bool,
    /// Start of the match the user is at. It can disappear when the screen changes.
    current: Option<Position>,
}

impl TerminalSearch {
    /// Creates a search, or returns `None` if there is nothing to look for.
    #[must_use]
    pub fn new(query: &str, case_sensitive: bool) -> Option<Self> {
        if query.trim().is_empty() {
            return None;
        }
        Some(Self {
            query: query
                .chars()
                .take(MAX_QUERY_CHARS)
                .map(|ch| fold(ch, case_sensitive))
                .collect(),
            case_sensitive,
            matches: Vec::new(),
            limited: false,
            settled: 0,
            alternate_screen: false,
            current: None,
        })
    }

    /// Number of matches and the current one.
    #[must_use]
    pub fn status(&self) -> SearchStatus {
        SearchStatus {
            current: self.current_index().map_or(0, |index| index + 1),
            total: self.matches.len(),
            limited: self.limited,
        }
    }

    /// Brings the matches up to date and returns whether they changed.
    pub fn refresh(&mut self, buffer: &ScreenBuffer) -> bool {
        let first = buffer.first_line_number();
        let alternate = buffer.is_alternate_screen();
        let screen = if alternate {
            0
        } else {
            first + buffer.scrollback_len()
        };
        if alternate != self.alternate_screen {
            self.alternate_screen = alternate;
            self.matches.clear();
            self.limited = false;
            self.settled = 0;
        }

        // Lines can also return from the history to the screen when the window grows.
        let settled = self.settled_line(buffer, first, screen);
        let from = self.settled.min(settled).max(first);
        self.settled = settled;

        let dropped = self.matches.partition_point(|m| m.start.0 < first);
        self.matches.drain(..dropped);
        let kept = self.matches.partition_point(|m| m.start.0 < from);
        let previous = self.matches.split_off(kept);

        let end = screen + usize::from(buffer.size().rows);
        for line in from..end {
            self.scan_line(buffer, first, line);
            if self.matches.len() >= 2 * MAX_MATCHES {
                self.drop_excess();
            }
        }
        let changed = dropped > 0 || self.matches.get(kept..) != Some(previous.as_slice());
        self.drop_excess();
        changed
    }

    /// Makes the match at `position` current, or else the closest one above it.
    pub(crate) fn select_near(&mut self, position: Position) {
        let after = self.matches.partition_point(|m| m.start <= position);
        self.current = self.matches.get(after.saturating_sub(1)).map(|m| m.start);
    }

    /// Goes to the next match in `direction`, starting over at the end.
    pub(crate) fn step(&mut self, direction: SearchDirection) {
        let Some(last) = self.matches.len().checked_sub(1) else {
            self.current = None;
            return;
        };
        let index = match (direction, self.current) {
            (SearchDirection::Older, None) => last,
            (SearchDirection::Newer, None) => 0,
            (SearchDirection::Older, Some(current)) => self
                .matches
                .partition_point(|m| m.start < current)
                .checked_sub(1)
                .unwrap_or(last),
            (SearchDirection::Newer, Some(current)) => {
                let next = self.matches.partition_point(|m| m.start <= current);
                if next > last { 0 } else { next }
            }
        };
        self.current = Some(self.matches[index].start);
    }

    /// Start of the match the user is at, even if it is gone by now.
    pub(crate) const fn current(&self) -> Option<Position> {
        self.current
    }

    /// Line of the current match.
    pub(crate) fn current_line(&self) -> Option<usize> {
        self.current_index()
            .map(|index| self.matches[index].start.0)
    }

    /// How the cell in `line` and `col` is highlighted.
    #[must_use]
    pub fn highlight(&self, line: usize, col: usize) -> Option<SearchHighlight> {
        let position = (line, col);
        let after = self.matches.partition_point(|m| m.start <= position);
        let found = self.matches.get(after.checked_sub(1)?)?;
        if found.end < position {
            None
        } else if self.current == Some(found.start) {
            Some(SearchHighlight::Current)
        } else {
            Some(SearchHighlight::Match)
        }
    }

    fn current_index(&self) -> Option<usize> {
        let current = self.current?;
        self.matches
            .binary_search_by_key(&current, |m| m.start)
            .ok()
    }

    fn drop_excess(&mut self) {
        if let Some(excess) = self.matches.len().checked_sub(MAX_MATCHES + 1) {
            self.matches.drain(..=excess);
            self.limited = true;
        }
    }

    /// First line with matches that can still change, because they may reach the screen.
    fn settled_line(&self, buffer: &ScreenBuffer, first: usize, screen: usize) -> usize {
        let mut line = screen;
        let mut cells = 0;
        // A character takes up to two cells, and one cell at the end of a line can be unused.
        while line > first && cells < 2 * self.query.len() {
            match buffer.absolute_row(line - 1 - first) {
                Some(row) if row.wrapped => {
                    cells += row.len().saturating_sub(1);
                    line -= 1;
                }
                _ => break,
            }
        }
        line
    }

    /// Adds the matches that start in `line`.
    fn scan_line(&mut self, buffer: &ScreenBuffer, first: usize, line: usize) {
        let Some(row) = buffer.absolute_row(line - first) else {
            return;
        };
        let mut free_from = self.matches.last().map(|m| m.end);
        for (col, cell) in row.cells().iter().enumerate() {
            if free_from.is_some_and(|end| (line, col) <= end)
                || is_spacer(cell)
                || self.folded(cell) != self.query[0]
            {
                continue;
            }
            if let Some(end) = self.match_end(buffer, first, (line, col)) {
                let start = (line, col);
                self.matches.push(Match { start, end });
                free_from = Some(end);
            }
        }
    }

    /// Last cell of the match that starts at `start`, if there is one. Follows soft-wrapped
    /// lines.
    fn match_end(&self, buffer: &ScreenBuffer, first: usize, start: Position) -> Option<Position> {
        let (mut line, mut col) = start;
        let mut row = buffer.absolute_row(line - first)?;
        let mut end = start;
        for expected in &self.query {
            let cell = loop {
                match row.cells().get(col) {
                    Some(cell) if is_spacer(cell) => col += 1,
                    // A wide character that did not fit has left the last cell empty.
                    Some(cell)
                        if cell.ch == ' '
                            && *expected != ' '
                            && row.wrapped
                            && col + 1 == row.len()
                            && starts_wide(buffer.absolute_row(line + 1 - first)) =>
                    {
                        col += 1;
                    }
                    Some(cell) => break cell,
                    None if row.wrapped => {
                        line += 1;
                        col = 0;
                        row = buffer.absolute_row(line - first)?;
                    }
                    None => return None,
                }
            };
            if self.folded(cell) != *expected {
                return None;
            }
            end = (line, col);
            col += 1;
        }
        Some(end)
    }

    fn folded(&self, cell: &Cell) -> char {
        // Hidden text is shown as blanks, so the search must not reveal it.
        if cell.flags.contains(CellFlags::HIDDEN) {
            ' '
        } else {
            fold(cell.ch, self.case_sensitive)
        }
    }
}

fn starts_wide(row: Option<&GridRow>) -> bool {
    row.and_then(|row| row.cells().first())
        .is_some_and(|cell| cell.flags.contains(CellFlags::WIDE_CHAR))
}

fn is_spacer(cell: &Cell) -> bool {
    cell.flags.contains(CellFlags::WIDE_CHAR_SPACER)
}

/// Lower case of `ch`, unless that takes several characters.
fn fold(ch: char, case_sensitive: bool) -> char {
    if case_sensitive {
        return ch;
    }
    if ch.is_ascii() {
        return ch.to_ascii_lowercase();
    }
    let mut lower = ch.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(single), None) => single,
        _ => ch,
    }
}
