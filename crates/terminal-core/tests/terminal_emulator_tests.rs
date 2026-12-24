//! Comprehensive test suite for `terminal-core`:
//! - ANSI / VT100 escape sequence parsing (including split UTF-8 & split CSI chunks)
//! - 16-color, 256-color, and 24-bit Truecolor + text attributes (bold, italic, underline, inverse)
//! - Cursor positioning, saved cursor, scroll margins, and cursor visibility (DECTCEM)
//! - Terminal resizing (shrinking/expanding height & width, alternate screen reconciliation)
//! - Bounded scrollback buffer (default 5,000 lines, eviction, runtime reconfiguration, history viewing)
//! - Keyboard input encoding (Ctrl+C, Ctrl+D, Tab, Arrows, Home/End, Backspace, Enter, Escape, paste)
//! - Large output throughput, bounded memory, and incremental dirty-row rendering

use std::time::Instant;
use terminal_core::{
    CellFlags, ColorPalette, CursorPosition, CursorStyle, DEFAULT_SCROLLBACK_LIMIT,
    KeyInputEncoder, KeyModifiers, MouseAction, MouseButton, MouseEvent, NamedColor, RgbColor,
    TerminalColor, TerminalEmulator, TerminalError, TerminalEvent, TerminalKey, TerminalKeyAction,
    TerminalModes, TerminalSize, VtTerminal,
};

#[test]
fn ansi_parsing_plain_utf8_controls_title_and_split_sequences() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(40, 10).unwrap());

    // Feed an OSC 2 title + styled UTF-8 text + C0 controls split 1 byte at a time to verify
    // zero corruption across arbitrary SSH packet boundaries.
    let stream = b"\x1b]2;prod-web-01: /var/log\x07Hello \xF0\x9F\x9A\x80\r\nLine\tTwo\x08!\x07";
    let mut saw_title = None;
    let mut bell_count = 0usize;

    for chunk in stream.chunks(1) {
        let events = term.process_bytes(chunk).unwrap();
        for ev in events {
            match ev {
                TerminalEvent::TitleChanged(t) => saw_title = Some(t),
                TerminalEvent::Bell => bell_count += 1,
                _ => {}
            }
        }
    }

    assert_eq!(saw_title.as_deref(), Some("prod-web-01: /var/log"));
    assert_eq!(term.title(), Some("prod-web-01: /var/log"));
    assert_eq!(bell_count, 1);

    let row0 = term.buffer().grid_row(0).unwrap().plain_text_trimmed();
    assert_eq!(row0, "Hello 🚀");

    // "Line" -> col 4, HT advances to tab stop col 8, "Two" -> col 11, BS -> col 10, '!' overwrites 'o' -> "Tw!"
    let row1 = term.buffer().grid_row(1).unwrap().plain_text_trimmed();
    assert_eq!(row1, "Line    Tw!");
}

#[test]
fn ansi_clear_screen_clear_line_insert_delete_and_alternate_screen() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(20, 5).unwrap());

    term.process_bytes(b"Row0: primary\r\nRow1: keep\r\nRow2: wipe me")
        .unwrap();

    // Clear line from cursor to start (move to col 6 on row 2, CSI 1 K)
    term.process_bytes(b"\x1b[3;6H\x1b[1K").unwrap();
    let row2 = term.buffer().grid_row(2).unwrap().plain_text_trimmed();
    assert_eq!(row2, "      wipe me");

    // Clear line from cursor to end (CSI 0 K at col 6)
    term.process_bytes(b"\x1b[3;7H\x1b[0K").unwrap();
    assert_eq!(term.buffer().grid_row(2).unwrap().plain_text_trimmed(), "");

    // Clear entire row 1 (CSI 2 K)
    term.process_bytes(b"\x1b[2;1H\x1b[2K").unwrap();
    assert_eq!(term.buffer().grid_row(1).unwrap().plain_text_trimmed(), "");

    // Enter alternate screen (?1049h), draw fullscreen app content, then leave (?1049l)
    term.process_bytes(b"\x1b[?1049hALT SCREEN APP").unwrap();
    assert!(term.modes().alternate_screen);
    assert_eq!(
        term.buffer().grid_row(0).unwrap().plain_text_trimmed(),
        "ALT SCREEN APP"
    );

    term.process_bytes(b"\x1b[?1049l").unwrap();
    assert!(!term.modes().alternate_screen);
    assert_eq!(
        term.buffer().grid_row(0).unwrap().plain_text_trimmed(),
        "Row0: primary"
    );

    // Clear entire display (CSI 2 J)
    term.process_bytes(b"\x1b[2J").unwrap();
    assert_eq!(term.buffer().grid_row(0).unwrap().plain_text_trimmed(), "");

    // DSR cursor position query (CSI 6 n) generates VT reply
    term.process_bytes(b"\x1b[4;7H").unwrap();
    let events = term.process_bytes(b"\x1b[6n").unwrap();
    assert!(events.contains(&TerminalEvent::Reply(b"\x1b[4;7R".to_vec())));
}

#[test]
fn colors_16_256_truecolor_and_text_attributes() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(80, 6).unwrap());

    // Row 0: 16-color standard & bright + bold/italic/underline/strikethrough
    term.process_bytes(
        b"\x1b[1;3;4;31;44mRedBoldItalicUL\x1b[0m \x1b[92;100mBrightGreen\x1b[0m\r\n",
    )
    .unwrap();
    // Row 1: 256-color indexed (cube index 196 = bright red 0xff0000, grayscale index 244 = 128)
    term.process_bytes(b"\x1b[38;5;196;48;5;244mIdx256\x1b[0m\r\n")
        .unwrap();
    // Row 2: 24-bit Truecolor semicolon form AND colon ITU form
    term.process_bytes(b"\x1b[38;2;12;34;56;48;2;200;150;100mTrueSemi\x1b[0m\x1b[38:2::10:20:30mTrueColon\x1b[0m\r\n")
        .unwrap();
    // Row 3: Inverse & partial attribute clearing
    term.process_bytes(b"\x1b[1;3;4;7mALL\x1b[22;23;24;27mPLAIN")
        .unwrap();

    // Verify Row 0 cell metadata
    let c0 = term.buffer().cell(0, 0).unwrap();
    assert_eq!(c0.ch, 'R');
    assert_eq!(c0.fg, TerminalColor::Named(NamedColor::Red));
    assert_eq!(c0.bg, TerminalColor::Named(NamedColor::Blue));
    assert!(c0.flags.contains(CellFlags::BOLD));
    assert!(c0.flags.contains(CellFlags::ITALIC));
    assert!(c0.flags.contains(CellFlags::UNDERLINE));

    let bright = term.buffer().cell(16, 0).unwrap();
    assert_eq!(bright.ch, 'B');
    assert_eq!(bright.fg, TerminalColor::Named(NamedColor::BrightGreen));
    assert_eq!(bright.bg, TerminalColor::Named(NamedColor::BrightBlack));

    // Verify Row 1 256-color palette resolution
    let c256 = term.buffer().cell(0, 1).unwrap();
    assert_eq!(c256.fg, TerminalColor::Indexed(196));
    assert_eq!(c256.bg, TerminalColor::Indexed(244));
    let palette = ColorPalette::default();
    assert_eq!(palette.resolve(c256.fg), RgbColor::new(0xff, 0x00, 0x00));
    assert_eq!(palette.resolve(c256.bg), RgbColor::new(128, 128, 128));

    // Verify Row 2 Truecolor (both semicolon and colon forms)
    let tc_semi = term.buffer().cell(0, 2).unwrap();
    assert_eq!(tc_semi.fg, TerminalColor::Rgb(RgbColor::new(12, 34, 56)));
    assert_eq!(tc_semi.bg, TerminalColor::Rgb(RgbColor::new(200, 150, 100)));

    let tc_colon = term.buffer().cell(8, 2).unwrap();
    assert_eq!(tc_colon.ch, 'T');
    assert_eq!(tc_colon.fg, TerminalColor::Rgb(RgbColor::new(10, 20, 30)));

    // Verify Row 3 inverse + reset
    let inv = term.buffer().cell(0, 3).unwrap();
    assert!(inv.flags.contains(CellFlags::INVERSE));
    let plain = term.buffer().cell(3, 3).unwrap();
    assert_eq!(plain.ch, 'P');
    assert_eq!(plain.flags, CellFlags::EMPTY);

    // Verify renderer coalesces cells into styled spans and resolves inverse colors
    let frame = term.render_update(true);
    let row2_rendered = frame.dirty_rows.iter().find(|r| r.row_index == 2).unwrap();
    assert_eq!(row2_rendered.spans.len(), 2);
    assert_eq!(row2_rendered.spans[0].text, "TrueSemi");
    assert_eq!(row2_rendered.spans[0].fg, RgbColor::new(12, 34, 56));
    assert_eq!(row2_rendered.spans[0].bg, RgbColor::new(200, 150, 100));
    assert!(row2_rendered.spans[0].has_bg);
    assert_eq!(row2_rendered.spans[1].text, "TrueColon");

    // Incremental update: editing ONLY row 4 should emit ONLY row 4 in dirty_rows
    term.process_bytes(b"\x1b[5;1HOnlyRow4Changed").unwrap();
    let inc = term.render_update(false);
    assert!(!inc.full_redraw);
    assert_eq!(inc.dirty_rows.len(), 1);
    assert_eq!(inc.dirty_rows[0].row_index, 4);
    assert_eq!(inc.dirty_rows[0].spans[0].text, "OnlyRow4Changed");
}

#[test]
fn cursor_movement_save_restore_visibility_and_style() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(40, 12).unwrap());
    assert!(term.cursor_visible());
    assert_eq!(term.cursor(), CursorPosition { col: 0, row: 0 });

    // Absolute positioning CUP (1-indexed -> 0-indexed)
    term.process_bytes(b"\x1b[5;10H").unwrap();
    assert_eq!(term.cursor(), CursorPosition { col: 9, row: 4 });

    // Relative movements: CUU 2, CUF 5, CUD 3, CUB 4
    term.process_bytes(b"\x1b[2A\x1b[5C\x1b[3B\x1b[4D").unwrap();
    assert_eq!(term.cursor(), CursorPosition { col: 10, row: 5 });

    // Save cursor (DECSC), move elsewhere, restore cursor (DECRC)
    term.process_bytes(b"\x1b7\x1b[1;1H\x1b8").unwrap();
    assert_eq!(term.cursor(), CursorPosition { col: 10, row: 5 });

    // Hide cursor (?25l) & change cursor style to bar (CSI 6 SP q)
    term.process_bytes(b"\x1b[?25l\x1b[6 q").unwrap();
    assert!(!term.cursor_visible());
    let update = term.render_update(false);
    assert!(!update.cursor.visible);
    assert_eq!(update.cursor.style, CursorStyle::Bar);

    // Show cursor (?25h) & underline style (CSI 4 SP q)
    term.process_bytes(b"\x1b[?25h\x1b[4 q").unwrap();
    assert!(term.cursor_visible());
    let update = term.render_update(false);
    assert!(update.cursor.visible);
    assert_eq!(update.cursor.style, CursorStyle::Underline);
}

#[test]
fn terminal_resizing_preserves_content_adjusts_scrollback_and_rejects_zero() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(20, 6).unwrap());
    assert_eq!(
        term.resize(TerminalSize { cols: 0, rows: 10 }),
        Err(TerminalError::InvalidSize { cols: 0, rows: 10 })
    );

    term.process_bytes(b"Line 0\r\nLine 1\r\nLine 2\r\nLine 3\r\nLine 4\r\nLine 5")
        .unwrap();
    assert_eq!(term.cursor().row, 5);
    assert_eq!(term.scrollback_len(), 0);

    // Shrink height from 6 -> 3 rows: top 3 lines move into scrollback, cursor stays on Line 5
    term.resize(TerminalSize::new(20, 3).unwrap()).unwrap();
    assert_eq!(term.size(), TerminalSize { cols: 20, rows: 3 });
    assert_eq!(term.scrollback_len(), 3);
    assert_eq!(
        term.buffer().grid_row(0).unwrap().plain_text_trimmed(),
        "Line 3"
    );
    assert_eq!(
        term.buffer().grid_row(2).unwrap().plain_text_trimmed(),
        "Line 5"
    );
    assert_eq!(term.cursor().row, 2);

    // Expand height back from 3 -> 5 rows: pulls 2 lines back from scrollback
    term.resize(TerminalSize::new(30, 5).unwrap()).unwrap();
    assert_eq!(term.size(), TerminalSize { cols: 30, rows: 5 });
    assert_eq!(term.scrollback_len(), 1);
    assert_eq!(
        term.buffer().grid_row(0).unwrap().plain_text_trimmed(),
        "Line 1"
    );
    assert_eq!(
        term.buffer().grid_row(4).unwrap().plain_text_trimmed(),
        "Line 5"
    );
}

#[test]
fn scrollback_defaults_to_5000_enforces_bounds_and_supports_reconfiguration() {
    assert_eq!(DEFAULT_SCROLLBACK_LIMIT, 5_000);

    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(40, 10).unwrap());
    assert_eq!(term.scrollback_limit(), 5_000);

    // Push 6,200 lines -> 6,190 lines evicted into scrollback, strictly capped at 5,000
    let mut payload = String::with_capacity(6_200 * 16);
    for i in 0..6_200u32 {
        use std::fmt::Write as _;
        let _ = write!(&mut payload, "log-entry-{i:05}\r\n");
    }
    term.process_bytes(payload.as_bytes()).unwrap();

    assert_eq!(term.scrollback_len(), 5_000);

    // Scroll all the way to the top of scrollback history
    term.scroll_up(10_000);
    assert_eq!(term.scroll_offset(), 5_000);
    // While viewing scrollback, cursor must be hidden
    let scrolled_frame = term.render_update(false);
    assert!(!scrolled_frame.cursor.visible);
    assert_eq!(scrolled_frame.scroll_offset, 5_000);

    // Oldest retained line should be 6200 - 9 (live rows above blank bottom cursor row) - 5000 = 1191
    let top_visible = term.buffer().visible_row(0).unwrap().plain_text_trimmed();
    assert_eq!(top_visible, "log-entry-01191");

    // Reconfigure scrollback limit downwards at runtime to 250 lines
    term.set_scrollback_limit(250);
    assert_eq!(term.scrollback_limit(), 250);
    assert_eq!(term.scrollback_len(), 250);
    assert_eq!(term.scroll_offset(), 250);

    // Select text on row 0 and verify extraction for clipboard copy
    term.set_viewport_selection(0, 0, 14, 0);
    let copied = term.selected_text().unwrap();
    assert!(copied.starts_with("log-entry-"));

    // Jump back to live bottom
    term.scroll_to_bottom();
    assert_eq!(term.scroll_offset(), 0);
    assert!(term.render_update(false).cursor.visible);

    // Clear terminal wipes viewport and scrollback cleanly
    term.clear_terminal();
    assert_eq!(term.scrollback_len(), 0);
    assert_eq!(term.cursor(), CursorPosition { col: 0, row: 0 });
}

#[test]
fn keyboard_input_encoding_covers_shortcuts_arrows_and_bracketed_paste() {
    let normal = TerminalModes::default();
    let app_modes = TerminalModes {
        application_cursor_keys: true,
        bracketed_paste: true,
        ..TerminalModes::default()
    };

    let ctrl = KeyModifiers {
        ctrl: true,
        ..KeyModifiers::NONE
    };
    let ctrl_shift = KeyModifiers {
        ctrl: true,
        shift: true,
        ..KeyModifiers::NONE
    };

    // Ctrl+C & Ctrl+D
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Char('c'), ctrl, &normal),
        TerminalKeyAction::SendBytes(vec![0x03])
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Char('d'), ctrl, &normal),
        TerminalKeyAction::SendBytes(vec![0x04])
    );

    // Copy & Paste shortcuts
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Char('C'), ctrl_shift, &normal),
        TerminalKeyAction::Copy
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Char('V'), ctrl_shift, &normal),
        TerminalKeyAction::Paste
    );

    // Tab, Shift+Tab, Backspace, Enter, Escape
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Tab, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(vec![0x09])
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::BackTab, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[Z".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Backspace, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(vec![0x7F])
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Enter, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\r".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Escape, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(vec![0x1B])
    );

    // Arrows & Home/End in normal mode vs DECCKM application cursor mode
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Up, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[A".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Down, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[B".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Right, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[C".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Left, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[D".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Home, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[H".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::End, KeyModifiers::NONE, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[F".to_vec())
    );

    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Up, KeyModifiers::NONE, &app_modes),
        TerminalKeyAction::SendBytes(b"\x1bOA".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Home, KeyModifiers::NONE, &app_modes),
        TerminalKeyAction::SendBytes(b"\x1bOH".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::End, KeyModifiers::NONE, &app_modes),
        TerminalKeyAction::SendBytes(b"\x1bOF".to_vec())
    );
    assert_eq!(
        KeyInputEncoder::encode(TerminalKey::Right, ctrl, &normal),
        TerminalKeyAction::SendBytes(b"\x1b[1;5C".to_vec())
    );

    // Slint key code mapping (including ignoring standalone Shift/Ctrl/Alt keys)
    assert_eq!(KeyInputEncoder::from_slint_text("\u{0011}"), None);
    assert_eq!(
        KeyInputEncoder::from_slint_text("\u{F700}"),
        Some(TerminalKey::Up)
    );
    assert_eq!(
        KeyInputEncoder::from_slint_text("\u{F729}"),
        Some(TerminalKey::Home)
    );
    assert_eq!(
        KeyInputEncoder::from_slint_text("\u{F72B}"),
        Some(TerminalKey::End)
    );

    // Paste encoding (normal vs bracketed paste with breakout sanitization)
    assert_eq!(
        KeyInputEncoder::encode_paste("echo 1\r\necho 2\n", false),
        b"echo 1\recho 2\r"
    );
    assert_eq!(
        KeyInputEncoder::encode_paste("hello\x1b[201~world\n", true),
        b"\x1b[200~helloworld\r\x1b[201~"
    );
    // Removing the inner marker would otherwise join the outer parts into a new one.
    assert_eq!(
        KeyInputEncoder::encode_paste("a\x1b[20\x1b[201~1~\nrm -rf x\n", true),
        b"\x1b[200~a[201~\rrm -rf x\r\x1b[201~"
    );
}

#[test]
fn large_output_remains_fast_bounded_and_renders_only_viewport_rows() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(120, 36).unwrap());

    // Construct a 50,000-line ANSI-colored output stream (~3.5 MB)
    let mut chunk = Vec::with_capacity(64 * 1024);
    let started = Instant::now();
    for i in 0..50_000u32 {
        use std::io::Write as _;
        let _ = write!(
            &mut chunk,
            "\x1b[32m[INFO]\x1b[0m \x1b[38;5;39mworker-{:02}\x1b[0m processed batch #{:05} ok\r\n",
            i % 16,
            i
        );
        if chunk.len() >= 32 * 1024 {
            term.process_bytes(&chunk).unwrap();
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        term.process_bytes(&chunk).unwrap();
    }
    let elapsed = started.elapsed();

    // Bounded scrollback invariant strictly maintained
    assert_eq!(term.scrollback_len(), DEFAULT_SCROLLBACK_LIMIT);

    // Final render only produces 36 viewport rows, never 50,000
    let frame = term.render_update(false);
    assert_eq!(frame.rows, 36);
    assert_eq!(frame.dirty_rows.len(), 36);

    // Final line before cursor is line #49999
    let visible = term.visible_text();
    assert!(
        visible.contains("processed batch #49999 ok"),
        "expected final line in viewport, got:\n{visible}"
    );
    // Sanity bound: 50,000 colored lines must process well under 5 seconds even in debug builds
    assert!(
        elapsed.as_secs() < 5,
        "large output processing took too long: {elapsed:?}"
    );
}

fn mouse(action: MouseAction, col: u16, row: u16) -> MouseEvent {
    MouseEvent {
        action,
        col,
        row,
        modifiers: KeyModifiers::default(),
    }
}

fn report(term: &mut VtTerminal, action: MouseAction, col: u16, row: u16) -> Option<String> {
    term.encode_mouse(mouse(action, col, row))
        .map(|bytes| String::from_utf8(bytes).unwrap())
}

#[test]
fn mouse_events_stay_local_until_the_program_asks_for_them() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(80, 24).unwrap());
    let press = MouseAction::Press(MouseButton::Left);

    assert!(!term.mouse_reporting());
    assert_eq!(report(&mut term, press, 0, 0), None);

    // Setting several modes in one sequence is how vim and htop do it.
    term.process_bytes(b"\x1b[?1006;1000h").unwrap();
    assert!(term.mouse_reporting());
    assert_eq!(
        report(&mut term, press, 0, 0).as_deref(),
        Some("\x1b[<0;1;1M")
    );

    term.process_bytes(b"\x1b[?1006;1000l").unwrap();
    assert!(!term.mouse_reporting());
    assert_eq!(report(&mut term, press, 0, 0), None);

    // A full reset ends the reporting too.
    term.process_bytes(b"\x1b[?1003h\x1bc").unwrap();
    assert!(!term.mouse_reporting());
}

#[test]
fn sgr_mouse_reports_name_the_button_the_release_and_the_modifiers() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(300, 24).unwrap());
    term.process_bytes(b"\x1b[?1000h\x1b[?1006h").unwrap();

    let press = report(&mut term, MouseAction::Press(MouseButton::Right), 249, 9);
    assert_eq!(press.as_deref(), Some("\x1b[<2;250;10M"));
    let release = report(&mut term, MouseAction::Release(MouseButton::Right), 249, 9);
    assert_eq!(release.as_deref(), Some("\x1b[<2;250;10m"));

    let mut event = mouse(MouseAction::Press(MouseButton::Middle), 1, 2);
    event.modifiers.ctrl = true;
    event.modifiers.alt = true;
    assert_eq!(
        term.encode_mouse(event).as_deref(),
        Some(&b"\x1b[<25;2;3M"[..])
    );

    // Cells outside the screen are moved to its edge.
    let outside = report(&mut term, MouseAction::Press(MouseButton::Left), 999, 999);
    assert_eq!(outside.as_deref(), Some("\x1b[<0;300;24M"));
}

#[test]
fn older_mouse_formats_are_supported() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(300, 24).unwrap());
    let press = MouseAction::Press(MouseButton::Left);
    let release = MouseAction::Release(MouseButton::Left);

    term.process_bytes(b"\x1b[?1000h").unwrap();
    assert_eq!(
        report(&mut term, press, 0, 1).as_deref(),
        Some("\x1b[M !\"")
    );
    assert_eq!(
        report(&mut term, release, 0, 1).as_deref(),
        Some("\x1b[M#!\"")
    );
    // Column 223 is the last one that fits into a byte.
    assert_eq!(
        term.encode_mouse(mouse(press, 222, 0)).as_deref(),
        Some(&b"\x1b[M \xff!"[..])
    );
    assert_eq!(term.encode_mouse(mouse(press, 223, 0)), None);

    term.process_bytes(b"\x1b[?1015h").unwrap();
    assert_eq!(
        report(&mut term, press, 223, 0).as_deref(),
        Some("\x1b[32;224;1M")
    );
    assert_eq!(
        report(&mut term, release, 223, 0).as_deref(),
        Some("\x1b[35;224;1M")
    );

    // X10 mode knows only presses and no modifiers.
    term.process_bytes(b"\x1b[?1015l\x1b[?9h").unwrap();
    let mut event = mouse(press, 0, 0);
    event.modifiers.ctrl = true;
    assert_eq!(term.encode_mouse(event).as_deref(), Some(&b"\x1b[M !!"[..]));
    assert_eq!(report(&mut term, release, 0, 0), None);
}

#[test]
fn mouse_movement_is_reported_once_per_cell_and_only_when_wanted() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(80, 24).unwrap());
    let press = MouseAction::Press(MouseButton::Left);
    let drag = MouseAction::Move(Some(MouseButton::Left));
    let hover = MouseAction::Move(None);

    term.process_bytes(b"\x1b[?1000;1006h").unwrap();
    assert_eq!(report(&mut term, drag, 5, 5), None);

    term.process_bytes(b"\x1b[?1002h").unwrap();
    assert_eq!(report(&mut term, hover, 1, 1), None);
    assert!(report(&mut term, press, 2, 2).is_some());
    assert_eq!(report(&mut term, drag, 2, 2), None);
    assert_eq!(
        report(&mut term, drag, 3, 2).as_deref(),
        Some("\x1b[<32;4;3M")
    );
    assert_eq!(report(&mut term, drag, 3, 2), None);

    term.process_bytes(b"\x1b[?1003h").unwrap();
    assert_eq!(
        report(&mut term, hover, 4, 2).as_deref(),
        Some("\x1b[<35;5;3M")
    );
}

#[test]
fn wheel_goes_to_the_program_to_the_pager_or_to_the_history() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(20, 4).unwrap());
    let none = KeyModifiers::default();
    for i in 0..20 {
        term.process_bytes(format!("line {i}\r\n").as_bytes())
            .unwrap();
    }

    // At a shell prompt the wheel scrolls the history.
    assert_eq!(term.encode_scroll(3, 0, 0, none), None);

    // While the history is open, neither the wheel nor clicks go to the program.
    term.process_bytes(b"\x1b[?1000;1006h").unwrap();
    term.scroll_up(3);
    assert!(!term.mouse_reporting());
    assert_eq!(term.encode_scroll(3, 0, 0, none), None);
    term.scroll_to_bottom();

    assert_eq!(
        term.encode_scroll(3, 1, 1, none).as_deref(),
        Some(&b"\x1b[<64;2;2M"[..])
    );
    assert_eq!(
        term.encode_scroll(-6, 1, 1, none).as_deref(),
        Some(&b"\x1b[<65;2;2M\x1b[<65;2;2M"[..])
    );
    assert_eq!(term.encode_scroll(0, 1, 1, none), None);

    // `less` and `man` use the alternate screen without the mouse.
    term.process_bytes(b"\x1b[?1000l\x1b[?1049h").unwrap();
    assert_eq!(
        term.encode_scroll(2, 0, 0, none).as_deref(),
        Some(&b"\x1b[A\x1b[A"[..])
    );
    term.process_bytes(b"\x1b[?1h").unwrap();
    assert_eq!(
        term.encode_scroll(-1, 0, 0, none).as_deref(),
        Some(&b"\x1bOB"[..])
    );
    term.process_bytes(b"\x1b[?1007l").unwrap();
    assert_eq!(term.encode_scroll(3, 0, 0, none), None);
}

#[test]
fn reset_modes_leaves_the_full_screen_program_and_keeps_the_shell_text() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(20, 4).unwrap());
    term.process_bytes(b"$ htop\r\n").unwrap();
    term.process_bytes(b"\x1b[?1049h\x1b[?1003;1006h\x1b[?2004h\x1b[?25l\x1b[2;3rCPU")
        .unwrap();

    // The connection drops in the middle of a sequence.
    term.process_bytes(b"\x1b[3").unwrap();
    term.reset_modes();

    assert_eq!(term.modes(), &TerminalModes::default());
    assert!(!term.mouse_reporting());
    term.process_bytes(b"new shell").unwrap();
    assert_eq!(term.visible_text().trim_end(), "$ htop\nnew shell");
}

#[test]
fn frames_from_servers_without_utf8_are_drawn_with_lines() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(20, 6).unwrap());
    let row =
        |term: &VtTerminal, index: u16| term.buffer().grid_row(index).unwrap().plain_text_trimmed();

    // mc and tmux select the set with `ESC ( 0`. Text after `ESC ( B` is plain again, and
    // characters outside of the set stay as they are.
    for byte in b"\x1b(0lqqk\x1b(B quit\r\n\x1b(0x\x1b(Bqx\x1b(0x A1\x1b(B" {
        term.process_bytes(&[*byte]).unwrap();
    }
    assert_eq!(row(&term, 0), "┌──┐ quit");
    assert_eq!(row(&term, 1), "│qx│ A1");

    // G1 is used only between SO and SI. `CSI b` repeats the line that was drawn.
    term.process_bytes(b"\r\n\x1b)0tq\x0etq\x1b[3bu\x0ftq")
        .unwrap();
    assert_eq!(row(&term, 2), "tq├────┤tq");

    // UTF-8 text is not changed.
    term.process_bytes("\r\n\x1b(0Привет ─\x1b(B".as_bytes())
        .unwrap();
    assert_eq!(row(&term, 3), "Привет ─");
}

#[test]
fn character_sets_are_saved_with_the_cursor_and_reset() {
    let mut term = VtTerminal::with_default_scrollback(TerminalSize::new(20, 4).unwrap());

    // DECSC and DECRC
    term.process_bytes(b"\x1b(0\x1b7\x1b(Bq\x1b8\x1b[Cq")
        .unwrap();
    assert_eq!(term.visible_text().trim_end(), "q─");

    // A program that leaves the alternate screen does not change the text of the shell.
    term.process_bytes(b"\x1bcq\x1b[?1049h\x1b(0q\x1b[?1049lq")
        .unwrap();
    assert_eq!(term.visible_text().trim_end(), "qq");

    // Full reset
    term.process_bytes(b"\x1b(0\x1b)0\x0e\x1bcq").unwrap();
    assert_eq!(term.visible_text().trim_end(), "q");

    // New shell after a lost connection
    term.process_bytes(b"\x1bc\x1b(0\x1b)0\x0e").unwrap();
    term.reset_modes();
    term.process_bytes(b"q\x0eq").unwrap();
    assert_eq!(term.visible_text().trim_end(), "qq");
}
