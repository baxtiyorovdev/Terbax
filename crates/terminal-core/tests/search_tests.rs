//! Search in the terminal history and on the screen.

use terminal_core::{
    ColorPalette, SearchDirection, SearchStatus, TerminalEmulator, TerminalSize, VtTerminal,
};

fn terminal(cols: u16, rows: u16, scrollback: usize) -> VtTerminal {
    VtTerminal::new(TerminalSize::new(cols, rows).unwrap(), scrollback)
}

fn feed(term: &mut VtTerminal, text: &str) {
    term.process_bytes(text.as_bytes()).unwrap();
}

/// (current, total) as shown to the user.
fn counter(term: &mut VtTerminal) -> (usize, usize) {
    let status = term.render_update(false).search.expect("active search");
    (status.current, status.total)
}

/// Highlighted text on the screen, with the current match in brackets.
fn highlighted(term: &mut VtTerminal) -> Vec<String> {
    let palette = ColorPalette::default();
    let rows = term.render_update(true).dirty_rows;
    rows.into_iter()
        .flat_map(|row| row.spans)
        .filter_map(|span| {
            if span.bg == palette.current_match_bg {
                Some(format!("[{}]", span.text))
            } else {
                (span.bg == palette.match_bg).then_some(span.text)
            }
        })
        .collect()
}

#[test]
fn starts_at_the_latest_match_and_walks_through_the_history() {
    let mut term = terminal(40, 5, 100);
    for n in 0..50 {
        feed(&mut term, &format!("line {n}\r\n"));
        if n % 20 == 0 {
            feed(&mut term, "an Error here\r\n");
        }
    }

    term.set_search("error", false, true);
    assert_eq!(counter(&mut term), (3, 3));
    assert!(term.scroll_offset() > 0);
    assert!(term.visible_text().contains("line 40\nan Error here"));
    assert_eq!(highlighted(&mut term), ["[Error]"]);

    term.search_step(SearchDirection::Older);
    assert_eq!(counter(&mut term), (2, 3));
    assert!(term.visible_text().contains("line 20\n"));

    // Both ends lead to the other one.
    term.search_step(SearchDirection::Older);
    term.search_step(SearchDirection::Older);
    assert_eq!(counter(&mut term), (3, 3));
    term.search_step(SearchDirection::Newer);
    assert_eq!(counter(&mut term), (1, 3));
    assert!(term.visible_text().contains("line 0\n"));

    // The position is kept while the query is typed.
    term.set_search("error h", false, true);
    assert_eq!(counter(&mut term), (1, 3));

    term.set_search("error", true, true);
    assert_eq!(counter(&mut term), (0, 0));
    term.search_step(SearchDirection::Older);
    assert_eq!(counter(&mut term), (0, 0));

    term.set_search("  ", false, true);
    assert_eq!(term.render_update(false).search, None);
    assert!(highlighted(&mut term).is_empty());
}

#[test]
fn a_new_search_can_leave_the_view_where_it_is() {
    let mut term = terminal(20, 3, 100);
    feed(&mut term, "needle\r\n1\r\n2\r\n3\r\n4\r\n5");
    term.set_search("needle", false, false);
    assert_eq!(term.scroll_offset(), 0);
    assert_eq!(counter(&mut term), (1, 1));
    term.search_step(SearchDirection::Older);
    assert!(term.visible_text().contains("needle"));
}

#[test]
fn matches_wrapped_lines_wide_characters_and_other_alphabets() {
    let mut term = terminal(10, 6, 100);
    feed(
        &mut term,
        "0123456connection\r\nОШИБКА 漢字ok\r\nabc\r\ndef",
    );

    term.set_search("CONNECTION", false, true);
    assert_eq!(highlighted(&mut term), ["[con]", "[nection]"]);
    term.set_search("ошибка", false, true);
    assert_eq!(highlighted(&mut term), ["[ОШИБКА]"]);
    term.set_search("漢字ok", false, true);
    assert_eq!(counter(&mut term).1, 1);
    // Lines that end by themselves are not joined.
    term.set_search("abcdef", false, true);
    assert_eq!(counter(&mut term), (0, 0));
}

#[test]
fn matches_do_not_overlap_and_hidden_text_stays_hidden() {
    let mut term = terminal(20, 4, 100);
    feed(&mut term, "aaaaa\r\n\x1b[8msecret\x1b[m");
    term.set_search("aa", false, true);
    assert_eq!(counter(&mut term), (2, 2));
    term.set_search("secret", false, true);
    assert_eq!(counter(&mut term), (0, 0));
}

#[test]
fn follows_output_and_forgets_lines_that_left_the_history() {
    let mut term = terminal(20, 3, 5);
    term.set_search("hit", false, true);
    feed(&mut term, "hit 1\r\nhit 2\r\n");
    assert_eq!(counter(&mut term), (0, 2));
    term.search_step(SearchDirection::Newer);
    assert_eq!(counter(&mut term), (1, 2));

    // A redraw of the line removes the match without another line being touched.
    feed(&mut term, "\x1b[2;1Hgone \x1b[3;1H");
    assert_eq!(counter(&mut term), (1, 1));

    for _ in 0..6 {
        feed(&mut term, "x\r\n");
    }
    assert_eq!(counter(&mut term), (0, 0));
    feed(&mut term, "hit 3");
    term.search_step(SearchDirection::Older);
    assert_eq!(counter(&mut term), (1, 1));

    term.clear_terminal();
    assert_eq!(counter(&mut term), (0, 0));
}

#[test]
fn full_screen_programs_are_searched_on_their_own() {
    let mut term = terminal(20, 3, 100);
    feed(&mut term, "word\r\nword\r\nword\r\nword\r\n");
    term.set_search("word", false, true);
    assert_eq!(counter(&mut term).1, 4);
    feed(&mut term, "\x1b[?1049h\x1b[Hword in vim");
    assert_eq!(counter(&mut term).1, 1);
    term.search_step(SearchDirection::Older);
    assert_eq!(highlighted(&mut term), ["[word]"]);
    feed(&mut term, "\x1b[?1049l");
    assert_eq!(counter(&mut term).1, 4);
}

#[test]
fn the_selection_stays_visible_over_a_match() {
    let mut term = terminal(20, 3, 100);
    feed(&mut term, "abcdef");
    term.set_search("abcdef", false, true);
    term.set_viewport_selection(0, 0, 2, 0);
    assert_eq!(highlighted(&mut term), ["[def]"]);
}

/// Searching while output arrives finds the same as a new search at the end.
#[test]
fn updating_gives_the_same_matches_as_a_new_search() {
    let mut seed = 7u64;
    let mut random = |limit: u64| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % limit
    };
    // Which match is current can differ, so only the highlighted text is compared.
    let found = |term: &mut VtTerminal| {
        let text = highlighted(term).concat().replace(['[', ']'], "");
        (counter(term).1, text)
    };
    for query in ["ab", "a", "abbaabba", "b a"] {
        let mut term = terminal(12, 5, 20);
        term.set_search(query, false, false);
        for step in 0..3000 {
            match random(40) {
                0 => feed(&mut term, "\x1b[H\x1b[K"),
                1 => feed(&mut term, "\x1b[2A"),
                2 => feed(&mut term, "\x1b[?1049h"),
                3 => feed(&mut term, "\x1b[?1049l"),
                4 => {
                    let size =
                        TerminalSize::new(8 + random(8) as u16, 3 + random(6) as u16).unwrap();
                    term.resize(size).unwrap();
                }
                5 => term.scroll_up(random(8) as usize),
                6 if random(20) == 0 => term.clear_terminal(),
                7..=14 => feed(&mut term, "\r\n"),
                _ => {
                    let text: String = (0..random(9))
                        .map(|_| ['a', 'b', 'B', ' '][random(4) as usize])
                        .collect();
                    feed(&mut term, &text);
                }
            }
            if random(3) == 0 {
                let updated = found(&mut term);
                term.set_search("", false, false);
                term.set_search(query, false, false);
                let fresh = found(&mut term);
                assert_eq!(updated, fresh, "query {query:?}, step {step}");
            }
        }
    }
}

#[test]
fn the_number_of_matches_is_limited() {
    let mut term = terminal(200, 10, 2_000);
    for _ in 0..1_500 {
        feed(&mut term, &"a".repeat(200));
    }
    term.set_search("a", false, true);
    let status = term.render_update(false).search.unwrap();
    assert_eq!(
        status,
        SearchStatus {
            current: 100_000,
            total: 100_000,
            limited: true
        }
    );
}
