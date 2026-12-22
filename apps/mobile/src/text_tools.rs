//! String helpers behind the Slint `TextTools` global.

use crate::ui::{MobileWindow, TextTools};
use slint::ComponentHandle;

pub fn register(window: &MobileWindow) {
    let tools = window.global::<TextTools>();
    tools.on_one_line(|text| text.replace(['\r', '\n'], "").into());
    tools.on_insert(|text, at, part| insert(&text, at, &part).into());
    tools.on_composed_at(|old, old_at, old_part, text, part| {
        composed_at(&insert(&old, old_at, &old_part), &old, old_at, &text, &part)
    });
}

/// `text` with `part` inserted at byte offset `at`.
fn insert(text: &str, at: i32, part: &str) -> String {
    let mut at = usize::try_from(at).unwrap_or(0).min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    format!("{}{part}{}", &text[..at], &text[at..])
}

/// Where in `text` the word `part` belongs that the keyboard is composing.
///
/// The keyboard can take a word back into composition, for example when the cursor is put
/// into it. The word then leaves the text, and `old_shown`, the last text as the user saw it,
/// tells where it was.
fn composed_at(old_shown: &str, old: &str, old_at: i32, text: &str, part: &str) -> i32 {
    if text == old {
        return old_at;
    }
    let mut at = 0;
    for ((i, a), b) in text.char_indices().zip(old_shown.chars()) {
        if a != b {
            break;
        }
        at = i + a.len_utf8();
    }
    // A word may begin like the text behind it. Prefer the place that restores the old text.
    let at = i32::try_from(at).unwrap_or(i32::MAX);
    (0..=at)
        .rev()
        .filter(|&p| text.is_char_boundary(p as usize))
        .find(|&p| insert(text, p, part) == old_shown)
        .unwrap_or(at)
}

#[cfg(test)]
mod tests {
    use super::{composed_at, insert};

    fn at(old: &str, text: &str, part: &str) -> i32 {
        composed_at(old, old, old.len() as i32, text, part)
    }

    #[test]
    fn a_word_taken_back_into_composition_keeps_its_place() {
        assert_eq!(at("Zxc zz", " zz", "Zxc"), 0);
        assert_eq!(at("aa bb cc", "aa  cc", "bb"), 3);
        assert_eq!(at("aa bb cc", "aa bb ", "cc"), 6);
        assert_eq!(at("мой сервер", " сервер", "мой"), 0);
    }

    #[test]
    fn equal_beginnings_do_not_move_the_word() {
        let place = at("web web1", "web ", "web1");
        assert_eq!(insert("web ", place, "web1"), "web web1");
        let place = at("aab", "b", "aa");
        assert_eq!(insert("b", place, "aa"), "aab");
    }

    #[test]
    fn typing_on_keeps_the_place() {
        assert_eq!(composed_at("Zxc zz", " zz", 0, " zz", "Zxcd"), 0);
        assert_eq!(composed_at("a  c", "a  c", 2, "a  c", "b"), 2);
    }

    #[test]
    fn insert_never_splits_a_character() {
        assert_eq!(insert("да", 1, "x"), "xда");
        assert_eq!(insert("да", 99, "x"), "даx");
        assert_eq!(insert("да", -1, "x"), "xда");
    }
}
