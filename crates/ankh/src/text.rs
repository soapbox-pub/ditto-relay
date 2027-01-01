//! Words, and searches for them (08 §2.2, 08 §3). What a word is, is each relay's own; this is one way.

use std::collections::BTreeMap;

use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory as _};

use crate::Error;

/// Goes through the words of a text: runs of letters, marks and digits, in lowercase. Of scripts that are written
/// without spaces, each character is a word.
pub fn each_word(text: &str, mut each: impl FnMut(&str)) {
    let bytes = text.as_bytes();
    let (mut at, mut word) = (0, String::new());
    loop {
        // Most often one is in ASCII, and there as it is.
        at += bytes[at..].iter().take_while(|b| b.is_ascii() && !b.is_ascii_alphanumeric()).count();
        let length = bytes[at..].iter().take_while(|b| b.is_ascii_alphanumeric()).count();
        let (as_it_is, rest) = text[at..].split_at(length);
        if rest.bytes().next().is_none_or(|b| b.is_ascii()) {
            match as_it_is {
                "" => return,
                _ if as_it_is.bytes().any(|b| b.is_ascii_uppercase()) => {
                    word.clear();
                    word.push_str(as_it_is);
                    word.make_ascii_lowercase();
                    each(&word);
                }
                _ => each(as_it_is),
            }
            at += length;
            continue;
        }
        // Otherwise it goes on with what may be anything, or starts so.
        word.clear();
        for c in text[at..].chars() {
            let part = matches!(c.general_category_group(), GeneralCategoryGroup::Letter | GeneralCategoryGroup::Mark | GeneralCategoryGroup::Number);
            if part && !is_alone(c) {
                word.extend(c.to_lowercase());
                at += c.len_utf8();
                continue;
            }
            // That's where it ends, and this is a word of its own, or none.
            if !word.is_empty() {
                break;
            }
            at += c.len_utf8();
            if part {
                word.push(c);
                break;
            }
            if c.is_ascii() {
                break;
            }
        }
        if !word.is_empty() {
            each(&word);
        }
    }
}

/// The [words](each_word) of a text.
pub fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    each_word(text, |word| out.push(word.to_owned()));
    out
}

/// Han, Hiragana and Katakana.
fn is_alone(c: char) -> bool {
    matches!(c, '\u{3041}'..='\u{3096}' | '\u{30a1}'..='\u{30fa}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3fffd}')
}

/// Whether a text has these words in a row, the last perhaps only started.
pub fn starts(text: &str, want: &[String]) -> bool {
    let Some((last, before)) = want.split_last() else { return false };
    if before.is_empty() {
        let mut found = false;
        each_word(text, |word| found |= word.starts_with(last.as_str()));
        return found;
    }
    words(text).windows(want.len()).any(|w| w[..before.len()] == *before && w[before.len()].starts_with(last.as_str()))
}

/// What a `$text` looks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search {
    /// The words that it says, each once, in order, and whether every match has it.
    words: Vec<(String, bool)>,
    terms: Vec<Term>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Term {
    /// Where each of its words is among all of them.
    words: Vec<usize>,
    /// Whether they must be in a row, in one text.
    phrase: bool,
    /// Whether they must not be there.
    exclude: bool,
}

impl Search {
    pub fn parse(search: &str) -> Result<Self, Error> {
        let mut terms = Vec::new();
        let mut rest = search.trim_start();
        while !rest.is_empty() {
            let exclude = rest.starts_with('-');
            rest = &rest[usize::from(exclude)..];
            let (text, phrase) = match rest.strip_prefix('"') {
                Some(after) => {
                    let (text, after) = after.split_once('"').ok_or_else(|| Error::invalid("$text: a quote that isn't closed"))?;
                    rest = after;
                    (text, true)
                }
                None => {
                    let (text, after) = rest.split_at(rest.find(|c: char| c.is_whitespace() || c == '"').unwrap_or(rest.len()));
                    rest = after;
                    (text, false)
                }
            };
            let words = words(text);
            if !words.is_empty() {
                terms.push((words, phrase, exclude));
            }
            rest = rest.trim_start();
        }
        if terms.iter().all(|(.., exclude)| *exclude) {
            return Err(Error::invalid("$text: nothing to find"));
        }
        let mut words = BTreeMap::new();
        for (own, _, exclude) in &terms {
            own.iter().for_each(|word| *words.entry(word.clone()).or_default() |= !exclude);
        }
        let words: Vec<(String, bool)> = words.into_iter().collect();
        let terms = terms.into_iter().map(|(own, phrase, exclude)| {
            let place = |word: &String| words.binary_search_by(|(w, _)| w.cmp(word)).expect("it has all of them");
            Term { phrase: phrase && own.len() > 1, words: own.iter().map(place).collect(), exclude }
        });
        Ok(Search { terms: terms.collect(), words })
    }

    /// How many words it says, each counted once.
    pub fn size(&self) -> usize {
        self.words.len()
    }

    /// The words that every match has.
    pub fn required(&self) -> impl Iterator<Item = &str> {
        self.words.iter().filter(|(_, required)| *required).map(|(word, _)| word.as_str())
    }

    /// Whether whatever has those is a match.
    pub fn is_by_words(&self) -> bool {
        self.terms.iter().all(|t| !t.phrase && !t.exclude)
    }

    fn place(&self, word: &str) -> Option<usize> {
        self.words.binary_search_by(|(w, _)| w.as_str().cmp(word)).ok()
    }

    /// Whether a record with these texts matches.
    pub fn matches<T: AsRef<str>>(&self, texts: &[T]) -> bool {
        let mut found = vec![false; self.words.len()];
        // What each word is, among those looked for, which only matters to phrases.
        let mut rows = self.terms.iter().any(|t| t.phrase).then(Vec::new);
        for text in texts {
            each_word(text.as_ref(), |word| {
                let place = self.place(word);
                place.into_iter().for_each(|i| found[i] = true);
                rows.iter_mut().for_each(|rows| rows.push(place));
            });
            // Nothing is in a row with what's in another.
            rows.iter_mut().for_each(|rows| rows.push(None));
        }
        let rows = rows.unwrap_or_default();
        self.terms.iter().all(|t| {
            let in_a_row = || rows.windows(t.words.len()).any(|row| row.iter().zip(&t.words).all(|(a, b)| *a == Some(*b)));
            (t.words.iter().all(|i| found[*i]) && (!t.phrase || in_a_row())) != t.exclude
        })
    }

    /// How often what it looks for is there.
    pub fn score<T: AsRef<str>>(&self, texts: &[T]) -> i64 {
        let mut score = 0;
        for text in texts {
            each_word(text.as_ref(), |word| score += i64::from(self.place(word).is_some_and(|i| self.words[i].1)));
        }
        score
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_words() {
        assert_eq!(words("Haute Route, 日本語 acme/tools don't"), ["haute", "route", "日", "本", "語", "acme", "tools", "don", "t"]);
        let text = ["The Haute Route over the ridge"];
        for (search, found) in [("route haute", true), ("\"route haute\"", false), ("\"haute route\" -glacier", true), ("ridge -\"the haute\"", false), ("post-quantum", false)] {
            assert_eq!(Search::parse(search).unwrap().matches(&text), found, "{search}");
        }
        for search in ["", "-a", "\"a", "...", "a \"b"] {
            assert!(Search::parse(search).is_err(), "{search}");
        }
        assert!(starts(text[0], &words("haute rou")) && !starts(text[0], &words("haut route")));
        assert!(starts(text[0], &words("rid")) && !starts(text[0], &words("idge")));
    }

    /// One after another, as what a word is says it.
    fn by_character(text: &str) -> Vec<String> {
        let (mut out, mut word) = (Vec::new(), String::new());
        for c in text.chars() {
            let part = matches!(c.general_category_group(), GeneralCategoryGroup::Letter | GeneralCategoryGroup::Mark | GeneralCategoryGroup::Number);
            if !part || is_alone(c) {
                out.extend(Some(std::mem::take(&mut word)).filter(|w| !w.is_empty()));
            }
            if is_alone(c) {
                out.push(c.to_string());
            } else if part {
                word.extend(c.to_lowercase());
            }
        }
        out.extend(Some(word).filter(|w| !w.is_empty()));
        out
    }

    #[test]
    fn finds_what_looking_at_each_character_does() {
        let parts = ["a", "Be", "sea", "7", "É", "ß", "İ", "Σ", "ж", "e\u{301}", "\u{301}", "日", "ほ", "ン", "²", "½", "’", "—", "🎉", " ", " ", ", ", "\n", "_", "\0", "K", "한", "ไ", "𝒳", "𠀀"];
        let mut state = 7_u64;
        let mut below = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 9) as usize % n
        };
        for _ in 0..5_000 {
            let some: Vec<&str> = (0..1 + below(12)).map(|_| parts[below(parts.len())]).collect();
            let text = [some.concat(), some.iter().rev().copied().collect()];
            assert_eq!(words(&text[0]), by_character(&text[0]), "{:?}", text[0]);
            // A few of its words, or of others, as they are, in a row, or left out.
            let mut search = Vec::new();
            for _ in 0..1 + below(3) {
                let at = below(some.len());
                let some: Vec<&str> = some[at..some.len().min(at + 1 + below(3))].iter().map(|s| if s.contains(['"', '\n']) { " " } else { *s }).collect();
                let (minus, quote) = (["", "", "", "-"][below(4)], ["", "\""][below(2)]);
                search.push(format!("{minus}{quote}{}{quote}", some.join(["", " "][below(2)])));
            }
            let search = search.join(" ");
            let Ok(found) = Search::parse(&search) else { continue };
            let texts: Vec<Vec<String>> = text.iter().map(|t| by_character(t)).collect();
            let has = |words: &[String], in_a_row: bool| {
                if in_a_row { texts.iter().any(|t| t.windows(words.len()).any(|w| w == words)) } else { words.iter().all(|w| texts.iter().any(|t| t.contains(w))) }
            };
            let terms = found.terms.iter().map(|t| (t.words.iter().map(|i| found.words[*i].0.clone()).collect::<Vec<_>>(), t.phrase, t.exclude));
            let terms: Vec<_> = terms.collect();
            assert_eq!(found.matches(&text), terms.iter().all(|(words, phrase, exclude)| has(words, *phrase) != *exclude), "{search:?} in {text:?}");
            if found.is_by_words() {
                assert_eq!(found.matches(&text), found.required().all(|w| has(&[w.to_owned()], false)), "{search:?} in {text:?}");
            }
            let wanted = |w: &&String| terms.iter().any(|(words, _, exclude)| !exclude && words.contains(w));
            assert_eq!(found.score(&text), texts.iter().flatten().filter(wanted).count() as i64, "{search:?} in {text:?}");
        }
    }
}
