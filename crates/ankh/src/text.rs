//! Words, and searches for them (08 §2.2, 08 §3). What a word is, is each relay's own; this is one way.

use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory as _};

use crate::Error;

/// The words of a text: runs of letters, marks and digits, in lowercase. Of scripts that are written
/// without spaces, each character is a word.
pub fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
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

/// Han, Hiragana and Katakana.
fn is_alone(c: char) -> bool {
    matches!(c, '\u{3041}'..='\u{3096}' | '\u{30a1}'..='\u{30fa}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3fffd}')
}

/// Whether a text has these words in a row, the last perhaps only started.
pub fn starts(text: &[String], want: &[String]) -> bool {
    let Some((last, before)) = want.split_last() else { return false };
    text.windows(want.len()).any(|w| w[..before.len()] == *before && w[before.len()].starts_with(last.as_str()))
}

/// What a `$text` looks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search {
    pub terms: Vec<Term>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Term {
    pub words: Vec<String>,
    /// Whether they must be in a row, in one text.
    pub phrase: bool,
    /// Whether they must not be there.
    pub exclude: bool,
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
                terms.push(Term { words, phrase, exclude });
            }
            rest = rest.trim_start();
        }
        if terms.iter().all(|t| t.exclude) {
            return Err(Error::invalid("$text: nothing to find"));
        }
        Ok(Search { terms })
    }

    /// Whether a record whose texts have these words matches.
    pub fn matches(&self, texts: &[Vec<String>]) -> bool {
        self.terms.iter().all(|t| {
            let found = if t.phrase {
                texts.iter().any(|text| text.windows(t.words.len()).any(|w| w == t.words))
            } else {
                t.words.iter().all(|w| texts.iter().any(|text| text.contains(w)))
            };
            found != t.exclude
        })
    }

    /// How often what it looks for is there.
    pub fn score(&self, texts: &[Vec<String>]) -> i64 {
        let wanted = |w: &String| self.terms.iter().any(|t| !t.exclude && t.words.contains(w));
        texts.iter().flatten().filter(|w| wanted(w)).count() as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_words() {
        assert_eq!(words("Haute Route, 日本語 acme/tools don't"), ["haute", "route", "日", "本", "語", "acme", "tools", "don", "t"]);
        let text = [words("The Haute Route over the ridge")];
        for (search, found) in [("route haute", true), ("\"route haute\"", false), ("\"haute route\" -glacier", true), ("ridge -\"the haute\"", false), ("post-quantum", false)] {
            assert_eq!(Search::parse(search).unwrap().matches(&text), found, "{search}");
        }
        for search in ["", "-a", "\"a", "...", "a \"b"] {
            assert!(Search::parse(search).is_err(), "{search}");
        }
        assert!(starts(&text[0], &words("haute rou")) && !starts(&text[0], &words("haut route")));
    }
}
