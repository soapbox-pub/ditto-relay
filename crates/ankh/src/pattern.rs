//! Patterns of strings (03 §5.1): I-Regexps (RFC 9485), matched in linear time.
//!
//! A pattern becomes an automaton with a state for each of its atoms, of which
//! there are at most 256, so matching goes over a string once and keeps the
//! set of states it may be in as four words.

use unicode_properties::{GeneralCategory, UnicodeGeneralCategory as _};

use crate::Error;

/// The most code points a pattern has.
const MAX_LENGTH: usize = 256;
/// The most atoms it has, written out.
const MAX_ATOMS: usize = 256;
/// How deep groups may nest, so that no pattern overflows the stack.
const MAX_DEPTH: usize = 128;

/// A pattern, ready to match.
#[derive(Clone, Debug)]
pub struct Pattern {
    source: String,
    atoms: usize,
    states: Vec<Class>,
    whole: Part,
    /// Which states may follow each.
    follow: Vec<Set>,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for Pattern {}

impl Pattern {
    /// Parses a pattern.
    pub fn parse(pattern: &str) -> Result<Self, Error> {
        let chars: Vec<char> = pattern.chars().collect();
        if chars.len() > MAX_LENGTH {
            return Err(bad("longer than 256 characters"));
        }
        let mut parser = Parser { chars, at: 0, depth: 0 };
        let (tree, _) = parser.branches()?;
        if parser.at < parser.chars.len() {
            return Err(bad("an unexpected character"));
        }
        // The whole pattern is no group, so there may be nothing in it.
        let atoms = match &tree {
            Tree::Branches(branches) => branches.iter().fold(0, |n: usize, b| n.saturating_add(b.atoms())),
            other => other.atoms(),
        };
        if atoms > MAX_ATOMS {
            return Err(bad("more than 256 atoms, written out"));
        }
        let mut out = Pattern { source: pattern.to_owned(), atoms, states: Vec::new(), whole: Part::EMPTY, follow: Vec::new() };
        out.whole = out.build(&tree);
        Ok(out)
    }

    /// The pattern as it was written.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// How many atoms it has, written out.
    pub fn atoms(&self) -> usize {
        self.atoms
    }

    /// Whether it matches the whole of a string.
    pub fn matches(&self, s: &str) -> bool {
        let mut chars = s.chars();
        let Some(first) = chars.next() else { return self.whole.empty };
        let mut at = self.step(&self.whole.first, first);
        for c in chars {
            if at == Set::NONE {
                return false;
            }
            let mut next = Set::NONE;
            for state in at.iter() {
                next.add(&self.follow[state]);
            }
            at = self.step(&next, c);
        }
        at.meets(&self.whole.last)
    }

    /// Those of these states whose class has this character.
    fn step(&self, states: &Set, c: char) -> Set {
        let mut out = Set::NONE;
        for state in states.iter().filter(|s| self.states[*s].has(c)) {
            out.insert(state);
        }
        out
    }

    fn build(&mut self, tree: &Tree) -> Part {
        match tree {
            Tree::Class(class) => {
                let state = self.states.len();
                self.states.push(class.clone());
                self.follow.push(Set::NONE);
                let mut one = Set::NONE;
                one.insert(state);
                Part { empty: false, first: one, last: one }
            }
            Tree::Sequence(parts) => {
                let mut out = Part::EMPTY;
                for part in parts {
                    let part = self.build(part);
                    self.join(&mut out, part);
                }
                out
            }
            Tree::Branches(branches) => {
                let mut out = Part { empty: false, ..Part::EMPTY };
                for branch in branches {
                    let branch = self.build(branch);
                    out.empty |= branch.empty;
                    out.first.add(&branch.first);
                    out.last.add(&branch.last);
                }
                out
            }
            Tree::Repeat { of, min, max } => {
                let mut out = Part::EMPTY;
                // Without a most, the last of them repeats.
                let copies = max.unwrap_or((*min).max(1));
                for i in 0..copies {
                    let mut part = self.build(of);
                    if max.is_none() && i + 1 == copies {
                        for state in part.last.iter() {
                            self.follow[state].add(&part.first);
                        }
                    }
                    part.empty |= i >= *min;
                    self.join(&mut out, part);
                }
                out
            }
        }
    }

    /// Puts a part after another.
    fn join(&mut self, before: &mut Part, after: Part) {
        for state in before.last.iter() {
            self.follow[state].add(&after.first);
        }
        if before.empty {
            before.first.add(&after.first);
        }
        if after.empty {
            before.last.add(&after.last);
        } else {
            before.last = after.last;
        }
        before.empty &= after.empty;
    }
}

/// What a part of a pattern may start and end with, and whether it matches nothing at all.
#[derive(Clone, Copy, Debug)]
struct Part {
    empty: bool,
    first: Set,
    last: Set,
}

impl Part {
    const EMPTY: Self = Part { empty: true, first: Set::NONE, last: Set::NONE };
}

/// A set of states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Set([u64; MAX_ATOMS / 64]);

impl Set {
    const NONE: Self = Set([0; MAX_ATOMS / 64]);

    fn insert(&mut self, state: usize) {
        self.0[state / 64] |= 1 << (state % 64);
    }

    fn add(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(other.0) {
            *a |= b;
        }
    }

    fn meets(&self, other: &Self) -> bool {
        self.0.iter().zip(other.0).any(|(a, b)| a & b != 0)
    }

    fn iter(self) -> impl Iterator<Item = usize> {
        self.0.into_iter().enumerate().flat_map(|(i, mut word)| {
            std::iter::from_fn(move || {
                let bit = (word != 0).then(|| word.trailing_zeros() as usize)?;
                word &= word - 1;
                Some(i * 64 + bit)
            })
        })
    }
}

/// The characters that one atom matches.
#[derive(Clone, Debug)]
struct Class {
    not: bool,
    items: Vec<Item>,
}

#[derive(Clone, Copy, Debug)]
enum Item {
    Range(char, char),
    /// `\p{…}`, or with `not`, `\P{…}`: a category's letter, and one of its kinds.
    Category { major: char, minor: Option<char>, not: bool },
}

impl Class {
    fn one(c: char) -> Self {
        Class { not: false, items: vec![Item::Range(c, c)] }
    }

    fn has(&self, c: char) -> bool {
        self.not
            != self.items.iter().any(|item| match *item {
                Item::Range(from, to) => (from..=to).contains(&c),
                Item::Category { major, minor, not } => {
                    let of = category(c.general_category());
                    not != (of.0 == major && minor.is_none_or(|m| m == of.1))
                }
            })
    }
}

fn category(c: GeneralCategory) -> (char, char) {
    use GeneralCategory::*;
    match c {
        UppercaseLetter => ('L', 'u'),
        LowercaseLetter => ('L', 'l'),
        TitlecaseLetter => ('L', 't'),
        ModifierLetter => ('L', 'm'),
        OtherLetter => ('L', 'o'),
        NonspacingMark => ('M', 'n'),
        SpacingMark => ('M', 'c'),
        EnclosingMark => ('M', 'e'),
        DecimalNumber => ('N', 'd'),
        LetterNumber => ('N', 'l'),
        OtherNumber => ('N', 'o'),
        ConnectorPunctuation => ('P', 'c'),
        DashPunctuation => ('P', 'd'),
        OpenPunctuation => ('P', 's'),
        ClosePunctuation => ('P', 'e'),
        InitialPunctuation => ('P', 'i'),
        FinalPunctuation => ('P', 'f'),
        OtherPunctuation => ('P', 'o'),
        MathSymbol => ('S', 'm'),
        CurrencySymbol => ('S', 'c'),
        ModifierSymbol => ('S', 'k'),
        OtherSymbol => ('S', 'o'),
        SpaceSeparator => ('Z', 's'),
        LineSeparator => ('Z', 'l'),
        ParagraphSeparator => ('Z', 'p'),
        Control => ('C', 'c'),
        Format => ('C', 'f'),
        Surrogate => ('C', 's'),
        PrivateUse => ('C', 'o'),
        Unassigned => ('C', 'n'),
    }
}

/// The kinds of each category that I-Regexps have (RFC 9485 §3).
const CATEGORIES: [(char, &str); 7] = [('L', "lmotu"), ('M', "cen"), ('N', "dlo"), ('P', "cdefios"), ('Z', "lps"), ('S', "ckmo"), ('C', "cfno")];

enum Tree {
    Class(Class),
    Sequence(Vec<Tree>),
    Branches(Vec<Tree>),
    Repeat { of: Box<Tree>, min: usize, max: Option<usize> },
}

impl Tree {
    /// How many atoms it is, written out (03 §5.1).
    fn atoms(&self) -> usize {
        match self {
            Tree::Class(_) => 1,
            Tree::Sequence(parts) => parts.iter().fold(0, |n, p| p.atoms().saturating_add(n)),
            // A group is at least one, though there's nothing in it.
            Tree::Branches(branches) => branches.iter().fold(0, |n: usize, b| n.saturating_add(b.atoms())).max(1),
            Tree::Repeat { of, min, max } => {
                let times = match (min, max) {
                    (0 | 1, None) => 1,
                    (min, None) => min.saturating_add(1),
                    (_, Some(max)) => *max,
                };
                of.atoms().saturating_mul(times)
            }
        }
    }
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn take(&mut self, c: char) -> bool {
        let found = self.peek() == Some(c);
        self.at += usize::from(found);
        found
    }

    fn next(&mut self) -> Result<char, Error> {
        let c = self.peek().ok_or_else(|| bad("it ends too soon"))?;
        self.at += 1;
        Ok(c)
    }

    /// What's in a group, and whether there's a range quantifier in it.
    fn branches(&mut self) -> Result<(Tree, bool), Error> {
        let mut branches = Vec::new();
        let mut ranged = false;
        loop {
            let (branch, has) = self.branch()?;
            branches.push(branch);
            ranged |= has;
            if !self.take('|') {
                return Ok((Tree::Branches(branches), ranged));
            }
        }
    }

    fn branch(&mut self) -> Result<(Tree, bool), Error> {
        let mut parts = Vec::new();
        let mut ranged = false;
        while let Some(c) = self.peek().filter(|c| !matches!(c, '|' | ')')) {
            self.at += 1;
            let mut inside = false;
            let atom = match c {
                '(' => {
                    self.depth += 1;
                    if self.depth > MAX_DEPTH {
                        return Err(bad("groups nested too deep"));
                    }
                    let group;
                    (group, inside) = self.branches()?;
                    if !self.take(')') {
                        return Err(bad("a group that isn't closed"));
                    }
                    self.depth -= 1;
                    group
                }
                '.' => Tree::Class(Class { not: true, items: vec![Item::Range('\n', '\n'), Item::Range('\r', '\r')] }),
                '[' => Tree::Class(self.class()?),
                '\\' => Tree::Class(match self.escape()? {
                    Escape::Char(c) => Class::one(c),
                    Escape::Category(item) => Class { not: false, items: vec![item] },
                }),
                '*' | '+' | '?' | '{' | '}' | ']' => return Err(bad("a character that has to be escaped")),
                c => Tree::Class(Class::one(c)),
            };
            ranged |= inside;
            let (min, max) = match self.peek() {
                Some('*') => (0, None),
                Some('+') => (1, None),
                Some('?') => (0, Some(1)),
                Some('{') => {
                    if inside {
                        return Err(bad("a range quantifier inside another"));
                    }
                    ranged = true;
                    self.at += 1;
                    let min = self.number()?;
                    let max = if !self.take(',') {
                        Some(min)
                    } else if self.peek() == Some('}') {
                        None
                    } else {
                        Some(self.number()?)
                    };
                    if self.peek() != Some('}') {
                        return Err(bad("a quantifier that isn't closed"));
                    }
                    if max.is_some_and(|max| max < min) {
                        return Err(bad("a quantifier whose most is less than its least"));
                    }
                    (min, max)
                }
                _ => {
                    parts.push(atom);
                    continue;
                }
            };
            self.at += 1;
            parts.push(Tree::Repeat { of: Box::new(atom), min, max });
        }
        Ok((Tree::Sequence(parts), ranged))
    }

    fn number(&mut self) -> Result<usize, Error> {
        let start = self.at;
        let mut n: usize = 0;
        while let Some(d) = self.peek().and_then(|c| c.to_digit(10)) {
            n = n.saturating_mul(10).saturating_add(d as usize);
            self.at += 1;
        }
        if self.at == start { Err(bad("a quantifier without its number")) } else { Ok(n) }
    }

    fn escape(&mut self) -> Result<Escape, Error> {
        Ok(match self.next()? {
            'n' => Escape::Char('\n'),
            'r' => Escape::Char('\r'),
            't' => Escape::Char('\t'),
            c @ ('(' | ')' | '*' | '+' | '-' | '.' | '?' | '[' | '\\' | ']' | '^' | '{' | '|' | '}') => Escape::Char(c),
            p @ ('p' | 'P') => {
                let wrong = || bad("no such category of characters");
                if !self.take('{') {
                    return Err(wrong());
                }
                let major = self.next()?;
                let minor = self.peek().filter(|c| *c != '}');
                self.at += usize::from(minor.is_some());
                let known = CATEGORIES.iter().any(|(m, minors)| *m == major && minor.is_none_or(|c| minors.contains(c)));
                if !known || !self.take('}') {
                    return Err(wrong());
                }
                Escape::Category(Item::Category { major, minor, not: p == 'P' })
            }
            _ => return Err(bad("an escape that I-Regexps don't have")),
        })
    }

    /// What follows a `[`.
    fn class(&mut self) -> Result<Class, Error> {
        let not = self.take('^');
        let mut items = Vec::new();
        if self.take('-') {
            items.push(Item::Range('-', '-'));
        }
        loop {
            match self.next()? {
                ']' if !items.is_empty() => return Ok(Class { not, items }),
                // Only first or last, by itself.
                '-' if !items.is_empty() && self.take(']') => {
                    items.push(Item::Range('-', '-'));
                    return Ok(Class { not, items });
                }
                '[' | ']' | '-' => return Err(bad("a character that has to be escaped in a class")),
                c => {
                    let from = match c {
                        '\\' => match self.escape()? {
                            Escape::Char(c) => c,
                            Escape::Category(item) => {
                                items.push(item);
                                continue;
                            }
                        },
                        c => c,
                    };
                    let range = self.peek() == Some('-') && self.chars.get(self.at + 1).is_some_and(|c| *c != ']');
                    if !range {
                        items.push(Item::Range(from, from));
                        continue;
                    }
                    self.at += 1;
                    let to = match self.next()? {
                        '\\' => match self.escape()? {
                            Escape::Char(c) => c,
                            Escape::Category(_) => return Err(bad("a range to a category")),
                        },
                        '[' | '-' => return Err(bad("a character that has to be escaped in a class")),
                        c => c,
                    };
                    if to < from {
                        return Err(bad("a range that ends before it starts"));
                    }
                    items.push(Item::Range(from, to));
                }
            }
        }
    }
}

enum Escape {
    Char(char),
    Category(Item),
}

fn bad(why: &str) -> Error {
    Error::invalid(format!("pattern: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_in_linear_time() {
        let pattern = Pattern::parse("((a?)*)*b(a|aa)+").unwrap();
        assert!(!pattern.matches(&"a".repeat(100_000)));
        assert!(pattern.matches(&format!("{0}b{0}", "a".repeat(100_000))));
    }

    #[test]
    fn counts_and_repeats() {
        for (pattern, atoms, yes, no) in [
            ("a{2,3}", 3, &["aa", "aaa"][..], &["a", "aaaa", ""][..]),
            ("a{2,}", 3, &["aa", "aaaaa"], &["a"]),
            ("(ab|cd){2}", 8, &["abcd"], &["ab", "abcdab"]),
            ("(){5}", 5, &[""], &["a"]),
            ("a+", 1, &["a", "aaa"], &["", "ab"]),
            ("(a{0,2}b)+", 3, &["b", "aabab"], &["aaab", ""]),
            ("[-a]", 1, &["-", "a"], &["b"]),
            ("[^a-]", 1, &["b", "\n"], &["-", "a"]),
            ("", 0, &[""], &["a"]),
        ] {
            let p = Pattern::parse(pattern).unwrap();
            assert_eq!(p.atoms(), atoms, "{pattern}");
            assert!(yes.iter().all(|s| p.matches(s)) && !no.iter().any(|s| p.matches(s)), "{pattern}");
        }
        assert!(Pattern::parse("a+{2}").is_err());
        assert!(Pattern::parse(&format!("({})+", "a".repeat(253))).is_ok_and(|p| p.matches(&"a".repeat(506))));
    }
}
