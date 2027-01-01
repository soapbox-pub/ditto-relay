//! JSON as Ankh takes it, and its canonical form (05 §1).
//!
//! A parser of its own, as general ones let through what Ankh must refuse: a
//! member given twice, and numbers that aren't integers from 0 to 2^53 - 1.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt::Write as _;
use std::iter::Map;
use std::ops::Index;

use crate::Error;

/// The largest number JSON may hold: 2^53 - 1.
pub const MAX_INTEGER: i64 = (1 << 53) - 1;

/// How deep the parser goes before it gives up, so that no input overflows the
/// stack. It's far above any limit of the protocol's own.
const MAX_DEPTH: usize = 128;

/// Whether this is in the form that members' names have (02 §3): camelCase, of 1 to 64 characters.
pub fn is_name(name: &str) -> bool {
    name.len() <= 64 && name.starts_with(|c: char| c.is_ascii_lowercase()) && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The members of an object, each name once, in the order of its canonical form. Most are few, and come in that order.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Object(Vec<(String, Value)>);

/// Goes through an object's members.
pub type Members<'a> = Map<std::slice::Iter<'a, (String, Value)>, fn(&'a (String, Value)) -> (&'a String, &'a Value)>;

/// JCS's order of names: by UTF-16 code units. That's the order of UTF-8 bytes, but that characters past U+FFFF, which
/// UTF-16 has in two units from D800 on, come before those from U+E000 on.
fn order(a: &str, b: &str) -> Ordering {
    match a.bytes().zip(b.bytes()).find(|(a, b)| a != b) {
        None => a.len().cmp(&b.len()),
        Some((0xee..=0xef, 0xf0..)) => Ordering::Greater,
        Some((0xf0.., 0xee..=0xef)) => Ordering::Less,
        Some((a, b)) => a.cmp(&b),
    }
}

impl Object {
    pub const fn new() -> Self {
        Object(Vec::new())
    }

    /// One of these members, in any order, or the place of one that's there twice.
    fn of(mut members: Vec<(String, Value)>) -> Result<Self, (Self, usize)> {
        let is_sorted = |members: &[(String, Value)]| members.windows(2).all(|m| order(&m[0].0, &m[1].0).is_lt());
        if !is_sorted(&members) {
            members.sort_by(|a, b| order(&a.0, &b.0));
            if let Some(twice) = members.windows(2).position(|m| m[0].0 == m[1].0) {
                return Err((Object(members), twice));
            }
        }
        Ok(Object(members))
    }

    /// Where a member is, or would go.
    fn place(&self, name: &str) -> Result<usize, usize> {
        // Of a few, each is told apart by its length already.
        if self.0.len() <= 16 && let Some(at) = self.0.iter().position(|(own, _)| own == name) {
            return Ok(at);
        }
        self.0.binary_search_by(|(own, _)| order(own, name))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        if self.0.len() <= 16 {
            return self.0.iter().find(|(own, _)| own == name).map(|(_, value)| value);
        }
        self.place(name).ok().map(|at| &self.0[at].1)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Value> {
        self.place(name).ok().map(|at| &mut self.0[at].1)
    }

    pub fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Puts a member in, in place of one of the same name, which it gives.
    pub fn insert(&mut self, name: String, value: Value) -> Option<Value> {
        match self.place(&name) {
            Ok(at) => Some(std::mem::replace(&mut self.0[at].1, value)),
            Err(at) => {
                self.0.insert(at, (name, value));
                None
            }
        }
    }

    /// The member of this name, which is made first if there's none.
    pub fn get_or_insert_with(&mut self, name: &str, make: impl FnOnce() -> Value) -> &mut Value {
        let at = self.place(name).unwrap_or_else(|at| {
            self.0.insert(at, (name.to_owned(), make()));
            at
        });
        &mut self.0[at].1
    }

    pub fn remove(&mut self, name: &str) -> Option<Value> {
        self.place(name).ok().map(|at| self.0.remove(at).1)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&str, &mut Value) -> bool) {
        self.0.retain_mut(|(name, value)| keep(name, value));
    }

    pub fn iter(&self) -> Members<'_> {
        self.0.iter().map(|(name, value)| (name, value))
    }

    pub fn keys(&self) -> impl ExactSizeIterator<Item = &String> + Clone {
        self.iter().map(|(name, _)| name)
    }

    pub fn values(&self) -> impl ExactSizeIterator<Item = &Value> + Clone {
        self.iter().map(|(_, value)| value)
    }

    /// The canonical form.
    pub fn canonical(&self) -> String {
        let mut out = String::with_capacity(ROOM);
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        out.push('{');
        for (i, (name, value)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_member(name, value, out);
        }
        out.push('}');
    }
}

impl Index<&str> for Object {
    type Output = Value;

    fn index(&self, name: &str) -> &Value {
        self.get(name).expect("it has that member")
    }
}

/// Of a name that's given twice, the last counts.
impl FromIterator<(String, Value)> for Object {
    fn from_iter<I: IntoIterator<Item = (String, Value)>>(members: I) -> Self {
        Object::of(members.into_iter().collect()).unwrap_or_else(|(Object(mut members), _)| {
            members.dedup_by(|later, kept| {
                let twice = later.0 == kept.0;
                if twice {
                    std::mem::swap(later, kept);
                }
                twice
            });
            Object(members)
        })
    }
}

impl<const N: usize> From<[(String, Value); N]> for Object {
    fn from(members: [(String, Value); N]) -> Self {
        members.into_iter().collect()
    }
}

impl Extend<(String, Value)> for Object {
    fn extend<I: IntoIterator<Item = (String, Value)>>(&mut self, members: I) {
        for (name, value) in members {
            self.insert(name, value);
        }
    }
}

impl<'a> IntoIterator for &'a Object {
    type Item = (&'a String, &'a Value);
    type IntoIter = Members<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl IntoIterator for Object {
    type Item = (String, Value);
    type IntoIter = std::vec::IntoIter<(String, Value)>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Room for what's written, which most of what there is fits in, or nearly.
pub(crate) const ROOM: usize = 1024;

/// Reads an object member by member, so that one can be left as the text that it is.
pub(crate) struct Apart<'a> {
    parser: Parser<'a>,
    begun: bool,
}

impl<'a> Apart<'a> {
    pub fn new(text: &'a str) -> Self {
        Apart { parser: Parser::new(text, false), begun: false }
    }

    /// The name of the next member, once the value of the one before was taken.
    pub fn name(&mut self) -> Result<Option<String>, Error> {
        let first = !std::mem::replace(&mut self.begun, true);
        self.parser.name(first).map_err(No::error)
    }

    pub fn value(&mut self) -> Result<Value, Error> {
        self.parser.value().map_err(No::error)
    }

    /// The text that the member's value starts.
    pub fn rest(&self) -> &'a str {
        &self.parser.text[self.parser.at..]
    }

    /// Takes so much of it, which is the value.
    pub fn take(&mut self, length: usize) {
        self.parser.at += length;
    }

    /// Takes the value as text, which is only JSON if it parses: all that's looked for is where it ends.
    pub fn text(&mut self) -> Result<&'a str, Error> {
        let text = self.rest();
        if text.starts_with(['{', '[']) {
            self.take(end_of_nested(text.as_bytes()).ok_or_else(|| No::NotJson.error())?);
        } else {
            self.value()?;
        }
        Ok(&text[..text.len() - self.rest().len()])
    }
}

/// Where a string ends that these bytes start with, after its closing quote.
fn end_of_string(bytes: &[u8]) -> Option<usize> {
    let mut at = 1;
    loop {
        at += plain(bytes.get(at..)?);
        match bytes.get(at)? {
            b'"' => return Some(at + 1),
            // What's escaped is no end, whatever it is.
            b'\\' => at += 2,
            _ => return None,
        }
    }
}

/// Where the object or array ends that these bytes start with.
fn end_of_nested(bytes: &[u8]) -> Option<usize> {
    let (mut at, mut open) = (0, 0);
    loop {
        match bytes.get(at)? {
            b'"' => {
                at += end_of_string(&bytes[at..])?;
                continue;
            }
            b'{' | b'[' => open += 1,
            b'}' | b']' if open == 1 => return Some(at + 1),
            b'}' | b']' => open -= 1,
            _ => {}
        }
        at += 1;
    }
}

/// The value of an object's member, as text, without reading the others. The object is in canonical form, which is known
/// to be right, and nothing in the name is escaped there.
pub(crate) fn member<'a>(object: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let mut at = 1;
    while object.get(at) == Some(&b'"') {
        let end = at + end_of_string(&object[at..])?;
        let start = end + 1;
        let length = match object.get(start)? {
            b'"' => end_of_string(&object[start..])?,
            b'{' | b'[' => end_of_nested(&object[start..])?,
            _ => object[start..].iter().position(|b| matches!(b, b',' | b'}'))?,
        };
        if &object[at + 1..end - 1] == name.as_bytes() {
            return object.get(start..start + length);
        }
        // After the comma.
        at = start + length + 1;
    }
    None
}

/// What a string in canonical form says. `None` if it's none.
pub(crate) fn string(text: &[u8]) -> Option<Cow<'_, str>> {
    let text = std::str::from_utf8(text).ok()?;
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    if !inner.contains('\\') {
        return Some(Cow::Borrowed(inner));
    }
    match Value::parse(text).ok()? {
        Value::String(s) => Some(Cow::Owned(s)),
        _ => None,
    }
}

/// A JSON value. Two are equal if their canonical forms are.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    Null,
    Bool(bool),
    /// From 0 to 2^53 - 1, or -1 as a direction in a query's `sort`.
    Integer(i64),
    String(String),
    Array(Vec<Value>),
    Object(Object),
}

impl Value {
    /// Parses JSON.
    pub fn parse(json: &str) -> Result<Self, Error> {
        Parser::new(json, false).document().map_err(No::error)
    }

    /// Parses a query, in whose `sort` a direction may be -1 (08 §1).
    pub fn parse_query(json: &str) -> Result<Self, Error> {
        Parser::new(json, true).document().map_err(No::error)
    }

    /// The canonical form, `C(x)`: JCS (RFC 8785).
    pub fn canonical(&self) -> String {
        let mut out = String::with_capacity(ROOM);
        self.write(&mut out);
        out
    }

    /// The member of this name, if this is an object that has it.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.as_object()?.get(name)
    }

    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Value::Integer(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn write(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Integer(n) => write!(out, "{n}").expect("there's room in memory"),
            Value::String(s) => write_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Value::Object(members) => members.write(out),
        }
    }
}

/// Writes a member as it is in an object's canonical form.
pub(crate) fn write_member(name: &str, value: &Value, out: &mut String) {
    write_string(name, out);
    out.push(':');
    value.write(out);
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_owned())
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Value::Integer(n)
    }
}

impl From<Object> for Value {
    fn from(members: Object) -> Self {
        Value::Object(members)
    }
}

impl From<Vec<Value>> for Value {
    fn from(items: Vec<Value>) -> Self {
        Value::Array(items)
    }
}

impl<const N: usize> From<[(&str, Value); N]> for Value {
    fn from(members: [(&str, Value); N]) -> Self {
        Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}

/// How many bytes, from the first on, a string has as they are: up to the first that JSON escapes.
fn plain(bytes: &[u8]) -> usize {
    let escaped = |b: u8| (b < b' ') | (b == b'"') | (b == b'\\');
    // So many are looked at together, as a processor can, in no order.
    let (chunks, _) = bytes.as_chunks::<16>();
    let whole = 16 * chunks.iter().take_while(|chunk| !chunk.iter().fold(false, |any, b| any | escaped(*b))).count();
    let (words, rest) = bytes[whole..].as_chunks::<8>();
    for (i, word) in words.iter().enumerate() {
        let word = u64::from_le_bytes(*word);
        let less = |word: u64, than: u8| word.wrapping_sub(ONES * u64::from(than)) & !word;
        let is = |byte: u8| less(word ^ (ONES * u64::from(byte)), 1);
        // The high bit of each that's escaped. What's borrowed can only mark others after the first.
        let found = (less(word, b' ') | is(b'"') | is(b'\\')) & (ONES << 7);
        if found != 0 {
            return whole + 8 * i + found.trailing_zeros() as usize / 8;
        }
    }
    bytes.len() - rest.len() + rest.iter().take_while(|b| !escaped(**b)).count()
}

const ONES: u64 = u64::from_ne_bytes([1; 8]);

fn write_string(mut s: &str, out: &mut String) {
    out.push('"');
    loop {
        let (as_it_is, rest) = s.split_at(plain(s.as_bytes()));
        out.push_str(as_it_is);
        let Some(c) = rest.bytes().next() else { break };
        match c {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x8 => out.push_str("\\b"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            0xc => out.push_str("\\f"),
            b'\r' => out.push_str("\\r"),
            c => write!(out, "\\u{c:04x}").expect("there's room in memory"),
        }
        s = &rest[1..];
    }
    out.push('"');
}

/// Why something isn't JSON that Ankh takes. It's small, as it's in all that the parser's functions give.
#[derive(Clone, Copy)]
enum No {
    NotJson,
    TooDeep,
    Twice,
    Number,
    Surrogate,
}

impl No {
    fn error(self) -> Error {
        Error::invalid(match self {
            No::NotJson => "not JSON",
            No::TooDeep => "nested too deep",
            No::Twice => "a member is given twice",
            No::Number => "numbers must be integers from 0 to 2^53-1",
            No::Surrogate => "lone surrogate",
        })
    }
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
    /// Whether this is a query, whose `sort` takes -1.
    query: bool,
    /// Whether what's being read is the value of a query's own `sort`.
    in_sort: bool,
    /// The members, or items, so far of all that's being read, the innermost's last. Each then gets what's its own in
    /// one piece of memory, of its size.
    members: Vec<(String, Value)>,
    items: Vec<Value>,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, query: bool) -> Self {
        Parser { text, at: 0, depth: 0, query, in_sort: false, members: Vec::with_capacity(32), items: Vec::new() }
    }

    fn document(mut self) -> Result<Value, No> {
        let value = self.value()?;
        self.space();
        if self.at < self.text.len() {
            return Err(No::NotJson);
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// Takes this byte, if it's next.
    fn take(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        if found {
            self.at += 1;
        }
        found
    }

    fn expect(&mut self, byte: u8) -> Result<(), No> {
        if self.take(byte) { Ok(()) } else { Err(No::NotJson) }
    }

    fn word(&mut self, word: &str, value: Value) -> Result<Value, No> {
        if !self.text[self.at..].starts_with(word) {
            return Err(No::NotJson);
        }
        self.at += word.len();
        Ok(value)
    }

    fn value(&mut self) -> Result<Value, No> {
        self.space();
        match self.peek() {
            Some(b'n') => self.word("null", Value::Null),
            Some(b't') => self.word("true", Value::Bool(true)),
            Some(b'f') => self.word("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => self.nested(Self::array),
            Some(b'{') => self.nested(Self::object),
            _ => Err(No::NotJson),
        }
    }

    fn nested(&mut self, read: fn(&mut Self) -> Result<Value, No>) -> Result<Value, No> {
        self.at += 1;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(No::TooDeep);
        }
        let value = read(self)?;
        self.depth -= 1;
        Ok(value)
    }

    fn array(&mut self) -> Result<Value, No> {
        let first = self.items.len();
        self.space();
        if self.take(b']') {
            return Ok(Value::Array(Vec::new()));
        }
        loop {
            let item = self.value()?;
            self.items.push(item);
            self.space();
            if self.take(b']') {
                return Ok(Value::Array(self.items.drain(first..).collect()));
            }
            self.expect(b',')?;
        }
    }

    fn object(&mut self) -> Result<Value, No> {
        let first = self.members.len();
        self.space();
        if self.take(b'}') {
            return Ok(Value::Object(Object::new()));
        }
        loop {
            self.space();
            let name = self.string()?;
            self.space();
            self.expect(b':')?;
            let sort = self.query && self.depth == 1 && name == "sort";
            if sort {
                self.in_sort = true;
            }
            let value = self.value()?;
            if sort {
                self.in_sort = false;
            }
            self.members.push((name, value));
            self.space();
            if self.take(b'}') {
                return Object::of(self.members.drain(first..).collect()).map(Value::Object).map_err(|_| No::Twice);
            }
            self.expect(b',')?;
        }
    }

    /// The name of the next member of the object that the whole text is, up to its value, or `None` at the end.
    fn name(&mut self, first: bool) -> Result<Option<String>, No> {
        self.space();
        if first {
            self.expect(b'{')?;
            self.space();
        }
        if self.take(b'}') {
            self.space();
            return if self.at == self.text.len() { Ok(None) } else { Err(No::NotJson) };
        }
        if !first {
            self.expect(b',')?;
            self.space();
        }
        let name = self.string()?;
        self.space();
        self.expect(b':')?;
        self.space();
        Ok(Some(name))
    }

    fn digits(&mut self) -> Result<(), No> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == start { Err(No::NotJson) } else { Ok(()) }
    }

    /// A number. JCS is of the values that IEEE 754 doubles have, however
    /// they're written, so `1.0` and `1e0` are 1, and `-0` is 0.
    fn number(&mut self) -> Result<Value, No> {
        let start = self.at;
        self.take(b'-');
        if !self.take(b'0') {
            self.digits()?;
        }
        if self.take(b'.') {
            self.digits()?;
        }
        if self.take(b'e') || self.take(b'E') {
            if !self.take(b'+') {
                self.take(b'-');
            }
            self.digits()?;
        }
        let text = &self.text[start..self.at];
        // So few digits, and nothing else, say less than the most there may be.
        if text.len() <= 15 && let Ok(n) = text.parse::<u64>() {
            return Ok(Value::Integer(n as i64));
        }
        let n: f64 = text.parse().map_err(|_| No::NotJson)?;
        let direction = n == -1.0 && self.in_sort && self.depth == 2;
        if n.fract() == 0.0 && n <= MAX_INTEGER as f64 && (n >= 0.0 || direction) {
            Ok(Value::Integer(n as i64))
        } else {
            Err(No::Number)
        }
    }

    fn string(&mut self) -> Result<String, No> {
        self.expect(b'"')?;
        let mut out = self.as_it_is().to_owned();
        while !self.take(b'"') {
            // Otherwise it's a control character, or the end.
            self.expect(b'\\')?;
            out.push(self.escape()?);
            out.push_str(self.as_it_is());
        }
        Ok(out)
    }

    /// What's next of a string, up to what's escaped, or its end.
    fn as_it_is(&mut self) -> &'a str {
        let rest = &self.text[self.at..];
        let part = &rest[..plain(rest.as_bytes())];
        self.at += part.len();
        part
    }

    fn escape(&mut self) -> Result<char, No> {
        let byte = self.peek().ok_or(No::NotJson)?;
        self.at += 1;
        Ok(match byte {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => return self.unicode(),
            _ => return Err(No::NotJson),
        })
    }

    fn unicode(&mut self) -> Result<char, No> {
        let first = self.hex4()?;
        let code = match first {
            0xd800..=0xdbff => {
                if !(self.take(b'\\') && self.take(b'u')) {
                    return Err(No::Surrogate);
                }
                let second = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return Err(No::Surrogate);
                }
                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            }
            _ => first,
        };
        char::from_u32(code).ok_or(No::Surrogate)
    }

    fn hex4(&mut self) -> Result<u32, No> {
        let digits = self.text.as_bytes().get(self.at..self.at + 4).ok_or(No::NotJson)?;
        let mut code = 0;
        for &d in digits {
            code = code * 16 + (d as char).to_digit(16).ok_or(No::NotJson)?;
        }
        self.at += 4;
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(json: &str) -> Option<String> {
        Value::parse(json).ok().map(|v| v.canonical())
    }

    #[test]
    fn sorts_members_by_utf16() {
        // U+1F980 is D83E DD80 in UTF-16, before U+FF5E, though its UTF-8 is after.
        assert_eq!(canonical("{\"\u{ff5e}\":1,\"\u{1f980}\":2}").unwrap(), "{\"\u{1f980}\":2,\"\u{ff5e}\":1}");
    }

    #[test]
    fn keeps_members_in_order_and_once() {
        let names = |o: &Object| o.keys().cloned().collect::<Vec<_>>().join("");
        let member = |name: &str, n| (name.to_owned(), Value::Integer(n));
        let mut o = Object::from([member("c", 1), member("a", 2), member("c", 3), member("b", 4), member("c", 5)]);
        assert_eq!((names(&o).as_str(), o["c"].as_integer()), ("abc", Some(5)));
        assert_eq!(o.insert("b".into(), 6.into()), Some(4.into()));
        assert_eq!(o.insert("aa".into(), 7.into()), None);
        *o.get_or_insert_with("d", || 8.into()) = 9.into();
        assert_eq!((o.remove("a"), o.remove("a")), (Some(2.into()), None));
        assert_eq!(o.canonical(), r#"{"aa":7,"b":6,"c":5,"d":9}"#);
        // As one of many is found in another way than one of a few.
        let mut many = Object::new();
        for n in (0..40).rev() {
            assert_eq!(many.insert(format!("n{n:02}"), n.into()), None);
        }
        assert!((0..40).all(|n| many[&format!("n{n:02}")[..]] == n.into()));
        assert_eq!((many.get("n"), many.get("n40"), many.len()), (None, None, 40));
        assert_eq!(Value::parse(&many.canonical()), Ok(many.into()));
    }

    #[test]
    fn finds_what_is_escaped_wherever_it_is() {
        for length in 0..60 {
            let plain_one = "\u{7f}\u{20}\u{1f980}é!#[]^~\u{ff5e}".chars().cycle().take(length).collect::<String>();
            assert_eq!(plain(plain_one.as_bytes()), plain_one.len());
            for (c, escaped) in [('"', "\\\""), ('\\', "\\\\"), ('\n', "\\n"), ('\0', "\\u0000"), ('\u{1f}', "\\u001f")] {
                let whole = format!("{plain_one}{c}{plain_one}{c}{c}");
                assert_eq!(plain(whole.as_bytes()), plain_one.len());
                let json = Value::from(whole.as_str()).canonical();
                assert_eq!(json, format!("\"{plain_one}{escaped}{plain_one}{escaped}{escaped}\""));
                assert_eq!(Value::parse(&json), Ok(whole.into()));
            }
        }
    }

    #[test]
    fn takes_objects_apart() {
        let apart = |json: &str| {
            let (mut object, mut out) = (Apart::new(json), Vec::new());
            while let Some(name) = object.name()? {
                out.push(format!("{name}={}", object.text()?));
            }
            Ok::<_, Error>(out.join(" "))
        };
        for (json, members) in [
            (r#" { } "#, ""),
            (r#"{"a":1}"#, "a=1"),
            (r#" {"a" : {"b":[1, "]}\\"] } , "\u0063":null,"d":[{}],"e":"}" } "#, r#"a={"b":[1, "]}\\"] } c=null d=[{}] e="}""#),
            // What isn't JSON is for who reads the member to find, as long as it ends.
            (r#"{"a":{"b" 1 é "\é"}}"#, r#"a={"b" 1 é "\é"}"#),
        ] {
            assert_eq!(apart(json).as_deref(), Ok(members), "{json}");
        }
        for json in
            ["", "1", "[]", "{", "{}1", r#"{"a"}"#, r#"{"a":}"#, r#"{"a":1,}"#, r#"{,"a":1}"#, r#"{"a":1 "b":2}"#, r#"{"a":{"b":1}"#, r#"{"a":{"b}}"#, r#"{"a":["\"#, r#"{"a":nul}"#, r#"{"a":1}}"#]
        {
            assert!(apart(json).is_err(), "{json}");
        }
        let mut object = Apart::new(r#"{"a":{"b":1},"c":[2]}"#);
        assert_eq!((object.name(), object.rest()), (Ok(Some("a".into())), r#"{"b":1},"c":[2]}"#));
        object.take(7);
        assert_eq!((object.name(), object.value(), object.name()), (Ok(Some("c".into())), Ok(vec![2.into()].into()), Ok(None)));
    }

    #[test]
    fn finds_members_by_what_is_before_them() {
        let object = Value::parse(r#"{"":0,"a":"]}\\\"","an":{"b":["}",{}]},"b":[],"c":12,"d":null,"e\\":1,"é":"é\\é","f":{"a":true}}"#).unwrap();
        let text = object.canonical();
        for (name, value) in object.as_object().unwrap() {
            assert_eq!(member(text.as_bytes(), name), (name != "e\\").then_some(value.canonical().as_bytes()), "{name}");
        }
        for (object, name) in [(&text[..], "am"), (&text, "e"), (&text, "ann"), (&text, "true"), ("{}", ""), ("{}", "a")] {
            assert_eq!(member(object.as_bytes(), name), None, "{name}");
        }
        for (text, says) in [(r#""a b""#, Some("a b")), (r#""""#, Some("")), (r#""\\n""#, Some("\\n")), (r#""\"""#, Some("\"")), ("1", None), ("[]", None)] {
            assert_eq!(string(text.as_bytes()).as_deref(), says, "{text}");
        }
    }

    #[test]
    fn refuses_a_member_given_twice() {
        for json in [r#"{"a":1,"a":1}"#, r#"{"a":1,"b":2,"a":1}"#, r#"[{"b":{"c":1,"\u0063":2}}]"#] {
            assert_eq!(Value::parse(json).unwrap_err().message, "a member is given twice", "{json}");
        }
    }

    #[test]
    fn writes_strings_as_jcs_does() {
        assert_eq!(canonical(r#""\u0000\u001F\u007f\b\t\n\f\r\/\ud83e\udd80""#).unwrap(), "\"\\u0000\\u001f\u{7f}\\b\\t\\n\\f\\r/\u{1f980}\"");
    }

    #[test]
    fn takes_integers_however_written() {
        for (json, form) in [("1.0", "1"), ("1e2", "100"), ("-0", "0"), ("9007199254740991", "9007199254740991")] {
            assert_eq!(canonical(json).as_deref(), Some(form), "{json}");
        }
        for json in ["-1", "0.5", "9007199254740992", "1e400", "01", "+1", ".5", "1.", "1e", "-"] {
            assert_eq!(canonical(json), None, "{json}");
        }
    }

    #[test]
    fn refuses_what_is_not_json() {
        for json in ["", "nul", "[1,]", "{,}", "{\"a\"}", "[1] 2", "\"\n\"", "\"\\x\"", "\"\\u12", "\"\\u12é\"", "\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\u0041\"", "\u{feff}1"] {
            assert_eq!(canonical(json), None, "{json}");
        }
        assert!(Value::parse(&"[".repeat(1_000_000)).is_err());
    }

    #[test]
    fn takes_minus_one_only_as_a_direction() {
        assert!(Value::parse_query(r#"{"sort":{"published":-1}}"#).is_ok());
        for json in [r#"{"sort":-1}"#, r#"{"sort":{"a":[-1]}}"#, r#"{"sort":{"a":-2}}"#, r#"{"where":{"sort":{"a":-1}}}"#, r#"[{"sort":{"a":-1}}]"#] {
            assert!(Value::parse_query(json).is_err(), "{json}");
        }
        assert!(Value::parse(r#"{"sort":{"published":-1}}"#).is_err());
    }
}
