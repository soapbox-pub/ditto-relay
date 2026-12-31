//! JSON as Ankh takes it, and its canonical form (05 §1).
//!
//! A parser of its own, as general ones let through what Ankh must refuse: a
//! member given twice, and numbers that aren't integers from 0 to 2^53 - 1.

use std::collections::BTreeMap;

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

/// The members of an object. Canonical order is worked out when it's written.
pub type Object = BTreeMap<String, Value>;

/// A JSON value.
#[derive(Clone, Debug, PartialEq, Eq)]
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
        Parser::new(json, false).document()
    }

    /// Parses a query, in whose `sort` a direction may be -1 (08 §1).
    pub fn parse_query(json: &str) -> Result<Self, Error> {
        Parser::new(json, true).document()
    }

    /// The canonical form, `C(x)`: JCS (RFC 8785).
    pub fn canonical(&self) -> String {
        let mut out = String::new();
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
            Value::Integer(n) => out.push_str(&n.to_string()),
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
            Value::Object(members) => write_members(members, out),
        }
    }
}

/// The canonical form of an object.
pub(crate) fn write_object(members: &Object) -> String {
    let mut out = String::new();
    write_members(members, &mut out);
    out
}

fn write_members(members: &Object, out: &mut String) {
    // JCS sorts by UTF-16 code units, which for characters past
    // U+FFFF isn't the order of UTF-8 bytes.
    let mut sorted: Vec<_> = members.iter().collect();
    sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    out.push('{');
    for (i, (name, value)) in sorted.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_string(name, out);
        out.push(':');
        value.write(out);
    }
    out.push('}');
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

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
    /// Whether this is a query, whose `sort` takes -1.
    query: bool,
    /// Whether what's being read is the value of a query's own `sort`.
    in_sort: bool,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, query: bool) -> Self {
        Parser { text, at: 0, depth: 0, query, in_sort: false }
    }

    fn document(mut self) -> Result<Value, Error> {
        let value = self.value()?;
        self.space();
        if self.at < self.text.len() {
            return Err(not_json());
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

    fn expect(&mut self, byte: u8) -> Result<(), Error> {
        if self.take(byte) { Ok(()) } else { Err(not_json()) }
    }

    fn word(&mut self, word: &str, value: Value) -> Result<Value, Error> {
        if !self.text[self.at..].starts_with(word) {
            return Err(not_json());
        }
        self.at += word.len();
        Ok(value)
    }

    fn value(&mut self) -> Result<Value, Error> {
        self.space();
        match self.peek() {
            Some(b'n') => self.word("null", Value::Null),
            Some(b't') => self.word("true", Value::Bool(true)),
            Some(b'f') => self.word("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => self.nested(Self::array),
            Some(b'{') => self.nested(Self::object),
            _ => Err(not_json()),
        }
    }

    fn nested(&mut self, read: fn(&mut Self) -> Result<Value, Error>) -> Result<Value, Error> {
        self.at += 1;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::invalid("nested too deep"));
        }
        let value = read(self)?;
        self.depth -= 1;
        Ok(value)
    }

    fn array(&mut self) -> Result<Value, Error> {
        let mut items = Vec::new();
        self.space();
        if self.take(b']') {
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.space();
            if self.take(b']') {
                return Ok(Value::Array(items));
            }
            self.expect(b',')?;
        }
    }

    fn object(&mut self) -> Result<Value, Error> {
        let mut members = Object::new();
        self.space();
        if self.take(b'}') {
            return Ok(Value::Object(members));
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
            if members.insert(name, value).is_some() {
                return Err(Error::invalid("a member is given twice"));
            }
            self.space();
            if self.take(b'}') {
                return Ok(Value::Object(members));
            }
            self.expect(b',')?;
        }
    }

    fn digits(&mut self) -> Result<(), Error> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == start { Err(not_json()) } else { Ok(()) }
    }

    /// A number. JCS is of the values that IEEE 754 doubles have, however
    /// they're written, so `1.0` and `1e0` are 1, and `-0` is 0.
    fn number(&mut self) -> Result<Value, Error> {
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
        let n: f64 = self.text[start..self.at].parse().map_err(|_| not_json())?;
        let direction = n == -1.0 && self.in_sort && self.depth == 2;
        if n.fract() == 0.0 && n <= MAX_INTEGER as f64 && (n >= 0.0 || direction) {
            Ok(Value::Integer(n as i64))
        } else {
            Err(Error::invalid("numbers must be integers from 0 to 2^53-1"))
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            let c = rest.chars().next().ok_or_else(not_json)?;
            self.at += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\\' => out.push(self.escape()?),
                c if c < ' ' => return Err(not_json()),
                c => out.push(c),
            }
        }
    }

    fn escape(&mut self) -> Result<char, Error> {
        let byte = self.peek().ok_or_else(not_json)?;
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
            _ => return Err(not_json()),
        })
    }

    fn unicode(&mut self) -> Result<char, Error> {
        let lone = || Error::invalid("lone surrogate");
        let first = self.hex4()?;
        let code = match first {
            0xd800..=0xdbff => {
                if !(self.take(b'\\') && self.take(b'u')) {
                    return Err(lone());
                }
                let second = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return Err(lone());
                }
                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            }
            _ => first,
        };
        char::from_u32(code).ok_or_else(lone)
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let digits = self.text.as_bytes().get(self.at..self.at + 4).ok_or_else(not_json)?;
        let mut code = 0;
        for &d in digits {
            code = code * 16 + (d as char).to_digit(16).ok_or_else(not_json)?;
        }
        self.at += 4;
        Ok(code)
    }
}

fn not_json() -> Error {
    Error::invalid("not JSON")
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
