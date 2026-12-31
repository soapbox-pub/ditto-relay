//! Queries as URLs (08 §1). There's one for each query.

use crate::json::Value;
use crate::{Error, percent};

/// The longest request target that every relay takes (07 §1.3). Longer queries
/// are sent with `POST`.
pub const MAX_TARGET: usize = 8000;

/// The request target of a query, such as `/query?q=…`. A page's `next` goes in
/// `after` as it is.
pub fn target(path: &str, query: &Value, after: Option<&str>) -> String {
    let mut out = format!("{path}?q={}", percent::encode(&query.canonical(), b""));
    if let Some(after) = after {
        out.push_str("&after=");
        out.push_str(after);
    }
    out
}

/// A query from a URL, and the page it asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub query: Value,
    pub after: Option<String>,
}

/// Reads what follows the `?` of a URL with `q`, refusing any but the one form.
/// Whether what's in it is a query is still to be checked.
pub fn parse(search: &str) -> Result<Parsed, Error> {
    let form = || Error::invalid("not in the one form that a query URL has: q, then optionally after");
    let (q, after) = match search.split_once('&') {
        Some((q, after)) => (q, Some(after.strip_prefix("after=").ok_or_else(form)?)),
        None => (search, None),
    };
    let q = q.strip_prefix("q=").ok_or_else(form)?;
    let text = percent::decode(q, b"").ok_or_else(form)?;
    let after = after.map(cursor).transpose()?;
    let query = Value::parse_query(&text)?;
    if query.canonical() != text {
        return Err(Error::invalid("q isn't in canonical form"));
    }
    Ok(Parsed { query, after })
}

/// A cursor, which is made of unreserved characters, so it's never escaped.
pub fn cursor(after: &str) -> Result<String, Error> {
    if after.is_empty() || percent::encode(after, b"") != after {
        return Err(Error::invalid("a cursor is made of unreserved characters"));
    }
    Ok(after.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_broken_cursors() {
        for search in ["q=%7B%7D&after=", "q=%7B%7D&after=a%2Fb", "q=%7B%7D&after=a/b", "q=%7B%7D&after=a&after=a", "%7B%7D"] {
            assert_eq!(parse(search).unwrap_err().code, "invalid", "{search}");
        }
    }
}
