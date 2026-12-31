//! Who a request is from (09).

use data_encoding::BASE64URL_NOPAD;

use crate::json::Value;
use crate::kind::{AUTH, Kind, protocol};
use crate::record::{KeyState, Record};
use crate::{Error, cid, time};

/// How far ahead of a relay's or a service's clock a record's time may be, in milliseconds (07 §2, 09 §3).
pub const MAX_AHEAD: i64 = 10 * 60 * 1000;

/// A request that a token came with.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The path and query of the request's URL, as it was sent (09 §4).
    pub target: &'a str,
    /// The kind of what it does, if the service names what it does (09 §8).
    pub operation: Option<&'a str>,
}

/// The record in an `Authorization` header (09 §2), whose form alone is checked. Not signed by its author's
/// key yet, so not to be gone by.
#[derive(Clone, Debug)]
pub struct Token(Record);

fn refused(why: &str) -> Error {
    Error::new("auth-required", why)
}

/// The kind of a service's operation (09 §8).
pub fn operation(name: &str) -> String {
    let body = Value::from([("type", "object".into()), ("fields", Value::from([]))]);
    cid::of(&Value::from([("name", name.into()), ("body", body)]))
}

impl Token {
    pub fn parse(header: &str) -> Result<Self, Error> {
        let (scheme, token) = header.trim().split_once(' ').ok_or_else(|| refused("Authorization is Ankh and a token"))?;
        if !scheme.eq_ignore_ascii_case("Ankh") {
            return Err(refused("Authorization is Ankh and a token"));
        }
        let json = BASE64URL_NOPAD.decode(token.trim_start().as_bytes()).ok().and_then(|bytes| String::from_utf8(bytes).ok()).ok_or_else(|| refused("the token isn't base64url of JSON"))?;
        let record = Value::parse(&json).and_then(Record::parse).map_err(|e| refused(&format!("the token isn't a record: {}", e.message)))?;
        // One of another kind may have been signed for something else, and be where anyone can take it.
        if record.kind() != AUTH {
            return Err(refused("the token isn't a record of kind auth"));
        }
        Ok(Token(record))
    }

    pub fn record(&self) -> &Record {
        &self.0
    }

    fn text(&self, name: &str) -> &str {
        self.0.body().get(name).and_then(Value::as_str).unwrap_or_default()
    }

    /// Checks all of it but `cid` of `request` (09 §3): see [`Token::is_of_body`]. `url` is the service's own, an origin and `/`,
    /// and `key` what it has of the key that the record names, if anything.
    pub fn check(&self, url: &str, request: Request, key: Option<&KeyState>, now: i64) -> Result<(), Error> {
        let record = &self.0;
        // What costs least first.
        let kind: &Kind = protocol().iter().find(|k| k.id() == AUTH).expect("it's one of them");
        record.check_kind(&|id| protocol().iter().find(|k| k.id() == id).cloned()).map_err(|e| refused(&e.message))?;
        self.check_time(url, request, now)?;
        record.verify(kind, key).map_err(|e| if e.code == "key-missing" { e } else { refused(&e.message) })?;
        key.map_or(Ok(()), |key| key.takes(record.time()))?;
        self.check_operation(request)
    }

    /// Checks again a token that [`Token::check`] took before, for another request: all that isn't the same for
    /// each. The service must forget those of a key that it hears is revoked.
    pub fn check_again(&self, url: &str, request: Request, now: i64) -> Result<(), Error> {
        self.check_time(url, request, now)?;
        self.check_operation(request)
    }

    fn check_time(&self, url: &str, request: Request, now: i64) -> Result<(), Error> {
        if self.text("url") != url {
            return Err(refused("the token is for another service"));
        }
        if self.0.expires().unwrap_or_default() <= time::timestamp(now).as_str() {
            return Err(refused("the token has expired"));
        }
        if time::millis(self.0.published()) - now > MAX_AHEAD {
            return Err(refused("the token is from more than ten minutes from now"));
        }
        let Some(bound) = self.0.body().get("request") else { return Ok(()) };
        let is = |name: &str, value: &str| bound.get(name).and_then(Value::as_str) == Some(value);
        if is("method", request.method) && is("target", request.target) { Ok(()) } else { Err(refused("the token is for another request")) }
    }

    fn check_operation(&self, request: Request) -> Result<(), Error> {
        match self.0.body().get("kinds").and_then(Value::as_array) {
            Some(kinds) if !request.operation.is_some_and(|o| kinds.iter().any(|k| k.as_str() == Some(o))) => Err(Error::new("restricted", "the token is for something else")),
            _ => Ok(()),
        }
    }

    /// Whether the request's body is the one it's for, if it's for one request (09 §4). It's the body before
    /// any `Content-Encoding`, or empty if there's none.
    pub fn is_of_body(&self, body: &[u8]) -> bool {
        self.is_of_cid((!body.is_empty()).then(|| cid::of_bytes(body)).as_deref())
    }

    /// As [`Token::is_of_body`], of a body with this CID, or an empty one.
    pub fn is_of_cid(&self, body: Option<&str>) -> bool {
        self.0.body().get("request").is_none_or(|r| r.get("cid").and_then(Value::as_str) == body)
    }
}
