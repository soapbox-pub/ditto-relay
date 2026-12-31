//! URIs of records and addresses (02 §5.1), and links to them (02 §5.3).

use std::collections::BTreeMap;

use url::Url;

use crate::key::Identity;
use crate::{cid, percent};

/// What a URI leaves as it is in a slot, besides letters, digits and `-._~`.
const SLOT: &[u8] = b":";

/// The most bytes that a slot has in UTF-8 (02 §2.5).
pub const MAX_SLOT: usize = 512;

/// The most relays that a link may have.
const MAX_RELAYS: usize = 4;

/// Where an addressable record is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub author: String,
    pub kind: String,
    pub slot: String,
}

impl Address {
    /// Parses an address in its one form, of supported types or not.
    pub fn parse(uri: &str) -> Option<Self> {
        let mut segments = uri.strip_prefix("ankh:")?.split('/');
        let (author, kind, slot) = (segments.next()?, segments.next()?, segments.next()?);
        (segments.next().is_none() && Identity::parse(author).is_some() && cid::is_well_formed(kind)).then_some(())?;
        let slot = percent::decode(slot, SLOT).filter(|s| s.len() <= MAX_SLOT)?;
        Some(Address { author: author.to_owned(), kind: kind.to_owned(), slot })
    }

    /// Writes the address.
    pub fn format(&self) -> String {
        address(&self.author, &self.kind, &self.slot)
    }
}

/// Writes the address of what's at a slot.
pub fn address(author: &str, kind: &str, slot: &str) -> String {
    format!("ankh:{author}/{kind}/{}", percent::encode(slot, SLOT))
}

/// What a regular record's URI says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordUri {
    pub author: String,
    pub id: String,
}

impl RecordUri {
    /// Parses a regular record's URI in its one form, of supported types or not.
    pub fn parse(uri: &str) -> Option<Self> {
        let (author, id) = uri.strip_prefix("ankh:")?.split_once('/')?;
        (Identity::parse(author).is_some() && cid::is_well_formed(id)).then(|| RecordUri { author: author.to_owned(), id: id.to_owned() })
    }

    /// Writes the URI.
    pub fn format(&self) -> String {
        format!("ankh:{}/{}", self.author, self.id)
    }
}

/// What a link from outside Ankh says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// A record's URI, an address, or an identity.
    pub uri: String,
    /// Relays to find it on, which are only hints: a client must not connect to
    /// them until the user opens the link.
    pub relays: Vec<String>,
    /// The parameters but `relay`, for those who know them.
    pub parameters: BTreeMap<String, String>,
}

impl Link {
    /// Parses a link.
    pub fn parse(link: &str) -> Option<Self> {
        let link = link.split('#').next()?;
        let (uri, query) = link.split_once('?').unwrap_or((link, ""));
        let did = uri.strip_prefix("ankh:")?;
        let uri = if Identity::parse(did).is_some() {
            did
        } else {
            (Address::parse(uri).is_some() || RecordUri::parse(uri).is_some()).then_some(uri)?
        };
        let mut link = Link { uri: uri.to_owned(), relays: Vec::new(), parameters: BTreeMap::new() };
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if name != "relay" {
                link.parameters.entry(name.into_owned()).or_insert(value.into_owned());
            } else if link.relays.len() < MAX_RELAYS && is_relay_url(&value) && link.relays.iter().all(|r| *r != value) {
                link.relays.push(value.into_owned());
            }
        }
        Some(link)
    }

    /// Writes the link, whose parameters may be escaped more than they need.
    pub fn format(&self) -> String {
        let scheme = if self.uri.starts_with("did:") { "ankh:" } else { "" };
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.extend_pairs(self.relays.iter().map(|r| ("relay", r)));
        query.extend_pairs(&self.parameters);
        let query = query.finish();
        let mark = if query.is_empty() { "" } else { "?" };
        format!("{scheme}{}{mark}{query}", self.uri)
    }
}

/// Whether this is a URL in its one form (03 §5.10).
pub fn is_url(url: &str) -> bool {
    parse_url(url).is_some()
}

/// Parses an absolute URL, if it's written in its one form: as the URL
/// Standard serializes it, but without the `/` after an origin alone.
pub(crate) fn parse_url(url: &str) -> Option<Url> {
    let parsed = Url::parse(url).ok()?;
    let form = parsed.as_str();
    let origin = form.strip_suffix('/').filter(|o| parsed.origin().is_tuple() && *o == parsed.origin().ascii_serialization());
    (url == origin.unwrap_or(form)).then_some(parsed)
}

/// Whether this is a relay's base URL (07 §1.1).
pub fn is_relay_url(url: &str) -> bool {
    parse_url(url).is_some_and(|u| u.scheme() == "https" && u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none())
        && !url.ends_with('/')
}

/// The URL that a relay which is on Nostr too has there (07 §5.2).
pub fn nostr_url(relay: &str) -> Option<String> {
    is_relay_url(relay).then(|| format!("wss{}", &relay["https".len()..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls_have_one_form() {
        for url in ["https://relay.example.com", "https://relay.example.com:8443", "https://example.com/ankh"] {
            assert!(is_relay_url(url), "{url}");
        }
        for url in [
            "http://relay.example.com", "https://relay.example.com/", "https://example.com/ankh/", "https://Relay.example.com", "https://relay.example.com:443",
            "https://me@relay.example.com", "https://relay.example.com?a", "https://relay.example.com#a", "https://example.com/a/../ankh", "relay.example.com",
        ] {
            assert!(!is_relay_url(url), "{url}");
        }
    }

    #[test]
    fn urls_have_one_form() {
        for url in ["https://a.example/b?c#d", "wss://a.example", "https://a.example/?q", "ankh:did:null:null", "did:web:a.example", "nostr:npub1", "https://me@a.example/", "file:///", "x://a.example/"] {
            assert!(is_url(url), "{url}");
        }
        for url in ["https://a.example/", "HTTPS://a.example", "a.example", "/b", "https://a.example/a/../b", " https://a.example/b", "https://é.example/b"] {
            assert!(!is_url(url), "{url}");
        }
    }
}
