//! URIs of records and addresses (02 §5.1), and links to them (02 §5.3).

use std::collections::BTreeMap;

use url::{Host, Url};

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
            if name == "relay" {
                add_relay(&mut link.relays, value.into_owned());
            } else {
                link.parameters.entry(name.into_owned()).or_insert(value.into_owned());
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

/// Adds what a link says is a relay to those it has, if it's one that counts. One on loopback is another machine to
/// whoever reads the link.
pub(crate) fn add_relay(relays: &mut Vec<String>, url: String) {
    let on_loopback = || url.starts_with("http:") && Url::parse(&url).is_ok_and(|u| is_loopback(&u));
    if relays.len() < MAX_RELAYS && is_relay_url(&url) && !on_loopback() && !relays.contains(&url) {
        relays.push(url);
    }
}

/// Whether this is a URL in its one form (03 §5.10).
pub fn is_url(url: &str) -> bool {
    parse_url(url).is_some()
}

/// Parses an absolute URL, if it's written in its one form: as the URL
/// Standard serializes it.
pub(crate) fn parse_url(url: &str) -> Option<Url> {
    Url::parse(url).ok().filter(|parsed| parsed.as_str() == url)
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether this is a relay's URL (07 §1.1): an origin and `/`, of `https`, or of
/// `http` on loopback or at a `.onion` address.
pub fn is_relay_url(url: &str) -> bool {
    let may_use_http = |u: &Url| is_loopback(u) || u.domain().is_some_and(|d| d.ends_with(".onion"));
    parse_url(url).is_some_and(|u| {
        let right = u.scheme() == "https" || (u.scheme() == "http" && may_use_http(&u));
        right && url.strip_suffix('/') == Some(&u.origin().ascii_serialization())
    })
}

/// Where a relay's information document is, at its origin (07 §1.2).
pub const INFO_PATH: &str = "/.well-known/ankh/relay.json";

/// Whether this is a `path` that a relay's endpoints may be at (07 §1.2): empty, or
/// segments that each start with `/`.
pub fn is_base_path(path: &str) -> bool {
    let is_segment = |s: &str| !matches!(s, "" | "." | "..") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b));
    path.is_empty() || path.strip_prefix('/').is_some_and(|rest| rest.split('/').all(is_segment))
}

/// The URL that a relay which is on Nostr too has there (07 §5.2).
pub fn nostr_url(relay: &str) -> Option<String> {
    is_relay_url(relay).then(|| format!("ws{}", &relay["http".len()..]))
}

/// The URL of the Ankh relay that a Nostr relay's NIP-11 document says is at the
/// same host, if there can be one (07 §5.2). It's only a hint: Ankh's own document there counts.
pub fn ankh_url(nostr: &str) -> Option<String> {
    // People and apps write Nostr's URLs in many forms.
    let parsed = Url::parse(nostr).ok().filter(|u| matches!(u.scheme(), "ws" | "wss"))?;
    let relay = Url::parse(&format!("http{}", &parsed.as_str()["ws".len()..])).ok()?;
    is_relay_url(relay.as_str()).then(|| relay.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls_have_one_form() {
        for url in [
            "https://relay.example.com/", "https://relay.example.com:8443/", "https://127.0.0.1/", "http://localhost:8080/", "http://127.0.0.1:1/", "http://[::1]/",
            "http://relay7example.onion/",
        ] {
            assert!(is_relay_url(url), "{url}");
        }
        for url in [
            "http://relay.example.com/", "https://relay.example.com", "https://example.com/ankh", "https://example.com/ankh/", "https://Relay.example.com/",
            "https://relay.example.com:443/", "https://me@relay.example.com/", "https://relay.example.com/?a", "https://relay.example.com/#a", "https://example.com/a/..",
            "relay.example.com", "wss://relay.example.com/", "http://localhost.example.com/", "http://onion.example.com/", "http://relay.onion.example.com/",
        ] {
            assert!(!is_relay_url(url), "{url}");
        }
    }

    #[test]
    fn base_paths_are_whole_segments() {
        for path in ["", "/ankh", "/a/b-c_d.e~f", "/...", "/.well-known"] {
            assert!(is_base_path(path), "{path}");
        }
        for path in ["/", "ankh", "/ankh/", "//ankh", "/a//b", "/.", "/a/..", "/a b", "/a%20b", "/é", "/a?b"] {
            assert!(!is_base_path(path), "{path}");
        }
    }

    #[test]
    fn links_name_relays_that_others_can_reach() {
        let link = |relay: &str| Link::parse(&format!("ankh:did:null:null?relay={relay}")).unwrap().relays;
        assert_eq!(link("http://relay7example.onion/"), ["http://relay7example.onion/"]);
        assert!(link("http://localhost:8080/").is_empty());
    }

    #[test]
    fn urls_have_one_form() {
        for url in ["https://a.example/b?c#d", "wss://a.example/", "https://a.example/", "https://a.example/?q", "ankh:did:null:null", "did:web:a.example", "nostr:npub1", "https://me@a.example/", "file:///", "x://a.example/"] {
            assert!(is_url(url), "{url}");
        }
        for url in ["https://a.example", "wss://a.example", "HTTPS://a.example/", "a.example", "/b", "https://a.example/a/../b", " https://a.example/b", "https://é.example/b"] {
            assert!(!is_url(url), "{url}");
        }
    }
}
