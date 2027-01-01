//! Keys as strings (05 §5), and the identities made of them (01 §1).

use data_encoding::BASE64URL_NOPAD;
use zeroize::Zeroizing;

use crate::cid;
use crate::json::{self, Value};
use crate::varint;

/// The author of records that nobody signs (01 §1.1).
pub const NOBODY: &str = "did:null:null";

/// The types of key that this version supports (05 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// SLH-DSA-SHA2-128s, for root keys.
    SlhDsa,
    /// Falcon-512, round 3, for signing keys.
    Falcon,
    /// ML-KEM-1024, for encryption keys.
    MlKem,
    /// ChaCha20-Poly1305, for files' secrets.
    ChaCha,
}

impl Algorithm {
    const ALL: [Self; 4] = [Self::SlhDsa, Self::Falcon, Self::MlKem, Self::ChaCha];

    /// Its multicodec.
    pub fn code(self) -> u64 {
        match self {
            Self::SlhDsa => 0x1220,
            Self::Falcon => 0x1230,
            Self::MlKem => 0x120d,
            Self::ChaCha => 0xa000,
        }
    }

    /// Its multicodec's name.
    pub fn name(self) -> &'static str {
        match self {
            Self::SlhDsa => "slhdsa-sha2-128s-pub",
            Self::Falcon => "falcon-512-pub",
            Self::MlKem => "mlkem-1024-pub",
            Self::ChaCha => "chacha20-poly1305",
        }
    }

    /// How many bytes a key has.
    pub fn key_len(self) -> usize {
        match self {
            Self::SlhDsa | Self::ChaCha => 32,
            Self::Falcon => 897,
            Self::MlKem => 1568,
        }
    }
}

/// The types of private key that software moves (05 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivateAlgorithm {
    /// Falcon-512's, as its specification encodes it.
    Falcon,
    /// ML-KEM-1024's seed, d ‖ z.
    MlKem,
}

impl PrivateAlgorithm {
    /// Its multicodec.
    fn code(self) -> u64 {
        match self {
            // Not registered yet.
            Self::Falcon => 0x132e,
            Self::MlKem => 0x132d,
        }
    }

    fn of(code: u64) -> Option<Self> {
        [Self::Falcon, Self::MlKem].into_iter().find(|a| a.code() == code)
    }

    /// How many bytes a key has.
    fn key_len(self) -> usize {
        match self {
            Self::Falcon => 1281,
            Self::MlKem => 64,
        }
    }
}

/// What's given as a private key.
pub(crate) enum PrivateKey {
    Supported { algorithm: PrivateAlgorithm, bytes: Zeroizing<Vec<u8>> },
    /// A well-formed key of a type that this version doesn't know, so it can't say whether it's private.
    Unknown,
}

impl PrivateKey {
    /// Parses a private key. `None` if it's malformed, or a public key or a file's.
    pub(crate) fn parse(key: &str) -> Option<Self> {
        let (base58, all) = decode(key)?;
        let (code, bytes) = varint::decode(&all)?;
        if let Some(algorithm) = PrivateAlgorithm::of(code) {
            let right = !base58 && bytes.len() == algorithm.key_len();
            return right.then(|| PrivateKey::Supported { algorithm, bytes: Zeroizing::new(bytes.to_vec()) });
        }
        matches!(Key::parse(key)?, Key::Unsupported { .. }).then_some(PrivateKey::Unknown)
    }

    /// Writes a private key of this type.
    pub(crate) fn format(algorithm: PrivateAlgorithm, bytes: &[u8]) -> Zeroizing<String> {
        debug_assert_eq!(bytes.len(), algorithm.key_len());
        let all = Zeroizing::new([&varint::encode(algorithm.code()), bytes].concat());
        let mut out = Zeroizing::new(String::with_capacity(1 + BASE64URL_NOPAD.encode_len(all.len())));
        out.push('u');
        BASE64URL_NOPAD.encode_append(&all, &mut out);
        out
    }
}

const MAX: usize = 4096;
const MAX_BASE58: usize = 256;

/// The bytes that a key is written as, and whether that's in base58.
fn decode(key: &str) -> Option<(bool, Zeroizing<Vec<u8>>)> {
    if let Some(rest) = key.strip_prefix('u') {
        if rest.len() > (MAX + varint::MAX_BYTES) * 4 / 3 + 1 {
            return None;
        }
        return Some((false, Zeroizing::new(BASE64URL_NOPAD.decode(rest.as_bytes()).ok()?)));
    }
    let rest = key.strip_prefix('z')?;
    // Decoding base58 takes time by the square of its length.
    if rest.len() > (MAX_BASE58 + varint::MAX_BYTES) * 14 / 10 {
        return None;
    }
    Some((true, Zeroizing::new(bs58::decode(rest).into_vec().ok()?)))
}

/// A well-formed key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Supported { algorithm: Algorithm, bytes: Vec<u8> },
    /// Of a type that a later version may support, by its multicodec.
    Unsupported { code: u64, bytes: Vec<u8> },
}

impl Key {
    /// Parses a key, of any type, if it's well-formed. A private one never is (05 §5.1).
    pub fn parse(key: &str) -> Option<Self> {
        let (base58, all) = decode(key)?;
        let (code, bytes) = varint::decode(&all)?;
        if PrivateAlgorithm::of(code).is_some() {
            return None;
        }
        let bytes = bytes.to_vec();
        if let Some(algorithm) = Algorithm::ALL.into_iter().find(|a| a.code() == code) {
            let right = !base58 && bytes.len() == algorithm.key_len();
            return right.then_some(Key::Supported { algorithm, bytes });
        }
        let max = if base58 { MAX_BASE58 } else { MAX };
        (1..=max).contains(&bytes.len()).then_some(Key::Unsupported { code, bytes })
    }

    /// The bytes of a key of this type. `None` if it's of another, or malformed.
    pub fn bytes_of(key: &str, algorithm: Algorithm) -> Option<Vec<u8>> {
        match Key::parse(key)? {
            Key::Supported { algorithm: a, bytes } if a == algorithm => Some(bytes),
            _ => None,
        }
    }

    /// Its type's name, if this version supports it.
    pub fn type_name(&self) -> Option<&'static str> {
        match self {
            Key::Supported { algorithm, .. } => Some(algorithm.name()),
            Key::Unsupported { .. } => None,
        }
    }
}

/// Writes a key of this type.
pub(crate) fn format(algorithm: Algorithm, bytes: &[u8]) -> String {
    debug_assert_eq!(bytes.len(), algorithm.key_len());
    let mut all = varint::encode(algorithm.code());
    all.extend(bytes);
    format!("u{}", BASE64URL_NOPAD.encode(&all))
}

/// A key's name: a CID that says whose it is and what it is, with its limits if
/// it has any (01 §4).
pub fn name(author: &str, key: &str, allow: Option<&Value>) -> String {
    // The canonical form of `{"author": …, "body": {"allow": …, "publicKey": …}}`.
    let mut out = String::with_capacity(2 * json::ROOM);
    out.push('{');
    json::write_member("author", &author.into(), &mut out);
    out.push_str(r#","body":{"#);
    if let Some(allow) = allow {
        json::write_member("allow", allow, &mut out);
        out.push(',');
    }
    json::write_member("publicKey", &key.into(), &mut out);
    out.push_str("}}");
    cid::of_bytes(out.as_bytes())
}

/// A well-formed identity: a DID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity<'a> {
    pub method: &'a str,
    pub id: &'a str,
}

impl<'a> Identity<'a> {
    /// Parses an identity, of any method, if it's well-formed.
    pub fn parse(identity: &'a str) -> Option<Self> {
        if identity.len() > 256 {
            return None;
        }
        let (method, id) = identity.strip_prefix("did:")?.split_once(':')?;
        if method.is_empty() || !method.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9')) {
            return None;
        }
        if id.is_empty() || id.ends_with(':') || !is_did_id(id.as_bytes()) {
            return None;
        }
        if method == "key" {
            Key::parse(id)?;
        }
        Some(Identity { method, id })
    }

    /// Whether this version can check who it is.
    pub fn is_supported(&self) -> bool {
        self.root().is_some() || (self.method, self.id) == ("null", "null")
    }

    /// Its root key, as a string, if it has one that this version supports.
    pub fn root(&self) -> Option<&'a str> {
        (self.method == "key" && Key::bytes_of(self.id, Algorithm::SlhDsa).is_some()).then_some(self.id)
    }
}

/// Letters, digits, `.-_:` and `%XX`.
fn is_did_id(mut id: &[u8]) -> bool {
    loop {
        id = match id {
            [] => return true,
            [b'%', a, b, rest @ ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => rest,
            [b, rest @ ..] if b.is_ascii_alphanumeric() || b".-_:".contains(b) => rest,
            _ => return false,
        };
    }
}
