//! Keys as strings (05 §5), and the identities made of them (01 §1).

use data_encoding::BASE64URL_NOPAD;

use crate::cid;
use crate::json::{Object, Value};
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

/// A well-formed key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Supported { algorithm: Algorithm, bytes: Vec<u8> },
    /// Of a type that a later version may support, by its multicodec.
    Unsupported { code: u64, bytes: Vec<u8> },
}

impl Key {
    /// Parses a key, of any type, if it's well-formed.
    pub fn parse(key: &str) -> Option<Self> {
        const MAX: usize = 4096;
        const MAX_BASE58: usize = 256;
        let (base58, all) = if let Some(rest) = key.strip_prefix('u') {
            if rest.len() > (MAX + varint::MAX_BYTES) * 4 / 3 + 1 {
                return None;
            }
            (false, BASE64URL_NOPAD.decode(rest.as_bytes()).ok()?)
        } else {
            let rest = key.strip_prefix('z')?;
            // Decoding base58 takes time by the square of its length.
            if rest.len() > (MAX_BASE58 + varint::MAX_BYTES) * 14 / 10 {
                return None;
            }
            (true, bs58::decode(rest).into_vec().ok()?)
        };
        let (code, bytes) = varint::decode(&all)?;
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
    let mut body = Object::from([("publicKey".to_owned(), key.into())]);
    if let Some(allow) = allow {
        body.insert("allow".to_owned(), allow.clone());
    }
    cid::of(&Value::Object(Object::from([("author".to_owned(), author.into()), ("body".to_owned(), Value::Object(body))])))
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
