//! Hashes and the CIDs that name things by them (05 §2).

use data_encoding::{Encoding, Specification};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

use crate::json::Value;
use crate::varint;

const RAW: u64 = 0x55;
const JSON: u64 = 0x0200;
const SHA2_256: u64 = 0x12;
const SHA3_256: u64 = 0x16;

/// Lowercase base32 without padding. It refuses stray low bits.
static BASE32: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding().expect("a valid alphabet")
});

/// `H`: SHA-256.
pub fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The CID of these bytes.
pub fn of_bytes(bytes: &[u8]) -> String {
    of_hash(&hash(bytes))
}

/// The CID of the bytes whose SHA-256 this is.
pub fn of_hash(hash: &[u8; 32]) -> String {
    let mut cid = vec![0x01, RAW as u8, SHA2_256 as u8, 32];
    cid.extend(hash);
    format!("b{}", BASE32.encode(&cid))
}

/// The CID of a value's canonical form.
pub fn of(value: &Value) -> String {
    of_bytes(value.canonical().as_bytes())
}

/// `D(x; m...)`: the CID of an object without these members.
pub fn without(object: &crate::json::Object, members: &[&str]) -> String {
    let kept = object.iter().filter(|(name, _)| !members.contains(&name.as_str()));
    of(&Value::Object(kept.map(|(k, v)| (k.clone(), v.clone())).collect()))
}

/// What a well-formed CID says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cid {
    codec: u64,
    function: u64,
    digest: Vec<u8>,
    bytes: Vec<u8>,
}

impl Cid {
    /// Parses a CID, of any type, if it's well-formed.
    pub fn parse(cid: &str) -> Option<Self> {
        // The most a CID can be: three varints of 9 bytes, the version and 64 bytes of hash.
        if cid.len() > 1 + (1 + 3 * varint::MAX_BYTES + 64) * 8 / 5 + 1 {
            return None;
        }
        let bytes = BASE32.decode(cid.strip_prefix('b')?.as_bytes()).ok()?;
        let rest = bytes.strip_prefix(&[0x01])?;
        let (codec, rest) = varint::decode(rest)?;
        let (function, rest) = varint::decode(rest)?;
        let (length, digest) = varint::decode(rest)?;
        if !(1..=64).contains(&length) || digest.len() as u64 != length {
            return None;
        }
        let digest = digest.to_vec();
        Some(Cid { codec, function, digest, bytes })
    }

    /// Whether it's of the type that this version supports, `raw/sha2-256`.
    pub fn is_supported(&self) -> bool {
        (self.codec, self.function, self.digest.len()) == (RAW, SHA2_256, 32)
    }

    /// Its type, such as `raw/sha2-256`, if its codes have names here.
    pub fn type_name(&self) -> Option<String> {
        let codec = match self.codec {
            RAW => "raw",
            JSON => "json",
            _ => return None,
        };
        let function = match self.function {
            SHA2_256 => "sha2-256",
            SHA3_256 => "sha3-256",
            _ => return None,
        };
        match self.digest.len() {
            32 => Some(format!("{codec}/{function}")),
            n @ 1..32 => Some(format!("{codec}/{function}/{n}")),
            _ => None,
        }
    }

    /// Its bytes, which are what signatures are over (05 §6).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The hash in it.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }
}

/// Whether this is a well-formed CID, of any type.
pub fn is_well_formed(cid: &str) -> bool {
    Cid::parse(cid).is_some()
}

/// Whether this is a CID of the type that this version supports.
pub fn is_supported(cid: &str) -> bool {
    Cid::parse(cid).is_some_and(|c| c.is_supported())
}
