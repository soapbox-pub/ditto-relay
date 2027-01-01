//! The keys of the store's tables: how ids, times, values and terms are
//! written so that LMDB's order of bytes is the protocol's order.

use ankh::filter::Scalar;
use ankh::kind::{Deleted, Kind};
use ankh::record::Record;
use ankh::{text, time};
use ring::digest;

/// A CID, packed so that keys sort as the CIDs do as strings, which is how
/// the protocol orders them (08 §5). Base32's letters stand for smaller
/// numbers than its digits, but sort after them, so it isn't the CID's bytes.
pub type IdKey = [u8; 33];

/// What every CID of the one type this version has starts with.
const CID_PREFIX: &str = "bafkrei";
const CID_CHARS: usize = 52;

/// A CID's key. `None` if it's of a type no record held is named by.
pub fn id_key(cid: &str) -> Option<IdKey> {
    let rest = cid.strip_prefix(CID_PREFIX)?;
    if rest.len() != CID_CHARS {
        return None;
    }
    let mut out = [0; 33];
    let (mut held, mut bits, mut at) = (0u32, 0, 0);
    for b in rest.bytes() {
        let rank = match b {
            b'2'..=b'7' => b - b'2',
            b'a'..=b'z' => b - b'a' + 6,
            _ => return None,
        };
        held = held << 5 | u32::from(rank);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[at] = (held >> bits) as u8;
            at += 1;
            held &= (1 << bits) - 1;
        }
    }
    out[at] = (held << (8 - bits)) as u8;
    Some(out)
}

/// The CID of a key.
pub fn id_of(key: &[u8]) -> String {
    let mut out = String::with_capacity(CID_PREFIX.len() + CID_CHARS);
    out.push_str(CID_PREFIX);
    let (mut held, mut bits) = (0u32, 0);
    for &b in key {
        held = held << 8 | u32::from(b);
        bits += 8;
        while bits >= 5 && out.len() < CID_PREFIX.len() + CID_CHARS {
            bits -= 5;
            let rank = (held >> bits & 31) as u8;
            out.push(char::from(if rank < 6 {
                b'2' + rank
            } else {
                b'a' + rank - 6
            }));
            held &= (1 << bits) - 1;
        }
    }
    out
}

/// The first millisecond a timestamp can say, of the year 0.
const YEAR_0: i64 = -62_167_219_200_000;

/// A time in milliseconds, which sorts as it does.
pub fn time_key(ms: i64) -> [u8; 7] {
    let bytes = (ms.saturating_sub(YEAR_0).max(0) as u64).to_be_bytes();
    bytes[1..].try_into().expect("seven bytes")
}

/// What every index entry ends with: a time, the start of the record's id,
/// which breaks ties, and its `meta.seq`, which makes it one record's. The 8
/// bytes of the id decide between any two that nobody searched 2^60 for.
pub const TAIL: usize = 23;

pub fn tail(ms: i64, id: &IdKey, seq: u64) -> [u8; TAIL] {
    let mut out = [0; TAIL];
    out[..7].copy_from_slice(&time_key(ms));
    out[7..15].copy_from_slice(&id[..8]);
    out[15..].copy_from_slice(&seq.to_be_bytes());
    out
}

/// The `meta.seq` that an index entry ends with.
pub fn seq_at_end(key: &[u8]) -> u64 {
    key.last_chunk().map_or(0, |b| u64::from_be_bytes(*b))
}

pub type Hash = [u8; 16];

/// A hash of these parts, each told from the next.
pub fn hash(parts: &[&[u8]]) -> Hash {
    hash_of(parts.iter().map(|part| [*part]))
}

/// The same, of parts that are in pieces.
fn hash_of<'a, const N: usize>(parts: impl Iterator<Item = [&'a [u8]; N]>) -> Hash {
    // Hashing them in one go takes half as long, and they're mostly short.
    let (mut room, mut len) = ([0; 512], 0);
    let mut long = Vec::new();
    let mut put = |bytes: &[u8]| match room.get_mut(len..len + bytes.len()) {
        Some(room) if long.is_empty() => {
            room.copy_from_slice(bytes);
            len += bytes.len();
        }
        _ => {
            if long.is_empty() {
                long.extend(&room[..len]);
            }
            long.extend(bytes);
        }
    };
    for pieces in parts {
        let len = pieces.iter().map(|piece| piece.len()).sum::<usize>();
        put(&(len as u32).to_be_bytes());
        pieces.iter().for_each(|piece| put(piece));
    }
    let all = if long.is_empty() { &room[..len] } else { &long };
    digest::digest(&digest::SHA256, all).as_ref()[..16]
        .try_into()
        .expect("sixteen bytes")
}

/// The first bytes of a hash, for a [header](super::store::Header).
pub fn short(value: &str) -> [u8; 8] {
    hash(&[value.as_bytes()])[..8]
        .try_into()
        .expect("eight bytes")
}

/// What records are looked up by: a value of one of their fields. `kind` is
/// there for a body's paths, which each kind indexes by itself, and for
/// every term of a record that only a filter naming its kind may find
/// (08 §12), so that no other ever comes across it.
pub fn term(kind: Option<&str>, field: &str, value: &[u8]) -> Hash {
    hash(&[kind.unwrap_or_default().as_bytes(), field.as_bytes(), value])
}

/// A value as a term has it.
pub fn scalar_bytes(value: &Scalar) -> Vec<u8> {
    match value {
        Scalar::Bool(b) => vec![b'b', u8::from(*b)],
        Scalar::Integer(n) => [&b"i"[..], &n.to_be_bytes()].concat(),
        Scalar::String(s) => [&b"s"[..], s.as_bytes()].concat(),
    }
}

/// As many bytes of a string as a key has room for: longer ones that start
/// the same are in the order of their times.
const MAX_SORTED: usize = 400;

/// A string, so that no other starts with it but one that continues it.
/// Without `whole`, it's what all that start with it have.
pub fn sorted_str(s: &str, whole: bool) -> Vec<u8> {
    let mut out = vec![2];
    for b in s.bytes() {
        if out.len() >= MAX_SORTED {
            break;
        }
        out.push(b);
        if b == 0 {
            out.push(0xff);
        }
    }
    if whole {
        out.extend([0, 0]);
    }
    out
}

/// A value that can be sorted by: integers, then strings (08 §2.1).
pub fn sorted_value(value: &Scalar) -> Option<Vec<u8>> {
    match value {
        Scalar::Bool(_) => None,
        Scalar::Integer(n) => {
            let mut out = vec![1];
            out.extend((*n as u64 ^ 1 << 63).to_be_bytes());
            Some(out)
        }
        Scalar::String(s) => Some(sorted_str(s, true)),
    }
}

/// The names of the terms that aren't a member's.
pub const ALL: &str = "*";
pub const AUTHOR_KIND: &str = "author+kind";
pub const DELETES: &str = "meta.deletes";
pub const DELETES_ANY: &str = "meta.deletes?";
pub const TEXT: &str = "$text";

pub fn author_kind(author: &str, kind: &str) -> Hash {
    let value = [author.as_bytes(), b" ", kind.as_bytes()];
    hash_of([[&b""[..]; 3], [AUTHOR_KIND.as_bytes(), b"", b""], value].into_iter())
}

/// The table of values in order that a kind's path has for a mode.
pub fn sorted_field(kind: &str, path: &str, mode: &str) -> Hash {
    term(Some(kind), path, mode.as_bytes())
}

/// Whether only a filter that names a kind may find its records.
pub fn is_hidden(kind: &Kind) -> bool {
    kind.readers().is_some() || kind.unlisted().is_some()
}

/// What a record is found by.
#[derive(Default)]
pub struct Terms {
    /// By each value, in every order.
    pub terms: Vec<Hash>,
    /// By each word of its text, in the order of `published` alone.
    pub words: Vec<Hash>,
    /// By values in their order.
    pub sorted: Vec<(Hash, Vec<u8>)>,
}

impl Terms {
    pub fn of(record: &Record, kind: &Kind) -> Terms {
        let mut out = Terms::default();
        let id = kind.id();
        let only = is_hidden(kind).then_some(id);
        if only.is_none() {
            out.terms.push(term(None, ALL, b""));
        }
        out.terms.push(term(None, "kind", id.as_bytes()));
        out.terms.push(author_kind(record.author(), id));
        let object = record.as_object();
        for name in ["author", "key", "slot", "client", "source"] {
            if let Some(value) = object.get(name).and_then(|v| v.as_str()) {
                out.terms.push(term(only, name, value.as_bytes()));
            }
        }
        let deleted = kind.deleted(record);
        if !deleted.is_empty() {
            out.terms.push(term(only, DELETES_ANY, b""));
        }
        for name in &deleted {
            out.terms
                .push(term(only, DELETES, name.as_str().as_bytes()));
        }
        let mut words = std::collections::BTreeSet::new();
        for (path, modes) in kind.indexes() {
            let values = kind.values(record, path);
            for mode in modes {
                match mode.as_str() {
                    "exact" => {
                        for value in values.iter().filter_map(|v| Scalar::of(v)) {
                            out.terms.push(term(Some(id), path, &scalar_bytes(&value)));
                        }
                    }
                    "text" => words.extend(
                        values
                            .iter()
                            .filter_map(|v| v.as_str())
                            .flat_map(text::words),
                    ),
                    "autocomplete" => {
                        let field = sorted_field(id, path, mode);
                        let words: std::collections::BTreeSet<_> = values
                            .iter()
                            .filter_map(|v| v.as_str())
                            .flat_map(text::words)
                            .collect();
                        out.sorted
                            .extend(words.iter().map(|w| (field, sorted_str(w, true))));
                    }
                    "sort" => {
                        let value = values
                            .first()
                            .and_then(|v| Scalar::of(v))
                            .and_then(|v| sorted_value(&v));
                        out.sorted
                            .extend(value.map(|v| (sorted_field(id, path, mode), v)));
                    }
                    _ => {}
                }
            }
        }
        out.words = words
            .iter()
            .map(|w| term(only, TEXT, w.as_bytes()))
            .collect();
        // Words longer than a key has room for may come to the same.
        out.sorted.sort_unstable();
        out.sorted.dedup();
        out
    }
}

/// Who may delete a record: all that its kind's `deleters` name (04 §5).
pub fn deleters<'a>(record: &'a Record, kind: &Kind) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for path in kind.deleters() {
        match path.get(record) {
            Some(ankh::json::Value::String(who)) => out.push(who),
            Some(ankh::json::Value::Array(all)) => {
                out.extend(all.iter().filter_map(|v| v.as_str()))
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// What the store itself finds records by, whoever may read them: those a
/// record deletes, who may delete it or wrote it.
pub fn internal(record: &Record, kind: &Kind) -> Vec<Hash> {
    let mut out = Vec::new();
    for name in kind.deleted(record) {
        out.push(deletes(name.as_str()));
        if let Deleted::Id(name) | Deleted::Address(name) = name {
            out.push(deletes_by(name, record.author()));
        }
    }
    let mut who = deleters(record, kind);
    who.push(record.author());
    who.sort_unstable();
    who.dedup();
    out.extend(who.into_iter().map(involves));
    out
}

pub fn deletes(name: &str) -> Hash {
    hash(&[b"deletes", name.as_bytes()])
}

/// Anyone may name an id or an address, but only some may delete it (04 §5).
pub fn deletes_by(name: &str, author: &str) -> Hash {
    hash(&[b"deletes", name.as_bytes(), author.as_bytes()])
}

pub fn involves(who: &str) -> Hash {
    hash(&[b"involves", who.as_bytes()])
}

pub fn millis(timestamp: &str) -> i64 {
    time::millis(timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_sort_as_strings() {
        let mut ids: Vec<String> = (0..500u32)
            .map(|n| ankh::cid::of_bytes(&n.to_be_bytes()))
            .collect();
        for id in &ids {
            assert_eq!(&id_of(&id_key(id).unwrap()), id);
        }
        ids.sort();
        assert!(ids.windows(2).all(|w| id_key(&w[0]) < id_key(&w[1])));
        assert_eq!(id_key("bafkrei"), None);
        assert_eq!(id_key(&ids[0].to_uppercase()), None);
    }

    #[test]
    fn values_sort() {
        let s = |s: &str| Scalar::String(s.into());
        let values = [
            Scalar::Integer(-5),
            Scalar::Integer(0),
            Scalar::Integer(7),
            s(""),
            s("\0"),
            s("\0a"),
            s("a"),
            s("a\0"),
            s("aa"),
            s("b"),
        ];
        let keys: Vec<_> = values.iter().map(|v| sorted_value(v).unwrap()).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        let times = [
            "0000-01-01T00:00:00.000Z",
            "1969-12-31T23:59:59.999Z",
            "2026-12-14T18:10:00.000Z",
            "9999-12-31T23:59:59.999Z",
        ];
        assert!(
            times
                .windows(2)
                .all(|w| time_key(millis(w[0])) < time_key(millis(w[1])))
        );
    }
}
