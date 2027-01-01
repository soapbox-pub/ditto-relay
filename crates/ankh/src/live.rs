//! Live channels (15), as much as a relay knows of them: what goes over the wire (15 §6.1), as bytes.
//!
//! Nothing here is secret. What those in a channel agree on among themselves (15 §4), and what they say, is
//! in [`Sent::sealed`], which a relay can't read.

use std::sync::{Arc, LazyLock};

use crate::json::Value;
use crate::kind::Kind;

/// The kind `live-hello` (15 §4.1).
pub const HELLO: &str = "bafkreiekrjg6rkpqkvys2t3pk3qtjnshrrvx23pxyi4wovlo5nvys7agom";

/// What those in a channel show each other, to agree on keys. It's one of the protocol's own, if it stays:
/// until then it's apart from [`protocol`](crate::kind::protocol).
pub fn hello() -> &'static Arc<Kind> {
    static KIND: LazyLock<Arc<Kind>> = LazyLock::new(|| {
        let definition = Value::parse(include_str!("live-hello.json")).expect("it's JSON");
        Arc::new(Kind::parse(&definition).expect("it's valid"))
    });
    &KIND
}

/// The largest message, either way.
pub const MAX_MESSAGE: usize = 1_048_576;
/// The largest in [`KEYS_LANE`].
pub const MAX_STEP: usize = 16_384;
/// The lane that people agree on keys in (15 §4).
pub const KEYS_LANE: u8 = 0;
pub const MAX_LANE: u8 = 64;
/// What may be lost has a priority of at most this, which is kept the longest.
pub const MAX_PRIORITY: u8 = 7;
/// How many people a message can name.
pub const MAX_NAMED: usize = 255;
/// The highest number that someone in a channel can have: each is given once (15 §3).
pub const MAX_NUMBER: u16 = u16::MAX;

// The first byte of each message.
const JOIN: u8 = 1;
const WELCOME: u8 = 1;
const RELIABLE: u8 = 2;
const LOSSY: u8 = 3;
const JOINED: u8 = 4;
const LEFT: u8 = 5;
const REFUSED: u8 = 6;

/// What names a channel to its relay (15 §2).
pub type Locator = [u8; 32];

/// How something is sent, and passed on (15 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// All of it arrives, in the order of its lane.
    Reliable { lane: u8 },
    /// It may be lost, what has the lowest priority first.
    Lossy { priority: u8 },
}

/// A participant's first message: which channel to join, and what an `Authorization` header would have, or nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Join<'a> {
    pub locator: &'a Locator,
    pub token: &'a [u8],
}

/// Every other message of a participant: what the relay is to pass on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent<'a> {
    pub way: Way,
    /// Their numbers, two bytes each.
    named: &'a [[u8; 2]],
    pub sealed: &'a [u8],
}

impl Sent<'_> {
    /// Whether it's to everyone who's there.
    pub fn is_to_all(&self) -> bool {
        self.named.is_empty()
    }

    /// Whom it names.
    pub fn named(&self) -> impl ExactSizeIterator<Item = u16> {
        self.named.iter().map(|n| u16::from_be_bytes(*n))
    }
}

/// What the relay says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromRelay<'a> {
    /// They're in: their own number, and those of everyone else who's there.
    Welcome { you: u16, others: Vec<u16> },
    /// What someone sent. Its priority isn't passed on.
    Passed { from: u16, lane: Option<u8>, sealed: &'a [u8] },
    Joined(u16),
    Left(u16),
    /// They can't join. It has the body of an error (07 §1.6).
    Refused(&'a [u8]),
}

// As the relay reads it.

pub fn read_join(message: &[u8]) -> Option<Join<'_>> {
    let (locator, token) = message.strip_prefix(&[JOIN])?.split_first_chunk()?;
    Some(Join { locator, token })
}

/// What a participant sends once they've joined. `None` if they may not send it (15 §6.1).
pub fn read_sent(message: &[u8]) -> Option<Sent<'_>> {
    let (&[kind, how, count], rest) = message.split_first_chunk()?;
    let way = match kind {
        RELIABLE if how <= MAX_LANE => Way::Reliable { lane: how },
        LOSSY if how <= MAX_PRIORITY => Way::Lossy { priority: how },
        _ => return None,
    };
    let (named, sealed) = rest.split_at_checked(usize::from(count) * 2)?;
    let most = if way == (Way::Reliable { lane: KEYS_LANE }) { MAX_STEP } else { MAX_MESSAGE };
    (message.len() <= most).then_some(Sent { way, named: named.as_chunks().0, sealed })
}

// As the relay says it.

/// What the relay puts before `sealed`, in place of what the sender did, to pass it on.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    bytes: [u8; 4],
    len: usize,
}

impl std::ops::Deref for Head {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub fn passed(way: Way, from: u16) -> Head {
    let [high, low] = from.to_be_bytes();
    match way {
        Way::Reliable { lane } => Head { bytes: [RELIABLE, lane, high, low], len: 4 },
        Way::Lossy { .. } => Head { bytes: [LOSSY, high, low, 0], len: 3 },
    }
}

pub fn welcome(you: u16, others: impl IntoIterator<Item = u16>) -> Vec<u8> {
    let mut out = vec![WELCOME];
    out.extend(std::iter::once(you).chain(others).flat_map(u16::to_be_bytes));
    out
}

pub fn joined(who: u16) -> [u8; 3] {
    let [high, low] = who.to_be_bytes();
    [JOINED, high, low]
}

pub fn left(who: u16) -> [u8; 3] {
    let [high, low] = who.to_be_bytes();
    [LEFT, high, low]
}

/// With the body of an error (07 §1.6).
pub fn refused(body: &str) -> Vec<u8> {
    [&[REFUSED], body.as_bytes()].concat()
}

// As a participant says and reads it.

/// `token` is what an `Authorization` header has.
pub fn join(locator: &Locator, token: &str) -> Vec<u8> {
    [&[JOIN], &locator[..], token.as_bytes()].concat()
}

/// What to send, to those it names, or to everyone if it names none. `None` if it names too many, or its lane or
/// priority is none, or it's too long.
pub fn send(way: Way, to: &[u16], sealed: &[u8]) -> Option<Vec<u8>> {
    let (kind, how) = match way {
        Way::Reliable { lane } => (RELIABLE, lane),
        Way::Lossy { priority } => (LOSSY, priority),
    };
    let mut out = Vec::with_capacity(3 + to.len() * 2 + sealed.len());
    out.extend([kind, how, u8::try_from(to.len()).ok()?]);
    out.extend(to.iter().flat_map(|n| n.to_be_bytes()));
    out.extend_from_slice(sealed);
    read_sent(&out).is_some().then_some(out)
}

/// What a relay says, or `None` if this version doesn't know it.
pub fn read_from_relay(message: &[u8]) -> Option<FromRelay<'_>> {
    let (&kind, rest) = message.split_first()?;
    let number = |b: &[u8]| b.try_into().ok().map(u16::from_be_bytes);
    Some(match kind {
        WELCOME => {
            let (numbers, []) = rest.as_chunks::<2>() else { return None };
            let mut numbers = numbers.iter().map(|n| u16::from_be_bytes(*n));
            FromRelay::Welcome { you: numbers.next()?, others: numbers.collect() }
        }
        RELIABLE => {
            let (&[lane, high, low], sealed) = rest.split_first_chunk()?;
            if lane > MAX_LANE {
                return None;
            }
            FromRelay::Passed { from: u16::from_be_bytes([high, low]), lane: Some(lane), sealed }
        }
        LOSSY => {
            let (&from, sealed) = rest.split_first_chunk()?;
            FromRelay::Passed { from: u16::from_be_bytes(from), lane: None, sealed }
        }
        JOINED => FromRelay::Joined(number(rest)?),
        LEFT => FromRelay::Left(number(rest)?),
        REFUSED => FromRelay::Refused(rest),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOT: Way = Way::Reliable { lane: 2 };
    const MOVE: Way = Way::Lossy { priority: 7 };

    /// As the relay passes something on.
    fn pass(way: Way, from: u16, sealed: &[u8]) -> Vec<u8> {
        [&passed(way, from), sealed].concat()
    }

    #[test]
    fn has_the_kind_of_hellos() {
        assert_eq!(hello().id(), HELLO);
    }

    #[test]
    fn says_what_the_other_side_reads() {
        let locator = [7; 32];
        assert_eq!(read_join(&join(&locator, "Ankh e30")), Some(Join { locator: &locator, token: b"Ankh e30" }));
        assert_eq!(read_join(&join(&locator, "")), Some(Join { locator: &locator, token: b"" }));

        for (way, to) in [(SHOT, &[][..]), (SHOT, &[1, 300]), (MOVE, &[]), (MOVE, &[u16::MAX])] {
            let message = send(way, to, b"sealed").unwrap();
            let sent = read_sent(&message).unwrap();
            assert_eq!((sent.way, sent.named().collect::<Vec<_>>(), sent.sealed), (way, to.to_vec(), &b"sealed"[..]));
            assert_eq!(sent.is_to_all(), to.is_empty());
            let lane = (way == SHOT).then_some(2);
            assert_eq!(read_from_relay(&pass(way, 300, sent.sealed)), Some(FromRelay::Passed { from: 300, lane, sealed: b"sealed" }));
        }

        assert_eq!(read_from_relay(&welcome(3, [1, 258])), Some(FromRelay::Welcome { you: 3, others: vec![1, 258] }));
        assert_eq!(read_from_relay(&welcome(1, [])), Some(FromRelay::Welcome { you: 1, others: vec![] }));
        assert_eq!(read_from_relay(&joined(258)), Some(FromRelay::Joined(258)));
        assert_eq!(read_from_relay(&left(258)), Some(FromRelay::Left(258)));
        assert_eq!(read_from_relay(&refused("{}")), Some(FromRelay::Refused(b"{}")));
    }

    #[test]
    fn is_as_the_specification_has_it() {
        assert_eq!(send(SHOT, &[1, 300], b"x").unwrap(), [2, 2, 2, 0, 1, 1, 44, b'x']);
        assert_eq!(send(MOVE, &[], b"x").unwrap(), [3, 7, 0, b'x']);
        assert_eq!(pass(SHOT, 300, b"x"), [2, 2, 1, 44, b'x']);
        assert_eq!(pass(MOVE, 300, b"x"), [3, 1, 44, b'x']);
        assert_eq!(welcome(2, [1]), [1, 0, 2, 0, 1]);
        assert_eq!(joined(2), [4, 0, 2]);
        assert_eq!(left(2), [5, 0, 2]);
    }

    #[test]
    fn refuses_what_may_not_be_sent() {
        // An empty one is none, and neither is one whose numbers are cut short, or that's another sort.
        for bad in [&[][..], &[2], &[2, 1], &[3, 1], &[2, 65, 0], &[3, 8, 0], &[2, 1, 1, 0], &[3, 1, 2, 0, 1, 0], &[99, 0, 0], &[1, 0, 0]] {
            assert_eq!(read_sent(bad), None, "{bad:?}");
        }
        assert!(read_sent(&[2, 64, 0]).is_some_and(|s| s.sealed.is_empty()));
        assert_eq!(read_join(&[1; 32]), None);
        assert_eq!(read_join(&[2; 40]), None);

        let of = |way, len: usize| send(way, &[], &vec![0; len - 3]).is_some();
        let keys = Way::Reliable { lane: KEYS_LANE };
        assert_eq!([of(keys, MAX_STEP), of(keys, MAX_STEP + 1)], [true, false]);
        assert_eq!([of(SHOT, MAX_MESSAGE), of(SHOT, MAX_MESSAGE + 1)], [true, false]);
        assert!(send(MOVE, &[1; MAX_NAMED], b"").is_some() && send(MOVE, &[1; MAX_NAMED + 1], b"").is_none());

        for bad in [&[][..], &[1], &[1, 0], &[1, 0, 1, 0], &[2, 65, 0, 1], &[2, 1, 0], &[3, 0], &[4, 0], &[5, 0, 1, 2], &[7]] {
            assert_eq!(read_from_relay(bad), None, "{bad:?}");
        }
    }
}
