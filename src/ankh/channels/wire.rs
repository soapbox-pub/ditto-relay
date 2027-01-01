//! One connection's bytes: what's read of it until it's a whole message, and
//! what waits for it while its socket is full.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use ankh::live::MAX_PRIORITY;
use bytes::{Buf, Bytes, BytesMut};
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

use crate::relay::ws::{self, Head, Socket};

/// The most that waits for someone from which nothing that may be lost is
/// added to it. What has a lower priority is left out from a part of it.
const DROP_AT: usize = 512 << 10;
/// The most that waits for someone: they can't keep up even so.
pub(super) const MAX_WAITING: usize = 4 << 20;
/// How long what may be lost waits with the lowest priority, and how much longer
/// with each that's higher: on a slow line that's what leaves out the lowest
/// first, as little waits there for long.
const WAITS: Duration = Duration::from_millis(250);
/// What a frame takes while it waits, beside its bytes: without that, the
/// shortest would take many times what they're counted as.
const APIECE: usize = 128;
/// The most pieces written at once.
pub(super) const MAX_SLICES: usize = 256;

/// How a connection ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// They've gone.
    Gone,
    /// They're told, with a code of RFC 6455 §7.4.1, and why.
    Told(u16, &'static str),
}

pub(super) const TOO_SLOW: End = End::Told(1013, "too slow to keep up");

impl From<ws::Error> for End {
    fn from(err: ws::Error) -> End {
        End::Told(err.code(), "")
    }
}

impl From<io::Error> for End {
    fn from(_: io::Error) -> End {
        End::Gone
    }
}

/// What's been said by a client that the relay has to do something about.
pub(super) enum Heard<'a> {
    Message(&'a [u8]),
    Ping(&'a [u8]),
}

/// What's read of a connection, but isn't a whole message yet.
pub(super) struct Incoming {
    /// The start of a frame. While someone joins, whatever they sent after
    /// that too.
    frame: BytesMut,
    /// The start of a message that's in several frames.
    message: Option<BytesMut>,
    /// The longest message taken.
    pub max: usize,
}

impl Incoming {
    /// After these bytes, which are read already.
    pub fn new(read: Bytes, max: usize) -> Incoming {
        Incoming {
            frame: read.into(),
            message: None,
            max,
        }
    }

    /// How much is kept.
    pub fn len(&self) -> usize {
        self.frame.len() + self.message.as_ref().map_or(0, BytesMut::len)
    }

    /// Read once, and hand what's whole then to `hear`, until it says to stop.
    /// Returns how much was read. What's read goes into `space`, and is heard
    /// there, unless it's the rest of a frame.
    pub fn poll_read(
        &mut self,
        socket: &mut Socket,
        cx: &mut Context<'_>,
        space: &mut [u8],
        hear: &mut impl FnMut(Heard<'_>) -> Result<bool, End>,
    ) -> Poll<Result<usize, End>> {
        let n = if self.frame.is_empty() {
            let mut space = ReadBuf::new(space);
            ready!(Pin::new(socket).poll_read(cx, &mut space))?;
            let read = space.filled_mut();
            let used = take(read, &mut self.message, self.max, hear)?;
            if used < read.len() {
                self.frame.extend_from_slice(&read[used..]);
            }
            read.len()
        } else {
            let more = match Head::read(&self.frame, self.max)? {
                Some(head) => (head.at + head.len).saturating_sub(self.frame.len()),
                None => 0,
            };
            // And some of what follows it. Never all of a long one at once:
            // whoever says that it's long may send no more.
            self.frame.reserve(more.clamp(4 << 10, 64 << 10));
            let n = ready!(poll_read_buf(Pin::new(socket), cx, &mut self.frame))?;
            self.hear_kept(hear)?;
            n
        };
        Poll::Ready(if n == 0 { Err(End::Gone) } else { Ok(n) })
    }

    /// Hand over what's whole of what's kept.
    pub fn hear_kept(
        &mut self,
        hear: &mut impl FnMut(Heard<'_>) -> Result<bool, End>,
    ) -> Result<(), End> {
        let used = take(&mut self.frame, &mut self.message, self.max, hear)?;
        self.frame.advance(used);
        if self.frame.is_empty() {
            self.frame = BytesMut::new();
        }
        Ok(())
    }
}

/// Hand each whole frame that `bytes` begins with to `hear`, or what it ends
/// if it's one of several, until it says to stop. Returns how much they were.
fn take(
    bytes: &mut [u8],
    message: &mut Option<BytesMut>,
    max: usize,
    hear: &mut impl FnMut(Heard<'_>) -> Result<bool, End>,
) -> Result<usize, End> {
    let (mut used, mut goes_on) = (0, true);
    while goes_on && let Some(head) = Head::read(&bytes[used..], max)? {
        let start = used + head.at;
        let Some(payload) = bytes.get_mut(start..start + head.len) else {
            break;
        };
        ws::unmask(payload, head.mask);
        used = start + head.len;
        match (head.opcode, head.fin) {
            (ws::BINARY, true) if message.is_none() => goes_on = hear(Heard::Message(payload))?,
            (ws::BINARY, false) if message.is_none() => *message = Some((&*payload).into()),
            (ws::CONTINUATION, fin) if let Some(start) = message => {
                if start.len() + payload.len() > max {
                    return Err(ws::Error::TooBig.into());
                }
                start.extend_from_slice(payload);
                if fin && let Some(whole) = message.take() {
                    goes_on = hear(Heard::Message(&whole))?;
                }
            }
            (ws::PING, true) => goes_on = hear(Heard::Ping(payload))?,
            (ws::PONG, true) => {}
            (ws::CLOSE, true) => return Err(End::Told(1000, "")),
            (ws::TEXT, _) => return Err(End::Told(1003, "")),
            _ => return Err(ws::Error::Protocol("a frame out of place").into()),
        }
    }
    Ok(used)
}

/// A frame that waits.
struct Waiting {
    frame: Bytes,
    /// Until when it's worth sending, if it may be lost.
    until: Option<Instant>,
}

impl Waiting {
    fn takes(&self) -> usize {
        self.frame.len() + APIECE
    }
}

/// What waits for a connection whose socket is full.
#[derive(Default)]
pub(super) struct Outgoing {
    frames: VecDeque<Waiting>,
    /// How much of the first is sent.
    sent: usize,
    /// What they all take.
    len: usize,
    /// Whether what's between, as TLS, has more to send.
    unflushed: bool,
    /// Whether any of it was sent since this was last looked at.
    pub moves: bool,
}

impl Outgoing {
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty() && !self.unflushed
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The rest of a frame of which so much is sent, before all others: it's
    /// sent whatever it is, or nothing after it can be read.
    pub fn begun(&mut self, frame: Bytes, sent: usize) {
        let waiting = Waiting { frame, until: None };
        self.len += waiting.takes();
        self.sent = sent;
        self.frames.push_front(waiting);
    }

    /// Add a frame, unless it may be lost and too much waits already. Of all
    /// that wait, `most` may. Returns whether it was added.
    pub fn push(
        &mut self,
        frame: &Bytes,
        priority: Option<u8>,
        now: Instant,
        most: usize,
    ) -> Result<bool, End> {
        let until = match priority.map(usize::from) {
            Some(n) if self.len > DROP_AT.min(most) * (n + 1) / (usize::from(MAX_PRIORITY) + 1) => {
                return Ok(false);
            }
            Some(n) => Some(now + WAITS * (n as u32 + 1)),
            None if self.len > most => return Err(TOO_SLOW),
            None => None,
        };
        let waiting = Waiting {
            frame: frame.clone(),
            until,
        };
        self.len += waiting.takes();
        self.frames.push_back(waiting);
        Ok(true)
    }

    /// Send what the socket takes of it: ready once that's all. Adds to
    /// `dropped` how many frames weren't worth sending any more.
    pub fn poll_send(
        &mut self,
        socket: &mut Socket,
        cx: &mut Context<'_>,
        now: Instant,
        dropped: &mut u64,
    ) -> Poll<Result<(), End>> {
        let is_late = |w: &Waiting| w.until.is_some_and(|until| until < now);
        loop {
            while self.sent == 0
                && let Some(late) = self.frames.pop_front_if(|w| is_late(w))
            {
                self.len -= late.takes();
                *dropped += 1;
            }
            let mut slices: SmallVec<[IoSlice<'_>; 16]> = SmallVec::new();
            for (i, waiting) in self.frames.iter().take(MAX_SLICES).enumerate() {
                let from = if i == 0 { self.sent } else { 0 };
                if from == 0 && is_late(waiting) {
                    break;
                }
                slices.push(IoSlice::new(&waiting.frame[from..]));
            }
            if slices.is_empty() {
                break;
            }
            let n = ready!(poll_write(socket, cx, &slices))?;
            drop(slices);
            self.advance(n);
            self.moves = true;
        }
        self.frames.shrink_to(64);
        self.poll_flush(socket, cx)
    }

    /// Have what's between, as TLS, send all that it was given.
    pub fn poll_flush(
        &mut self,
        socket: &mut Socket,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), End>> {
        if let Socket::Tcp(_) = socket {
            return Poll::Ready(Ok(()));
        }
        self.unflushed = true;
        ready!(Pin::new(socket).poll_flush(cx))?;
        self.unflushed = false;
        Poll::Ready(Ok(()))
    }

    /// So much more of them is sent.
    fn advance(&mut self, mut n: usize) {
        while let Some(first) = self.frames.front() {
            let left = first.frame.len() - self.sent;
            if n < left {
                self.sent += n;
                return;
            }
            n -= left;
            self.sent = 0;
            self.len -= first.takes();
            self.frames.pop_front();
        }
    }

    /// Keep only what has to be sent before the connection ends, and end with
    /// this frame. Whoever is too slow gets none of what waits.
    pub fn end_with(&mut self, frame: Bytes, too_slow: bool) {
        let begun = self.sent > 0;
        let mut first = true;
        self.frames.retain(|w| {
            let is_begun = std::mem::take(&mut first) && begun;
            is_begun || (!too_slow && w.until.is_none())
        });
        self.frames.push_back(Waiting { frame, until: None });
        self.len = self.frames.iter().map(Waiting::takes).sum();
    }
}

/// Write some of what's in these, at least a byte.
pub(super) fn poll_write(
    socket: &mut Socket,
    cx: &mut Context<'_>,
    slices: &[IoSlice<'_>],
) -> Poll<io::Result<usize>> {
    let socket = Pin::new(socket);
    // One alone costs the kernel less.
    let n = ready!(match slices {
        [one] => socket.poll_write(cx, one),
        _ => socket.poll_write_vectored(cx, slices),
    })?;
    Poll::Ready(if n == 0 {
        Err(io::ErrorKind::WriteZero.into())
    } else {
        Ok(n)
    })
}
