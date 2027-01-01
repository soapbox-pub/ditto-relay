//! A stream (08 §10): what a query finds, then what it would find of what's
//! written. It's the body of its answer, that the connection reads as it
//! sends it, so what's written goes from the store straight to those whom
//! it's for, with no task of their own in between.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use flate2::{Compress, Compression, FlushCompress};
use hyper::body::{Body, Frame};
use tokio::time::{Instant, Sleep};

use super::{Ankh, Refusal, Slot, With};
use crate::ankh::answer;
use crate::ankh::listeners::Ear;
use crate::ankh::live::{Live, Message};
use crate::ankh::store::{Change, Fail};

/// A stream with nothing to say says so this often.
const HEARTBEAT: Duration = Duration::from_secs(30);
/// What's stored is sent in parts of about this size.
const PART: usize = 32 << 10;

/// What a stream is opened with.
pub struct Opened {
    pub live: Live,
    /// From before what's stored was read, so that nothing is missed.
    pub ear: Ear,
    pub stored: Vec<Message<'static>>,
    /// The commit that what's stored was read of.
    pub seen: u64,
}

/// Some of what's said, and compressed, if it was for someone else.
struct Part {
    plain: Bytes,
    packed: Option<Bytes>,
}

pub struct Stream {
    live: Live,
    ear: Ear,
    seen: u64,
    /// What's to be sent, and how many of those are of what's stored, which
    /// counts toward what the client may download, as on Nostr.
    parts: VecDeque<Part>,
    stored: usize,
    gzip: Option<Gzip>,
    over: bool,
    /// When it said something last, and when the token that it was opened
    /// with expires. By the first of what follows from those, the alarm goes.
    spoke: Instant,
    expires: Option<Instant>,
    alarm: Pin<Box<Sleep>>,
    /// What it remembered when it was live.
    remembered: usize,
    ip: IpAddr,
    ankh: Arc<Ankh>,
    _slot: Slot,
}

impl Stream {
    pub(super) fn new(
        ankh: Arc<Ankh>,
        opened: Opened,
        gzip: bool,
        expires: Option<i64>,
        ip: IpAddr,
        slot: Slot,
    ) -> Stream {
        let Opened {
            live,
            ear,
            stored,
            seen,
        } = opened;
        let (now, mut parts) = (Instant::now(), VecDeque::new());
        let mut text = Vec::new();
        for message in stored {
            if let Message::Own(name, data) = message {
                write(name, &data, &mut text);
            }
            if text.len() >= PART {
                parts.push_back(Part::new(std::mem::take(&mut text)));
            }
        }
        write("live", b"{}", &mut text);
        parts.push_back(Part::new(text));
        let expires = expires.map(|at| {
            let left = (at - ankh.store.now()).max(0);
            now + Duration::from_millis(left as u64)
        });
        let first = expires.into_iter().fold(now + HEARTBEAT, Instant::min);
        Stream {
            remembered: live.remembered(),
            live,
            ear,
            seen,
            stored: parts.len(),
            parts,
            gzip: gzip.then(Gzip::default),
            over: false,
            spoke: now,
            expires,
            alarm: Box::pin(tokio::time::sleep_until(first)),
            ip,
            ankh,
            _slot: slot,
        }
    }

    /// Say what there is to say of a change.
    fn hear(&mut self, change: &Change) {
        if change.commit <= self.seen {
            return;
        }
        let messages = match self.live.change(change) {
            Ok(messages) => messages,
            Err(fail) => {
                if let Fail::Failed(err) = &fail {
                    tracing::error!("matching a change for an Ankh stream failed: {err:#}");
                }
                return self.close(&answer::told(&fail));
            }
        };
        let mut own = Vec::new();
        for message in messages {
            match message {
                Message::Own(name, data) => write(name, &data, &mut own),
                Message::Whole(arrived) => {
                    if !own.is_empty() {
                        self.parts.push_back(Part::new(std::mem::take(&mut own)));
                    }
                    let plain = arrived.event.plain.get_or_init(|| {
                        let (mut out, json) = (Vec::new(), arrived.held.record.canonical());
                        write("record", json.as_bytes(), &mut out);
                        out.into()
                    });
                    let packed = || arrived.event.packed.get_or_init(|| pack(plain).into());
                    self.parts.push_back(Part {
                        plain: plain.clone(),
                        packed: self.gzip.is_some().then(|| packed().clone()),
                    });
                }
            }
        }
        if !own.is_empty() {
            self.parts.push_back(Part::new(own));
        }
        if let Some((keys, also)) = self.live.to_file() {
            self.ear.file(keys, also);
        }
        // Too much to remember for its includes: it starts over.
        let limits = &self.ankh.settings.bounds.limits;
        self.over |= self.live.remembered() - self.remembered > limits.subquery_values;
    }

    fn close(&mut self, refusal: &Refusal) {
        let mut text = Vec::new();
        let why = answer::refusal(refusal).canonical();
        write("closed", why.as_bytes(), &mut text);
        self.parts.push_back(Part::new(text));
        self.over = true;
    }

    /// The alarm went.
    fn wake(&mut self) {
        let now = Instant::now();
        if self.expires.is_some_and(|at| at <= now) {
            return self.close(&Refusal {
                code: "auth-required",
                message: "the token has expired".into(),
                with: With::Nothing,
            });
        }
        if self.spoke + HEARTBEAT <= now {
            self.spoke = now;
            let text = b": nothing new for a while\n\n";
            self.parts.push_back(Part::new(text.into()));
        }
        let next = self.spoke + HEARTBEAT;
        let next = self.expires.into_iter().fold(next, Instant::min);
        self.alarm.as_mut().reset(next);
    }
}

impl Body for Stream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = &mut *self;
        loop {
            if let Some(part) = this.parts.pop_front() {
                this.spoke = Instant::now();
                let bytes = match &mut this.gzip {
                    Some(gzip) => gzip.write(part),
                    None => part.plain,
                };
                if this.stored > 0 {
                    this.stored -= 1;
                    this.ankh.charge(this.ip, bytes.len());
                }
                return Poll::Ready(Some(Ok(Frame::data(bytes))));
            }
            if this.over {
                let end = this.gzip.take().map(Gzip::end);
                return Poll::Ready(end.map(|bytes| Ok(Frame::data(bytes))));
            }
            match this.ear.poll_next(cx) {
                Poll::Ready(Some(change)) => this.hear(&change),
                // It missed something, and starts over, or the relay stops.
                Poll::Ready(None) => this.over = true,
                Poll::Pending => {
                    ready!(this.alarm.as_mut().poll(cx));
                    this.wake();
                }
            }
        }
    }
}

impl Part {
    fn new(plain: Vec<u8>) -> Part {
        Part {
            plain: plain.into(),
            packed: None,
        }
    }
}

/// An event, as Server-Sent Events have it.
fn write(name: &str, data: &[u8], out: &mut Vec<u8>) {
    out.reserve(name.len() + data.len() + 17);
    for part in [b"event: ", name.as_bytes(), b"\ndata: ", data, b"\n\n"] {
        out.extend(part);
    }
}

/// A body in gzip (RFC 1952), each part of which is compressed by itself, so
/// that one which many are sent is compressed once.
#[derive(Default)]
struct Gzip {
    began: bool,
    sum: crc32fast::Hasher,
    size: u32,
}

/// What it starts with: that it's compressed by deflate, as fast as can be,
/// and nothing else of what it could say.
const GZIP: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 255];

impl Gzip {
    fn write(&mut self, part: Part) -> Bytes {
        self.sum.update(&part.plain);
        self.size = self.size.wrapping_add(part.plain.len() as u32);
        let packed = part.packed.unwrap_or_else(|| pack(&part.plain).into());
        if std::mem::replace(&mut self.began, true) {
            return packed;
        }
        [&GZIP[..], &packed].concat().into()
    }

    fn end(self) -> Bytes {
        let mut out = Vec::new();
        if !self.began {
            out.extend(GZIP);
        }
        // A last block, with nothing in it.
        out.extend([3, 0]);
        out.extend(self.sum.finalize().to_le_bytes());
        out.extend(self.size.to_le_bytes());
        out.into()
    }
}

/// What doesn't get shorter by being compressed.
const SHORT: usize = 100;

/// Text as some whole bytes of deflate (RFC 1951), which refer to nothing
/// before them, and after which there may be more.
fn pack(text: &[u8]) -> Vec<u8> {
    thread_local! {
        static DEFLATE: RefCell<Compress> = RefCell::new(Compress::new(Compression::fast(), false));
    }
    if text.len() <= SHORT {
        let size = (text.len() as u16).to_le_bytes();
        let not = (!(text.len() as u16)).to_le_bytes();
        return [&[0][..], &size, &not, text].concat();
    }
    DEFLATE.with_borrow_mut(|deflate| {
        deflate.reset();
        let mut out = Vec::with_capacity(text.len() + text.len() / 1_000 + 64);
        loop {
            let read = deflate.total_in() as usize;
            let _ = deflate.compress_vec(&text[read..], &mut out, FlushCompress::Sync);
            // It's done once it had room for more.
            if out.len() < out.capacity() {
                return out;
            }
            out.reserve(text.len());
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn packs_parts_apart() {
        let long: String = (0..40_000).map(|n| format!("{}", n * n)).collect();
        let parts = [
            "event: live\ndata: {}\n\n",
            &long,
            "",
            &"again ".repeat(900),
            &long[..SHORT],
            &long[..=SHORT],
        ];
        for count in 0..=parts.len() {
            let (mut gzip, mut out) = (Gzip::default(), Vec::new());
            for part in &parts[..count] {
                out.extend(gzip.write(Part::new(part.as_bytes().into())));
                // All that was written can be read.
                let mut read = Vec::new();
                let _ = flate2::read::GzDecoder::new(&out[..]).read_to_end(&mut read);
                assert!(read.ends_with(part.as_bytes()));
            }
            out.extend(gzip.end());
            let mut read = String::new();
            let all = flate2::read::GzDecoder::new(&out[..]).read_to_string(&mut read);
            assert_eq!(all.unwrap(), read.len());
            assert_eq!(read, parts[..count].concat());
        }
    }
}
