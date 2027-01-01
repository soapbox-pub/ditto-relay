//! WebSocket (RFC 6455), the server's side, over an upgraded HTTP/1.1
//! connection. Frames are read into one buffer and unmasked in place; what's
//! sent is framed straight into one buffer, and written at once when
//! flushed, an EVENT message's JSON, if it's big, written from where it's
//! kept rather than copied in. No extensions are taken: a client offering
//! compression is answered without it.
//!
//! Ankh's live channels have connections of their own, with the frames and
//! the upgrade from here: see [`crate::ankh::channels`].

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::FutureExt;
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::upgrade::downcast;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// What's read from the socket at a time, at least.
pub(super) const READ_AHEAD: usize = 16 << 10;

/// How much is read at first of what a quiet connection sends.
const QUIET_READ: usize = 256;

/// A written buffer kept past this is let go, rather than kept for the
/// next message.
const KEEP_BUFFER: usize = 1 << 20;

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) const CONTINUATION: u8 = 0x0;
pub(crate) const TEXT: u8 = 0x1;
pub(crate) const BINARY: u8 = 0x2;
pub(crate) const CLOSE: u8 = 0x8;
pub(crate) const PING: u8 = 0x9;
pub(crate) const PONG: u8 = 0xa;

/// A request to upgrade to a WebSocket.
pub struct Upgrade {
    on_upgrade: OnUpgrade,
    accept: HeaderValue,
}

impl<S: Send + Sync> FromRequestParts<S> for Upgrade {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Upgrade::of(parts)
    }
}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`.
fn accept(key: &[u8]) -> HeaderValue {
    let mut sha1 = Sha1::new();
    sha1.update(key);
    sha1.update(GUID);
    HeaderValue::from_str(&STANDARD.encode(sha1.finalize())).expect("base64 is a header value")
}

impl Upgrade {
    /// The request, if it's one to upgrade to a WebSocket.
    pub(crate) fn of(parts: &mut Parts) -> Result<Upgrade, StatusCode> {
        let headers = &parts.headers;
        let has = |name, token: &str| {
            headers.get_all(name).iter().any(|value| {
                value.to_str().is_ok_and(|value| {
                    value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case(token))
                })
            })
        };
        if parts.method != Method::GET
            || !has(header::CONNECTION, "upgrade")
            || !has(header::UPGRADE, "websocket")
            || headers
                .get(header::SEC_WEBSOCKET_VERSION)
                .map(HeaderValue::as_bytes)
                != Some(b"13")
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let key = headers
            .get(header::SEC_WEBSOCKET_KEY)
            .ok_or(StatusCode::BAD_REQUEST)?;
        let on_upgrade = parts
            .extensions
            .remove::<OnUpgrade>()
            .ok_or(StatusCode::UPGRADE_REQUIRED)?;
        Ok(Upgrade {
            on_upgrade,
            accept: accept(key.as_bytes()),
        })
    }

    /// Switch protocols, then run `f` with the connection's halves, messages
    /// of up to `max` bytes.
    pub fn on_upgrade<F, Fut>(self, max: usize, f: F) -> Response
    where
        F: FnOnce(Reader, Writer) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.then(move |upgraded| {
            let (reader, writer) = split(upgraded, max);
            f(reader, writer)
        })
    }

    /// Switch protocols, then run `f` with the connection itself, and what's
    /// been read of it already.
    pub(crate) fn with_socket<F, Fut>(self, f: F) -> Response
    where
        F: FnOnce(Socket, Bytes) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.then(move |upgraded| {
            let (socket, read) = match tcp(upgraded) {
                Ok((tcp, read)) => (Socket::Tcp(tcp), read),
                Err(upgraded) => (
                    Socket::Other(Box::new(TokioIo::new(upgraded))),
                    Bytes::new(),
                ),
            };
            f(socket, read)
        })
    }

    fn then<F, Fut>(self, f: F) -> Response
    where
        F: FnOnce(Upgraded) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let Upgrade { on_upgrade, accept } = self;
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                f(upgraded).await;
            }
        });
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept);
        (StatusCode::SWITCHING_PROTOCOLS, headers).into_response()
    }
}

/// The TCP stream that a connection is, and what's been read of it already,
/// if nothing's between, as TLS is. Hyper's own `downcast` never finds one:
/// what serves both HTTP/1.1 and HTTP/2 on a port wraps the stream.
fn tcp(upgraded: Upgraded) -> Result<(TcpStream, Bytes), Upgraded> {
    let parts = downcast::<TokioIo<TcpStream>>(upgraded)?;
    Ok((parts.io.into_inner(), parts.read_buf))
}

/// The connection's halves: a TCP stream's own, which share no lock, or
/// any other stream's, split.
fn split(upgraded: Upgraded, max: usize) -> (Reader, Writer) {
    let (read, write, buffered): (Box<dyn Read>, Box<dyn Write>, Bytes) = match tcp(upgraded) {
        Ok((tcp, buffered)) => {
            let (read, write) = tcp.into_split();
            (Box::new(read), Box::new(write), buffered)
        }
        Err(upgraded) => {
            let (read, write) = tokio::io::split(TokioIo::new(upgraded));
            (Box::new(read), Box::new(write), Bytes::new())
        }
    };
    let mut buf = BytesMut::with_capacity(READ_AHEAD.max(buffered.len()));
    buf.extend_from_slice(&buffered);
    let reader = Reader {
        io: read,
        buf,
        max,
        partial: None,
    };
    (reader, Writer::new(write))
}

/// A connection, not split: a TCP stream, or one with something between, as
/// TLS.
pub(crate) enum Socket {
    Tcp(TcpStream),
    Other(Box<dyn Stream>),
}

pub(crate) trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Socket::Tcp(tcp) => Pin::new(tcp).poll_read(cx, buf),
            Socket::Other(other) => Pin::new(other).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Socket::Tcp(tcp) => Pin::new(tcp).poll_write(cx, buf),
            Socket::Other(other) => Pin::new(other).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Socket::Tcp(tcp) => Pin::new(tcp).poll_write_vectored(cx, slices),
            Socket::Other(other) => Pin::new(other).poll_write_vectored(cx, slices),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Socket::Tcp(tcp) => Pin::new(tcp).poll_flush(cx),
            Socket::Other(other) => Pin::new(other).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Socket::Tcp(tcp) => Pin::new(tcp).poll_shutdown(cx),
            Socket::Other(other) => Pin::new(other).poll_shutdown(cx),
        }
    }
}

trait Read: AsyncRead + Send + Unpin {}
impl<T: AsyncRead + Send + Unpin> Read for T {}
pub(super) trait Write: AsyncWrite + Send + Unpin {}
impl<T: AsyncWrite + Send + Unpin> Write for T {}

/// A text message, its bytes UTF-8.
#[derive(Clone, Debug)]
pub struct Text(Bytes);

impl std::ops::Deref for Text {
    type Target = str;
    fn deref(&self) -> &str {
        // SAFETY: checked to be UTF-8 when it was read.
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

/// A message from the client.
#[derive(Debug)]
pub enum Message {
    Text(Text),
    Binary,
    Ping(Bytes),
    Pong,
    /// The client is closing.
    Close,
}

/// What breaks the protocol, or the limits.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Protocol(&'static str),
    /// A message past the limit.
    TooBig,
    /// Text that isn't UTF-8.
    NotUtf8,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Error::Io(err) => write!(f, "reading its socket failed: {err}"),
            Error::Protocol(why) => write!(f, "it broke the WebSocket protocol: {why}"),
            Error::TooBig => write!(f, "it sent a message too big"),
            Error::NotUtf8 => write!(f, "it sent text that isn't UTF-8"),
        }
    }
}

impl Error {
    /// The close code to say it with.
    pub fn code(&self) -> u16 {
        match self {
            Error::Io(_) | Error::Protocol(_) => 1002,
            Error::TooBig => 1009,
            Error::NotUtf8 => 1007,
        }
    }
}

/// Reads the client's messages.
pub struct Reader {
    io: Box<dyn Read>,
    buf: BytesMut,
    max: usize,
    /// A message coming in fragments: its opcode, and what's come so far.
    partial: Option<(u8, BytesMut)>,
}

/// A frame read: whether it's the last of its message, its opcode, and
/// its payload, unmasked.
struct Frame {
    fin: bool,
    opcode: u8,
    payload: BytesMut,
}

impl Reader {
    /// The next message, or `None` once the stream ends. Cancel safe: what's
    /// read is kept for the next call.
    pub async fn next(&mut self) -> Option<Result<Message, Error>> {
        loop {
            match self.message() {
                Ok(Some(message)) => return Some(Ok(message)),
                Ok(None) => {}
                Err(err) => return Some(Err(err)),
            }
            if self.buf.capacity() - self.buf.len() < READ_AHEAD / 4 {
                self.buf.reserve(READ_AHEAD);
            }
            let read = match self.buf.is_empty() {
                false => self.io.read_buf(&mut self.buf).await,
                true => match self.io.read_buf(&mut self.buf).now_or_never() {
                    Some(read) => read,
                    // Nothing to read: a quiet connection holds no buffer
                    // while it waits.
                    None => {
                        self.buf = BytesMut::new();
                        let mut first = [0; QUIET_READ];
                        let read = self.io.read(&mut first).await;
                        if let Ok(n) = read {
                            self.buf.reserve(READ_AHEAD);
                            self.buf.extend_from_slice(&first[..n]);
                        }
                        read
                    }
                },
            };
            match read {
                Ok(0) => return None,
                Ok(_) => {}
                Err(err) => return Some(Err(Error::Io(err))),
            }
        }
    }

    /// The next message, if it's been read whole already, or what breaks
    /// the protocol. Doesn't read.
    pub fn try_next(&mut self) -> Option<Result<Message, Error>> {
        self.message().transpose()
    }

    /// A whole message, if what's read holds one.
    fn message(&mut self) -> Result<Option<Message>, Error> {
        while let Some(Frame {
            fin,
            opcode,
            payload,
        }) = self.frame()?
        {
            match opcode {
                CLOSE | PING | PONG => {
                    if !fin {
                        return Err(Error::Protocol("a fragmented control frame"));
                    }
                    let payload = payload.freeze();
                    return Ok(Some(match opcode {
                        CLOSE => Message::Close,
                        PING => Message::Ping(payload),
                        _ => Message::Pong,
                    }));
                }
                TEXT | BINARY if self.partial.is_some() => {
                    return Err(Error::Protocol("a new message before the last's end"));
                }
                TEXT | BINARY if fin => return finish(opcode, payload).map(Some),
                TEXT | BINARY => self.partial = Some((opcode, payload)),
                CONTINUATION => {
                    let Some((first, mut message)) = self.partial.take() else {
                        return Err(Error::Protocol("a continuation of no message"));
                    };
                    if message.len() + payload.len() > self.max {
                        return Err(Error::TooBig);
                    }
                    message.extend_from_slice(&payload);
                    match fin {
                        true => return finish(first, message).map(Some),
                        false => self.partial = Some((first, message)),
                    }
                }
                _ => return Err(Error::Protocol("an unknown opcode")),
            }
        }
        Ok(None)
    }

    /// The next frame, if it's all been read.
    fn frame(&mut self) -> Result<Option<Frame>, Error> {
        let Some(head) = Head::read(&self.buf, self.max)? else {
            return Ok(None);
        };
        let whole = head.at + head.len;
        if self.buf.len() < whole {
            self.buf.reserve(whole - self.buf.len());
            return Ok(None);
        }
        let mut payload = self.buf.split_to(whole);
        payload.advance(head.at);
        unmask(&mut payload, head.mask);
        Ok(Some(Frame {
            fin: head.fin,
            opcode: head.opcode,
            payload,
        }))
    }
}

/// What comes before the payload of a client's frame.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Head {
    /// Whether it's the last of its message.
    pub fin: bool,
    pub opcode: u8,
    pub mask: [u8; 4],
    /// Where its payload begins, and how long that is.
    pub at: usize,
    pub len: usize,
}

impl Head {
    /// That of the frame that `buf` begins with, whose payload is of up to
    /// `max` bytes, once it's all there.
    pub(crate) fn read(buf: &[u8], max: usize) -> Result<Option<Head>, Error> {
        let [first, second, ..] = *buf else {
            return Ok(None);
        };
        if first & 0x70 != 0 {
            return Err(Error::Protocol("reserved bits set"));
        }
        if second & 0x80 == 0 {
            return Err(Error::Protocol("an unmasked frame from a client"));
        }
        let (len, at) = match second & 0x7f {
            126 => match buf.get(2..4) {
                Some(len) => (u64::from(u16::from_be_bytes([len[0], len[1]])), 4),
                None => return Ok(None),
            },
            127 => match buf.get(2..10) {
                Some(len) => (u64::from_be_bytes(len.try_into().expect("8 bytes")), 10),
                None => return Ok(None),
            },
            len => (u64::from(len), 2),
        };
        let opcode = first & 0x0f;
        if opcode >= CLOSE && len > 125 {
            return Err(Error::Protocol("a control frame over 125 bytes"));
        }
        if len > max as u64 {
            return Err(Error::TooBig);
        }
        let Some(mask) = buf.get(at..at + 4) else {
            return Ok(None);
        };
        Ok(Some(Head {
            fin: first & 0x80 != 0,
            opcode,
            mask: mask.try_into().expect("4 bytes"),
            at: at + 4,
            len: len as usize,
        }))
    }
}

/// A message, all of it come.
fn finish(opcode: u8, payload: BytesMut) -> Result<Message, Error> {
    match opcode {
        TEXT => match is_utf8(&payload) {
            true => Ok(Message::Text(Text(payload.freeze()))),
            false => Err(Error::NotUtf8),
        },
        _ => Ok(Message::Binary),
    }
}

fn is_utf8(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

/// XOR the payload with the mask, eight bytes at a time.
pub(crate) fn unmask(payload: &mut [u8], mask: [u8; 4]) {
    let word = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (words, rest) = payload.as_chunks_mut::<8>();
    let done = words.len() * 8;
    for chunk in words {
        *chunk = (u64::from_ne_bytes(*chunk) ^ word).to_ne_bytes();
    }
    for (i, byte) in rest.iter_mut().enumerate() {
        *byte ^= mask[(done + i) % 4];
    }
}

/// Writes messages to the client: framed into a buffer, sent when flushed.
/// The connection's task writes, and so may a [`Direct`] of it.
pub struct Writer {
    out: Arc<Out>,
}

/// What's framed to send, and where to.
struct Out {
    state: Mutex<OutState>,
    /// Notified when a [`Direct`] left what it framed for the connection
    /// to send.
    wanted: Notify,
}

struct OutState {
    io: Box<dyn Write>,
    /// What's framed, but for the events' JSON spliced in.
    buf: Vec<u8>,
    /// Events' JSON to send where it's kept, each at its place in `buf`,
    /// in order: the bytes of `buf` before it go first.
    spliced: VecDeque<(usize, Arc<String>)>,
    /// How much of `buf` is sent, and of the first JSON spliced, once
    /// what's before it is.
    sent: usize,
    sent_spliced: usize,
    /// How much waits to be sent, in all.
    unsent: usize,
}

/// The most a [`Direct`] lets wait unsent before it refuses more.
const MAX_UNSENT: usize = 16 << 20;

/// An event's JSON this long or longer is spliced in rather than copied:
/// a write of one more piece costs more than copying less than this.
const SPLICE_AT: usize = 1024;

/// The most pieces written at once.
const MAX_SLICES: usize = 64;

/// Write what comes before the payload of a frame of the relay's, a whole
/// message.
pub(crate) fn header(out: &mut Vec<u8>, opcode: u8, len: usize) {
    out.push(0x80 | opcode);
    match len {
        0..=125 => out.push(len as u8),
        126..=0xffff => {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }
}

impl OutState {
    fn header(&mut self, opcode: u8, len: usize) {
        let framed = self.buf.len();
        header(&mut self.buf, opcode, len);
        // The payload's counted as it's framed, or spliced.
        self.unsent += self.buf.len() - framed;
    }

    /// Frame `bytes` of the message whose header is framed.
    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        self.unsent += bytes.len();
    }

    fn event(&mut self, sub_id: &str, json: &Arc<String>) {
        const OPEN: &[u8] = b"[\"EVENT\",";
        self.header(TEXT, OPEN.len() + sub_id.len() + 1 + json.len() + 1);
        self.push(OPEN);
        self.push(sub_id.as_bytes());
        self.push(b",");
        if json.len() >= SPLICE_AT {
            self.spliced.push_back((self.buf.len(), json.clone()));
            self.unsent += json.len();
        } else {
            self.push(json.as_bytes());
        }
        self.push(b"]");
    }

    fn unsent(&self) -> usize {
        self.unsent
    }

    /// Note that `n` bytes more of what's unsent are sent.
    fn advance(&mut self, mut n: usize) {
        self.unsent -= n;
        while n > 0 {
            match self.spliced.front() {
                Some((place, _)) if self.sent < *place => {
                    let k = n.min(place - self.sent);
                    self.sent += k;
                    n -= k;
                }
                Some((_, json)) => {
                    let k = n.min(json.len() - self.sent_spliced);
                    self.sent_spliced += k;
                    n -= k;
                    if self.sent_spliced == json.len() {
                        self.spliced.pop_front();
                        self.sent_spliced = 0;
                    }
                }
                None => {
                    self.sent += n;
                    n = 0;
                }
            }
        }
    }

    /// Send what it can of what's framed: ready once it's all sent, and
    /// flushed from any layer between, as TLS.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut wrote = false;
        while self.unsent > 0 {
            let OutState {
                io,
                buf,
                spliced,
                sent,
                sent_spliced,
                ..
            } = &mut *self;
            let slices = slices(buf, spliced, *sent, *sent_spliced);
            let written = Pin::new(&mut **io).poll_write_vectored(cx, &slices);
            match written {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.advance(n);
                    wrote = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if wrote {
            self.buf.clear();
            self.sent = 0;
            if self.buf.capacity() > KEEP_BUFFER {
                self.buf = Vec::new();
            }
        }
        Pin::new(&mut *self.io).poll_flush(cx)
    }
}

/// The pieces of what's unsent, in order, of `buf` from `sent` with `spliced`
/// spliced in, the first from `sent_spliced` if `sent` is at its place: as
/// many as are written at once at most.
fn slices<'b>(
    buf: &'b [u8],
    spliced: &'b VecDeque<(usize, Arc<String>)>,
    sent: usize,
    sent_spliced: usize,
) -> Vec<IoSlice<'b>> {
    let mut slices = Vec::with_capacity(MAX_SLICES);
    let mut at = sent;
    for (n, (place, json)) in spliced.iter().enumerate() {
        if slices.len() + 2 > MAX_SLICES {
            return slices;
        }
        if at < *place {
            slices.push(IoSlice::new(&buf[at..*place]));
        }
        let from = if n == 0 && sent == *place {
            sent_spliced
        } else {
            0
        };
        slices.push(IoSlice::new(&json.as_bytes()[from..]));
        at = *place;
    }
    if at < buf.len() {
        slices.push(IoSlice::new(&buf[at..]));
    }
    slices
}

impl Writer {
    pub(super) fn new(io: Box<dyn Write>) -> Writer {
        let state = OutState {
            io,
            buf: Vec::new(),
            spliced: VecDeque::new(),
            sent: 0,
            sent_spliced: 0,
            unsent: 0,
        };
        Writer {
            out: Arc::new(Out {
                state: Mutex::new(state),
                wanted: Notify::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, OutState> {
        self.out.state.lock().expect("unpoisoned")
    }

    /// A text message.
    pub fn text(&mut self, text: &str) {
        let mut state = self.state();
        state.header(TEXT, text.len());
        state.push(text.as_bytes());
    }

    /// `["EVENT", sub_id, event]`, the subscription id [quoted](super::quoted)
    /// and the event serialized.
    pub fn event(&mut self, sub_id: &str, json: &Arc<String>) {
        self.state().event(sub_id, json);
    }

    pub fn ping(&mut self) {
        self.state().header(PING, 0);
    }

    /// Answer a ping, with its payload.
    pub fn pong(&mut self, payload: &[u8]) {
        let mut state = self.state();
        state.header(PONG, payload.len());
        state.push(payload);
    }

    /// A close frame, with a status code.
    pub fn close(&mut self, code: u16) {
        let mut state = self.state();
        state.header(CLOSE, 2);
        state.push(&code.to_be_bytes());
    }

    /// Send what's framed.
    pub async fn flush(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.state().poll_send(cx)).await
    }

    /// Send what's framed, and end the stream.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.flush().await?;
        std::future::poll_fn(|cx| Pin::new(&mut *self.state().io).poll_shutdown(cx)).await
    }

    /// Once a [`Direct`] left something for the connection to send.
    pub async fn wanted(&self) {
        self.out.wanted.notified().await
    }

    /// A way for another thread to send the client events.
    pub fn direct(&self) -> Direct {
        Direct(self.out.clone())
    }
}

/// Sends a connection's client events from any thread, along with what the
/// connection sends: see [`Direct::event`].
#[derive(Clone)]
pub struct Direct(Arc<Out>);

impl Direct {
    /// Send `["EVENT", sub_id, event]` now, as much as the socket takes at
    /// once, if nothing else waits to be: the rest is left to the
    /// connection, as is all of it if something else waits, to send with
    /// that. Returns false, and sends nothing, if too much waits already.
    pub fn event(&self, sub_id: &str, json: &Arc<String>) -> bool {
        let mut state = self.0.state.lock().expect("unpoisoned");
        let unsent = state.unsent();
        if unsent > MAX_UNSENT {
            return false;
        }
        state.event(sub_id, json);
        // Something else waiting is being sent, or will be, by a task
        // that's to be woken when it can: polling here would take its
        // place.
        if unsent == 0 {
            let mut cx = Context::from_waker(Waker::noop());
            let sent = state.poll_send(&mut cx);
            if !matches!(sent, Poll::Ready(Ok(()))) {
                self.0.wanted.notify_one();
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// A client's frame of `payload`, masked with `mask`.
    fn masked(first: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut frame = vec![first];
        match payload.len() {
            len @ 0..=125 => frame.push(0x80 | len as u8),
            len @ 126..=0xffff => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        frame
    }

    fn reader(bytes: Vec<u8>, max: usize) -> Reader {
        Reader {
            io: Box::new(std::io::Cursor::new(bytes)),
            buf: BytesMut::new(),
            max,
            partial: None,
        }
    }

    async fn all(mut reader: Reader) -> Vec<Result<Message, Error>> {
        let mut out = Vec::new();
        while let Some(message) = reader.next().await {
            let stop = message.is_err();
            out.push(message);
            if stop {
                break;
            }
        }
        out
    }

    fn texts(messages: &[Result<Message, Error>]) -> Vec<String> {
        messages
            .iter()
            .map(|message| match message {
                Ok(Message::Text(text)) => text.to_string(),
                Ok(other) => format!("{other:?}"),
                Err(err) => format!("{err:?}"),
            })
            .collect()
    }

    #[tokio::test]
    async fn reads_what_comes_after_waiting_without_a_buffer() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let mut reader = Reader {
            io: Box::new(server),
            buf: BytesMut::new(),
            max: 1 << 20,
            partial: None,
        };
        let mask = [1, 2, 3, 4];
        let long = "y".repeat(QUIET_READ * 3);
        for text in ["short", long.as_str(), "after"] {
            let read = tokio::spawn(async move {
                let message = reader.next().await;
                (reader, message)
            });
            tokio::task::yield_now().await;
            client
                .write_all(&masked(0x81, text.as_bytes(), mask))
                .await
                .unwrap();
            let message;
            (reader, message) = read.await.unwrap();
            assert_eq!(texts(&[message.unwrap()]), [text]);
        }
        // Two at once: the second is read with the first.
        let mut both = masked(0x81, long.as_bytes(), mask);
        both.extend(masked(0x81, b"two", mask));
        client.write_all(&both).await.unwrap();
        drop(client);
        assert_eq!(texts(&all(reader).await), [long, "two".to_string()]);
    }

    #[tokio::test]
    async fn reads_frames_whole_fragmented_and_controls_between() {
        let mask = [1, 2, 3, 4];
        let long = "x".repeat(70_000);
        let mut bytes = masked(0x81, b"hello", mask);
        bytes.extend(masked(0x81, long.as_bytes(), [9, 8, 7, 6]));
        bytes.extend(masked(0x01, "fr".as_bytes(), mask));
        bytes.extend(masked(0x89, b"hi", mask));
        bytes.extend(masked(0x00, "ag".as_bytes(), mask));
        bytes.extend(masked(0x80, "ment ✓".as_bytes(), mask));
        bytes.extend(masked(0x81, b"", mask));
        bytes.extend(masked(0x82, b"\x00\xff", mask));
        bytes.extend(masked(0x88, &1000u16.to_be_bytes(), mask));
        let messages = all(reader(bytes, 1 << 20)).await;
        assert_eq!(
            texts(&messages),
            [
                "hello".to_string(),
                long,
                "Ping(b\"hi\")".to_string(),
                "fragment ✓".to_string(),
                "".to_string(),
                "Binary".to_string(),
                "Close".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn refuses_what_breaks_the_protocol_or_the_limits() {
        let mask = [5, 6, 7, 8];
        let unmasked = vec![0x81, 2, b'h', b'i'];
        let reserved = masked(0xc1, b"hi", mask);
        let unknown = masked(0x83, b"hi", mask);
        let fragmented_ping = masked(0x09, b"hi", mask);
        let long_ping = masked(0x89, &[0; 126], mask);
        let stray = masked(0x80, b"hi", mask);
        let mut interleaved = masked(0x01, b"a", mask);
        interleaved.extend(masked(0x81, b"b", mask));
        let big = masked(0x81, &[b'a'; 101], mask);
        let mut big_in_pieces = masked(0x01, &[b'a'; 60], mask);
        big_in_pieces.extend(masked(0x80, &[b'a'; 60], mask));
        let not_utf8 = masked(0x81, b"\xff\xfe", mask);
        for (bytes, code) in [
            (unmasked, 1002),
            (reserved, 1002),
            (unknown, 1002),
            (fragmented_ping, 1002),
            (long_ping, 1002),
            (stray, 1002),
            (interleaved, 1002),
            (big, 1009),
            (big_in_pieces, 1009),
            (not_utf8, 1007),
        ] {
            let messages = all(reader(bytes.clone(), 100)).await;
            match messages.last() {
                Some(Err(err)) => assert_eq!(err.code(), code, "{bytes:?}"),
                other => panic!("{bytes:?}: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn reads_a_frame_however_it_arrives() {
        let frame = masked(0x81, "split ✓ across reads".as_bytes(), [3, 1, 4, 1]);
        for cut in 1..frame.len() {
            let (a, b) = frame.split_at(cut);
            let (mut client, server) = tokio::io::duplex(64);
            let mut reader = Reader {
                io: Box::new(server),
                buf: BytesMut::new(),
                max: 1 << 10,
                partial: None,
            };
            let (a, b) = (a.to_vec(), b.to_vec());
            let writing = tokio::spawn(async move {
                client.write_all(&a).await.unwrap();
                tokio::task::yield_now().await;
                client.write_all(&b).await.unwrap();
                client
            });
            match reader.next().await {
                Some(Ok(Message::Text(text))) => assert_eq!(&*text, "split ✓ across reads"),
                other => panic!("cut at {cut}: {other:?}"),
            }
            drop(writing.await.unwrap());
        }
    }

    #[test]
    fn unmasks_as_a_byte_at_a_time_does() {
        for len in 0..40 {
            let mask = [0x12, 0x34, 0x56, 0x78];
            let plain: Vec<u8> = (0..len as u8).collect();
            let mut payload: Vec<u8> = plain
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i % 4])
                .collect();
            unmask(&mut payload, mask);
            assert_eq!(payload, plain);
        }
    }

    #[tokio::test]
    async fn frames_what_it_writes() {
        let (client, server) = tokio::io::duplex(1 << 20);
        let mut writer = Writer::new(Box::new(server));
        let long = "y".repeat(60_000);
        writer.text("short");
        writer.event("\"sub\"", &Arc::new("{\"id\":1}".into()));
        writer.text(&long);
        writer.ping();
        writer.pong(b"pp");
        writer.close(1001);
        writer.shutdown().await.unwrap();
        let mut read = Vec::new();
        let mut client = client;
        client.read_to_end(&mut read).await.unwrap();
        let mut expect = vec![0x81, 5];
        expect.extend_from_slice(b"short");
        let event = b"[\"EVENT\",\"sub\",{\"id\":1}]";
        expect.extend_from_slice(&[0x81, event.len() as u8]);
        expect.extend_from_slice(event);
        expect.extend_from_slice(&[0x81, 126]);
        expect.extend_from_slice(&60_000u16.to_be_bytes());
        expect.extend_from_slice(long.as_bytes());
        expect.extend_from_slice(&[0x89, 0, 0x8a, 2, b'p', b'p', 0x88, 2]);
        expect.extend_from_slice(&1001u16.to_be_bytes());
        assert_eq!(read, expect);
    }

    #[tokio::test]
    async fn sends_directly_or_leaves_it_to_the_connection() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut writer = Writer::new(Box::new(server));
        let direct = writer.direct();
        let frame = |sub: &str, json: &str| {
            let text = format!("[\"EVENT\",{sub},{json}]");
            let mut frame = vec![0x81];
            match text.len() {
                len @ 0..=125 => frame.push(len as u8),
                len => {
                    frame.push(126);
                    frame.extend_from_slice(&(len as u16).to_be_bytes());
                }
            }
            frame.extend_from_slice(text.as_bytes());
            frame
        };
        async fn read(
            mut client: tokio::io::DuplexStream,
            len: usize,
        ) -> (tokio::io::DuplexStream, Vec<u8>) {
            let mut got = vec![0; len];
            client.read_exact(&mut got).await.unwrap();
            (client, got)
        }

        // Sent at once, nothing waiting.
        assert!(direct.event("\"a\"", &Arc::new("1".into())));
        let (c, got) = read(client, frame("\"a\"", "1").len()).await;
        assert_eq!(got, frame("\"a\"", "1"));
        client = c;

        // What the connection framed goes first, then this, both sent when
        // it flushes.
        writer.text("t");
        assert!(direct.event("\"b\"", &Arc::new("2".into())));
        writer.flush().await.unwrap();
        let mut expect = vec![0x81, 1, b't'];
        expect.extend(frame("\"b\"", "2"));
        let (c, got) = read(client, expect.len()).await;
        assert_eq!(got, expect);
        client = c;

        // More than the socket takes: the rest is the connection's to send,
        // whether it's copied in or spliced.
        for long in ["x".repeat(200), "z".repeat(SPLICE_AT * 3)] {
            assert!(direct.event("\"c\"", &Arc::new(long.clone())));
            tokio::time::timeout(std::time::Duration::from_secs(1), writer.wanted())
                .await
                .unwrap();
            let reading = tokio::spawn(read(client, frame("\"c\"", &long).len()));
            writer.flush().await.unwrap();
            let (c, got) = reading.await.unwrap();
            assert_eq!(got, frame("\"c\"", &long));
            client = c;
        }
    }

    /// A socket that takes a few bytes a write, gathered from the pieces
    /// it's given, and isn't ready every other time it's asked.
    struct Trickle {
        got: Arc<Mutex<Vec<u8>>>,
        ready: bool,
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            slices: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.ready = !self.ready;
            if !self.ready {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut left = 7;
            let mut got = self.got.lock().unwrap();
            for slice in slices {
                let n = left.min(slice.len());
                got.extend_from_slice(&slice[..n]);
                left -= n;
                if left == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(7 - left))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Events' JSON spliced in, long, or copied, short, and other messages
    /// between, sent a few bytes at a time, come out as they were framed,
    /// past as many pieces as are written at once.
    #[tokio::test]
    async fn sends_spliced_json_in_order() {
        let got = Arc::new(Mutex::new(Vec::new()));
        let mut writer = Writer::new(Box::new(Trickle {
            got: got.clone(),
            ready: false,
        }));
        let mut expect = Vec::new();
        for round in 0..3 {
            for n in 0..MAX_SLICES {
                let len = if n % 3 == 0 {
                    10 + n
                } else {
                    SPLICE_AT + n * 37
                };
                let json = Arc::new(format!(
                    "\"{}\"",
                    char::from(b'a' + (n % 26) as u8).to_string().repeat(len)
                ));
                writer.event("\"s\"", &json);
                let text = format!("[\"EVENT\",\"s\",{json}]");
                expect.push(0x81);
                match text.len() {
                    len @ 0..=125 => expect.push(len as u8),
                    len => {
                        expect.push(126);
                        expect.extend_from_slice(&(len as u16).to_be_bytes());
                    }
                }
                expect.extend_from_slice(text.as_bytes());
                if n % 10 == 0 {
                    writer.ping();
                    expect.extend_from_slice(&[0x89, 0]);
                }
            }
            writer.flush().await.unwrap();
            assert_eq!(*got.lock().unwrap(), expect, "round {round}");
            assert_eq!(writer.state().unsent(), 0);
        }
    }

    /// However it's served, a connection over TCP is read and written as
    /// one, and not through what it was served with.
    #[tokio::test]
    async fn finds_the_tcp_stream_of_a_connection() {
        let (send, mut found) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().route(
            "/",
            axum::routing::get(move |upgrade: Upgrade| async move {
                tokio::spawn(async move {
                    let tcp = tcp(upgrade.on_upgrade.await.unwrap());
                    send.send(tcp.map(|(_, read)| read).ok()).unwrap();
                });
                StatusCode::SWITCHING_PROTOCOLS
            }),
        );
        let request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\nmore";
        for ours in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let app = app.clone();
            let serving = tokio::spawn(async move {
                match ours {
                    true => crate::serve::serve(listener, app, std::future::pending()).await,
                    false => axum::serve(listener, app).await.unwrap(),
                }
            });
            client.write_all(request).await.unwrap();
            let found = found.recv().await.unwrap();
            assert_eq!(found.as_deref(), Some(&b"more"[..]), "ours: {ours}");
            serving.abort();
        }
    }

    #[test]
    fn accepts_keys_as_the_rfc_says() {
        // RFC 6455 §1.3's example.
        assert_eq!(
            accept(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
