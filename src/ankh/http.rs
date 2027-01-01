//! Ankh over HTTP (07): what each endpoint answers.

mod files;

use std::collections::HashMap;
use std::io::{Read, Write as _};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ankh::auth::{Request as Asked, Token, operation};
use ankh::json::Value;
use ankh::query::{DEFAULT_LIMIT, Query};
use ankh::uri::INFO_PATH;
use ankh::{query_url, time};
use axum::body::Body;
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header,
};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use bytes::Bytes;
use futures_util::StreamExt;
use ring::digest;
use tokio::sync::{Notify, Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use super::Place;
use super::answer::{self, object};
use super::channels::{self, Channels};
use super::files::Files;
use super::follows::{self, Follower};
use super::internet::Outside;
use super::live::{Live, Message};
use super::push::Pusher;
use super::query::Bounds;
use super::rules::{self, MAX_RECORD_BYTES, Sent, What};
use super::schedule::{self, Scheduled};
use super::store::{
    Fail, MAX_DEFINITION_BYTES, Reads, Refusal, Result, Store, Taken, With, refuse, refuse_with,
};
use crate::capture::{self, Asks, Ended};
use crate::metrics::METRICS;
use crate::plugin::Peer;
use crate::relay::throttle::{Client, Throttle, Verdict};
use crate::relay::ws::Upgrade;

/// What a request may have at most (10 §1.2), beside what [`Bounds`] has:
/// the least they may be.
const MAX_QUERY_BYTES: usize = 4_194_304;
const MAX_PUSH_BYTES: usize = 65_536;
const MAX_SCHEDULED: usize = 100;

/// Answers smaller than this go uncompressed: they fit in a few packets, and
/// what those of one record or two would save takes as long as the rest of
/// answering.
const COMPRESS_FROM: usize = 4_096;
/// The longest a request's body may take to come.
const BODY_TIMEOUT: Duration = Duration::from_secs(60);
/// Bodies larger than this wait until those being read, all together, leave
/// room for them: over HTTP/2 one client can send many at once.
const SMALL_BODY: usize = 128 * 1024;
/// How much larger bodies may hold together, in KiB.
const LARGE_BODIES: usize = 256 * 1024;
/// A request to publish of up to this much is checked where it's read, in
/// less time than it takes to have another thread do it. Those that a root
/// key signed, which take far longer to check, are all larger.
const SMALL_PUBLISH: usize = 16 * 1024;
/// How long one write to a stream may take before its client is taken to
/// have stopped reading.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest a stream says nothing (08 §10).
const HEARTBEAT: Duration = Duration::from_secs(30);
const PURGE_EVERY: Duration = Duration::from_secs(60);
/// Records dropped at once, others being stored in between.
const PURGE_BATCH: usize = 500;
/// Tokens whose signatures needn't be checked again.
const MAX_TOKENS: usize = 10_000;
const YEAR: i64 = 31_536_000;

/// Where the pages of the specification are, that its schemas link to.
const SITE: &str = "https://ankh.social";
const SCHEMAS: &str = include_str!("schemas/ankh.schema.json");
const OPENAPI: &str = include_str!("schemas/openapi.json");

/// What the relay says of itself, and how much it takes.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Its URL, which tokens name, and where its endpoints are.
    pub place: Place,
    pub name: String,
    pub description: String,
    pub icon: Option<String>,
    pub contact: Option<String>,
    pub max_subscriptions: usize,
    pub bounds: Bounds,
    /// How it follows whom its users follow, if it does.
    pub follows: Option<follows::Settings>,
    /// How much its live channels take, if it has any.
    pub live: Option<channels::Settings>,
}

/// A token whose signature was checked, when key records had changed so
/// often.
struct Checked {
    token: Token,
    keys: u64,
}

/// Who a request is from.
#[derive(Clone)]
struct Viewer {
    identity: String,
    key: String,
    /// When its token expires.
    expires: i64,
    token: Token,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Publish,
    Query,
    Count,
    Schedule,
    Push,
    FileUpload,
    FileList,
    FileDelete,
    Live,
}

pub struct Ankh {
    pub store: Arc<Store>,
    settings: Settings,
    /// The base URL, which its endpoints are after.
    base: String,
    info: Value,
    schemas: Bytes,
    openapi: Bytes,
    operations: [String; 9],
    tokens: Mutex<HashMap<String, Arc<Checked>>>,
    /// Streams open, by client.
    streams: Arc<Mutex<HashMap<String, usize>>>,
    /// A place per core for queries: shared with Nostr's.
    queries: Arc<Semaphore>,
    /// Room for large bodies, in KiB.
    bodies: Semaphore,
    /// What each client may download: Nostr's too.
    throttle: Option<Arc<Throttle>>,
    push: Arc<Pusher>,
    /// People's files, if it stores any.
    pub files: Option<Arc<Files>>,
    /// Gets what those whom its users follow publish, if it does.
    pub follower: Option<Arc<Follower>>,
    /// Passes on what people say right now, if it does.
    pub channels: Option<Arc<Channels>>,
    scheduled: Arc<Notify>,
    stop: CancellationToken,
}

/// An answer that refuses, with HTTP's own status and headers if it has any.
struct Refused {
    fail: Fail,
    status: Option<StatusCode>,
    headers: Vec<(HeaderName, String)>,
}

impl<E: Into<Fail>> From<E> for Refused {
    fn from(fail: E) -> Refused {
        Refused {
            fail: fail.into(),
            status: None,
            headers: Vec::new(),
        }
    }
}

impl Refused {
    /// HTTP's own errors, which use `invalid` (07 §1.6).
    fn http(status: StatusCode, message: impl Into<String>) -> Refused {
        Refused {
            fail: refuse("invalid", message),
            status: Some(status),
            headers: Vec::new(),
        }
    }

    fn with(mut self, name: HeaderName, value: impl Into<String>) -> Refused {
        self.headers.push((name, value.into()));
        self
    }
}

type Answered<T> = std::result::Result<T, Refused>;

/// What's answered, before it's compressed.
struct Answer {
    status: StatusCode,
    /// JSON.
    body: Option<Vec<u8>>,
    /// What tells it from what the same request gets another time, if
    /// that's less than all of it.
    tag: Option<Vec<u8>>,
    schema: Option<&'static str>,
    headers: Vec<(HeaderName, String)>,
}

impl Answer {
    fn new(status: StatusCode, body: Value, schema: &'static str) -> Answer {
        Answer {
            body: Some(body.canonical().into()),
            schema: Some(schema),
            ..Answer::empty(status)
        }
    }

    fn empty(status: StatusCode) -> Answer {
        Answer {
            status,
            body: None,
            tag: None,
            schema: None,
            headers: Vec::new(),
        }
    }

    /// Its `ETag`.
    fn etag(&self) -> Option<String> {
        let mut hash = digest::Context::new(&digest::SHA256);
        match &self.tag {
            Some(tag) => {
                // Another version may write the same differently.
                hash.update(env!("CARGO_PKG_VERSION").as_bytes());
                hash.update(tag);
            }
            None => hash.update(self.body.as_ref()?),
        }
        let hash = BASE64_URL_SAFE_NO_PAD.encode(&hash.finish().as_ref()[..16]);
        Some(format!("\"{hash}\""))
    }

    fn with(mut self, name: HeaderName, value: impl Into<String>) -> Answer {
        self.headers.push((name, value.into()));
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Zstd,
    Gzip,
}

impl Encoding {
    fn name(self) -> &'static str {
        match self {
            Encoding::Zstd => "zstd",
            Encoding::Gzip => "gzip",
        }
    }

    /// The largest body that's compressed where it's sent, which takes less
    /// than a fifth of a millisecond.
    fn quick(self) -> usize {
        match self {
            Encoding::Zstd => 64 << 10,
            Encoding::Gzip => 32 << 10,
        }
    }

    /// The best that a request's `Accept-Encoding` allows, if any.
    fn accepted(headers: &HeaderMap) -> Option<Encoding> {
        let offered = weights(headers, header::ACCEPT_ENCODING);
        let weight = |name: &str| {
            offered
                .iter()
                .find(|(n, _)| n == name)
                .or_else(|| offered.iter().find(|(n, _)| n == "*"))
                .map_or(0.0, |(_, q)| *q)
        };
        [Encoding::Zstd, Encoding::Gzip]
            .into_iter()
            .find(|e| weight(e.name()) > 0.0)
    }
}

/// What a header lists, with the `q` of each.
fn weights(headers: &HeaderMap, name: HeaderName) -> Vec<(String, f32)> {
    let lines = headers.get_all(name);
    let parts = lines
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','));
    parts
        .map(|part| {
            let mut params = part.split(';').map(|p| p.trim().to_ascii_lowercase());
            let name = params.next().unwrap_or_default();
            let q = params.find_map(|p| p.strip_prefix("q=")?.parse().ok());
            (name, q.unwrap_or(1.0))
        })
        .collect()
}

/// At the lowest level: over half of a record is a signature, which doesn't
/// get smaller, so the others take up to three times as long for a few
/// percent.
fn compress(body: &[u8], encoding: Encoding) -> std::io::Result<Vec<u8>> {
    match encoding {
        Encoding::Zstd => zstd::bulk::compress(body, 1),
        Encoding::Gzip => {
            let mut out = flate2::write::GzEncoder::new(
                Vec::with_capacity(body.len()),
                flate2::Compression::fast(),
            );
            out.write_all(body)?;
            out.finish()
        }
    }
}

/// Reads a body back, of at most so many bytes.
fn decompress(body: &[u8], encoding: Encoding, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let read = match encoding {
        Encoding::Zstd => zstd::stream::read::Decoder::with_buffer(body)
            .and_then(|d| d.take(max as u64 + 1).read_to_end(&mut out)),
        Encoding::Gzip => flate2::read::MultiGzDecoder::new(body)
            .take(max as u64 + 1)
            .read_to_end(&mut out),
    };
    read.map_err(|_| {
        refuse(
            "invalid",
            format!("the body isn't valid {}", encoding.name()),
        )
    })?;
    if out.len() > max {
        Err(too_large(max))
    } else {
        Ok(out)
    }
}

fn too_large(max: usize) -> Fail {
    refuse(
        "too-large",
        format!("request bodies are at most {max} bytes"),
    )
}

/// A stream's bytes, compressed as they're written.
enum Encoder {
    Plain(Vec<u8>),
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Zstd(Box<zstd::stream::write::Encoder<'static, Vec<u8>>>),
}

impl Encoder {
    fn new(encoding: Option<Encoding>) -> std::io::Result<Encoder> {
        Ok(match encoding {
            None => Encoder::Plain(Vec::new()),
            Some(Encoding::Gzip) => Encoder::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::fast(),
            )),
            Some(Encoding::Zstd) => {
                let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
                // Thousands may be open, and each keeps this much.
                encoder.window_log(17)?;
                Encoder::Zstd(Box::new(encoder))
            }
        })
    }

    fn write(&mut self, text: &[u8]) -> std::io::Result<()> {
        match self {
            Encoder::Plain(out) => out.write_all(text),
            Encoder::Gzip(out) => out.write_all(text),
            Encoder::Zstd(out) => out.write_all(text),
        }
    }

    fn event(&mut self, (name, data): &Message) -> std::io::Result<()> {
        for part in [b"event: ", name.as_bytes(), b"\ndata: ", data, b"\n\n"] {
            self.write(part)?;
        }
        Ok(())
    }

    /// All that was written, so that it can be read.
    fn flush(&mut self) -> std::io::Result<Bytes> {
        let out = match self {
            Encoder::Plain(out) => out,
            Encoder::Gzip(out) => {
                out.flush()?;
                out.get_mut()
            }
            Encoder::Zstd(out) => {
                out.flush()?;
                out.get_mut()
            }
        };
        Ok(std::mem::take(out).into())
    }
}

/// One of a client's streams, for as long as it's open.
struct Slot {
    streams: Arc<Mutex<HashMap<String, usize>>>,
    client: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        METRICS.ankh_streams.dec();
        let mut streams = self.streams.lock().expect("unpoisoned");
        if let Some(open) = streams.get_mut(&self.client) {
            *open -= 1;
            if *open == 0 {
                streams.remove(&self.client);
            }
        }
    }
}

/// What the head of a request says.
struct Head {
    method: Method,
    path: String,
    /// What follows the `?`.
    search: Option<String>,
    headers: HeaderMap,
    /// The client's address.
    ip: IpAddr,
}

impl Head {
    fn text(&self, name: HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Whether its query's answer is asked for as a stream (08 §10): only by
    /// name.
    fn wants_stream(&self) -> bool {
        self.method != Method::HEAD
            && weights(&self.headers, header::ACCEPT)
                .iter()
                .any(|(name, q)| name == "text/event-stream" && *q > 0.0)
    }

    fn reads(&self) -> bool {
        self.method == Method::GET || self.method == Method::HEAD
    }

    fn target(&self) -> String {
        match &self.search {
            Some(search) => format!("{}?{search}", self.path),
            None => self.path.clone(),
        }
    }

    /// Only what reads takes a query in its URL.
    fn no_search(&self) -> Result<()> {
        if self.search.is_none() {
            Ok(())
        } else {
            Err(refuse(
                "invalid",
                format!("{} takes nothing after a ?", self.path),
            ))
        }
    }
}

/// How a query ended, for [`capture`].
fn outcome<T>(result: &Result<T>, found: impl FnOnce(&T) -> usize) -> Ended {
    match result {
        Ok(out) => Ended::Found(found(out)),
        Err(_) => Ended::Refused,
    }
}

impl Ankh {
    pub fn new(
        store: Arc<Store>,
        settings: Settings,
        files: Option<super::files::Settings>,
        queries: Arc<Semaphore>,
        throttle: Option<Arc<Throttle>>,
        outside: Outside,
        stop: CancellationToken,
    ) -> anyhow::Result<Arc<Ankh>> {
        let push = Pusher::open(
            store.clone(),
            settings.bounds.clone(),
            &settings.place.url,
            settings.contact.as_deref(),
            outside.deliver,
        )
        .map_err(|err| anyhow::anyhow!("reading registrations for pushes: {err:?}"))?;
        let files = files
            .map(|files| Files::open(files, store.clone(), outside.get, stop.clone()))
            .transpose()?;
        let info = info(&settings, &store.rules, files.as_deref());
        let follower = settings.follows.clone().map(|follows| {
            Follower::new(
                store.clone(),
                follows,
                settings.bounds.clone(),
                settings.place.url.clone(),
                outside.talk,
                queries.clone(),
                stop.clone(),
            )
        });
        let channels = settings.live.clone().map(|live| {
            let channels = Channels::start(live, &stop)?;
            anyhow::Ok(Arc::new(channels))
        });
        let has = Has {
            files: files.is_some(),
            live: channels.is_some(),
        };
        Ok(Arc::new(Ankh {
            info,
            schemas: linked(SCHEMAS, None, has)?,
            openapi: linked(OPENAPI, Some(&settings.place), has)?,
            channels: channels.transpose()?,
            operations: [
                "relay-publish",
                "relay-query",
                "relay-count",
                "relay-schedule",
                "relay-push",
                "file-upload",
                "file-list",
                "file-delete",
                "relay-live",
            ]
            .map(operation),
            base: settings.place.base(),
            store,
            settings,
            tokens: Mutex::default(),
            streams: Arc::default(),
            queries,
            bodies: Semaphore::new(LARGE_BODIES),
            throttle,
            push,
            files,
            follower,
            scheduled: Arc::default(),
            stop,
        }))
    }

    /// Start what goes on by itself: publishing what's scheduled, pushing
    /// what arrives, and dropping what's over.
    pub fn start(self: &Arc<Self>) {
        tokio::spawn(schedule::run(
            self.store.clone(),
            self.scheduled.clone(),
            self.stop.clone(),
        ));
        tokio::spawn(self.push.clone().run(self.stop.clone()));
        if let Some(files) = &self.files {
            tokio::spawn(files.clone().sweep());
        }
        match &self.follower {
            Some(follower) => follower.start(),
            // One that follows nobody any more keeps nothing of theirs.
            None => {
                let store = self.store.clone();
                tokio::spawn(async move {
                    if let Err(err) = follows::drop_copies(&store, Arc::default(), None).await {
                        tracing::error!("dropping copies of Ankh records failed: {err:?}");
                    }
                });
            }
        }
        let (store, stop) = (self.store.clone(), self.stop.clone());
        tokio::spawn(async move {
            while stop
                .run_until_cancelled(tokio::time::sleep(PURGE_EVERY))
                .await
                .is_some()
            {
                loop {
                    match store
                        .write(|w| w.forget_failed().and_then(|()| w.purge(PURGE_BATCH)))
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(err) => {
                            tracing::error!(
                                "dropping what's over from the Ankh store failed: {err:?}"
                            );
                            break;
                        }
                    }
                }
            }
        });
    }

    /// Answer a request for any path but `/`.
    pub async fn handle(self: Arc<Self>, ip: IpAddr, request: Request<Body>) -> Response<Body> {
        let (mut parts, body) = request.into_parts();
        let path = parts.uri.path();
        // A proxy may pass on where the endpoints are, or leave it out.
        let path = path
            .strip_prefix(&self.settings.place.path[..])
            .filter(|p| p.starts_with('/'))
            .unwrap_or(path)
            .to_owned();
        let upgrade = (path == "/live")
            .then(|| Upgrade::of(&mut parts).ok())
            .flatten();
        let head = Head {
            method: parts.method,
            path,
            search: parts.uri.query().map(str::to_owned),
            headers: parts.headers,
            ip,
        };
        if head.method == Method::OPTIONS {
            return preflight();
        }
        if head.path == "/live" {
            return match self.live(&head, upgrade) {
                Ok(response) => response,
                Err(refused) => self.refused(&head, refused).await,
            };
        }
        // Files are apart from what the store is asked for: one video would
        // use up all that a client may have of its records.
        let free = head.reads() && head.path.starts_with("/files/");
        if !free && let Err(refused) = self.wait_for_allowance(&head).await {
            return self.refused(&head, refused).await;
        }
        let response = match self.route(&head, body).await {
            Ok(response) => response,
            Err(refused) => self.refused(&head, refused).await,
        };
        let sent = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|n| n.to_str().ok()?.parse().ok());
        if let (Some(sent), true) = (sent, !free && head.method != Method::HEAD) {
            self.charge(head.ip, sent);
        }
        response
    }

    /// Hold a request until its client has room for more, as Nostr's are.
    async fn wait_for_allowance(&self, head: &Head) -> Answered<()> {
        let Some(throttle) = self
            .throttle
            .as_ref()
            .filter(|t| !t.exempts_peer(Peer::Ip(head.ip)))
        else {
            return Ok(());
        };
        match throttle.verdict(Client::of(Peer::Ip(head.ip), 0), Instant::now()) {
            Verdict::Go => {}
            Verdict::Wait(wait) => tokio::time::sleep(wait).await,
            Verdict::Refuse(wait) => {
                let seconds = wait.as_secs().max(1) as i64;
                return Err(refuse_with(
                    "rate-limited",
                    "this client has downloaded too much lately",
                    With::RetryAfter(seconds),
                )
                .into());
            }
        }
        Ok(())
    }

    fn charge(&self, ip: IpAddr, bytes: usize) {
        if let Some(throttle) = self
            .throttle
            .as_ref()
            .filter(|t| !t.exempts_peer(Peer::Ip(ip)))
        {
            throttle.charge(Client::of(Peer::Ip(ip), 0), bytes, Instant::now());
        }
    }

    async fn route(self: &Arc<Self>, head: &Head, body: Body) -> Answered<Response<Body>> {
        let path = &head.path[..];
        let file = path.strip_prefix("/files/");
        let takes: &[Method] = match path {
            "/records" => &[Method::POST],
            "/query" | "/count" | "/scheduled" | "/push" => {
                &[Method::GET, Method::HEAD, Method::POST]
            }
            INFO_PATH | "/ankh.schema.json" | "/openapi.json" => &[Method::GET, Method::HEAD],
            "/files" => &[Method::GET, Method::HEAD, Method::POST],
            _ if file.is_some() => &[Method::GET, Method::HEAD, Method::PUT, Method::DELETE],
            _ if path.starts_with("/scheduled/") => &[Method::GET, Method::HEAD, Method::DELETE],
            _ if path.starts_with("/push/") => &[Method::DELETE],
            _ => return Err(Refused::http(StatusCode::NOT_FOUND, "no such endpoint")),
        };
        if !takes.contains(&head.method) {
            let takes = takes
                .iter()
                .map(Method::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(Refused::http(
                StatusCode::METHOD_NOT_ALLOWED,
                format!("{path} takes {takes}"),
            )
            .with(header::ALLOW, takes));
        }
        let answer = match path {
            INFO_PATH => Answer::new(StatusCode::OK, self.info.clone(), "info")
                .with(header::CACHE_CONTROL, "public, max-age=300"),
            "/ankh.schema.json" => {
                return self
                    .document(head, self.schemas.clone(), "application/schema+json")
                    .await;
            }
            "/openapi.json" => {
                return self
                    .document(head, self.openapi.clone(), "application/json")
                    .await;
            }
            "/records" => self.publish(head, body).await?,
            "/query" if head.wants_stream() => return self.subscribe(head, body).await,
            "/query" => self.query(head, body).await?,
            "/count" => self.count(head, body).await?,
            "/files" => self.file_request(head, body, None).await?,
            _ if let Some(name) = file => {
                if head.reads() {
                    return self.read_file(head, name).await;
                }
                self.file_request(head, body, file).await?
            }
            _ if path.starts_with("/scheduled") => {
                self.schedule(head, body, path.strip_prefix("/scheduled/"))
                    .await?
            }
            _ => {
                self.registrations(head, body, path.strip_prefix("/push/"))
                    .await?
            }
        };
        self.send(head, answer).await
    }

    // Answers.

    async fn refused(&self, head: &Head, refused: Refused) -> Response<Body> {
        if let Fail::Failed(err) = &refused.fail {
            tracing::error!("answering {} {} failed: {err:#}", head.method, head.path);
            METRICS.ankh_failed.inc();
        }
        let told = answer::told(&refused.fail);
        let status = refused
            .status
            .or_else(|| StatusCode::from_u16(answer::status(told.code)).ok())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut answer = Answer {
            headers: refused.headers,
            ..Answer::new(status, answer::refusal(&told), "error")
        };
        if status == StatusCode::UNAUTHORIZED {
            answer = answer.with(header::WWW_AUTHENTICATE, "Ankh");
        }
        if let With::RetryAfter(seconds) = told.with {
            answer = answer.with(header::RETRY_AFTER, seconds.to_string());
        }
        if ["/scheduled", "/push"]
            .iter()
            .any(|p| head.path.starts_with(p))
            || head.path == "/files"
        {
            answer = answer.with(header::CACHE_CONTROL, "no-store");
        } else if head.path == "/query" {
            answer = answer.with(header::VARY, "Accept, Accept-Encoding");
        }
        self.send(head, answer).await.unwrap_or_else(|_| {
            let mut response = Response::new(Body::empty());
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            response
        })
    }

    /// Send JSON, linked to its schema (07 §1.7), and compressed if that's
    /// worth it.
    async fn send(&self, head: &Head, answer: Answer) -> Answered<Response<Body>> {
        let etag = if answer.status == StatusCode::OK && head.reads() {
            answer.etag()
        } else {
            None
        };
        let mut out = Response::builder().status(answer.status);
        let headers = out.headers_mut().expect("nothing was wrong yet");
        cors(headers);
        for (name, value) in answer.headers {
            headers.insert(
                name,
                HeaderValue::from_str(&value).map_err(anyhow::Error::from)?,
            );
        }
        let Some(body) = answer.body else {
            return Ok(out.body(Body::empty()).map_err(anyhow::Error::from)?);
        };
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers
            .entry(header::VARY)
            .or_insert(HeaderValue::from_static("Accept-Encoding"));
        if let Some(schema) = answer.schema {
            headers.insert(
                header::LINK,
                HeaderValue::from_str(&self.link(schema)).map_err(anyhow::Error::from)?,
            );
        }
        if let Some(etag) = etag {
            let same = matches_etag(head, &etag);
            headers.insert(
                header::ETAG,
                HeaderValue::from_str(&etag).map_err(anyhow::Error::from)?,
            );
            if same {
                return Ok(out
                    .status(StatusCode::NOT_MODIFIED)
                    .body(Body::empty())
                    .map_err(anyhow::Error::from)?);
            }
        }
        let encoding = Encoding::accepted(&head.headers).filter(|_| body.len() >= COMPRESS_FROM);
        let (body, encoding) = match encoding {
            Some(encoding) if body.len() > encoding.quick() => {
                tokio::task::spawn_blocking(move || encode(body, Some(encoding)))
                    .await
                    .map_err(anyhow::Error::from)?
            }
            _ => encode(body, encoding),
        };
        finish_body(head, out, body, encoding)
    }

    fn link(&self, schema: &str) -> String {
        let base = &self.settings.place.path;
        let service = if schema == "info" {
            format!(", <{base}/openapi.json>; rel=\"service-desc\"")
        } else {
            String::new()
        };
        format!("<{base}/ankh.schema.json#/$defs/{schema}>; rel=\"describedby\"{service}")
    }

    /// A document that's the same for everyone.
    async fn document(
        &self,
        head: &Head,
        body: Bytes,
        content_type: &'static str,
    ) -> Answered<Response<Body>> {
        let mut out = Response::builder();
        let headers = out.headers_mut().expect("nothing was wrong yet");
        cors(headers);
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        let encoding = Encoding::accepted(&head.headers);
        let (body, encoding) = tokio::task::spawn_blocking(move || encode(body.into(), encoding))
            .await
            .map_err(anyhow::Error::from)?;
        finish_body(head, out, body, encoding)
    }

    // Requests.

    /// Who a request is by, if it has a token (09 §7), which may be for some
    /// operations only.
    async fn viewer(&self, head: &Head, operation: Operation) -> Result<Option<Viewer>> {
        let Some(given) = head.headers.get(header::AUTHORIZATION) else {
            return Ok(None);
        };
        let now = self.store.now();
        let token = self.token(
            given.as_bytes(),
            head.method.as_str(),
            &head.target(),
            operation,
        )?;
        let has_body = head.headers.contains_key(header::TRANSFER_ENCODING)
            || head.text(header::CONTENT_LENGTH).is_some_and(|n| n != "0");
        // What has a body is held to it once that's read.
        let sends = head.method == Method::PUT || (head.method == Method::POST && has_body);
        if !sends && !token.is_of_body(b"") {
            return Err(refuse("auth-required", "the token is for another body"));
        }
        let record = token.record();
        let viewer = Viewer {
            identity: record.author().to_owned(),
            key: record.key().unwrap_or_default().to_owned(),
            expires: record.expires().map_or(now, time::millis),
            token,
        };
        Ok(Some(viewer))
    }

    /// What an `Authorization` header has, checked for a request (09 §3), but
    /// for the body that it may be for.
    fn token(
        &self,
        given: &[u8],
        method: &str,
        target: &str,
        operation: Operation,
    ) -> Result<Token> {
        let given = std::str::from_utf8(given)
            .map_err(|_| refuse("auth-required", "Authorization isn't text"))?;
        // As the client sent it, whatever a proxy did.
        let target = format!("{}{target}", self.settings.place.path);
        let asked = Asked {
            method,
            target: &target,
            operation: Some(&self.operations[operation as usize]),
        };
        let keys = self.store.keys_changed();
        let known = self
            .tokens
            .lock()
            .expect("unpoisoned")
            .get(given)
            .filter(|c| c.keys == keys)
            .cloned();
        let now = self.store.now();
        if let Some(known) = known {
            known
                .token
                .check_again(&self.settings.place.url, asked, now)?;
            return Ok(known.token.clone());
        }
        let token = Token::parse(given)?;
        let record = token.record();
        let state = self
            .store
            .read(|view| Ok(view.key_state(record.author(), record.key().unwrap_or_default())?))?;
        token
            .check(&self.settings.place.url, asked, state.as_deref(), now)
            .map_err(|e| match e.code {
                "key-missing" => refuse_with(
                    e.code,
                    e.message,
                    With::Key(record.key().unwrap_or_default().to_owned()),
                ),
                _ => e.into(),
            })?;
        rules::check_work(record, self.store.rules.auth_work)?;
        let mut tokens = self.tokens.lock().expect("unpoisoned");
        if tokens.len() >= MAX_TOKENS {
            tokens.clear();
        }
        let checked = Checked {
            token: token.clone(),
            keys,
        };
        tokens.insert(given.to_owned(), Arc::new(checked));
        Ok(token)
    }

    /// As [`Self::viewer`], where there has to be one.
    async fn someone(&self, head: &Head, operation: Operation) -> Result<Viewer> {
        self.viewer(head, operation).await?.ok_or_else(|| {
            refuse(
                "auth-required",
                "this is for whoever the request authenticates",
            )
        })
    }

    /// A request's body, of at most so many bytes, decompressed (07 §1.3).
    async fn read_body(
        &self,
        head: &Head,
        body: Body,
        max: usize,
        viewer: Option<&Viewer>,
    ) -> Answered<Vec<u8>> {
        let encoding = match head
            .text(header::CONTENT_ENCODING)
            .map(|e| e.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("" | "identity") => None,
            Some("zstd") => Some(Encoding::Zstd),
            Some("gzip") => Some(Encoding::Gzip),
            Some(_) => {
                return Err(Refused::http(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "this relay takes request bodies in zstd and gzip",
                )
                .with(header::ACCEPT_ENCODING, "zstd, gzip"));
            }
        };
        let mut out = Vec::new();
        let mut chunks = body.into_data_stream();
        let mut room = None;
        let read = async {
            while let Some(chunk) = chunks.next().await {
                let chunk = chunk.map_err(|_| refuse("invalid", "the request's body broke off"))?;
                if out.len() + chunk.len() > max {
                    return Err(too_large(max));
                }
                if out.len() + chunk.len() > SMALL_BODY && room.is_none() {
                    let most = u32::try_from(max / 1024).unwrap_or(u32::MAX);
                    room = self.bodies.acquire_many(most).await.ok();
                }
                out.extend_from_slice(&chunk);
            }
            Ok(())
        };
        tokio::time::timeout(BODY_TIMEOUT, read)
            .await
            .map_err(|_| {
                Refused::http(
                    StatusCode::REQUEST_TIMEOUT,
                    "the request's body took too long",
                )
            })??;
        if let Some(encoding) = encoding {
            // One at a time for each core: a small one can become a large one.
            out = self
                .reading(move |_| decompress(&out, encoding, max))
                .await?;
        }
        if viewer.is_some_and(|v| !v.token.is_of_body(&out)) {
            return Err(refuse("auth-required", "the token is for another body").into());
        }
        Ok(out)
    }

    async fn read_text(
        &self,
        head: &Head,
        body: Body,
        max: usize,
        viewer: Option<&Viewer>,
    ) -> Answered<String> {
        let bytes = self.read_body(head, body, max, viewer).await?;
        let text =
            String::from_utf8(bytes).map_err(|_| refuse("invalid", "the body isn't UTF-8"))?;
        Ok(text)
    }

    /// The query of a request (08 §1): in `q`, or in the body of a POST; and
    /// the cursor in `after`.
    async fn read_query(
        &self,
        head: &Head,
        body: Body,
        viewer: Option<&Viewer>,
    ) -> Answered<(Value, Option<String>)> {
        let search = head.search.as_deref();
        if head.method != Method::POST {
            let parsed = query_url::parse(search.unwrap_or_default())?;
            return Ok((parsed.query, parsed.after));
        }
        let after = match search {
            None | Some("") => None,
            Some(search) => {
                let after = search.strip_prefix("after=").ok_or_else(|| {
                    refuse(
                        "invalid",
                        "a query sent with POST takes only after in its URL",
                    )
                })?;
                Some(query_url::cursor(after)?)
            }
        };
        let text = self.read_text(head, body, MAX_QUERY_BYTES, viewer).await?;
        Ok((Value::parse_query(&text)?, after))
    }

    /// Read from the store, off the runtime's threads, once there's a place.
    async fn reading<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Arc<Store>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let place = self
            .queries
            .clone()
            .acquire_owned()
            .await
            .map_err(anyhow::Error::from)?;
        let store = self.store.clone();
        let read = tokio::task::spawn_blocking(move || {
            let _place = place;
            f(&store)
        });
        read.await.map_err(anyhow::Error::from)?
    }

    /// Answer a query where it's asked, if that's quick, and if not, as
    /// [`Self::reading`] does. `found` says how much it found.
    async fn answer<T: Send + 'static>(
        &self,
        asked: Option<capture::Asked>,
        read: impl Fn(&Reads) -> Result<T> + Send + 'static,
        found: impl Fn(&T) -> usize + Send + 'static,
    ) -> Result<T> {
        let quickly = || self.store.quickly(&read).transpose();
        let (answer, asked) = capture::during(asked, quickly, |answer| {
            answer.as_ref().map(|answer| outcome(answer, &found))
        });
        if let Some(answer) = answer {
            return answer;
        }
        self.reading(move |store| {
            let read = || read(&store.reads());
            capture::during(asked, read, |answer| Some(outcome(answer, &found))).0
        })
        .await
    }

    /// A request to publish or schedule, checked but for what storing it
    /// checks.
    async fn read_publish(
        &self,
        head: &Head,
        body: Body,
        viewer: Option<&Viewer>,
        what: What,
    ) -> Answered<(String, Sent, Option<Taken>)> {
        let most = self
            .store
            .rules
            .publish
            .iter()
            .map(|r| r.max_bytes)
            .chain([MAX_RECORD_BYTES])
            .max()
            .unwrap_or(MAX_RECORD_BYTES);
        let most = (most + MAX_DEFINITION_BYTES) * 2 + 4_096;
        let text = self.read_text(head, body, most, viewer).await?;
        let identity = viewer.map(|v| v.identity.clone());
        let small = text.len() <= SMALL_PUBLISH;
        let check = move |store: &Arc<Store>| {
            store.read(|view| {
                let sent = Sent::parse(&text, identity.as_deref(), view)?;
                let taken = rules::check(view, &sent, what)?;
                Ok((text, sent, taken))
            })
        };
        Ok(if small {
            check(&self.store)?
        } else {
            self.reading(check).await?
        })
    }

    /// `POST /records` (07 §2).
    async fn publish(&self, head: &Head, body: Body) -> Answered<Answer> {
        head.no_search()?;
        let start = Instant::now();
        let viewer = self.viewer(head, Operation::Publish).await?;
        let (_, sent, taken) = self
            .read_publish(head, body, viewer.as_ref(), What::Publish)
            .await?;
        let (id, unindexed) = (sent.record.id().to_owned(), sent.unindexed());
        let out = match taken {
            Some(taken) => Ok(taken),
            None => self.store.write(move |w| w.publish(&sent)).await,
        };
        let taken = out?;
        METRICS.ankh_publishes.since(start);
        let (status, body) = answer::taken(&id, unindexed, &Ok(taken));
        let mut answer = Answer::new(
            StatusCode::from_u16(status).map_err(anyhow::Error::from)?,
            body,
            "published",
        );
        if status == 201 {
            let query = object([
                ("versions", "all".into()),
                ("where", object([("id", id.into())]).into()),
            ])
            .into();
            answer = answer.with(
                header::LOCATION,
                format!("{}{}", self.base, query_url::target("/query", &query, None)),
            );
        }
        Ok(answer)
    }

    /// `/query` (08), for a page.
    async fn query(&self, head: &Head, body: Body) -> Answered<Answer> {
        let start = Instant::now();
        let viewer = self.viewer(head, Operation::Query).await?;
        let (value, after) = self.read_query(head, body, viewer.as_ref()).await?;
        let query = Query::parse(&value, &self.settings.bounds.limits)?;
        let (identity, bounds) = (
            viewer.as_ref().map(|v| v.identity.clone()),
            self.settings.bounds.clone(),
        );
        let asked = capture::ask(Asks::AnkhQuery, || value.canonical());
        let page = move |reads: &Reads| {
            reads.read(|view| view.page(&query, identity.as_deref(), after.as_deref(), &bounds))
        };
        let page = self.answer(asked, page, |page| page.found).await?;
        METRICS.ankh_queries.since(start);
        // A record by its id alone changes only as it expires, or is deleted
        // (07 §1.5).
        let one = value.as_object().is_some_and(|q| {
            let named = q.get("where").and_then(Value::as_object).is_some_and(|w| {
                w.len() == 1 && w.get("id").is_some_and(|id| id.as_str().is_some())
            });
            named
                && q.get("versions").and_then(Value::as_str) == Some("all")
                && !q.contains_key("include")
        });
        let cache = if viewer.is_some() {
            "private, no-cache".to_owned()
        } else if one && page.found == 1 {
            let left = page
                .expires
                .map_or(YEAR, |at| ((at - self.store.now()) / 1000).clamp(0, YEAR));
            format!("public, max-age={left}")
        } else {
            "public, max-age=2, stale-while-revalidate=30".to_owned()
        };
        let answer = Answer {
            body: Some(page.json),
            tag: Some(page.tag),
            schema: Some("page"),
            ..Answer::empty(StatusCode::OK)
        };
        Ok(answer
            .with(header::CACHE_CONTROL, cache)
            .with(header::VARY, "Accept, Accept-Encoding"))
    }

    /// `/count` (08 §11).
    async fn count(&self, head: &Head, body: Body) -> Answered<Answer> {
        let start = Instant::now();
        let viewer = self.viewer(head, Operation::Count).await?;
        let (value, after) = self.read_query(head, body, viewer.as_ref()).await?;
        if after.is_some() {
            return Err(refuse("invalid", "a count has no pages").into());
        }
        let (query, by) = Query::parse_count(&value, &self.settings.bounds.limits)?;
        let cache = if viewer.is_some() {
            "private, no-cache"
        } else {
            "public, max-age=60, stale-while-revalidate=60"
        };
        let (identity, bounds) = (viewer.map(|v| v.identity), self.settings.bounds.clone());
        let asked = capture::ask(Asks::AnkhCount, || value.canonical());
        let count = move |reads: &Reads| reads.count(&query, &by, identity.as_deref(), &bounds);
        let found = |count: &Value| count.get("count").and_then(Value::as_integer);
        let count = self
            .answer(asked, count, move |count| {
                found(count).unwrap_or(0) as usize
            })
            .await?;
        METRICS.ankh_counts.since(start);
        Ok(Answer::new(StatusCode::OK, count, "count").with(header::CACHE_CONTROL, cache))
    }

    /// `/scheduled` (07 §7), and `/scheduled/<id>`.
    async fn schedule(&self, head: &Head, body: Body, id: Option<&str>) -> Answered<Answer> {
        let viewer = self.someone(head, Operation::Schedule).await?;
        head.no_search()?;
        let no_store = |answer: Answer| answer.with(header::CACHE_CONTROL, "no-store");
        let missing = || Refused::from(refuse("not-found", "no such scheduled record"));
        let (identity, key) = (viewer.identity.clone(), viewer.key.clone());
        match id.map(str::to_owned) {
            None if head.method == Method::POST => {
                let (body, sent, taken) = self
                    .read_publish(head, body, Some(&viewer), What::Schedule)
                    .await?;
                let taken = match taken {
                    Some(Taken::Duplicate) => Taken::Duplicate,
                    _ => {
                        let scheduled = Scheduled::new(&identity, &key, Value::parse(&body)?);
                        self.store
                            .write(move |w| w.schedule(scheduled, MAX_SCHEDULED))
                            .await?
                    }
                };
                self.scheduled.notify_one();
                let id = sent.record.id();
                let (status, body) = answer::taken(id, sent.unindexed(), &Ok(taken));
                let answer = no_store(Answer::new(
                    StatusCode::from_u16(status).map_err(anyhow::Error::from)?,
                    body,
                    "published",
                ));
                Ok(if status == 201 {
                    answer.with(header::LOCATION, format!("{}/scheduled/{id}", self.base))
                } else {
                    answer
                })
            }
            None => {
                let list = self
                    .reading(move |store| store.read(|view| view.scheduled_list(&identity, &key)))
                    .await?;
                Ok(no_store(Answer::new(StatusCode::OK, list, "scheduled")))
            }
            Some(id) if head.method == Method::DELETE => {
                if !self
                    .store
                    .write(move |w| w.cancel(&identity, &id, &key))
                    .await?
                {
                    return Err(missing());
                }
                Ok(no_store(Answer::empty(StatusCode::NO_CONTENT)))
            }
            Some(id) => {
                let found = self
                    .reading(move |store| store.read(|view| view.scheduled(&identity, &id, &key)))
                    .await?;
                Ok(no_store(Answer::new(
                    StatusCode::OK,
                    found.ok_or_else(missing)?.request,
                    "publish",
                )))
            }
        }
    }

    /// `/push` (12 §1), and `/push/<id>`.
    async fn registrations(&self, head: &Head, body: Body, id: Option<&str>) -> Answered<Answer> {
        let viewer = self.someone(head, Operation::Push).await?;
        head.no_search()?;
        let answer = if let Some(id) = id {
            if !self.push.remove(&viewer.identity, id, &viewer.key).await? {
                return Err(refuse("not-found", "no such registration").into());
            }
            Answer::empty(StatusCode::NO_CONTENT)
        } else if head.method == Method::POST {
            let text = self
                .read_text(head, body, MAX_PUSH_BYTES * 2, Some(&viewer))
                .await?;
            let body = Value::parse_query(&text)?;
            if body.canonical().len() > MAX_PUSH_BYTES {
                return Err(refuse(
                    "too-large",
                    format!("a registration is at most {MAX_PUSH_BYTES} bytes in canonical form"),
                )
                .into());
            }
            Answer::new(
                StatusCode::OK,
                self.push
                    .register(body, viewer.identity, viewer.key)
                    .await?,
                "registered",
            )
        } else {
            Answer::new(
                StatusCode::OK,
                self.push.list(&viewer.identity, &viewer.key).await?,
                "registrations",
            )
        };
        Ok(answer.with(header::CACHE_CONTROL, "no-store"))
    }

    /// `/live` (15 §6.2): a WebSocket, over which all else is said.
    fn live(self: &Arc<Self>, head: &Head, upgrade: Option<Upgrade>) -> Answered<Response<Body>> {
        let Some(channels) = self.channels.clone() else {
            return Err(refuse("unsupported", "this relay has no live channels").into());
        };
        if head.method != Method::GET {
            let refused = Refused::http(StatusCode::METHOD_NOT_ALLOWED, "/live takes GET");
            return Err(refused.with(header::ALLOW, "GET"));
        }
        let Some(upgrade) = upgrade else {
            let refused = Refused::http(StatusCode::UPGRADE_REQUIRED, "/live takes a WebSocket");
            return Err(refused
                .with(header::CONNECTION, "Upgrade")
                .with(header::UPGRADE, "websocket"));
        };
        let (ankh, client) = (self.clone(), Client::of(Peer::Ip(head.ip), 0));
        Ok(upgrade.with_socket(move |socket, read| async move {
            let may_open = |token: &[u8]| ankh.may_open(token);
            channels.welcome(socket, read, client, may_open).await;
        }))
    }

    /// Whether whoever this token is of may open a live channel (15 §3): it's
    /// what the header of a request would have, and bound to `GET /live` if to
    /// any.
    fn may_open(&self, token: &[u8]) -> Result<()> {
        let refused = |why| refuse("auth-required", why);
        if token.is_empty() {
            return Err(refused(
                "nobody is there, and opening a channel takes a token",
            ));
        }
        let token = self.token(token, "GET", "/live", Operation::Live)?;
        if !token.is_of_body(b"") {
            return Err(refused("the token is for another body"));
        }
        let authors = self.settings.live.as_ref().and_then(|l| l.authors.as_ref());
        if authors.is_some_and(|a| !a.contains(token.record().author())) {
            return Err(refuse(
                "restricted",
                "only those this relay knows open channels here",
            ));
        }
        Ok(())
    }

    // Streams (08 §10).

    /// A place among the streams that a client may have open.
    fn slot(&self, client: String) -> Answered<Slot> {
        let most = self.settings.max_subscriptions;
        let mut streams = self.streams.lock().expect("unpoisoned");
        let open = streams.entry(client.clone()).or_default();
        if *open >= most {
            return Err(refuse_with(
                "rate-limited",
                format!("at most {most} subscriptions at once"),
                With::RetryAfter(30),
            )
            .into());
        }
        *open += 1;
        METRICS.ankh_streams.inc();
        Ok(Slot {
            streams: self.streams.clone(),
            client,
        })
    }

    async fn subscribe(self: &Arc<Self>, head: &Head, body: Body) -> Answered<Response<Body>> {
        let viewer = self.viewer(head, Operation::Query).await?;
        let (value, after) = self.read_query(head, body, viewer.as_ref()).await?;
        if after.is_some() {
            return Err(refuse("invalid", "a stream has no pages").into());
        }
        let query = Arc::new(Query::parse_live(&value, &self.settings.bounds.limits)?);
        if query.distinct {
            return Err(refuse(
                "invalid",
                "a stream has no distinct, as what's first changes",
            )
            .into());
        }
        let slot = self.slot(
            viewer
                .as_ref()
                .map_or_else(|| head.ip.to_string(), |v| v.identity.clone()),
        )?;
        let limit = query
            .limit
            .unwrap_or(DEFAULT_LIMIT)
            .min(self.settings.bounds.max_limit);
        let (identity, bounds) = (
            viewer.as_ref().map(|v| v.identity.clone()),
            self.settings.bounds.clone(),
        );
        // From before what's stored is read, so that nothing is missed.
        let changes = self.store.changes();
        let asked = capture::ask(Asks::AnkhLive, || value.canonical());
        let store = self.store.clone();
        let open = move |reads: &Reads| {
            let (store, query) = (store.clone(), query.clone());
            let mut live = Live::new(store, query, identity.clone(), bounds.clone());
            reads.read(|view| {
                live.refresh(view)?;
                let stored = live.stored(view, limit)?;
                Ok((live, stored, view.txn.id()))
            })
        };
        let (live, stored, seen) = self.answer(asked, open, |(_, s, _)| s.len()).await?;
        let encoding = Encoding::accepted(&head.headers);
        let encoder = Encoder::new(encoding).map_err(anyhow::Error::from)?;
        let (send, receive) = mpsc::channel::<Bytes>(4);
        let stream = Stream {
            live,
            changes,
            seen,
            encoder,
            send,
            expires: viewer.map(|v| v.expires),
            ip: head.ip,
            ankh: self.clone(),
            _slot: slot,
        };
        tokio::spawn(stream.run(stored));
        let mut out = Response::builder();
        let headers = out.headers_mut().expect("nothing was wrong yet");
        cors(headers);
        for (name, value) in [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
            (header::VARY, "Accept, Accept-Encoding"),
            (HeaderName::from_static("x-accel-buffering"), "no"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        if let Some(encoding) = encoding {
            headers.insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(encoding.name()),
            );
        }
        let body = futures_util::stream::unfold(receive, |mut receive| async move {
            receive
                .recv()
                .await
                .map(|bytes| (Ok::<_, std::convert::Infallible>(bytes), receive))
        });
        Ok(out
            .body(Body::from_stream(body))
            .map_err(anyhow::Error::from)?)
    }
}

/// A stream that's open.
struct Stream {
    live: Live,
    changes: broadcast::Receiver<Arc<super::store::Change>>,
    /// The commit that what was stored was read of.
    seen: u64,
    encoder: Encoder,
    send: mpsc::Sender<Bytes>,
    /// When the token that it was opened with expires.
    expires: Option<i64>,
    ip: IpAddr,
    ankh: Arc<Ankh>,
    _slot: Slot,
}

impl Stream {
    async fn run(mut self, stored: Vec<Message>) {
        // Whatever it ends for, the client opens it again, unless it's told
        // not to.
        let _ = self.go_on(stored).await;
    }

    async fn flush(&mut self) -> Option<()> {
        let bytes = self.encoder.flush().ok()?;
        self.ankh.charge(self.ip, bytes.len());
        self.send.send_timeout(bytes, WRITE_TIMEOUT).await.ok()
    }

    async fn close(&mut self, refusal: &Refusal) -> Option<()> {
        self.encoder
            .event(&("closed", answer::refusal(refusal).canonical().into()))
            .ok()?;
        self.flush().await
    }

    async fn go_on(&mut self, stored: Vec<Message>) -> Option<()> {
        for message in &stored {
            self.encoder.event(message).ok()?;
            // Each can be shown once it's there with what's included for it.
            if message.0 == "record" {
                self.flush().await?;
            }
        }
        drop(stored);
        self.encoder.event(&("live", b"{}".into())).ok()?;
        self.flush().await?;
        let remembered = self.live.remembered();
        let store = self.ankh.store.clone();
        let left = self
            .expires
            .map(|at| Duration::from_millis((at - store.now()).max(0) as u64));
        let expiry = tokio::time::sleep(left.unwrap_or(Duration::MAX));
        tokio::pin!(expiry);
        let idle = tokio::time::sleep(HEARTBEAT);
        tokio::pin!(idle);
        loop {
            let change = tokio::select! {
                () = self.ankh.stop.cancelled() => return None,
                () = self.send.closed() => return None,
                () = &mut expiry, if left.is_some() => {
                    let refusal = Refusal { code: "auth-required", message: "the token has expired".into(), with: With::Nothing };
                    return self.close(&refusal).await;
                }
                () = &mut idle => {
                    self.encoder.write(b": nothing new for a while\n\n").ok()?;
                    self.flush().await?;
                    idle.as_mut().reset(tokio::time::Instant::now() + HEARTBEAT);
                    continue;
                }
                // One that's too far behind starts over.
                change = self.changes.recv() => change.ok()?,
            };
            if change.commit <= self.seen {
                continue;
            }
            let messages = match tokio::task::block_in_place(|| self.live.change(&change)) {
                Ok(messages) => messages,
                Err(fail) => {
                    if let Fail::Failed(err) = &fail {
                        tracing::error!("matching a change for an Ankh stream failed: {err:#}");
                    }
                    return self.close(&answer::told(&fail)).await;
                }
            };
            if messages.is_empty() {
                continue;
            }
            for message in &messages {
                self.encoder.event(message).ok()?;
            }
            self.flush().await?;
            idle.as_mut().reset(tokio::time::Instant::now() + HEARTBEAT);
            // Too much to remember for its includes: it starts over.
            if self.live.remembered() - remembered
                > self.ankh.settings.bounds.limits.subquery_values
            {
                return None;
            }
        }
    }
}

fn cors(headers: &mut HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("*"),
    );
}

/// The answer to a preflight (07 §1.4).
pub fn preflight() -> Response<Body> {
    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::NO_CONTENT;
    let headers = out.headers_mut();
    cors(headers);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("*, Authorization"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
    out
}

fn matches_etag(head: &Head, etag: &str) -> bool {
    head.text(header::IF_NONE_MATCH).is_some_and(|given| {
        given
            .split(',')
            .map(str::trim)
            .any(|t| t == "*" || t.trim_start_matches("W/") == etag)
    })
}

/// Compress a body that's worth it.
fn encode(body: Vec<u8>, encoding: Option<Encoding>) -> (Vec<u8>, Option<Encoding>) {
    let Some(encoding) = encoding.filter(|_| body.len() >= COMPRESS_FROM) else {
        return (body, None);
    };
    match compress(&body, encoding) {
        Ok(compressed) => (compressed, Some(encoding)),
        Err(_) => (body, None),
    }
}

/// An answer with a body, or for HEAD, all but that.
fn finish_body(
    head: &Head,
    mut out: axum::http::response::Builder,
    body: Vec<u8>,
    encoding: Option<Encoding>,
) -> Answered<Response<Body>> {
    out = out.header(header::CONTENT_LENGTH, body.len());
    if let Some(encoding) = encoding {
        out = out.header(header::CONTENT_ENCODING, encoding.name());
    }
    let body = if head.method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(body)
    };
    Ok(out.body(body).map_err(anyhow::Error::from)?)
}

/// The one range that a `Range` asks for, empty if the file ends before it.
/// Several, or one in another form, get the whole file, as HTTP lets it.
fn range_of(range: &str, size: usize) -> Option<std::ops::Range<usize>> {
    let (from, to) = range.strip_prefix("bytes=")?.split_once('-')?;
    let number = |s: &str| {
        if s.is_empty() {
            Some(None)
        } else if s.bytes().all(|b| b.is_ascii_digit()) {
            Some(Some(s.parse().unwrap_or(usize::MAX)))
        } else {
            None
        }
    };
    let (start, end) = match (number(from)?, number(to)?) {
        (None, None) => return None,
        (None, Some(last)) => (size.saturating_sub(last), size),
        (Some(from), None) => (from, size),
        (Some(from), Some(to)) if to < from => return None,
        (Some(from), Some(to)) => (from, to.saturating_add(1).min(size)),
    };
    Some(if start >= size { 0..0 } else { start..end })
}

/// The information document (10 §1).
fn info(settings: &Settings, rules: &rules::Rules, files: Option<&Files>) -> Value {
    let work = |bits: i64| Value::from(object([("hashwx", Value::Integer(bits))]));
    let limits = object([
        ("maxLimit", Value::Integer(settings.bounds.max_limit as i64)),
        (
            "maxSubscriptions",
            Value::Integer(settings.max_subscriptions as i64),
        ),
    ]);
    let mut out = object([
        ("path", settings.place.path.clone().into()),
        ("name", settings.name.clone().into()),
        ("limits", limits.into()),
    ]);
    if settings.place.is_on_nostr() {
        out.insert("nostr".into(), object([]).into());
    }
    if !settings.description.is_empty() {
        out.insert("description".into(), settings.description.clone().into());
    }
    for (name, value) in [("icon", &settings.icon), ("contact", &settings.contact)] {
        if let Some(value) = value {
            out.insert(name.into(), value.clone().into());
        }
    }
    if rules.auth_work > 0 {
        out.insert(
            "auth".into(),
            object([("work", work(rules.auth_work))]).into(),
        );
    }
    if let Some(files) = files {
        out.insert("files".into(), files::info(&files.settings));
    }
    if let Some(follows) = &settings.follows {
        out.insert("follows".into(), follows::info(follows));
    }
    if let Some(live) = &settings.live {
        out.insert("live".into(), Channels::info(live));
    }
    let publish = rules.publish.iter().map(|rule| {
        let mut out = object([("where", rule.given.clone())]);
        if rule.work > 0 {
            out.insert("work".into(), work(rule.work));
        }
        if rule.max_bytes != MAX_RECORD_BYTES {
            out.insert("maxBytes".into(), Value::Integer(rule.max_bytes as i64));
        }
        if rule.authors.is_some() {
            out.insert("restricted".into(), Value::Bool(true));
        }
        out.into()
    });
    out.insert("publish".into(), Value::Array(publish.collect()));
    out.into()
}

/// What the relay has that not all do.
#[derive(Clone, Copy)]
struct Has {
    files: bool,
    live: bool,
}

/// A document of the specification, its links to the specification made
/// links to the site's pages, and with where the relay is if it says so, and
/// no endpoints but those it has.
fn linked(document: &str, place: Option<&Place>, has: Has) -> anyhow::Result<Bytes> {
    fn link(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(members) => {
                if let Some(url) = members
                    .get_mut("externalDocs")
                    .and_then(|d| d.get_mut("url"))
                    && let Some(page) = url.as_str().and_then(|u| u.strip_prefix("../../"))
                {
                    *url = format!("{SITE}/{}", page.replacen(".md", "/", 1)).into();
                }
                members.values_mut().for_each(link);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(link),
            _ => {}
        }
    }
    let mut document: serde_json::Value = serde_json::from_str(document)?;
    link(&mut document);
    if let Some(place) = place {
        if let Some(paths) = document.get_mut("paths").and_then(|p| p.as_object_mut()) {
            // Wherever the rest is, this is at its origin.
            if let Some(info) = paths.get_mut(INFO_PATH) {
                info["servers"] = serde_json::json!([{ "url": place.origin() }]);
            }
            if !has.live {
                paths.shift_remove("/live");
            }
            if !has.files {
                paths.shift_remove("/files");
            }
            if !has.files
                && let Some(file) = paths
                    .get_mut("/files/{cid}")
                    .and_then(|f| f.as_object_mut())
            {
                file.shift_remove("put");
                file.shift_remove("delete");
            }
        }
        document["servers"] = serde_json::json!([{ "url": place.base() }]);
    }
    Ok(serde_json::to_vec(&document)?.into())
}
