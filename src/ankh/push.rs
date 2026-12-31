//! Push notifications (13): the registrations the relay holds, which of them
//! a record that arrives is pushed to, and sending it.
//!
//! Registrations are kept in the store's `waiting`, by `p`, identity and id,
//! and in memory with their queries ready. What waits to be sent is only in
//! memory: if the relay stops, the records are there to be queried.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ankh::json::Value;
use ankh::kind::SIGNING_KEY;
use ankh::push::{MAX_MESSAGE, Registration, TTL, Target};
use ankh::record::Record;
use ankh::time;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::Full;
use hyper::{Request, header};
use hyper_util::rt::TokioIo;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::answer;
use super::keys::{self, id_key};
use super::live::Live;
use super::query::Bounds;
use super::store::{Change, Fail, Result, Store, refuse};

const MINUTE: i64 = 60 * 1000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// How long a registration holds: the least it may (13 §1.1).
const HOLDS: i64 = 30 * DAY;
/// Older records arrive when someone moves to the relay, and are no news.
const MAX_AGE: i64 = 3 * DAY;
/// Pushes to one registration within `WINDOW`, after which it's held back:
/// the least there may be (13 §3.1).
const BURST: usize = 30;
const WINDOW: i64 = 10 * MINUTE;
/// How long a push service has to answer.
const TIMEOUT: Duration = Duration::from_secs(15);
/// Pushes sent at once.
const AT_ONCE: usize = 64;

/// What a push service answered.
#[derive(Debug, Clone, Copy)]
pub struct Delivered {
    /// 0, if it didn't.
    pub status: u16,
    /// How long it asks to wait, in milliseconds.
    pub retry_after: Option<i64>,
}

/// Sends a body to a URL, with an `Authorization`.
pub type Deliver =
    Arc<dyn Fn(String, String, Vec<u8>) -> BoxFuture<'static, Delivered> + Send + Sync>;

/// Something to send: a record, or without one, a catch-up (13 §3.1).
#[derive(Clone)]
struct Job {
    queries: Vec<String>,
    record: Option<Arc<Record>>,
    since: i64,
}

struct Entry {
    /// The key that registered it last.
    key: String,
    created: i64,
    expires: i64,
    name: String,
    target: Target,
    /// Its queries, as they were sent.
    queries: Value,
    lives: Vec<(String, Live)>,
    queue: VecDeque<Job>,
    sending: bool,
    /// When to try again after a failure, and how many there were in a row,
    /// since when.
    retry_at: i64,
    failures: u32,
    failing_since: Option<i64>,
    /// When it was last pushed to, within the window.
    sent: VecDeque<i64>,
    /// The queries that matched while it was held back.
    held: BTreeSet<String>,
    authorization: Option<(String, i64)>,
}

/// Whose a registration is, and its id.
type At = (String, String);

type Entries = HashMap<At, Entry>;

pub struct Pusher {
    store: Arc<Store>,
    bounds: Bounds,
    /// The relay's base URL, and how to reach who runs it, or that.
    url: String,
    contact: String,
    max_registrations: usize,
    max_queries: usize,
    entries: Mutex<Entries>,
    /// How many there are, to look at without the lock.
    count: AtomicUsize,
    registering: tokio::sync::Mutex<()>,
    places: Semaphore,
    deliver: Deliver,
}

fn waiting_key(identity: &str, id: &str) -> Option<Vec<u8>> {
    Some([&b"p"[..], &keys::hash(&[identity.as_bytes()]), &id_key(id)?].concat())
}

impl Pusher {
    /// With the registrations that the store has.
    pub fn open(
        store: Arc<Store>,
        bounds: Bounds,
        url: &str,
        contact: Option<&str>,
        deliver: Deliver,
    ) -> Result<Arc<Pusher>> {
        let pusher = Pusher {
            store: store.clone(),
            bounds,
            url: url.to_owned(),
            contact: contact.unwrap_or(url).to_owned(),
            max_registrations: 20,
            max_queries: 10,
            entries: Mutex::default(),
            count: AtomicUsize::new(0),
            registering: tokio::sync::Mutex::default(),
            places: Semaphore::new(AT_ONCE),
            deliver,
        };
        let stored = store.read(|view| {
            let mut out = Vec::new();
            view.each(view.t().waiting, b"p", |_, value| {
                out.extend(
                    std::str::from_utf8(value)
                        .ok()
                        .and_then(|v| Value::parse_query(v).ok()),
                );
                Ok(true)
            })?;
            Ok(out)
        })?;
        for value in stored {
            let text = |name: &str| value.get(name).and_then(Value::as_str).unwrap_or_default();
            // One that this version has other limits for is forgotten.
            let Some(Ok(registration)) = value.get("registration").map(|r| pusher.parse(r)) else {
                continue;
            };
            let queries = value
                .get("registration")
                .and_then(|r| r.get("queries"))
                .cloned()
                .unwrap_or(Value::Null);
            let entry = pusher.entry(
                text("identity"),
                text("key"),
                time::millis(text("created")),
                time::millis(text("expires")),
                &registration,
                queries,
            );
            pusher
                .lock()
                .insert((text("identity").to_owned(), registration.id()), entry);
        }
        pusher.count();
        Ok(Arc::new(pusher))
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().expect("unpoisoned")
    }

    fn count(&self) {
        self.count.store(self.lock().len(), Ordering::Relaxed);
    }

    fn parse(&self, value: &Value) -> std::result::Result<Registration, ankh::Error> {
        Registration::parse(value, &self.bounds.limits, self.max_queries)
    }

    fn entry(
        &self,
        identity: &str,
        key: &str,
        created: i64,
        expires: i64,
        registration: &Registration,
        queries: Value,
    ) -> Entry {
        let live = |query: &ankh::query::Query| {
            Live::new(
                self.store.clone(),
                query.clone(),
                Some(identity.to_owned()),
                self.bounds.clone(),
            )
        };
        Entry {
            key: key.to_owned(),
            created,
            expires,
            name: registration.name.clone(),
            target: registration.target.clone(),
            queries,
            lives: registration
                .queries
                .iter()
                .map(|(name, query)| (name.clone(), live(query)))
                .collect(),
            queue: VecDeque::new(),
            sending: false,
            retry_at: 0,
            failures: 0,
            failing_since: None,
            sent: VecDeque::new(),
            held: BTreeSet::new(),
            authorization: None,
        }
    }

    /// Whether a registration has ended, by its time or its key's (13 §1.4).
    fn has_ended(&self, identity: &str, entry: &Entry) -> bool {
        let now = self.store.now();
        let taken = |state: ankh::record::KeyState| state.takes(&time::timestamp(now)).is_ok();
        entry.expires <= now
            || !self
                .store
                .read(|view| Ok(view.key_state(identity, &entry.key)?))
                .ok()
                .flatten()
                .is_some_and(taken)
    }

    /// Forget some registrations.
    async fn forget(&self, gone: Vec<At>) -> Result<()> {
        if gone.is_empty() {
            return Ok(());
        }
        {
            let mut entries = self.lock();
            gone.iter().for_each(|at| drop(entries.remove(at)));
        }
        self.count();
        self.store
            .write(move |w| {
                for (identity, id) in &gone {
                    if let Some(key) = waiting_key(identity, id) {
                        w.delete(w.t().waiting, &key)?;
                    }
                }
                Ok(())
            })
            .await
    }

    /// Those of an identity that have ended are forgotten, whenever it asks.
    async fn end(&self, identity: &str) -> Result<()> {
        let over = self
            .lock()
            .iter()
            .filter(|((who, _), e)| who == identity && self.has_ended(identity, e))
            .map(|(at, _)| at.clone())
            .collect();
        self.forget(over).await
    }

    /// `POST /push` (13 §1.1).
    pub async fn register(
        self: &Arc<Self>,
        body: Value,
        identity: String,
        key: String,
    ) -> Result<Value> {
        let registration = self.parse(&body)?;
        let queries = body.get("queries").cloned().unwrap_or(Value::Null);
        let now = self.store.now();
        let mut entry = self.entry(&identity, &key, now, now + HOLDS, &registration, queries);
        // Those whose subqueries find too much are refused now, as streams are.
        let store = self.store.clone();
        let mut entry = tokio::task::spawn_blocking(move || -> Result<Entry> {
            for (_, live) in &mut entry.lives {
                store.read(|view| live.refresh(view))?;
            }
            Ok(entry)
        })
        .await
        .map_err(anyhow::Error::from)??;
        let _one = self.registering.lock().await;
        self.end(&identity).await?;
        let at = (identity.clone(), registration.id());
        {
            let entries = self.lock();
            match entries.get(&at) {
                Some(old) => entry.created = old.created,
                None if entries.keys().filter(|(who, _)| *who == identity).count()
                    >= self.max_registrations =>
                {
                    return Err(refuse(
                        "rate-limited",
                        format!(
                            "at most {} registrations: remove one first",
                            self.max_registrations
                        ),
                    ));
                }
                None => {}
            }
        }
        let expires = time::timestamp(entry.expires);
        let stored = answer::object([
            ("identity", identity.clone().into()),
            ("key", key.into()),
            ("created", time::timestamp(entry.created).into()),
            ("expires", expires.clone().into()),
            ("registration", body),
        ]);
        let place = waiting_key(&at.0, &at.1)
            .ok_or_else(|| anyhow::anyhow!("a registration by an unsupported CID"))?;
        self.store
            .write(move |w| {
                w.put(
                    w.t().waiting,
                    &place,
                    Value::Object(stored).canonical().as_bytes(),
                )
            })
            .await?;
        let out = answer::object([("id", at.1.clone().into()), ("expires", expires.into())]);
        {
            let mut entries = self.lock();
            if let Some(old) = entries.get_mut(&at) {
                // How much it was pushed goes on, or registering again would
                // get around the limit.
                entry.sent = std::mem::take(&mut old.sent);
                entry.sending = old.sending;
            }
            entries.insert(at, entry);
        }
        self.count();
        Ok(out.into())
    }

    /// `GET /push` (13 §1.2), the latest first.
    pub async fn list(&self, identity: &str, key: &str) -> Result<Value> {
        self.end(identity).await?;
        let all = self.store.read(|view| view.sees_all(identity, key))?;
        let entries = self.lock();
        let mut mine: Vec<_> = entries
            .iter()
            .filter(|((who, _), e)| who == identity && (all || e.key == key))
            .collect();
        mine.sort_by_key(|((_, id), e)| (std::cmp::Reverse(e.created), id.clone()));
        let listed = mine.into_iter().map(|((_, id), e)| {
            answer::object([
                ("id", id.clone().into()),
                ("name", e.name.clone().into()),
                ("host", e.target.host().into()),
                ("key", e.key.clone().into()),
                ("queries", e.queries.clone()),
                ("created", time::timestamp(e.created).into()),
                ("expires", time::timestamp(e.expires).into()),
            ])
            .into()
        });
        Ok(answer::object([("registrations", Value::Array(listed.collect()))]).into())
    }

    /// `DELETE /push/<id>` (13 §1.3): whether there was one.
    pub async fn remove(&self, identity: &str, id: &str, key: &str) -> Result<bool> {
        let all = self.store.read(|view| view.sees_all(identity, key))?;
        let at = (identity.to_owned(), id.to_owned());
        if !self.lock().get(&at).is_some_and(|e| all || e.key == key) {
            return Ok(false);
        }
        self.forget(vec![at]).await?;
        Ok(true)
    }

    /// Match what arrived with every registration: those that have ended,
    /// which are to be forgotten, and those that there's something for.
    fn arrive(&self, change: &Change) -> (Vec<At>, Vec<At>) {
        let now = self.store.now();
        let (mut over, mut ready) = (Vec::new(), Vec::new());
        let mut entries = self.lock();
        for ((identity, id), entry) in entries.iter_mut() {
            let at = || (identity.clone(), id.clone());
            for arrived in &change.arrived {
                let record = &arrived.held.record;
                if record.kind() == SIGNING_KEY
                    && record.author() == identity
                    && record.slot() == Some(entry.key.as_str())
                    && self.has_ended(identity, entry)
                {
                    over.push(at());
                    break;
                }
                let old = time::millis(record.time()) < now - MAX_AGE;
                let mut names = Vec::new();
                for (name, live) in &mut entry.lives {
                    match live.pushes(change, arrived) {
                        Ok(true) if !old => names.push(name.clone()),
                        Ok(_) => {}
                        Err(err) => {
                            tracing::error!("matching an Ankh record for a push failed: {err:?}")
                        }
                    }
                }
                if names.is_empty() {
                    continue;
                }
                if self.has_ended(identity, entry) {
                    over.push(at());
                    break;
                }
                if entry.offer(names, Some(record.clone()), now) {
                    ready.push(at());
                }
            }
        }
        (over, ready)
    }

    /// Send what a registration has queued, one at a time, unless that's
    /// being done, or it's to wait.
    fn send(self: &Arc<Self>, at: At) {
        {
            let mut entries = self.lock();
            let Some(entry) = entries.get_mut(&at) else {
                return;
            };
            if entry.sending || entry.retry_at > self.store.now() {
                return;
            }
            entry.sending = true;
        }
        let pusher = self.clone();
        tokio::spawn(async move {
            while let Some((url, authorization, body)) = pusher.next(&at) {
                let Ok(_place) = pusher.places.acquire().await else {
                    return;
                };
                let delivered = (pusher.deliver)(url, authorization, body).await;
                if !pusher.sent(&at, delivered) {
                    if let Err(err) = pusher.forget(vec![at]).await {
                        tracing::error!(
                            "forgetting a registration for Ankh pushes failed: {err:?}"
                        );
                    }
                    return;
                }
            }
        });
    }

    /// The next request to send, if there's one.
    fn next(&self, at: &At) -> Option<(String, String, Vec<u8>)> {
        let now = self.store.now();
        let mut entries = self.lock();
        let entry = entries.get_mut(at)?;
        entry
            .queue
            .retain(|job| now - job.since < i64::from(TTL) * 1000);
        let Some(job) = entry.queue.front().filter(|_| entry.retry_at <= now) else {
            entry.sending = false;
            return None;
        };
        let message = message(&self.url, &at.0, job);
        if entry
            .authorization
            .as_ref()
            .is_none_or(|(_, until)| *until <= now)
        {
            let expires = (now + 12 * HOUR) / 1000;
            entry.authorization = Some((
                entry.target.authorization(&self.contact, expires),
                now + 6 * HOUR,
            ));
        }
        let (authorization, _) = entry.authorization.clone()?;
        Some((
            entry.target.url.clone(),
            authorization,
            entry.target.encrypt(&message),
        ))
    }

    /// Whether to keep a registration, after what its push service answered
    /// (13 §3.2).
    fn sent(&self, at: &At, delivered: Delivered) -> bool {
        let now = self.store.now();
        let mut entries = self.lock();
        let Some(entry) = entries.get_mut(at) else {
            return true;
        };
        match delivered.status {
            200..300 => {
                entry.queue.pop_front();
                (entry.failures, entry.failing_since) = (0, None);
                true
            }
            0 | 429 | 500.. => {
                let since = *entry.failing_since.get_or_insert(now);
                let wait = (MINUTE << entry.failures.min(10)).min(HOUR);
                entry.failures += 1;
                entry.retry_at = now + wait.max(delivered.retry_after.unwrap_or(0));
                now - since < i64::from(TTL) * 1000
            }
            _ => false,
        }
    }

    /// What time brings: registrations end, are tried again, and are no
    /// longer held back.
    async fn tick(self: &Arc<Self>) -> Result<()> {
        let now = self.store.now();
        let (mut over, mut ready) = (Vec::new(), Vec::new());
        for (at, entry) in self.lock().iter_mut() {
            if entry.expires <= now {
                over.push(at.clone());
                continue;
            }
            entry.sent.retain(|t| *t > now - WINDOW);
            if !entry.held.is_empty() && entry.sent.len() < BURST {
                let names = std::mem::take(&mut entry.held).into_iter().collect();
                entry.offer(names, None, now);
            }
            if !entry.queue.is_empty() {
                ready.push(at.clone());
            }
        }
        ready.into_iter().for_each(|at| self.send(at));
        self.forget(over).await
    }

    /// Push what arrives, until told to stop.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        use tokio::sync::broadcast::error::RecvError;
        let mut changes = self.store.changes();
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            let change = tokio::select! {
                () = stop.cancelled() => return,
                _ = tick.tick() => {
                    if let Err(err) = self.tick().await {
                        tracing::error!("looking after Ankh pushes failed: {err:?}");
                    }
                    continue;
                }
                change = changes.recv() => change,
            };
            let change = match change {
                Ok(change) => change,
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!("{n} changes to the Ankh store came too fast to be pushed");
                    continue;
                }
                Err(RecvError::Closed) => return,
            };
            if self.count.load(Ordering::Relaxed) == 0 || change.arrived.is_empty() {
                continue;
            }
            let pusher = self.clone();
            let Ok((over, ready)) =
                tokio::task::spawn_blocking(move || pusher.arrive(&change)).await
            else {
                continue;
            };
            ready.into_iter().for_each(|at| self.send(at));
            if let Err(err) = self.forget(over).await {
                tracing::error!("forgetting a registration for Ankh pushes failed: {err:?}");
            }
        }
    }
}

impl Entry {
    /// Queue something to send, or hold it back (13 §3.1). Whether there's
    /// something to send.
    fn offer(&mut self, names: Vec<String>, record: Option<Arc<Record>>, now: i64) -> bool {
        self.sent.retain(|t| *t > now - WINDOW);
        if self.sent.len() >= BURST {
            self.held.extend(names);
            return false;
        }
        // The last before it's held back says that there may be more.
        let last = self.sent.len() == BURST - 1;
        self.sent.push_back(now);
        self.queue.push_back(Job {
            queries: names,
            record: record.filter(|_| !last),
            since: now,
        });
        // What its push service hasn't taken for long becomes one catch-up,
        // but for the one that may be on its way.
        if self.queue.len() > BURST {
            let names: BTreeSet<String> =
                self.queue.drain(1..).flat_map(|job| job.queries).collect();
            self.queue.push_back(Job {
                queries: names.into_iter().collect(),
                record: None,
                since: now,
            });
        }
        true
    }
}

/// What a push says (13 §3.3): the record, if it fits.
fn message(url: &str, identity: &str, job: &Job) -> Vec<u8> {
    let mut out = answer::object([
        ("relay", url.into()),
        ("identity", identity.into()),
        (
            "queries",
            Value::Array(job.queries.iter().map(|q| q.clone().into()).collect()),
        ),
    ]);
    if let Some(record) = &job.record {
        out.insert("record".into(), record.as_object().clone().into());
        let whole = Value::Object(out.clone()).canonical();
        if whole.len() <= MAX_MESSAGE {
            return whole.into_bytes();
        }
        out.remove("record");
        out.insert("id".into(), record.id().into());
    }
    Value::Object(out).canonical().into_bytes()
}

/// Whether an address is on the internet, and not on the relay's own network
/// (13 §6).
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224.., ..)
                    | (100, 64..128, _)
                    | (169, 254, _)
                    | (172, 16..32, _)
                    | (192, 0, 0)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
            )
        }
        // Only what's assigned for the internet, but for what holds an IPv4
        // address: Teredo and 6to4.
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            a & 0xe000 == 0x2000 && (a, b) != (0x2001, 0) && a != 0x2002
        }
    }
}

/// Sends pushes over HTTPS, to addresses on the internet alone.
pub fn over_https() -> anyhow::Result<Deliver> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    Ok(Arc::new(move |url, authorization, body| {
        let tls = tls.clone();
        Box::pin(async move {
            let sent = tokio::time::timeout(TIMEOUT, post(tls, &url, &authorization, body)).await;
            match sent {
                Ok(Ok(delivered)) => delivered,
                Ok(Err(Fail::Refused(_))) => Delivered {
                    status: 400,
                    retry_after: None,
                },
                Ok(Err(_)) | Err(_) => Delivered {
                    status: 0,
                    retry_after: None,
                },
            }
        })
    }))
}

/// Post a push. It's refused if its address isn't on the internet.
async fn post(
    tls: tokio_rustls::TlsConnector,
    url: &str,
    authorization: &str,
    body: Vec<u8>,
) -> Result<Delivered> {
    let url = url::Url::parse(url).map_err(anyhow::Error::from)?;
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(refuse("invalid", "no host"));
    };
    // What's checked is what's connected to.
    let named = host.trim_start_matches('[').trim_end_matches(']');
    let found: Vec<SocketAddr> = tokio::net::lookup_host((named, port))
        .await
        .map_err(anyhow::Error::from)?
        .collect();
    if !found.iter().all(|a| is_public(a.ip())) {
        return Err(refuse("invalid", "it isn't on the internet"));
    }
    let tcp = tokio::net::TcpStream::connect(&found[..])
        .await
        .map_err(anyhow::Error::from)?;
    let name =
        rustls::pki_types::ServerName::try_from(named.to_owned()).map_err(anyhow::Error::from)?;
    let stream = tls.connect(name, tcp).await.map_err(anyhow::Error::from)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(anyhow::Error::from)?;
    let connection = tokio::spawn(connection);
    let request = Request::post(&url[url::Position::BeforePath..url::Position::AfterQuery])
        .header(
            header::HOST,
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header(header::AUTHORIZATION, authorization)
        .header(header::CONTENT_ENCODING, "aes128gcm")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("ttl", TTL)
        .header("urgency", "high")
        .body(Full::new(Bytes::from(body)))
        .map_err(anyhow::Error::from)?;
    let answer = sender.send_request(request).await;
    // Its body says nothing the relay acts on, and may be endless.
    connection.abort();
    let answer = answer.map_err(anyhow::Error::from)?;
    let seconds = answer
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()?.trim().parse::<i64>().ok());
    Ok(Delivered {
        status: answer.status().as_u16(),
        retry_after: seconds.map(|s| s.clamp(0, 86_400) * 1000),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushes_only_to_the_internet() {
        for ip in [
            "1.1.1.1",
            "2606:4700::1111",
            "172.32.0.1",
            "100.128.0.1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "ff02::1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
