//! Push notifications (12): the registrations the relay holds, which of them
//! a record that arrives is pushed to, and sending it.
//!
//! Registrations are kept in the store's `waiting`, by `p`, identity and id,
//! and in memory with their queries ready, filed by what those name. What
//! waits to be sent is only in memory: if the relay stops, the records are
//! there to be queried.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ankh::json::Value;
use ankh::kind::SIGNING_KEY;
use ankh::push::{MAX_MESSAGE, Registration, TTL, Target};
use ankh::record::Record;
use ankh::time;
use futures_util::future::BoxFuture;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::answer;
use super::keys::{self, id_key};
use super::listeners::{Filed, Keys};
use super::live::Live;
use super::query::Bounds;
use super::store::{Change, Result, Store, refuse};

const MINUTE: i64 = 60 * 1000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

/// How long a registration holds: the least it may (12 §1.1).
const HOLDS: i64 = 30 * DAY;
/// Older records arrive when someone moves to the relay, and are no news.
const MAX_AGE: i64 = 3 * DAY;
/// Pushes to one registration within `WINDOW`, after which it's held back:
/// the least there may be (12 §3.1).
const BURST: usize = 30;
const WINDOW: i64 = 10 * MINUTE;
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

/// Something to send: a record, or without one, a catch-up (12 §3.1).
#[derive(Clone)]
struct Job {
    queries: Vec<String>,
    record: Option<Arc<Record>>,
    since: i64,
}

struct Entry {
    number: u64,
    /// What it's filed by.
    filed_by: Keys,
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

#[derive(Default)]
struct Entries {
    all: BTreeMap<At, Entry>,
    /// Each by what its queries name, so that a record is only matched with
    /// those that it may be for.
    filed: Filed,
    numbers: HashMap<u64, At>,
    last: u64,
}

impl Entries {
    /// Someone's.
    fn of<'e>(&'e self, identity: &'e str) -> impl Iterator<Item = (&'e At, &'e Entry)> {
        let from = (identity.to_owned(), String::new());
        let all = self.all.range(from..);
        all.take_while(move |((who, _), _)| who == identity)
    }

    fn insert(&mut self, at: At, mut entry: Entry) {
        self.remove(&at);
        self.last += 1;
        entry.number = self.last;
        self.numbers.insert(entry.number, at.clone());
        self.all.insert(at.clone(), entry);
        self.file(&at);
    }

    fn remove(&mut self, at: &At) {
        if let Some(entry) = self.all.remove(at) {
            self.numbers.remove(&entry.number);
            self.filed.remove(entry.number, &entry.filed_by);
        }
    }

    /// File one anew, if what its queries look for changed.
    fn file(&mut self, at: &At) {
        let Some(entry) = self.all.get_mut(at) else {
            return;
        };
        let lives = entry.lives.iter_mut();
        if lives.filter_map(|(_, live)| live.to_file()).count() == 0 {
            return;
        }
        self.filed.remove(entry.number, &entry.filed_by);
        entry.filed_by = Keys::default();
        // It ends when its key does.
        entry.filed_by.of_author(SIGNING_KEY, &at.0);
        for (_, live) in &entry.lives {
            entry.filed_by.extend(live.keys());
        }
        self.filed.add(entry.number, &entry.filed_by);
    }
}

pub struct Pusher {
    store: Arc<Store>,
    bounds: Bounds,
    /// The relay's URL, and how to reach who runs it, or that.
    url: String,
    contact: String,
    max_registrations: usize,
    max_queries: usize,
    entries: Mutex<Entries>,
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
        Ok(Arc::new(pusher))
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().expect("unpoisoned")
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
                Arc::new(query.clone()),
                Some(identity.to_owned()),
                self.bounds.clone(),
            )
        };
        Entry {
            number: 0,
            filed_by: Keys::default(),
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

    /// Whether a registration has ended, by its time or its key's (12 §1.4).
    fn has_ended(&self, identity: &str, entry: &Entry) -> bool {
        let now = self.store.now();
        let taken = |state: Arc<ankh::record::KeyState>| state.takes(&time::timestamp(now)).is_ok();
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
            gone.iter().for_each(|at| entries.remove(at));
        }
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
            .of(identity)
            .filter(|(_, e)| self.has_ended(identity, e))
            .map(|(at, _)| at.clone())
            .collect();
        self.forget(over).await
    }

    /// `POST /push` (12 §1.1).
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
            match entries.all.get(&at) {
                Some(old) => entry.created = old.created,
                None if entries.of(&identity).count() >= self.max_registrations => {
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
            if let Some(old) = entries.all.get_mut(&at) {
                // How much it was pushed goes on, or registering again would
                // get around the limit.
                entry.sent = std::mem::take(&mut old.sent);
                entry.sending = old.sending;
            }
            entries.insert(at, entry);
        }
        Ok(out.into())
    }

    /// `GET /push` (12 §1.2), the latest first.
    pub async fn list(&self, identity: &str, key: &str) -> Result<Value> {
        self.end(identity).await?;
        let all = self.store.read(|view| view.sees_all(identity, key))?;
        let entries = self.lock();
        let mine = entries.of(identity);
        let mut mine: Vec<_> = mine.filter(|(_, e)| all || e.key == key).collect();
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

    /// `DELETE /push/<id>` (12 §1.3): whether there was one.
    pub async fn remove(&self, identity: &str, id: &str, key: &str) -> Result<bool> {
        let all = self.store.read(|view| view.sees_all(identity, key))?;
        let at = (identity.to_owned(), id.to_owned());
        let mine = |e: &Entry| all || e.key == key;
        if !self.lock().all.get(&at).is_some_and(mine) {
            return Ok(false);
        }
        self.forget(vec![at]).await?;
        Ok(true)
    }

    /// Have all get ready anew: what their subqueries find may have changed.
    fn start_over(&self) {
        let entries = &mut *self.lock();
        let lives = entries.all.values_mut().flat_map(|e| &mut e.lives);
        lives.for_each(|(_, live)| live.start_over());
    }

    /// Get those ready that aren't: that the store had, or whose subqueries
    /// found too much.
    fn get_ready(&self) {
        let is_ready = |entry: &Entry| entry.lives.iter().all(|(_, live)| live.is_ready());
        let entries = self.lock();
        let others = entries.all.iter().filter(|(_, entry)| !is_ready(entry));
        let others: Vec<At> = others.map(|(at, _)| at.clone()).collect();
        drop(entries);
        for at in others {
            self.keep_up(&mut self.lock(), &at, None);
        }
    }

    /// Have what one's subqueries find be what they'd find now.
    fn keep_up(&self, entries: &mut Entries, at: &At, change: Option<&Change>) {
        let Some(entry) = entries.all.get_mut(at) else {
            return;
        };
        for (_, live) in &mut entry.lives {
            if let Err(err) = live.keep_up(change) {
                tracing::error!("preparing a query for Ankh pushes failed: {err:?}");
            }
        }
        entries.file(at);
    }

    /// Match a change with the registrations that it may be for: those that
    /// have ended, which are to be forgotten, and those that there's
    /// something for.
    fn arrive(&self, change: &Change, found: &[u64]) -> (Vec<At>, Vec<At>) {
        let now = self.store.now();
        let (mut over, mut ready) = (Vec::new(), Vec::new());
        let entries = &mut *self.lock();
        for number in found {
            let Some(at) = entries.numbers.get(number).cloned() else {
                continue;
            };
            self.keep_up(entries, &at, Some(change));
            let (identity, Some(entry)) = (&at.0, entries.all.get_mut(&at)) else {
                continue;
            };
            let mut some = false;
            for arrived in &change.arrived {
                let record = &arrived.held.record;
                let own = record.kind() == SIGNING_KEY
                    && record.author() == identity
                    && record.slot() == Some(entry.key.as_str());
                let lives = entry.lives.iter();
                let names: Vec<String> = lives
                    .filter(|(_, live)| live.pushes(arrived))
                    .map(|(name, _)| name.clone())
                    .collect();
                let news = !names.is_empty() && time::millis(record.time()) >= now - MAX_AGE;
                if (own || news) && self.has_ended(identity, entry) {
                    over.push(at.clone());
                    some = false;
                    break;
                }
                some |= news && entry.offer(names, Some(record.clone()), now);
            }
            if some {
                ready.push(at);
            }
        }
        (over, ready)
    }

    /// Send what a registration has queued, one at a time, unless that's
    /// being done, or it's to wait.
    fn send(self: &Arc<Self>, at: At) {
        {
            let mut entries = self.lock();
            let Some(entry) = entries.all.get_mut(&at) else {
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
        let entry = entries.all.get_mut(at)?;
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
    /// (12 §3.2).
    fn sent(&self, at: &At, delivered: Delivered) -> bool {
        let now = self.store.now();
        let mut entries = self.lock();
        let Some(entry) = entries.all.get_mut(at) else {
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
        for (at, entry) in &mut self.lock().all {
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
        let get_ready = || {
            let pusher = self.clone();
            tokio::task::spawn_blocking(move || pusher.get_ready())
        };
        loop {
            let change = tokio::select! {
                // In this order, as it ticks at once, before which those
                // that the store had aren't ready.
                biased;
                () = stop.cancelled() => return,
                _ = tick.tick() => {
                    let _ = get_ready().await;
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
                    self.start_over();
                    let _ = get_ready().await;
                    continue;
                }
                Err(RecvError::Closed) => return,
            };
            let mut found = Vec::new();
            self.lock().filed.find(&change, &mut found);
            if found.is_empty() {
                continue;
            }
            let pusher = self.clone();
            let arrive = move || pusher.arrive(&change, &found);
            let Ok((over, ready)) = tokio::task::spawn_blocking(arrive).await else {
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
    /// Queue something to send, or hold it back (12 §3.1). Whether there's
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

/// What a push says (12 §3.3): the record, if it fits.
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
