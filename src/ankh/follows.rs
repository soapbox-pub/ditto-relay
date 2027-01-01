//! Getting what those whom the relay's users follow publish, from one of
//! their homes (13 §4.1), so that a user's feed is all here.
//!
//! Each author is followed at one home, and each home once for all who are
//! followed there: by a few streams, that name up to 1,000 authors each. A
//! stream goes on from the last `meta.seq` read. What was published before an
//! author was followed is found by comparing (07 §6.2), as is, once a day,
//! what the home they're followed at left out and another has.
//!
//! Records are taken one at a time, each once there's a place among the
//! queries of the relay's own clients, and a stream isn't read on until its
//! last record was: a relay that's busy just gets them later.
//!
//! [`State`] is all in memory but for how far each stream got: whom users
//! follow is looked up when the relay starts.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ankh::filter::{Field, Filter, Scalar};
use ankh::json::{Object, Value};
use ankh::key::{Identity, NOBODY};
use ankh::kind::{HOMES, Kind, SIGNING_KEY};
use ankh::query::Query;
use ankh::sync::{Ask, Comparison, Entry};
use ankh::{time, uri};
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::answer::object;
use super::client::{Client, Event, Events, Fault};
use super::internet::Talk;
use super::keys::IdKey;
use super::query::Bounds;
use super::rules::{self, Copied, Sent, What};
use super::store::{Change, Fail, Held, Result, Store, View, With};
use crate::metrics::METRICS;

/// The kind of a follow, whose `body.subject` is followed unless `by` says
/// otherwise.
pub const FOLLOW: &str = "bafkreigfhsp72rgkyf2w2ewmrah7xsqtzmstpmrz5daogl5luw3yvvlbza";

/// Whom it follows, and for how long it keeps what it gets.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Whom a user follows: those that any of these finds.
    pub by: Vec<By>,
    /// The most people followed for one user, the latest follows first.
    pub max: usize,
    /// Days that copies are kept, if not for good.
    pub keep: Option<i64>,
    /// The users it does so for, if not anyone who names it as a home.
    pub users: Option<HashSet<String>>,
}

/// One way that a record of a user's says whom they follow: a subquery, with
/// the user as `author` in its `$from`.
#[derive(Debug, Clone)]
pub struct By {
    from: Object,
    select: String,
    field: Field,
    /// The kinds of such records, if it says.
    kinds: Option<Vec<String>>,
}

impl By {
    pub fn new(from: Object, select: &str) -> std::result::Result<By, ankh::Error> {
        let invalid = |why: String| ankh::Error::new("invalid", why);
        if from.contains_key("author") {
            return Err(invalid("the author is the user, so it isn't given".into()));
        }
        let filter = Filter::parse_alone(&from.clone().into())?;
        if let Some(name) = filter.unknown() {
            return Err(invalid(format!("there's no {name} in a filter of records")));
        }
        // Read as the subquery that it's part of.
        let found = object([("$from", from.clone().into()), ("$select", select.into())]);
        let query = object([(
            "where",
            object([("author", object([("$in", found.into())]).into())]).into(),
        )]);
        let mut query = Query::parse(&query.into(), &Bounds::default().limits)?;
        let subquery = query
            .subqueries
            .pop()
            .ok_or_else(|| invalid("it finds nobody".into()))?;
        let kinds = subquery.from.kinds();
        Ok(By {
            from,
            select: select.to_owned(),
            field: subquery.select,
            kinds: kinds.map(|kinds| kinds.into_iter().map(str::to_owned).collect()),
        })
    }

    pub fn from(&self) -> &Object {
        &self.from
    }

    pub fn select(&self) -> &str {
        &self.select
    }
}

impl Default for Settings {
    fn default() -> Settings {
        let follow = object([("kind", FOLLOW.into())]);
        Settings {
            by: vec![By::new(follow, "body.subject").expect("it's a subquery")],
            max: 2_000,
            keep: Some(30),
            users: None,
        }
    }
}

/// What the information document says of it (13 §4.1).
pub fn info(settings: &Settings) -> Value {
    let by = settings.by.iter().map(|by| {
        object([
            ("$from", by.from.clone().into()),
            ("$select", by.select.clone().into()),
        ])
        .into()
    });
    let mut out = object([
        ("by", Value::Array(by.collect())),
        ("max", Value::Integer(settings.max as i64)),
        (
            "keep",
            settings.keep.map_or("forever".into(), Value::Integer),
        ),
    ]);
    if settings.users.is_some() {
        out.insert("restricted".into(), Value::Bool(true));
    }
    out.into()
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const HOUR_MS: i64 = 60 * 60 * 1000;
/// How far back a new author's records are got, unless copies are dropped
/// sooner.
const BACK_DAYS: i64 = 30;
/// Authors in one stream, or one comparison: what every relay takes (10 §1.2).
const MOST_AUTHORS: usize = 1_000;
/// A stream with so many isn't opened again for someone new, if another may
/// be opened.
const FULL: usize = 200;
/// After so many failures in a row, those with another home are followed
/// there, and this one isn't chosen for an hour.
const GIVE_UP: u32 = 5;
/// How long a home that failed is left alone, more or less, and twice as long
/// each time after.
const RETRY: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(600);
/// Changes are looked at together, this long after the first.
const SOON: Duration = Duration::from_millis(50);
const SAVE_EVERY: Duration = Duration::from_secs(600);
const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);
const COMPARE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// Refused records remembered for each home, so that comparing doesn't find
/// them each time (07 §6.2).
const MOST_REFUSED: usize = 10_000;
/// Definitions remembered of kinds that nothing here is of yet.
const MOST_KINDS: usize = 1_000;
/// Records asked for at once.
const PAGE: usize = 100;
/// Records of the relay's own read in one transaction.
const READ_AT_ONCE: usize = 500;
/// Users looked at in one go.
const USERS_AT_ONCE: usize = 20;
/// Copies looked at, or authors written, in one transaction.
const BATCH: usize = 500;
/// Requests for one comparison, after which a relay's answers make no sense.
const MOST_ASKED: usize = 20_000;
/// Relays where someone may be found, of those that records say.
const MOST_HINTS: usize = 4;

type Who = Arc<str>;

/// A record that a home has and the relay refused.
struct Refused {
    at: Entry,
    author: String,
    /// Whether its slot is empty.
    is_one: bool,
}

/// One stream at a home, of some authors there.
struct Stream {
    authors: BTreeSet<Who>,
    /// Those whose earlier records are still to be looked for.
    fresh: BTreeSet<Who>,
    /// The last `meta.seq` read.
    last: Option<u64>,
    /// Ends the connection, to open it again with the authors it has now.
    again: Arc<Notify>,
}

/// A relay where someone is followed.
struct Home {
    client: Arc<Client>,
    authors: HashSet<Who>,
    streams: BTreeMap<u64, Stream>,
    refused: HashMap<String, Refused>,
    refused_first: VecDeque<String>,
    /// Until when it isn't chosen, as it didn't answer.
    away: i64,
    /// Until when it asked not to be asked.
    told: i64,
}

#[derive(Default)]
struct State {
    /// Whom each user follows.
    users: HashMap<Who, HashSet<Who>>,
    /// For how many users each author is followed.
    wanted: HashMap<Who, usize>,
    /// Relays where a user's records say that an author is found.
    hints: HashMap<Who, Vec<String>>,
    /// Where each author is followed.
    placed: HashMap<Who, String>,
    homes: HashMap<String, Home>,
    streams_made: u64,
    dirty_users: HashSet<Who>,
    dirty_authors: HashSet<Who>,
    /// From the last time the relay ran: where each author was followed, and
    /// up to where.
    before: HashMap<Who, (String, u64)>,
    /// What the store has of that.
    saved: HashMap<Who, (String, u64)>,
    /// Whether all users were found, and none could not be looked at: until
    /// then it isn't known who is followed by nobody.
    is_whole: bool,
    looking: bool,
    /// How many searches for homes go on.
    searching: usize,
}

impl State {
    fn stream(&mut self, home: &str, n: u64) -> Option<&mut Stream> {
        self.homes.get_mut(home)?.streams.get_mut(&n)
    }

    /// The one string for who it is.
    fn who(&self, who: &str) -> Who {
        match self.wanted.get_key_value(who) {
            Some((who, _)) => who.clone(),
            None => who.into(),
        }
    }
}

/// What came of a record.
enum Put {
    /// It's here, or not for now.
    Done,
    KeyMissing(String),
    /// It won't be taken.
    Refused,
}

pub struct Follower {
    store: Arc<Store>,
    settings: Settings,
    bounds: Bounds,
    /// The relay's own URL.
    url: String,
    talk: Talk,
    /// Places for queries: the relay's own clients' too.
    queries: Arc<Semaphore>,
    state: Mutex<State>,
    /// Definitions that no record here is of yet.
    kinds: Mutex<HashMap<String, Arc<Kind>>>,
    /// Says that there's something to look at.
    dirty: Notify,
    /// Held by whoever takes a record.
    lane: tokio::sync::Mutex<()>,
    stop: CancellationToken,
    tasks: TaskTracker,
}

/// A place among some, at random.
fn any_of(n: usize) -> usize {
    getrandom::u32().map_or(0, |r| r as usize % n.max(1))
}

/// A time to wait, from half of this to half more, so that not everyone comes
/// back at one moment.
fn about(time: Duration) -> Duration {
    time.mul_f64(0.5 + any_of(1_000) as f64 / 1_000.0)
}

fn strings(value: Option<&Value>) -> impl Iterator<Item = &str> {
    let all = value.and_then(Value::as_array).unwrap_or_default();
    all.iter().filter_map(Value::as_str)
}

/// The value of a filter for any of these.
fn any_author(authors: &[Who]) -> Value {
    let all = authors.iter().map(|a| Value::from(&**a)).collect();
    object([("$in", Value::Array(all))]).into()
}

/// All that a query finds, read a part at a time, until told `false`.
fn walk(
    store: &Store,
    query: &Value,
    bounds: &Bounds,
    mut f: impl FnMut(&Held) -> bool,
) -> Result<()> {
    let query = Query::parse(query, &bounds.limits)?;
    let mut from: Option<Vec<u8>> = None;
    loop {
        let (held, next) = store.read(|view| {
            let ready = view.prepare(&query, None, bounds)?;
            view.some_of(&ready.query, from.as_deref(), READ_AT_ONCE, bounds)
        })?;
        if !held.iter().all(&mut f) || next.is_none() {
            return Ok(());
        }
        from = next;
    }
}

/// The relays that a record of someone's homes names.
fn named_in(homes: &Held) -> impl Iterator<Item = &str> {
    strings(homes.record.body().get("relays"))
}

/// Drop the copies whose authors aren't `followed`, and those that came more
/// than `keep` days ago (13 §4.1), a batch at a time.
pub async fn drop_copies(
    store: &Arc<Store>,
    followed: Arc<HashSet<Who>>,
    keep: Option<i64>,
) -> Result<()> {
    let since = keep.map_or(i64::MIN, |days| store.now() - days * DAY_MS);
    let mut after: Option<IdKey> = None;
    loop {
        let (reading, followed) = (store.clone(), followed.clone());
        let read = tokio::task::spawn_blocking(move || {
            reading.read(|view| {
                let is_followed = |who: &str| followed.contains(who);
                Ok(view.copies_to_drop(after.as_ref(), BATCH, &is_followed, since)?)
            })
        });
        let (over, last) = read.await.map_err(anyhow::Error::from)??;
        if !over.is_empty() {
            store.write(move |w| w.drop_copies(&over)).await?;
        }
        if last.is_none() {
            return Ok(());
        }
        after = last;
    }
}

impl Follower {
    pub fn new(
        store: Arc<Store>,
        settings: Settings,
        bounds: Bounds,
        url: String,
        talk: Talk,
        queries: Arc<Semaphore>,
        stop: CancellationToken,
    ) -> Arc<Follower> {
        Arc::new(Follower {
            store,
            settings,
            bounds,
            url,
            talk,
            queries,
            state: Mutex::default(),
            kinds: Mutex::default(),
            dirty: Notify::new(),
            lane: tokio::sync::Mutex::default(),
            stop,
            tasks: TaskTracker::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("unpoisoned")
    }

    /// Do something until the relay stops.
    fn spawn(self: &Arc<Self>, work: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            stop.run_until_cancelled(work).await;
        });
    }

    /// Start following.
    pub fn start(self: &Arc<Self>) {
        let changes = self.store.changes();
        let this = self.clone();
        self.spawn(async move {
            if let Err(err) = this.remember().await {
                tracing::error!("reading how far Ankh authors were followed failed: {err:?}");
            }
            let looking = this.clone();
            this.spawn(async move { looking.keep_looking().await });
            let hearing = this.clone();
            this.spawn(async move { hearing.hear(changes).await });
            this.look_again().await;
            this.keep_time().await;
        });
    }

    /// Once the relay stops, wait until nothing goes on, and remember how far
    /// that got. The store has to be open still.
    pub async fn stopped(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        self.save().await;
    }

    /// Hear of what's written.
    async fn hear(self: Arc<Self>, mut changes: tokio::sync::broadcast::Receiver<Arc<Change>>) {
        use tokio::sync::broadcast::error::RecvError::{Closed, Lagged};
        loop {
            match changes.recv().await {
                Ok(change) => self.saw(&change),
                Err(Lagged(_)) => self.look_again().await,
                Err(Closed) => return,
            }
        }
    }

    /// What was written may change who is a user, whom they follow, or where.
    fn saw(&self, change: &Change) {
        let mut state = self.state();
        let held = change.arrived.iter().map(|a| &a.held);
        for held in held.chain(change.gone.iter().map(|g| &g.held)) {
            let (author, kind) = (held.record.author(), held.record.kind());
            if kind == HOMES {
                let who = state.who(author);
                if state.wanted.contains_key(&who) {
                    state.dirty_authors.insert(who.clone());
                }
                state.dirty_users.insert(who);
            } else if state.users.contains_key(author) && self.may_say_whom(held) {
                state.dirty_users.insert(author.into());
            }
        }
        if !(state.dirty_users.is_empty() && state.dirty_authors.is_empty()) {
            self.dirty.notify_one();
        }
    }

    /// Whether a record of a user's may change whom they follow.
    fn may_say_whom(&self, held: &Held) -> bool {
        let is_named = |by: &By| {
            by.kinds
                .as_ref()
                .is_none_or(|kinds| kinds.iter().any(|k| k == held.record.kind()))
        };
        self.settings.by.iter().any(is_named) || !held.kind.deleted(&held.record).is_empty()
    }

    async fn keep_time(self: &Arc<Self>) {
        let every = |time| tokio::time::interval_at(tokio::time::Instant::now() + time, time);
        let (mut save, mut look, mut compare) =
            (every(SAVE_EVERY), every(LOOK_EVERY), every(COMPARE_EVERY));
        loop {
            tokio::select! {
                _ = save.tick() => self.save().await,
                _ = look.tick() => {
                    self.drop_copies().await;
                    // Some had no home that anyone knew, and what a stolen
                    // key did may have been undone.
                    self.look_again().await;
                }
                _ = compare.tick() => {
                    let this = self.clone();
                    self.spawn(async move { this.compare(DAY_MS).await });
                }
            }
        }
    }

    /// Drop what copies needn't be kept, unless it isn't known yet who is
    /// followed.
    pub async fn drop_copies(&self) {
        let followed = {
            let state = self.state();
            if !state.is_whole || state.looking || !state.dirty_users.is_empty() {
                return;
            }
            Arc::new(state.wanted.keys().cloned().collect())
        };
        if let Err(err) = drop_copies(&self.store, followed, self.settings.keep).await {
            tracing::error!("dropping old copies of Ankh records failed: {err:?}");
        }
    }

    /// Read from the store, off the runtime's threads, once there's a place.
    async fn reading<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Follower) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let place = self.queries.clone().acquire_owned().await;
        let place = place.map_err(anyhow::Error::from)?;
        let this = self.clone();
        let read = tokio::task::spawn_blocking(move || {
            let _place = place;
            f(&this)
        });
        read.await.map_err(anyhow::Error::from)?
    }

    // Remembering how far it got.

    async fn remember(self: &Arc<Self>) -> Result<()> {
        let mut after: Option<String> = None;
        loop {
            let from = after.take();
            let read = move |this: &Follower| {
                this.store
                    .read(|view| Ok(view.followed(from.as_deref(), BATCH)?))
            };
            let some = self.reading(read).await?;
            after = some.last().map(|(who, ..)| who.clone());
            if after.is_none() {
                return Ok(());
            }
            let mut state = self.state();
            for (who, home, seq) in some {
                let who = Who::from(who);
                state.saved.insert(who.clone(), (home.clone(), seq));
                state.before.insert(who, (home, seq));
            }
        }
    }

    pub(super) async fn save(&self) {
        let changed: Vec<_> = {
            let mut state = self.state();
            // What isn't followed again yet is where it was.
            let mut all: HashMap<Who, (String, u64)> = if state.is_whole {
                let before = state.before.iter();
                before
                    .filter(|(who, _)| state.wanted.contains_key(*who))
                    .map(|(who, at)| (who.clone(), at.clone()))
                    .collect()
            } else {
                state.before.clone()
            };
            for (url, home) in &state.homes {
                for stream in home.streams.values() {
                    let Some(seq) = stream.last else { continue };
                    let done = stream.authors.difference(&stream.fresh);
                    all.extend(done.map(|who| (who.clone(), (url.clone(), seq))));
                }
            }
            let gone = state.saved.keys().filter(|who| !all.contains_key(*who));
            let new = all
                .iter()
                .filter(|(who, at)| state.saved.get(*who) != Some(at));
            let changed = gone
                .map(|who| (who.to_string(), None))
                .chain(new.map(|(who, at)| (who.to_string(), Some(at.clone()))))
                .collect();
            state.saved = all;
            changed
        };
        for some in changed.chunks(BATCH) {
            let some = some.to_vec();
            if let Err(err) = self.store.write(move |w| w.set_followed(&some)).await {
                // It's all written the next time.
                self.state().saved.clear();
                return tracing::error!(
                    "saving how far Ankh authors were followed failed: {err:?}"
                );
            }
        }
    }

    // Whom to follow, and where.

    /// Look at everyone again.
    async fn look_again(self: &Arc<Self>) {
        let found = self.reading(|this| {
            let query = object([("where", object([("kind", HOMES.into())]).into())]).into();
            let mut users = Vec::new();
            walk(&this.store, &query, &this.bounds, |homes| {
                if named_in(homes).any(|url| url == this.url) {
                    users.push(homes.record.author().to_owned());
                }
                true
            })?;
            Ok(users)
        });
        let found = found.await;
        let mut state = self.state();
        match found {
            Ok(users) => {
                state.is_whole = true;
                state.dirty_users.extend(users.into_iter().map(Who::from));
            }
            Err(err) => {
                state.is_whole = false;
                tracing::error!("looking for whom the Ankh relay is a home of failed: {err:?}");
            }
        }
        let users: Vec<Who> = state.users.keys().cloned().collect();
        state.dirty_users.extend(users);
        let lost = state
            .wanted
            .keys()
            .filter(|a| !state.placed.contains_key(*a));
        let lost: Vec<Who> = lost.cloned().collect();
        state.dirty_authors.extend(lost);
        drop(state);
        self.dirty.notify_one();
    }

    async fn keep_looking(self: Arc<Self>) {
        loop {
            self.dirty.notified().await;
            tokio::time::sleep(SOON).await;
            self.state().looking = true;
            if let Err(err) = self.look().await {
                tracing::error!("looking at whom Ankh users follow failed: {err:?}");
                // Who isn't followed any more can't be told until all are
                // looked at again.
                self.state().is_whole = false;
            }
            self.state().looking = false;
        }
    }

    /// Look at what changed: whom users follow now, and where those are.
    async fn look(self: &Arc<Self>) -> Result<()> {
        loop {
            let some: Vec<Who> = {
                let mut state = self.state();
                let some: Vec<Who> = state
                    .dirty_users
                    .iter()
                    .take(USERS_AT_ONCE)
                    .cloned()
                    .collect();
                for who in &some {
                    state.dirty_users.remove(who);
                }
                some
            };
            if some.is_empty() {
                break;
            }
            let read = move |this: &Follower| {
                some.into_iter()
                    .map(|who| Ok((this.whom(&who)?, who)))
                    .collect::<Result<Vec<_>>>()
            };
            for (whom, who) in self.reading(read).await? {
                self.state().set_user(who, whom);
            }
        }
        let authors: Vec<Who> = self.state().dirty_authors.drain().collect();
        let mut lost = Vec::new();
        for some in authors.chunks(BATCH) {
            let some = some.to_vec();
            let read = move |this: &Follower| {
                let homes = |who: Who| Ok((this.homes_of(&who)?, who));
                some.into_iter().map(homes).collect::<Result<Vec<_>>>()
            };
            let placed = self.reading(read).await?;
            self.place(placed, &mut lost);
        }
        let now = self.store.now();
        let mut state = self.state();
        let is_used = |h: &Home| !h.authors.is_empty() || h.away > now || h.told > now;
        state.homes.retain(|_, home| is_used(home));
        METRICS.ankh_followed.set(state.placed.len() as i64);
        if !lost.is_empty() {
            state.searching += 1;
            let this = self.clone();
            self.spawn(async move {
                this.search(lost).await;
                this.state().searching -= 1;
            });
        }
        Ok(())
    }

    /// The URL of a relay that may be followed.
    fn is_relay(&self, url: &str) -> bool {
        url == self.url || (url.starts_with("https:") && uri::is_relay_url(url))
    }

    /// Someone's homes, the one to try first first.
    fn homes_of(&self, who: &str) -> Result<Vec<String>> {
        let address = uri::address(who, HOMES, "");
        let homes = self.store.read(|view| Ok(view.current(&address)?))?;
        let mut out: Vec<String> = Vec::new();
        for url in homes.iter().flat_map(named_in) {
            if out.len() < 3 && self.is_relay(url) && !out.iter().any(|had| had == url) {
                out.push(url.to_owned());
            }
        }
        Ok(out)
    }

    /// Whom someone follows, if they're a user, and at which relays their
    /// records say to find them (References).
    fn whom(&self, who: &str) -> Result<Option<HashMap<String, Vec<String>>>> {
        let may = self.settings.users.as_ref().is_none_or(|u| u.contains(who));
        if !may || !self.homes_of(who)?.contains(&self.url) {
            return Ok(None);
        }
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        for by in &self.settings.by {
            let mut filter = by.from.clone();
            filter.insert("author".into(), who.into());
            let query = object([("where", filter.into())]).into();
            let read = walk(&self.store, &query, &self.bounds, |held| {
                for value in View::select(held, &by.field) {
                    let Scalar::String(whom) = value else {
                        continue;
                    };
                    let is_someone = whom != who
                        && whom != NOBODY
                        && Identity::parse(&whom).is_some_and(|i| i.is_supported());
                    if !is_someone || (out.len() >= self.settings.max && !out.contains_key(&whom)) {
                        continue;
                    }
                    let refs = held.record.body().get("refs").and_then(Value::as_array);
                    let refs = refs.unwrap_or_default().iter();
                    let named =
                        refs.filter(|r| r.get("uri").and_then(Value::as_str) == Some(&whom));
                    let relays = named
                        .flat_map(|r| strings(r.get("relays")))
                        .filter(|url| *url != self.url && self.is_relay(url))
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    let hints = out.entry(whom).or_default();
                    hints.extend(relays);
                }
                out.len() < self.settings.max
            });
            match read {
                // What it asks for may be only for its readers.
                Ok(()) | Err(Fail::Refused(_)) => {}
                Err(fail) => return Err(fail),
            }
        }
        Ok(Some(out))
    }

    /// Follow authors where they are now, given their homes. Those that
    /// aren't anywhere known are `lost`.
    fn place(self: &Arc<Self>, authors: Vec<(Vec<String>, Who)>, lost: &mut Vec<Who>) {
        let now = self.store.now();
        let mut state = self.state();
        let mut joined: BTreeMap<String, Vec<Who>> = BTreeMap::new();
        for (homes, author) in authors {
            // What they publish comes here by itself.
            let is_here = homes.contains(&self.url);
            let is_wanted = state.wanted.contains_key(&author) && !is_here;
            let url = if is_wanted {
                state.place_for(&author, homes, now)
            } else {
                None
            };
            let was = state.placed.get(&author).cloned();
            if url.is_none() && is_wanted {
                lost.push(author.clone());
            }
            if url == was {
                continue;
            }
            if let Some(was) = was {
                state.leave(&author, &was);
            }
            if let Some(url) = url {
                state.placed.insert(author.clone(), url.clone());
                joined.entry(url).or_default().push(author);
            }
        }
        for (url, authors) in joined {
            self.home(&mut state, &url);
            for n in state.join(&url, authors) {
                let (this, url) = (self.clone(), url.clone());
                self.spawn(async move { this.follow(&url, n).await });
            }
        }
    }

    /// What's known of a relay, if only its URL.
    fn home<'s>(&self, state: &'s mut State, url: &str) -> &'s mut Home {
        state.homes.entry(url.to_owned()).or_insert_with(|| Home {
            client: Arc::new(Client::new(url.to_owned(), self.talk.clone())),
            authors: HashSet::new(),
            streams: BTreeMap::new(),
            refused: HashMap::new(),
            refused_first: VecDeque::new(),
            away: 0,
            told: 0,
        })
    }

    /// A relay to ask now, unless it asked to be left alone.
    fn asking(&self, url: &str) -> Option<Arc<Client>> {
        let now = self.store.now();
        let mut state = self.state();
        let home = self.home(&mut state, url);
        (home.told <= now).then(|| home.client.clone())
    }

    /// Ask for the homes of those whose homes aren't known (13 §4.1): the
    /// relays that follows of them name, and the other homes of whoever
    /// follows them.
    async fn search(self: &Arc<Self>, lost: Vec<Who>) {
        let lost: HashSet<Who> = lost.into_iter().collect();
        let mut ask: BTreeMap<String, BTreeSet<Who>> = BTreeMap::new();
        let mut users: Vec<(Who, Vec<Who>)> = Vec::new();
        {
            let state = self.state();
            for author in &lost {
                for url in state.hints.get(author).into_iter().flatten() {
                    ask.entry(url.clone()).or_default().insert(author.clone());
                }
            }
            for (who, whom) in &state.users {
                let whom: Vec<Who> = whom.intersection(&lost).cloned().collect();
                if !whom.is_empty() {
                    users.push((who.clone(), whom));
                }
            }
        }
        for some in users.chunks(BATCH) {
            let some = some.to_vec();
            let read = move |this: &Follower| {
                let homes = |(who, whom): (Who, _)| Ok((this.homes_of(&who)?, whom));
                some.into_iter().map(homes).collect::<Result<Vec<_>>>()
            };
            for (homes, whom) in self.reading(read).await.unwrap_or_default() {
                for url in homes.into_iter().filter(|url| *url != self.url) {
                    ask.entry(url).or_default().extend(whom.iter().cloned());
                }
            }
        }
        for (url, whom) in ask {
            if let Err(fault) = self.search_at(&url, whom).await {
                tracing::debug!("{url} doesn't say where some Ankh authors are: {fault}");
            }
        }
    }

    async fn search_at(
        self: &Arc<Self>,
        url: &str,
        whom: BTreeSet<Who>,
    ) -> std::result::Result<(), Fault> {
        let Some(client) = self.asking(url) else {
            return Ok(());
        };
        let left = self.reading(move |this| {
            let mut left = Vec::new();
            for who in whom {
                // Another may have said.
                if this.homes_of(&who)?.is_empty() {
                    left.push(who);
                }
            }
            Ok(left)
        });
        let left = left.await.map_err(failed)?;
        for some in left.chunks(PAGE) {
            let filter = object([
                ("kind", HOMES.into()),
                ("slot", "".into()),
                ("author", any_author(some)),
            ]);
            let query = object([
                ("where", filter.into()),
                ("limit", Value::Integer(PAGE as i64)),
            ]);
            for record in client.records(&query.into()).await? {
                if author_of(&record).is_some_and(|a| some.iter().any(|s| **s == *a)) {
                    self.take(url, &client, record, Copied::Late).await?;
                }
            }
        }
        Ok(())
    }

    // Streams.

    /// Keep a stream open until nobody is followed by it.
    async fn follow(self: &Arc<Self>, url: &str, n: u64) {
        let mut failures = 0;
        loop {
            let now = self.store.now();
            let Some((client, again, told)) = self.state().homes.get(url).and_then(|home| {
                let again = home.streams.get(&n)?.again.clone();
                Some((home.client.clone(), again, home.told))
            }) else {
                return;
            };
            if told > now {
                tokio::time::sleep(Duration::from_millis((told - now) as u64)).await;
                continue;
            }
            let live = AtomicBool::new(false);
            let ended = tokio::select! {
                () = again.notified() => Ok(true),
                ended = self.connect(url, n, &client, &live) => ended,
            };
            if live.into_inner() {
                failures = 0;
            }
            if let Some(stream) = self.state().stream(url, n)
                && stream.last.is_none()
            {
                // It never said where it was, so what came between this
                // connection and the next is looked for too.
                stream.fresh = stream.authors.clone();
            }
            match ended {
                Ok(true) => continue,
                Ok(false) => {}
                Err(fault) => {
                    tracing::debug!("following Ankh authors at {url} failed: {fault}");
                    failures += 1;
                    client.forget();
                    let wait = match fault {
                        Fault::Passing { wait, .. } => wait.unwrap_or(0),
                        Fault::Lasting(_) => 0,
                    };
                    let wait = wait.saturating_mul(1_000);
                    if let Some(home) = self.state().homes.get_mut(url).filter(|_| wait > 0) {
                        home.told = home.told.max(self.store.now().saturating_add(wait));
                    }
                    if failures >= GIVE_UP || wait > LONGEST_WAIT.as_millis() as i64 {
                        self.move_from(url).await;
                    }
                }
            }
            // Soon the first time, as whoever comes back at once has missed
            // the least.
            let times = 2_u32.saturating_pow(failures.saturating_sub(1));
            let wait = about(RETRY.saturating_mul(times).min(LONGEST_WAIT));
            tokio::select! {
                () = again.notified() => {}
                () = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Read a stream until it ends. Whether to open it again at once, as
    /// there's more than it sends in one go (08 §10).
    async fn connect(
        self: &Arc<Self>,
        url: &str,
        n: u64,
        client: &Arc<Client>,
        live: &AtomicBool,
    ) -> std::result::Result<bool, Fault> {
        let info = client.info().await?;
        let Some((authors, last)) = self.state().stream(url, n).map(|stream| {
            let authors: Vec<Who> = stream.authors.iter().cloned().collect();
            (authors, stream.last)
        }) else {
            return Ok(true);
        };
        let mut filter = Object::new();
        // Of more than it takes, all there is there.
        if authors.len() <= info.max_values {
            filter.insert("author".into(), any_author(&authors));
        }
        drop(authors);
        let mut query = object([("fields", object([("meta.seq", 1.into())]).into())]);
        let limit = match last {
            None => 0,
            Some(last) => {
                let after = object([("$gt", Value::Integer(last as i64))]);
                filter.insert("meta.seq".into(), after.into());
                query.insert("sort".into(), object([("meta.seq", 1.into())]).into());
                info.max_limit
            }
        };
        query.insert("limit".into(), Value::Integer(limit as i64));
        query.insert("where".into(), filter.into());
        let events = client.follow(&query.into()).await?;
        let (say, said) = oneshot::channel();
        let look = async {
            if said.await.is_err() {
                return std::future::pending().await;
            }
            match self.look_back(url, n, client).await {
                Ok(()) => std::future::pending().await,
                Err(fault) => fault,
            }
        };
        let say = move || {
            live.store(true, Ordering::Relaxed);
            let _ = say.send(());
        };
        tokio::select! {
            ended = self.read(url, n, client, events, limit, say) => ended,
            fault = look => Err(fault),
        }
    }

    async fn read(
        self: &Arc<Self>,
        url: &str,
        n: u64,
        client: &Arc<Client>,
        mut events: Events,
        limit: usize,
        say: impl FnOnce(),
    ) -> std::result::Result<bool, Fault> {
        let from = self.state().stream(url, n).and_then(|s| s.last);
        let (mut say, mut stored) = (Some(say), 0);
        while let Some(event) = events.next().await? {
            let mut record = match event {
                Event::Record(record) => record,
                Event::Live => {
                    let Some(say) = say.take() else { continue };
                    if limit > 0 && stored >= limit {
                        let last = self.state().stream(url, n).and_then(|s| s.last);
                        if last == from {
                            return Err(Fault::Lasting("it sends the same again".into()));
                        }
                        return Ok(true);
                    }
                    say();
                    continue;
                }
                Event::Other => continue,
            };
            if say.is_some() {
                stored += 1;
            }
            let meta = match &mut record {
                Value::Object(record) => record.remove("meta"),
                _ => None,
            };
            let is_followed = |author: &str| {
                let mut state = self.state();
                let stream = state.stream(url, n);
                stream.is_some_and(|s| s.authors.contains(author))
            };
            if author_of(&record).is_some_and(is_followed) {
                self.take(url, client, record, Copied::New).await?;
            }
            let seq = meta.and_then(|meta| meta.get("seq")?.as_integer());
            if let Some(seq) = seq.and_then(|seq| u64::try_from(seq).ok())
                && let Some(stream) = self.state().stream(url, n)
            {
                stream.last = stream.last.max(Some(seq));
            }
        }
        Ok(false)
    }

    /// A home doesn't answer: follow those who have another one there.
    async fn move_from(self: &Arc<Self>, url: &str) {
        let now = self.store.now();
        let authors: Vec<Who> = {
            let mut state = self.state();
            let Some(home) = state.homes.get_mut(url) else {
                return;
            };
            home.away = now + HOUR_MS;
            home.authors.iter().cloned().collect()
        };
        for some in authors.chunks(BATCH) {
            let some = some.to_vec();
            let read = move |this: &Follower| {
                let homes = |who: Who| Ok((this.homes_of(&who)?, who));
                some.into_iter().map(homes).collect::<Result<Vec<_>>>()
            };
            let homes = self.reading(read).await.unwrap_or_default();
            let mut state = self.state();
            for (homes, who) in homes {
                if homes.iter().any(|u| u != url && state.is_up(u, now)) {
                    state.dirty_authors.insert(who);
                }
            }
        }
        self.dirty.notify_one();
    }

    // Comparing.

    /// Get what authors who are new to a stream published before.
    async fn look_back(
        self: &Arc<Self>,
        url: &str,
        n: u64,
        client: &Arc<Client>,
    ) -> std::result::Result<(), Fault> {
        let days = self.settings.keep.unwrap_or(BACK_DAYS).min(BACK_DAYS);
        loop {
            let some: Vec<Who> = match self.state().stream(url, n) {
                Some(stream) => stream.fresh.iter().take(MOST_AUTHORS).cloned().collect(),
                None => return Ok(()),
            };
            if some.is_empty() {
                return Ok(());
            }
            self.catch_up(url, client, &some, days * DAY_MS).await?;
            if let Some(stream) = self.state().stream(url, n) {
                for who in &some {
                    stream.fresh.remove(who);
                }
            }
        }
    }

    /// Get what a home has of these authors' that isn't here. Where that's
    /// too much for it to answer, of fewer at a time.
    async fn catch_up(
        self: &Arc<Self>,
        url: &str,
        client: &Arc<Client>,
        authors: &[Who],
        back: i64,
    ) -> std::result::Result<(), Fault> {
        let mut left = vec![authors];
        while let Some(some) = left.pop() {
            match self.catch_up_with(url, client, some, back).await {
                Err(Fault::Lasting(_)) if some.len() > 1 => {
                    let (a, b) = some.split_at(some.len() / 2);
                    left.extend([b, a]);
                }
                Err(Fault::Lasting(why)) => {
                    tracing::debug!("comparing what {url} has of {:?} failed: {why}", some);
                }
                done => done?,
            }
        }
        Ok(())
    }

    /// Of some time back, and whatever has an empty slot, as there's one of
    /// each kind.
    async fn catch_up_with(
        self: &Arc<Self>,
        url: &str,
        client: &Arc<Client>,
        authors: &[Who],
        back: i64,
    ) -> std::result::Result<(), Fault> {
        let since = time::timestamp(self.store.now() - back);
        let after = object([("updated", object([("$gte", since.clone().into())]).into())]);
        for is_one in [true, false] {
            let mut filter = object([("author", any_author(authors))]);
            if is_one {
                filter.insert("slot".into(), "".into());
            } else {
                filter.insert("$and".into(), Value::Array(vec![after.clone().into()]));
            }
            let scope = object([("where", filter.into())]);
            let mut mine = self.has(&scope).await.map_err(failed)?;
            if let Some(home) = self.state().homes.get(url) {
                let refused = home.refused.values().filter(|r| {
                    let is_in = if is_one {
                        r.is_one
                    } else {
                        r.at.updated >= since
                    };
                    is_in && authors.binary_search_by(|a| (**a).cmp(&r.author)).is_ok()
                });
                mine.extend(refused.map(|r| r.at.clone()));
            }
            let mut comparison = Comparison::new(scope, mine);
            let mut asked = 0;
            while let Some(ask) = comparison.ask() {
                asked += 1;
                if asked > MOST_ASKED {
                    return Err(Fault::Lasting("there's no end to what it has".into()));
                }
                let answer = match ask {
                    Ask::Count(query) => client.count(&query).await?,
                    Ask::Page(query, after) => client.page(&query, after.as_deref()).await?,
                };
                for ids in comparison.answer(&answer)?.chunks(PAGE) {
                    self.get(url, client, ids, authors).await?;
                }
            }
        }
        Ok(())
    }

    /// What the relay has in a scope.
    async fn has(self: &Arc<Self>, scope: &Object) -> Result<Vec<Entry>> {
        let mut query = scope.clone();
        query.insert("sort".into(), object([("updated", 1.into())]).into());
        let query = Value::from(query);
        self.reading(move |this| {
            let mut out = Vec::new();
            walk(&this.store, &query, &this.bounds, |held| {
                out.push(Entry {
                    updated: held.record.time().to_owned(),
                    id: held.id().to_owned(),
                });
                true
            })?;
            Ok(out)
        })
        .await
    }

    /// Get some records by their ids, if they're by these authors.
    async fn get(
        self: &Arc<Self>,
        url: &str,
        client: &Arc<Client>,
        ids: &[String],
        authors: &[Who],
    ) -> std::result::Result<(), Fault> {
        let ids = ids.iter().map(|id| Value::from(&**id)).collect();
        let named = object([("id", object([("$in", Value::Array(ids))]).into())]);
        let query = object([
            ("where", named.into()),
            ("versions", "all".into()),
            ("limit", Value::Integer(PAGE as i64)),
        ]);
        let mut records = client.records(&query.into()).await?;
        records.retain(|r| {
            author_of(r).is_some_and(|a| authors.binary_search_by(|x| (**x).cmp(a)).is_ok())
        });
        // Key records first, then what deletes, then the rest (07 §6.2).
        records.sort_by_cached_key(|record| {
            let text = |name| record.get(name).and_then(Value::as_str).unwrap_or_default();
            let kind = text("kind");
            let order = if kind == SIGNING_KEY {
                0
            } else if self.kind(kind).is_some_and(|k| k.can_delete()) {
                1
            } else {
                2
            };
            let updated = text("updated");
            let at = if updated.is_empty() {
                text("published")
            } else {
                updated
            };
            (order, at.to_owned())
        });
        for record in records {
            self.take(url, client, record, Copied::Late).await?;
        }
        Ok(())
    }

    /// Compare what came lately with another home of each author, which has
    /// what theirs left out.
    pub async fn compare(self: &Arc<Self>, back: i64) {
        let placed: Vec<(Who, String)> = {
            let state = self.state();
            let placed = state.placed.iter();
            placed
                .map(|(who, url)| (who.clone(), url.clone()))
                .collect()
        };
        let mut by: BTreeMap<String, Vec<Who>> = BTreeMap::new();
        for some in placed.chunks(BATCH) {
            let some = some.to_vec();
            let read = move |this: &Follower| {
                let homes = |(who, at): (Who, String)| {
                    let mut homes = this.homes_of(&who)?;
                    homes.retain(|url| *url != at && *url != this.url);
                    Ok((homes, who))
                };
                some.into_iter().map(homes).collect::<Result<Vec<_>>>()
            };
            for (mut others, who) in self.reading(read).await.unwrap_or_default() {
                if !others.is_empty() {
                    let other = others.swap_remove(any_of(others.len()));
                    by.entry(other).or_default().push(who);
                }
            }
        }
        // One home after another.
        for (url, mut authors) in by {
            authors.sort_unstable();
            for some in authors.chunks(MOST_AUTHORS) {
                let Some(client) = self.asking(&url) else {
                    break;
                };
                if let Err(fault) = self.catch_up(&url, &client, some, back).await {
                    tracing::debug!("comparing with {url} failed: {fault}");
                    break;
                }
            }
        }
    }

    // Taking records.

    fn kind(&self, id: &str) -> Option<Arc<Kind>> {
        let known = || self.kinds.lock().expect("unpoisoned").get(id).cloned();
        self.store.kind(id).or_else(known)
    }

    /// Take a record from a home, as if it were published here (07 §2), with
    /// what it takes to check it. Whatever is wrong with it, others may
    /// follow: it fails only if the home doesn't answer, or the store.
    async fn take(
        self: &Arc<Self>,
        url: &str,
        client: &Arc<Client>,
        record: Value,
        how: Copied,
    ) -> std::result::Result<(), Fault> {
        let text = |name: &str| record.get(name).and_then(Value::as_str);
        let (Some(id), Some(author), Some(published)) =
            (text("id"), text("author"), text("published"))
        else {
            return Ok(());
        };
        let is_refused = |home: &Home| home.refused.contains_key(id);
        if self.state().homes.get(url).is_some_and(is_refused) {
            return Ok(());
        }
        let mut put = self.put(client, record.clone(), how).await?;
        if let Put::KeyMissing(key) = &put {
            let filter = object([
                ("kind", SIGNING_KEY.into()),
                ("author", author.into()),
                ("slot", key.clone().into()),
            ]);
            let query = object([("where", filter.into()), ("limit", 1.into())]);
            let found = match client.records(&query.into()).await {
                Ok(found) => found,
                Err(Fault::Lasting(_)) => Vec::new(),
                Err(fault) => return Err(fault),
            };
            let is_theirs = |key: &Value| {
                author_of(key) == Some(author)
                    && key.get("kind").and_then(Value::as_str) == Some(SIGNING_KEY)
            };
            if let Some(key) = found.into_iter().find(is_theirs) {
                self.put(client, key, Copied::Late).await?;
                put = self.put(client, record.clone(), how).await?;
            }
        }
        if let Put::Refused = put {
            let refused = Refused {
                at: Entry {
                    updated: text("updated").unwrap_or(published).to_owned(),
                    id: id.to_owned(),
                },
                author: author.to_owned(),
                is_one: text("slot") == Some(""),
            };
            if let Some(home) = self.state().homes.get_mut(url) {
                home.refuse(refused);
            }
        }
        Ok(())
    }

    async fn put(
        self: &Arc<Self>,
        client: &Arc<Client>,
        record: Value,
        how: Copied,
    ) -> std::result::Result<Put, Fault> {
        enum Read {
            Needs(String),
            Checked(Box<Sent>),
            Done,
        }
        loop {
            // One at a time, whichever stream it's from.
            let lane = self.lane.lock().await;
            let record = record.clone();
            let read = self.reading(move |this| {
                let sent = match Sent::copied(record, how, &|id| this.kind(id))? {
                    Ok(sent) => sent,
                    Err(kind) => return Ok(Read::Needs(kind)),
                };
                let taken = this
                    .store
                    .read(|view| rules::check(view, &sent, What::Publish))?;
                Ok(match taken {
                    Some(_) => Read::Done,
                    None => Read::Checked(sent.into()),
                })
            });
            let done = match read.await {
                Ok(Read::Needs(kind)) => {
                    drop(lane);
                    match client.kind(&kind).await {
                        Ok(found) => {
                            let mut kinds = self.kinds.lock().expect("unpoisoned");
                            if kinds.len() >= MOST_KINDS {
                                kinds.clear();
                            }
                            kinds.insert(kind, found);
                            continue;
                        }
                        Err(Fault::Lasting(_)) => return Ok(Put::Refused),
                        Err(fault) => return Err(fault),
                    }
                }
                Ok(Read::Done) => return Ok(Put::Done),
                Ok(Read::Checked(sent)) => {
                    let done = self.store.write(move |w| w.publish(&sent)).await;
                    if done.is_ok() {
                        METRICS.ankh_copies.inc();
                    }
                    done.map(drop)
                }
                Err(fail) => Err(fail),
            };
            return match done {
                Ok(()) => Ok(Put::Done),
                Err(Fail::Refused(refusal)) => Ok(match (refusal.code, refusal.with) {
                    ("key-missing", With::Key(key)) => Put::KeyMissing(key),
                    // It may be taken later.
                    ("future" | "rate-limited", _) => Put::Done,
                    _ => Put::Refused,
                }),
                Err(fail) => Err(failed(fail)),
            };
        }
    }

    /// Where someone is followed.
    #[cfg(test)]
    pub fn at(&self, who: &str) -> Option<String> {
        self.state().placed.get(who).cloned()
    }

    #[cfg(test)]
    pub fn follows(&self, who: &str) -> bool {
        self.state().wanted.contains_key(who)
    }

    /// Whether all that changed was looked at, and all earlier records were
    /// looked for.
    #[cfg(test)]
    pub fn is_settled(&self) -> bool {
        let state = self.state();
        let mut streams = state.homes.values().flat_map(|h| h.streams.values());
        state.is_whole
            && !state.looking
            && state.searching == 0
            && state.dirty_users.is_empty()
            && state.dirty_authors.is_empty()
            && streams.all(|s| s.fresh.is_empty())
    }
}

fn author_of(record: &Value) -> Option<&str> {
    record.get("author").and_then(Value::as_str)
}

/// The relay's own failure, after which the home is asked again.
fn failed(fail: Fail) -> Fault {
    if let Fail::Failed(err) = &fail {
        tracing::error!("taking a record from another Ankh relay failed: {err:?}");
    }
    Fault::passing(fail.into_error())
}

impl Home {
    fn refuse(&mut self, refused: Refused) {
        let id = refused.at.id.clone();
        if self.refused.insert(id.clone(), refused).is_none() {
            self.refused_first.push_back(id);
        }
        while self.refused.len() > MOST_REFUSED
            && let Some(first) = self.refused_first.pop_front()
        {
            self.refused.remove(&first);
        }
    }
}

impl State {
    /// Whom a user follows now, or nobody as they aren't one.
    fn set_user(&mut self, who: Who, whom: Option<HashMap<String, Vec<String>>>) {
        let is_user = whom.is_some();
        let was = self.users.remove(&who).unwrap_or_default();
        let mut now = HashSet::new();
        for (author, relays) in whom.unwrap_or_default() {
            let author = self.who(&author);
            if !relays.is_empty() {
                let hints = self.hints.entry(author.clone()).or_default();
                for url in relays {
                    if hints.len() < MOST_HINTS && !hints.contains(&url) {
                        hints.push(url);
                    }
                }
            }
            if !was.contains(&author) {
                *self.wanted.entry(author.clone()).or_default() += 1;
                self.dirty_authors.insert(author.clone());
            }
            now.insert(author);
        }
        for author in was.difference(&now) {
            if let Some(left) = self.wanted.get_mut(author) {
                *left -= 1;
                if *left == 0 {
                    self.wanted.remove(author);
                    self.hints.remove(author);
                    self.before.remove(author);
                }
            }
            self.dirty_authors.insert(author.clone());
        }
        if is_user {
            self.users.insert(who, now);
        }
    }

    fn is_up(&self, url: &str, now: i64) -> bool {
        self.homes
            .get(url)
            .is_none_or(|h| h.away <= now && h.told <= now)
    }

    /// At which relay to follow an author: where they are already, or else
    /// any of their homes, so that no home has more than its share to send.
    fn place_for(&self, author: &Who, homes: Vec<String>, now: i64) -> Option<String> {
        let near = if homes.is_empty() {
            self.hints.get(author).cloned().unwrap_or_default()
        } else {
            homes
        };
        let up: Vec<String> = near
            .iter()
            .filter(|u| self.is_up(u, now))
            .cloned()
            .collect();
        let mut from = if up.is_empty() { near } else { up };
        let had = [
            self.placed.get(author),
            self.before.get(author).map(|(url, _)| url),
        ];
        if let Some(url) = had.into_iter().flatten().find(|url| from.contains(url)) {
            return Some(url.clone());
        }
        (!from.is_empty()).then(|| from.swap_remove(any_of(from.len())))
    }

    /// Follow more authors at a home. The streams to open for it.
    fn join(&mut self, url: &str, mut authors: Vec<Who>) -> Vec<u64> {
        let mut opened = Vec::new();
        let Some(home) = self.homes.get_mut(url) else {
            return opened;
        };
        let info = home.client.known();
        let (most, size) = info.map_or((20, MOST_AUTHORS), |i| {
            (i.max_subscriptions, i.max_values.min(MOST_AUTHORS))
        });
        home.authors.extend(authors.iter().cloned());
        // Those who were about as far together, the furthest first.
        authors.sort_by_key(|a| self.before.get(a).map_or(0, |(_, seq)| *seq));
        while !authors.is_empty() {
            // One is left for comparing and the like.
            let is_full = home.streams.len() >= most.saturating_sub(1);
            let streams = &mut home.streams;
            let small = streams.iter().find(|(_, s)| s.authors.len() < FULL);
            let small = small.map(|(n, _)| *n).or_else(|| {
                let least = streams.iter().min_by_key(|(_, s)| s.authors.len());
                least.filter(|_| is_full).map(|(n, _)| *n)
            });
            // Over what the home lets one relay ask for, a stream has more,
            // and names no one: it's of everything there.
            let had = small.map_or(0, |n| streams[&n].authors.len());
            let room = if small.is_some() && is_full {
                usize::MAX
            } else {
                size - had.min(size - 1)
            };
            let some = authors.split_off(authors.len().saturating_sub(room));
            let before: Vec<_> = some.iter().map(|a| self.before.remove(a)).collect();
            match small.and_then(|n| streams.get_mut(&n)) {
                Some(stream) => {
                    stream.fresh.extend(some.iter().cloned());
                    stream.authors.extend(some);
                    stream.again.notify_one();
                }
                None => {
                    let seqs: Option<Vec<u64>> = before
                        .into_iter()
                        .map(|b| b.filter(|(at, _)| at == url).map(|(_, seq)| seq))
                        .collect();
                    let last = seqs.and_then(|seqs| seqs.into_iter().min());
                    let authors: BTreeSet<Who> = some.into_iter().collect();
                    let fresh = if last.is_none() {
                        authors.clone()
                    } else {
                        BTreeSet::new()
                    };
                    self.streams_made += 1;
                    streams.insert(
                        self.streams_made,
                        Stream {
                            authors,
                            fresh,
                            last,
                            again: Arc::default(),
                        },
                    );
                    opened.push(self.streams_made);
                }
            }
        }
        opened
    }

    fn leave(&mut self, author: &Who, url: &str) {
        self.placed.remove(author);
        let Some(home) = self.homes.get_mut(url) else {
            return;
        };
        home.authors.remove(author);
        home.streams.retain(|_, stream| {
            stream.fresh.remove(author);
            if stream.authors.remove(author) && stream.authors.is_empty() {
                stream.again.notify_one();
                return false;
            }
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_by_the_protocols_kind() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/ankh/vectors/kinds.json"
        );
        let file = Value::parse_query(&std::fs::read_to_string(path).unwrap()).unwrap();
        let valid = file.get("valid").and_then(Value::as_array).unwrap();
        let text = |v: &Value, name: &str| v.get(name).and_then(Value::as_str).map(str::to_owned);
        let follow = valid
            .iter()
            .find(|k| {
                k.get("definition").and_then(|d| text(d, "name")).as_deref() == Some("follow")
            })
            .unwrap();
        assert_eq!(text(follow, "id").as_deref(), Some(FOLLOW));
    }

    #[test]
    fn refuses_what_finds_nobody() {
        let from = |json: &str| {
            Value::parse_query(json)
                .unwrap()
                .as_object()
                .unwrap()
                .clone()
        };
        for (filter, select) in [
            (r#"{"author":"did:null:null"}"#, "body.subject"),
            (r#"{"$no":1}"#, "body.subject"),
            (r#"{"kind":"x"}"#, "nothing"),
        ] {
            assert!(By::new(from(filter), select).is_err(), "{filter} {select}");
        }
    }
}
