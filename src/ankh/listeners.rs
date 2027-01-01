//! Who is told of what's written. Each stream is filed by what its query
//! names, as Nostr's subscriptions are (see `relay::monitors`), so that a
//! record only wakes those it may be for. Whether it is, each says itself.

use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use ankh::filter::{Field, Filter, Meta, Scalar};
use foldhash::fast::RandomState;
use hashbrown::{HashMap, HashSet};
use smallvec::SmallVec;

use super::query::{Cond, conditions};
use super::store::{Change, Held, View};

/// The most values that a filter is filed by, or else it's by its kinds.
const MAX_VALUES: usize = 4_096;
/// The most changes that wait for one who listens, and about how many bytes
/// of them, before it has to start over. As many of the last ones are kept,
/// for those who only find out what they're to be filed by.
const MAX_CHANGES: usize = 4_096;
const MAX_BYTES: usize = 16 << 20;

static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::default);

/// What some records are filed by, as hashes: others may have the same.
#[derive(Debug, Clone, Default)]
pub struct Keys {
    /// Whether it may be any record.
    all: bool,
    by: Vec<u64>,
    /// Those whose values are among `by`.
    fields: Vec<Field>,
}

fn by_kind(kind: &str) -> u64 {
    HASHER.hash_one(kind)
}

fn by_author(kind: &str, author: &str) -> u64 {
    HASHER.hash_one((kind, author))
}

fn by_value(field: &Field, value: &Scalar) -> u64 {
    HASHER.hash_one((field, value))
}

/// How few records there are of what a filter names, at a guess.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Few {
    One,
    Some,
    OfAnApp,
    OfAKind,
    All,
}

impl Keys {
    /// Those of every record that a filter may find.
    pub fn of_filter(&mut self, filter: &Filter, found: &[HashSet<Scalar>]) {
        let (_, keys) = Keys::narrowest(filter, found, None);
        self.extend(keys);
    }

    /// Those of every record that has one of some values, and is of one of
    /// some kinds, if there are any.
    pub fn of_values<'v>(
        &mut self,
        field: &Field,
        kinds: Option<&[&str]>,
        values: impl Iterator<Item = &'v Scalar>,
    ) {
        if let (Field::Header("author"), Some(kinds)) = (field, kinds) {
            for author in values.filter_map(Scalar::as_str) {
                self.by
                    .extend(kinds.iter().map(|kind| by_author(kind, author)));
            }
        } else {
            self.by.extend(values.map(|value| by_value(field, value)));
            self.fields.push(field.clone());
        }
    }

    pub fn of_kinds<'k>(&mut self, kinds: impl Iterator<Item = &'k str>) {
        self.by.extend(kinds.map(by_kind));
    }

    pub fn of_author(&mut self, kind: &str, author: &str) {
        self.by.push(by_author(kind, author));
    }

    pub fn extend(&mut self, other: Keys) {
        self.all |= other.all;
        self.by.extend(other.by);
        self.fields.extend(other.fields);
    }

    /// What a filter asks for that the fewest records have. `kinds` are those
    /// that the filter it's in names.
    fn narrowest(
        filter: &Filter,
        found: &[HashSet<Scalar>],
        kinds: Option<&[&str]>,
    ) -> (Few, Keys) {
        let mut conds = Vec::new();
        conditions(filter, found, &mut conds);
        let own = conds.iter().find_map(|cond| match cond {
            Cond::Any(Field::Header("kind"), values) => {
                Some(values.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
            }
            _ => None,
        });
        let kinds = own.as_deref().or(kinds);
        let mut keys = Keys::default();
        let mut best = match kinds {
            Some(kinds) => {
                keys.of_kinds(kinds.iter().copied());
                (Few::OfAKind, keys)
            }
            None => {
                keys.all = true;
                (Few::All, keys)
            }
        };
        for cond in &conds {
            let (few, keys) = match cond {
                Cond::Any(field, values) => {
                    let few = match field {
                        Field::Header("id") | Field::Meta(Meta::Uri) => Few::One,
                        Field::Header("author" | "key" | "slot")
                        | Field::Body(_)
                        | Field::Meta(Meta::Deletes) => Few::Some,
                        Field::Header("client" | "source") => Few::OfAnApp,
                        _ => continue,
                    };
                    if values.len() * kinds.map_or(1, <[_]>::len) > MAX_VALUES {
                        continue;
                    }
                    let mut keys = Keys::default();
                    keys.of_values(field, kinds, values.iter().copied());
                    (few, keys)
                }
                Cond::Either(filters) => {
                    let mut all = (Few::One, Keys::default());
                    for filter in *filters {
                        let (few, keys) = Keys::narrowest(filter, found, kinds);
                        all.0 = all.0.max(few);
                        all.1.extend(keys);
                    }
                    all
                }
                _ => continue,
            };
            if (few, keys.by.len()) < (best.0, best.1.by.len()) {
                best = (few, keys);
            }
        }
        best
    }
}

/// Some who ask, by their numbers, and by what they ask for.
#[derive(Default)]
pub struct Filed {
    all: HashSet<u64>,
    by: HashMap<u64, SmallVec<[u64; 2]>, RandomState>,
    /// The fields whose values some are filed by, and how often.
    fields: HashMap<Field, usize>,
}

impl Filed {
    pub fn add(&mut self, id: u64, keys: &Keys) {
        if keys.all {
            self.all.insert(id);
        }
        for key in &keys.by {
            self.by.entry(*key).or_default().push(id);
        }
        for field in &keys.fields {
            *self.fields.entry(field.clone()).or_default() += 1;
        }
    }

    /// The `keys` are those that it was added with.
    pub fn remove(&mut self, id: u64, keys: &Keys) {
        self.all.remove(&id);
        for key in &keys.by {
            if let Some(ids) = self.by.get_mut(key)
                && let Some(at) = ids.iter().position(|other| *other == id)
            {
                ids.swap_remove(at);
                if ids.is_empty() {
                    self.by.remove(key);
                }
            }
        }
        for field in &keys.fields {
            if let Some(count) = self.fields.get_mut(field) {
                *count -= 1;
                if *count == 0 {
                    self.fields.remove(field);
                }
            }
        }
    }

    /// Those whom a change may be for, each once.
    pub fn find(&self, change: &Change, out: &mut Vec<u64>) {
        out.extend(&self.all);
        let arrived = change.arrived.iter();
        let arrived = arrived.flat_map(|a| [Some(&a.held), a.before.as_ref()]);
        let gone = change.gone.iter().map(|g| &g.held);
        for held in arrived.flatten().chain(gone) {
            self.find_by(held, out);
        }
        out.sort_unstable();
        out.dedup();
    }

    fn find_by(&self, held: &Held, out: &mut Vec<u64>) {
        let (kind, author) = (held.record.kind(), held.record.author());
        let mut find = |key: u64| out.extend(self.by.get(&key).into_iter().flatten());
        find(by_kind(kind));
        find(by_author(kind, author));
        for field in self.fields.keys() {
            for value in View::select(held, field) {
                find(by_value(field, &value));
            }
        }
    }
}

/// Changes, each with its number, and about how many bytes it takes.
#[derive(Default)]
struct Queue {
    changes: VecDeque<(u64, usize, Arc<Change>)>,
    bytes: usize,
}

impl Queue {
    fn push(&mut self, n: u64, bytes: usize, change: &Arc<Change>) {
        self.changes.push_back((n, bytes, change.clone()));
        self.bytes += bytes;
    }

    fn pop(&mut self) -> Option<(u64, Arc<Change>)> {
        let (n, bytes, change) = self.changes.pop_front()?;
        self.bytes -= bytes;
        Some((n, change))
    }

    fn is_too_long(&self) -> bool {
        self.changes.len() > MAX_CHANGES || self.bytes > MAX_BYTES
    }
}

/// What waits for one who listens.
#[derive(Default)]
struct Waiting {
    queue: Queue,
    /// The last change that it had, or that there was before it listened.
    last: u64,
    /// Whether it missed some, or nothing comes any more.
    over: bool,
    waker: Option<Waker>,
}

impl Waiting {
    fn end(&mut self) {
        self.over = true;
        self.queue = Queue::default();
    }
}

type Heard = Arc<Mutex<Waiting>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("unpoisoned")
}

struct Inner {
    filed: Filed,
    ears: HashMap<u64, (Keys, Heard)>,
    next: u64,
    /// The last changes, as long as anyone listens.
    recent: Queue,
    /// How many there were.
    last: u64,
    closed: bool,
}

pub struct Listeners(Mutex<Inner>);

impl Default for Listeners {
    fn default() -> Listeners {
        Listeners(Mutex::new(Inner {
            filed: Filed::default(),
            ears: HashMap::new(),
            next: 0,
            recent: Queue::default(),
            last: 0,
            closed: false,
        }))
    }
}

impl Listeners {
    /// Listen from now on, once it's said [what for](Ear::file).
    pub fn listen(self: &Arc<Self>) -> Ear {
        let mut inner = lock(&self.0);
        inner.next += 1;
        let heard = Heard::new(Mutex::new(Waiting {
            last: inner.last,
            over: inner.closed,
            ..Waiting::default()
        }));
        let id = inner.next;
        inner.ears.insert(id, (Keys::default(), heard.clone()));
        drop(inner);
        Ear {
            id,
            heard,
            listeners: self.clone(),
        }
    }

    /// Tell those whom some changes may be for.
    pub fn tell(&self, changes: &[Arc<Change>]) {
        let mut wake = Vec::new();
        {
            let mut inner = lock(&self.0);
            if inner.ears.is_empty() {
                inner.recent = Queue::default();
                return;
            }
            let mut ids = Vec::new();
            for change in changes {
                let (n, bytes) = (inner.last + 1, size_of(change));
                inner.last = n;
                inner.recent.push(n, bytes, change);
                while inner.recent.is_too_long() {
                    inner.recent.pop();
                }
                ids.clear();
                inner.filed.find(change, &mut ids);
                for (_, heard) in ids.iter().filter_map(|id| inner.ears.get(id)) {
                    let mut waiting = lock(heard);
                    if !waiting.over {
                        waiting.queue.push(n, bytes, change);
                        if waiting.queue.is_too_long() {
                            waiting.end();
                        }
                        wake.extend(waiting.waker.take());
                    }
                }
            }
        }
        wake.into_iter().for_each(Waker::wake);
    }

    /// Nothing more comes.
    pub fn close(&self) {
        let mut wake = Vec::new();
        {
            let mut inner = lock(&self.0);
            inner.closed = true;
            for (_, heard) in inner.ears.values() {
                let mut waiting = lock(heard);
                waiting.end();
                wake.extend(waiting.waker.take());
            }
        }
        wake.into_iter().for_each(Waker::wake);
    }
}

/// About how many bytes a change takes: records take a few times as much as
/// their text, once they're read.
fn size_of(change: &Change) -> usize {
    let arrived = change.arrived.iter().map(|a| &a.held);
    let all = arrived.chain(change.gone.iter().map(|g| &g.held));
    all.map(|held| 1_000 + held.record.canonical().len() * 4)
        .sum()
}

/// One who listens, as long as it's there.
pub struct Ear {
    id: u64,
    heard: Heard,
    listeners: Arc<Listeners>,
}

impl Ear {
    /// Hear of what's filed by these from now on, and instead of what it was
    /// filed by, unless it's `also`. What was written since the last change
    /// that it took is among that.
    pub fn file(&self, keys: Keys, also: bool) {
        let inner = &mut *lock(&self.listeners.0);
        let Some((own, heard)) = inner.ears.get_mut(&self.id) else {
            return;
        };
        if !also {
            inner.filed.remove(self.id, own);
            *own = Keys::default();
        }
        inner.filed.add(self.id, &keys);
        own.extend(keys);
        let mut waiting = lock(heard);
        if waiting.last == inner.last {
            return;
        }
        let recent = &inner.recent.changes;
        let first = recent.front().map_or(inner.last + 1, |(n, ..)| *n);
        if first > waiting.last + 1 {
            return waiting.end();
        }
        waiting.queue = Queue::default();
        let since = (waiting.last + 1 - first) as usize;
        let mut ids = Vec::new();
        for (n, bytes, change) in recent.range(since..) {
            ids.clear();
            inner.filed.find(change, &mut ids);
            if ids.contains(&self.id) {
                waiting.queue.push(*n, *bytes, change);
            }
        }
    }

    /// The next change that may be for it. `None` once it missed some, or
    /// nothing comes any more.
    pub fn poll_next(&self, cx: &Context) -> Poll<Option<Arc<Change>>> {
        let mut waiting = lock(&self.heard);
        if waiting.over {
            return Poll::Ready(None);
        }
        if let Some((n, change)) = waiting.queue.pop() {
            waiting.last = n;
            return Poll::Ready(Some(change));
        }
        if !matches!(&waiting.waker, Some(waker) if waker.will_wake(cx.waker())) {
            waiting.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl Drop for Ear {
    fn drop(&mut self) {
        let inner = &mut *lock(&self.listeners.0);
        if let Some((keys, _)) = inner.ears.remove(&self.id) {
            inner.filed.remove(self.id, &keys);
        }
    }
}
