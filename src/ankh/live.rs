//! Queries that go on (08 §10): what a stream sends of the records stored,
//! and of each change after them.

use std::sync::{Arc, OnceLock};

use ankh::filter::Scalar;
use ankh::json::Value;
use ankh::query::Query;
use bytes::Bytes;
use hashbrown::HashSet;

use super::answer;
use super::keys::{self, IdKey};
use super::listeners::Keys;
use super::query::{Bounds, Hit, Prepared, Ready, shape};
use super::store::{Arrived, Change, Fail, Held, Result, Store, View};

/// What a stream says.
#[derive(Debug)]
pub enum Message<'c> {
    /// That there's this record, all of it, which others may be told too.
    Whole(&'c Arrived),
    /// An event's name, and its data, which is JSON.
    Own(&'static str, Vec<u8>),
}

/// The event that a record arrived, as the streams that are sent all of it
/// have it: written once for all of them, and compressed once.
#[derive(Debug, Clone, Default)]
pub struct Event {
    pub plain: OnceLock<Bytes>,
    pub packed: OnceLock<Bytes>,
}

/// What says which record something is about.
fn id(id: &IdKey) -> Vec<u8> {
    let id = answer::object([("id", keys::id_of(id).into())]);
    Value::from(id).canonical().into()
}

/// The values that an include has selected so far, by which it finds
/// records that arrive later.
#[derive(Default)]
struct Known {
    values: HashSet<Scalar>,
    /// The include with those values, unless there are more since.
    prepared: Option<Prepared>,
}

pub struct Live {
    store: Arc<Store>,
    query: Arc<Query>,
    viewer: Option<String>,
    bounds: Bounds,
    /// Absent while its subqueries find more than the limits allow.
    ready: Option<Ready>,
    known: Vec<Known>,
    /// The ids sent, if it has includes: none is sent again as included.
    sent: HashSet<IdKey>,
    /// The kinds it names that the relay didn't know, if nobody says who
    /// asks: once it does, they may turn out to have readers.
    unknown: Vec<String>,
    filing: Filing,
}

/// What changed of what it's to be filed by, since it was asked last.
#[derive(Default)]
enum Filing {
    #[default]
    Same,
    /// There are these too.
    Also(Keys),
    Anew,
}

impl Live {
    /// One that matches nothing until it's [refreshed](Self::refresh).
    pub fn new(
        store: Arc<Store>,
        query: Arc<Query>,
        viewer: Option<String>,
        bounds: Bounds,
    ) -> Live {
        let known = query.includes.iter().map(|_| Known::default()).collect();
        Live {
            store,
            query,
            viewer,
            bounds,
            ready: None,
            known,
            sent: HashSet::new(),
            unknown: Vec::new(),
            filing: Filing::Anew,
        }
    }

    /// How many values and records it remembers, for its includes.
    pub fn remembered(&self) -> usize {
        self.known.iter().map(|k| k.values.len()).sum::<usize>() + self.sent.len()
    }

    /// Resolve its subqueries, with what the store has now (08 §8).
    pub fn refresh(&mut self, view: &View) -> Result<()> {
        self.ready = None;
        self.filing = Filing::Anew;
        let ready = view.prepare(&self.query, self.viewer.as_deref(), &self.bounds)?;
        if self.viewer.is_none() {
            let from = self.query.subqueries.iter().map(|q| &q.from);
            let included = self.query.includes.iter().map(|i| &i.filter);
            let filters = [&self.query.filter].into_iter().chain(from).chain(included);
            self.unknown = filters
                .flat_map(|filter| filter.kinds().unwrap_or_default())
                .filter(|kind| view.kind(kind).is_none())
                .map(str::to_owned)
                .collect();
        }
        for (known, (include, prepared)) in self.known.iter_mut().zip(&ready.includes) {
            let filter = include.of(known.values.iter().cloned().collect());
            known.prepared = Some(Prepared {
                filter,
                ..prepared.clone()
            });
        }
        self.ready = Some(ready);
        Ok(())
    }

    /// What to [file](super::listeners::Ear::file) it by, if that changed
    /// since this was asked last, and whether that's besides what it was
    /// filed by.
    pub fn to_file(&mut self) -> Option<(Keys, bool)> {
        match std::mem::take(&mut self.filing) {
            Filing::Same => None,
            Filing::Also(keys) => Some((keys, true)),
            Filing::Anew => Some((self.keys(), false)),
        }
    }

    /// What every record is filed by that may be for it.
    fn keys(&self) -> Keys {
        let mut out = Keys::default();
        let Some(ready) = &self.ready else {
            out.of_all();
            return out;
        };
        for q in ready.subqueries.iter().chain([&ready.query]) {
            out.of_filter(&q.filter, &q.found);
        }
        for ((include, _), known) in ready.includes.iter().zip(&self.known) {
            let kinds = include.filter.kinds();
            out.of_values(&include.by, kinds.as_deref(), known.values.iter());
        }
        out.of_kinds(self.unknown.iter().map(|kind| &kind[..]));
        out
    }

    /// Whether what its subqueries found may have changed.
    fn is_stale(&self, change: &Change) -> bool {
        if self.query.subqueries.is_empty() {
            return false;
        }
        let Some(ready) = &self.ready else {
            return true;
        };
        let mut changed = change
            .arrived
            .iter()
            .flat_map(|a| [Some(&a.held), a.before.as_ref()])
            .flatten()
            .chain(change.gone.iter().map(|g| &g.held));
        // An expired one was found, for all that's known here.
        ready.until.is_some_and(|until| until <= self.store.now())
            || changed.any(|held| {
                ready
                    .subqueries
                    .iter()
                    .any(|q| View::admits(i64::MIN, held, q))
            })
    }

    /// Whether anything of a change could be of use to it: if not, there's
    /// nothing to read.
    fn concerns(&self, change: &Change) -> bool {
        if !self.query.subqueries.is_empty() || !self.query.includes.is_empty() {
            return true;
        }
        let Some(kinds) = self.query.filter.kinds() else {
            return true;
        };
        let named = |held: &Held| kinds.contains(&held.record.kind());
        change.arrived.iter().any(|a| named(&a.held)) || change.gone.iter().any(|g| named(&g.held))
    }

    /// What to send of the records stored, up to `limit` of them.
    pub fn stored(&mut self, view: &View, limit: usize) -> Result<Vec<Message<'static>>> {
        let Some(ready) = &self.ready else {
            return Ok(Vec::new());
        };
        let first = if limit == 0 {
            Vec::new()
        } else {
            view.first_of(&ready.query, limit, &self.bounds)?
        };
        let mut out = Vec::with_capacity(first.len());
        for hit in &first {
            self.before(view, hit, 0, &mut out)?;
            let fields = self.query.fields.as_ref();
            let query = self.ready.as_ref().map(|r| &r.query);
            out.push(Message::Own("record", hit.shape(view, fields, query)?));
        }
        Ok(out)
    }

    /// What the includes from the `first` on find for a record, and hadn't
    /// yet, which goes before it.
    fn before(
        &mut self,
        view: &View,
        hit: &Hit,
        first: usize,
        out: &mut Vec<Message>,
    ) -> Result<()> {
        let Some(ready) = self.ready.as_ref().filter(|r| !r.includes.is_empty()) else {
            return Ok(());
        };
        self.sent.insert(hit.header.id);
        let (known, filing) = (&mut self.known, &mut self.filing);
        let most = self.bounds.limits.query_values;
        let mut unknown = |i: usize, mut values: Vec<Scalar>| {
            let known = &mut known[i];
            values.retain(|v| !known.values.contains(v));
            if !values.is_empty() {
                known.values.extend(values.iter().take(most).cloned());
                known.prepared = None;
                if let Filing::Same = filing {
                    *filing = Filing::Also(Keys::default());
                }
                if let Filing::Also(keys) = filing {
                    let (include, _) = &ready.includes[i];
                    let kinds = include.filter.kinds();
                    keys.of_values(&include.by, kinds.as_deref(), values.iter().take(most));
                }
            }
            values
        };
        let (found, over) = view.gather(
            &[hit],
            ready,
            first,
            &mut self.sent,
            &mut unknown,
            &self.bounds,
        )?;
        for (i, hit) in &found {
            let fields = self.query.includes[*i].fields.as_ref();
            out.push(Message::Own("included", hit.shape(view, fields, None)?));
        }
        if over {
            out.push(Message::Own("incomplete", id(&hit.header.id)));
        }
        Ok(())
    }

    /// The include that would find a record that arrived, by a value that
    /// was selected before.
    fn includes(&mut self, now: i64, arrived: &Arrived) -> Option<usize> {
        let ready = self.ready.as_ref()?;
        let held = &arrived.held;
        ready
            .includes
            .iter()
            .zip(&mut self.known)
            .position(|((include, prepared), known)| {
                let kinds = include.filter.kinds();
                if !(prepared.all_versions || arrived.current)
                    || known.values.is_empty()
                    || kinds.is_some_and(|k| !k.contains(&held.record.kind()))
                {
                    return false;
                }
                let prepared = known.prepared.get_or_insert_with(|| Prepared {
                    filter: include.of(known.values.iter().cloned().collect()),
                    ..prepared.clone()
                });
                View::admits(now, held, prepared)
            })
    }

    /// What to send of a change. It fails, to close the stream with, if its
    /// subqueries now find too much, or if what it asks for turns out to be
    /// for its readers alone (08 §12).
    pub fn change<'c>(&mut self, change: &'c Change) -> Result<Vec<Message<'c>>> {
        let store = self.store.clone();
        if self.viewer.is_none()
            && change
                .arrived
                .iter()
                .any(|a| a.held.kind.readers().is_some())
        {
            store.read(|view| view.check_readers(&self.query, None))?;
        }
        if self.is_stale(change) {
            // That may take longer than others should wait.
            tokio::task::block_in_place(|| store.read(|view| self.refresh(view)))?;
        }
        let now = store.now();
        let mut out = Vec::new();
        for arrived in &change.arrived {
            let Some(ready) = &self.ready else { break };
            let held = &arrived.held;
            if (self.query.all_versions || arrived.current) && View::admits(now, held, &ready.query)
            {
                let message = match &self.query.fields {
                    None => Message::Whole(arrived),
                    fields => {
                        let json = shape(held, fields.as_ref(), Some(&ready.query));
                        Message::Own("record", json.into())
                    }
                };
                if !self.query.includes.is_empty() {
                    store.read(|view| self.before(view, &Hit::of(held), 0, &mut out))?;
                }
                out.push(message);
            } else if !self.sent.contains(&held.header.id)
                && let Some(i) = self.includes(now, arrived)
            {
                store.read(|view| self.before(view, &Hit::of(held), i + 1, &mut out))?;
                let json = shape(held, self.query.includes[i].fields.as_ref(), None);
                out.push(Message::Own("included", json.into()));
            }
        }
        let Some(ready) = &self.ready else {
            return Ok(out);
        };
        for gone in &change.gone {
            let went = if self.query.all_versions {
                gone.deleted
            } else {
                gone.current
            };
            // A version that takes its place comes as a record, if it matches.
            let still = !self.query.all_versions
                && gone
                    .now
                    .as_ref()
                    .is_some_and(|held| View::admits(now, held, &ready.query));
            if went && !still && View::admits(now, &gone.held, &ready.query) {
                out.push(Message::Own("gone", id(&gone.held.header.id)));
            }
        }
        Ok(out)
    }

    /// Whether a query's a match for a record that just arrived, and that's
    /// news, for who is pushed it (12 §3.1). One whose subqueries find too
    /// much matches nothing until they don't.
    pub fn pushes(&mut self, change: &Change, arrived: &Arrived) -> Result<bool> {
        if !self.concerns(change) {
            return Ok(false);
        }
        let store = self.store.clone();
        if self.ready.is_none() || self.is_stale(change) {
            match store.read(|view| self.refresh(view)) {
                Ok(()) => {}
                Err(Fail::Refused(_)) => return Ok(false),
                Err(fail) => return Err(fail),
            }
        }
        let now = store.now();
        let matches = |held: &Held| {
            self.ready
                .as_ref()
                .is_some_and(|ready| View::admits(now, held, &ready.query))
        };
        Ok(!arrived.back
            && arrived.current
            && matches(&arrived.held)
            && !arrived.before.as_ref().is_some_and(matches))
    }
}
