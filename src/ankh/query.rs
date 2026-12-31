//! Queries, pages, includes and counts (08).
//!
//! A filter's conditions that name values are looked up in the indexes; the
//! one with the fewest records is read, in the query's order where it can
//! be, and [`ankh::filter`] decides each record found. So what's here never
//! says what a query means: it only narrows, and orders. Only a count may go
//! by the indexes alone, when they decide all that the filter says.
//!
//! Each answer is read in one transaction, bounded by how many records it
//! may read; counts, which the indexes answer, go on in another after a
//! while.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::sync::Arc;

use ankh::filter::{Bound, Clause, Field, Filter, Meta, Op, Scalar, Subject, Values, texts};
use ankh::json::{Object, Value};
use ankh::key::NOBODY;
use ankh::kind::{Kind, Path};
use ankh::query::{Accept, CountBy, DEFAULT_LIMIT, Fields, Include, Limits, Query, Sort, SortBy};
use ankh::record::Record;
use ankh::sync::Fingerprint;
use ankh::time;
use ankh::uri::{self, Address, RecordUri};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

use super::keys::{self, Hash, TAIL, scalar_bytes, term};
use super::store::{
    Fail, Header, Held, Order, Result, Store, View, after, refuse, seek_before, seq_tail,
};
use crate::lmdb::{self, Cursor, Db};

/// How much is read for one answer.
#[derive(Debug, Clone)]
pub struct Bounds {
    pub limits: Limits,
    /// The most records a page has (10 §1.2).
    pub max_limit: usize,
    /// Records read for a page, after which it's sent as it is, with `next`.
    pub page: usize,
    /// Records read for a set, a subquery's or a count's, which can't be cut
    /// short.
    pub set: usize,
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds {
            limits: Limits::default(),
            max_limit: 500,
            page: 5_000,
            set: 50_000,
        }
    }
}

/// Records found are counted up to this many when choosing what to read by,
/// and past it, estimated.
const ENOUGH: usize = 1_000;
/// The most values looked up at once.
const MAX_RUNS: usize = 4_096;
/// Index entries passed over that take as long as reading one record.
const PASSED: usize = 10;
/// Records that looking for an author's earlier match counts for, besides
/// those it reads.
const LOOKED_UP: usize = 10;
/// Index entries counted in one transaction.
const COUNTED_AT_ONCE: usize = 200_000;

fn too_much() -> Fail {
    refuse(
        "unsupported",
        "the query reads more records than this relay reads for one answer: narrow it",
    )
}

/// A filter ready to find records, its subqueries answered.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub filter: Filter,
    /// What each of the query's subqueries found.
    pub found: Arc<Vec<HashSet<Scalar>>>,
    pub sort: Sort,
    pub all_versions: bool,
    pub accept: Accept,
    pub viewer: Option<String>,
}

/// A query with all its parts ready.
#[derive(Debug, Clone)]
pub struct Ready {
    pub query: Prepared,
    pub includes: Vec<(Include, Prepared)>,
    /// What its subqueries read: once that changes, what they found may too.
    pub subqueries: Vec<Prepared>,
    /// When what the subqueries found first changes by itself, as a record
    /// that they found expires.
    pub until: Option<i64>,
}

/// A page (08 §5), of records as they're sent.
#[derive(Debug, Default)]
pub struct Page {
    pub records: Vec<Value>,
    pub included: Option<Vec<Value>>,
    pub incomplete: bool,
    pub next: Option<String>,
    /// When the first of what it has expires.
    pub expires: Option<i64>,
}

impl From<Page> for Value {
    fn from(page: Page) -> Value {
        let mut out = Object::new();
        out.insert("records".into(), Value::Array(page.records));
        if let Some(included) = page.included {
            out.insert("included".into(), Value::Array(included));
        }
        if page.incomplete {
            out.insert("incomplete".into(), Value::Bool(true));
        }
        if let Some(next) = page.next {
            out.insert("next".into(), next.into());
        }
        out.into()
    }
}

/// A condition that every match meets, which an index may find or a header
/// decide.
#[derive(Debug, Clone)]
struct Cond {
    field: Field,
    asks: Asks,
}

#[derive(Debug, Clone)]
enum Asks {
    Any(Vec<Scalar>),
    Range(Vec<(Bound, Scalar)>),
    Exists,
    Autocomplete(Vec<String>),
}

/// The conditions every match meets: the filter's own, and those of its
/// `$and`s. Whether that's all that the filter says.
fn conditions(filter: &Filter, found: &[HashSet<Scalar>], out: &mut Vec<Cond>) -> bool {
    let mut all = true;
    for clause in &filter.0 {
        match clause {
            Clause::And(filters) => {
                for filter in filters {
                    all &= conditions(filter, found, out);
                }
            }
            Clause::Or(_) | Clause::Text(_) | Clause::Unknown(_) => all = false,
            Clause::On(field, ops) => {
                for op in ops {
                    let asks = match op {
                        Op::Eq(v) => Asks::Any(vec![v.clone()]),
                        Op::In(Values::List(list)) => Asks::Any(list.values.clone()),
                        Op::In(Values::Found(n)) => {
                            Asks::Any(found.get(*n).into_iter().flatten().cloned().collect())
                        }
                        Op::Range(bounds) => Asks::Range(bounds.clone()),
                        Op::Only(list) => {
                            all = false;
                            Asks::Any(list.values.clone())
                        }
                        Op::All(values) if !values.is_empty() => {
                            out.extend(values.iter().map(|v| Cond {
                                field: field.clone(),
                                asks: Asks::Any(vec![v.clone()]),
                            }));
                            continue;
                        }
                        Op::Exists(true) => {
                            all = false;
                            Asks::Exists
                        }
                        Op::Autocomplete(words) => {
                            all = false;
                            Asks::Autocomplete(words.clone())
                        }
                        _ => {
                            all = false;
                            continue;
                        }
                    };
                    out.push(Cond {
                        field: field.clone(),
                        asks,
                    });
                }
            }
        }
    }
    all
}

/// Every `$or` that all matches meet.
fn ors<'f>(filter: &'f Filter, out: &mut Vec<&'f [Filter]>) {
    for clause in &filter.0 {
        match clause {
            Clause::Or(filters) => out.push(filters),
            Clause::And(filters) => filters.iter().for_each(|f| ors(f, out)),
            _ => {}
        }
    }
}

impl Cond {
    /// Whether a record meets it, by its header alone, if that tells.
    fn decide(&self, h: &Header) -> Option<bool> {
        let (time, number) = match &self.field {
            Field::Header("published") => (Some(Some(h.published)), None),
            Field::Header("updated") => (Some(Some(h.updated)), None),
            Field::Header("expires") => (Some(h.expires), None),
            Field::Meta(Meta::Received) => (Some(Some(h.received)), None),
            Field::Meta(Meta::Bytes) => (None, Some(i64::from(h.bytes))),
            Field::Meta(Meta::Work(_)) => (None, Some(i64::from(h.work))),
            Field::Header(name @ ("author" | "kind")) => {
                let Asks::Any(values) = &self.asks else {
                    return None;
                };
                let own = if *name == "author" { h.author } else { h.kind };
                // A set of thousands is quicker looked up whole.
                return if values.len() > 64 {
                    None
                } else {
                    Some(
                        values
                            .iter()
                            .filter_map(Scalar::as_str)
                            .any(|v| keys::short(v) == own),
                    )
                };
            }
            _ => return None,
        };
        // As numbers, both of them.
        let of = |v: &Scalar| match (v, time.is_some()) {
            (Scalar::String(s), true) => Some(time::millis(s)),
            (Scalar::Integer(n), false) => Some(*n),
            _ => None,
        };
        let own = time.unwrap_or(number);
        match &self.asks {
            Asks::Any(values) => {
                Some(own.is_some_and(|own| values.iter().any(|v| of(v) == Some(own))))
            }
            Asks::Range(bounds) => Some(own.is_some_and(|own| {
                bounds
                    .iter()
                    .all(|(bound, v)| of(v).is_some_and(|v| within(*bound, own, v)))
            })),
            Asks::Exists => Some(own.is_some()),
            Asks::Autocomplete(_) => None,
        }
    }
}

fn within(bound: Bound, own: i64, v: i64) -> bool {
    match bound {
        Bound::Gt => own > v,
        Bound::Gte => own >= v,
        Bound::Lt => own < v,
        Bound::Lte => own <= v,
    }
}

/// A stretch of an index: what its keys start with, and between what the
/// rest of them is, from `lo` on and before `hi`, if there's one.
#[derive(Debug, Clone)]
struct Span {
    prefix: Vec<u8>,
    lo: Vec<u8>,
    hi: Option<Vec<u8>>,
}

impl Span {
    fn start(&self) -> Vec<u8> {
        [&self.prefix[..], &self.lo].concat()
    }

    fn end(&self) -> Vec<u8> {
        match &self.hi {
            Some(hi) => [&self.prefix[..], hi].concat(),
            None => after(&self.prefix),
        }
    }
}

/// What to look a query up by: some terms, any of which its matches have.
struct Candidate {
    terms: Vec<Hash>,
    /// Whether they're words, which have only the one order.
    words: bool,
    /// The conditions that having one of them decides.
    covers: Vec<usize>,
    /// Whether a record may have several of them.
    several: bool,
}

/// How a query is read.
enum Plan {
    /// These records, in any order.
    These(Vec<u64>),
    /// What's in some stretches of an index, in the query's order.
    InOrder(Db, Vec<Span>),
    /// All that's in some stretches, to be sorted, whose entries end with
    /// their places in this order.
    All(Db, Vec<Span>, Order),
}

/// What tells that a record isn't a match without reading it.
#[derive(Default)]
struct Checks {
    /// By its header.
    conds: Vec<Cond>,
    /// By the indexes: a match has one of each of these.
    terms: Vec<Vec<Hash>>,
}

/// How many terms looking for one of them is still quicker than reading the
/// record.
const LOOKED_FOR: usize = 4;

/// The places that a page is read from, in order.
enum Places<'t> {
    Merged(Merge<'t>),
    Sorted(std::vec::IntoIter<&'t [u8]>),
}

impl<'t> Places<'t> {
    fn next(&mut self) -> lmdb::Result<Option<&'t [u8]>> {
        match self {
            Places::Merged(merge) => merge.next(),
            Places::Sorted(places) => Ok(places.next()),
        }
    }
}

/// Reads several stretches of an index as one, in order. Of each entry, it
/// gives what comes after its stretch's prefix, which is its place in the
/// order, and each only once.
struct Merge<'t> {
    runs: Vec<(Cursor<'t>, Span)>,
    heap: BinaryHeap<Next<'t>>,
    descending: bool,
    last: Option<&'t [u8]>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Next<'t> {
    Up(Reverse<&'t [u8]>, usize),
    Down(&'t [u8], usize),
}

impl<'t> Merge<'t> {
    fn new(
        view: &View<'t, '_>,
        db: Db,
        spans: Vec<Span>,
        descending: bool,
        from: Option<&[u8]>,
    ) -> lmdb::Result<Merge<'t>> {
        let mut out = Merge {
            runs: Vec::with_capacity(spans.len()),
            heap: BinaryHeap::with_capacity(spans.len()),
            descending,
            last: None,
        };
        for span in spans {
            let mut cursor = view.txn.cursor(db)?;
            let entry = if descending {
                let end = span.end();
                let end = from
                    .map(|from| [&span.prefix[..], from].concat())
                    .filter(|from| *from < end || end.is_empty())
                    .unwrap_or(end);
                if end.is_empty() {
                    cursor.last()?
                } else {
                    seek_before(&mut cursor, &end)?
                }
            } else {
                let start = span.start();
                match from
                    .map(|from| [&span.prefix[..], from].concat())
                    .filter(|from| *from >= start)
                {
                    None => cursor.set_range(&start)?,
                    Some(from) => match cursor.set_range(&from)? {
                        Some((key, _)) if key == from => cursor.next()?,
                        entry => entry,
                    },
                }
            };
            out.runs.push((cursor, span));
            out.offer(out.runs.len() - 1, entry.map(|(key, _)| key));
        }
        Ok(out)
    }

    fn offer(&mut self, run: usize, key: Option<&'t [u8]>) {
        let span = &self.runs[run].1;
        let Some(rest) = key.and_then(|key| key.strip_prefix(&span.prefix[..])) else {
            return;
        };
        if rest < &span.lo[..] || span.hi.as_ref().is_some_and(|hi| rest >= &hi[..]) {
            return;
        }
        self.heap.push(if self.descending {
            Next::Down(rest, run)
        } else {
            Next::Up(Reverse(rest), run)
        });
    }

    fn next(&mut self) -> lmdb::Result<Option<&'t [u8]>> {
        while let Some(next) = self.heap.pop() {
            let (key, run) = match next {
                Next::Up(Reverse(key), run) | Next::Down(key, run) => (key, run),
            };
            let cursor = &mut self.runs[run].0;
            let entry = if self.descending {
                cursor.prev()?
            } else {
                cursor.next()?
            };
            self.offer(run, entry.map(|(key, _)| key));
            if self.last != Some(key) {
                self.last = Some(key);
                return Ok(Some(key));
            }
        }
        Ok(None)
    }
}

/// What a page has read so far of its order.
struct Found {
    held: Vec<(Held, Vec<u8>)>,
    /// Where to go on from, if there may be more.
    next: Option<Vec<u8>>,
}

impl<'t> View<'t, '_> {
    fn lookup(&self) -> impl Fn(&str) -> Option<Arc<Kind>> + '_ {
        |id| self.kind(id)
    }

    /// What the relay knows of a record held (02 §4).
    pub fn meta(held: &Held, meta: &Meta) -> Option<Value> {
        match meta {
            Meta::Seq => (held.seq > 0).then_some(Value::Integer(held.seq as i64)),
            Meta::Received => Some(time::timestamp(held.header.received).into()),
            Meta::Bytes => Some(Value::Integer(i64::from(held.header.bytes))),
            Meta::Work(_) => Some(Value::Integer(i64::from(held.header.work))),
            _ => meta.of(&held.record, &held.kind),
        }
    }

    /// Whether a record is one that a query finds, whatever its place.
    pub fn admits(now: i64, held: &Held, q: &Prepared) -> bool {
        let Held { record, kind, .. } = held;
        if held.header.is_expired(now)
            || !q.accept.takes(record, kind)
            || !kind.may_read(q.viewer.as_deref(), record)
        {
            return false;
        }
        let subject = Subject {
            record,
            kind,
            meta: &|m| View::meta(held, m),
            found: &|n, v| {
                Scalar::of(v).is_some_and(|v| q.found.get(n).is_some_and(|f| f.contains(&v)))
            },
        };
        let sorted = match &q.sort.by {
            SortBy::Body(path) => {
                kind.is_indexed(path, "sort")
                    && !subject.select(&Field::Body(path.clone())).is_empty()
            }
            _ => true,
        };
        sorted && q.filter.finds(&subject) && q.filter.matches(&subject)
    }

    /// The values a record has at a path (08 §8).
    pub fn select(held: &Held, field: &Field) -> Vec<Scalar> {
        Subject {
            record: &held.record,
            kind: &held.kind,
            meta: &|m| View::meta(held, m),
            found: &|_, _| false,
        }
        .select(field)
    }

    fn score(held: &Held, q: &Prepared) -> i64 {
        q.filter
            .text()
            .map_or(0, |search| search.score(&texts(&held.record, &held.kind)))
    }

    /// A record's place in a query's order, as bytes that sort so.
    fn place(held: &Held, q: &Prepared) -> Vec<u8> {
        let published = Order::Published.tail(&held.header, held.seq);
        let by = |mut value: Vec<u8>| {
            value.extend(published);
            value
        };
        match &q.sort.by {
            SortBy::Published => published.to_vec(),
            SortBy::Updated => Order::Updated.tail(&held.header, held.seq).to_vec(),
            SortBy::Seq => Order::Seq.tail(&held.header, held.seq).to_vec(),
            SortBy::Score => by(View::score(held, q).to_be_bytes().to_vec()),
            SortBy::Body(path) => by(View::select(held, &Field::Body(path.clone()))
                .first()
                .and_then(keys::sorted_value)
                .unwrap_or_default()),
        }
    }

    // Choosing what to read.

    /// The kinds a filter names, if it does, that the relay knows.
    fn named(&self, q: &Prepared, conds: &[Cond]) -> Option<Vec<Arc<Kind>>> {
        if let Some(ids) = q.filter.kinds() {
            let ids: HashSet<&str> = ids.into_iter().collect();
            return Some(ids.into_iter().filter_map(|id| self.kind(id)).collect());
        }
        // Named further in, it finds none that has to be named.
        self.named_in(conds).map(|ids| self.listed(ids))
    }

    /// The kinds that some conditions name.
    fn named_in<'c>(&self, conds: &'c [Cond]) -> Option<HashSet<&'c str>> {
        conds.iter().find_map(|c| match &c.asks {
            Asks::Any(values) if c.field == Field::Header("kind") => {
                Some(values.iter().filter_map(Scalar::as_str).collect())
            }
            _ => None,
        })
    }

    /// Those of some kinds that the relay knows, and that needn't be named.
    fn listed(&self, ids: HashSet<&str>) -> Vec<Arc<Kind>> {
        ids.into_iter()
            .filter_map(|id| self.kind(id))
            .filter(|k| !keys::is_hidden(k))
            .collect()
    }

    /// The records that a filter names one by one: by id, URI or address.
    fn these(
        &self,
        q: &Prepared,
        conds: &[Cond],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Option<Vec<u64>>> {
        let any = |field: &Field| {
            conds.iter().find_map(|c| {
                if let Asks::Any(values) = &c.asks
                    && c.field == *field
                {
                    Some(values)
                } else {
                    None
                }
            })
        };
        let strings = |field: &Field| {
            any(field).map(|values| values.iter().filter_map(Scalar::as_str).collect::<Vec<_>>())
        };
        let mut out = Vec::new();
        let at = |address: &str, out: &mut Vec<u64>| -> Result<()> {
            if q.all_versions {
                out.extend(self.versions(address)?)
            } else {
                out.extend(self.current_seq(address)?)
            }
            Ok(())
        };
        if let Some(ids) = strings(&Field::Header("id")) {
            for id in ids {
                out.extend(self.seq_of(id)?);
            }
        } else if let Some(uris) = strings(&Field::Meta(Meta::Uri)) {
            for uri in uris {
                if let Some(record) = RecordUri::parse(uri) {
                    out.extend(self.seq_of(&record.id)?);
                } else if Address::parse(uri).is_some() {
                    at(uri, &mut out)?;
                }
            }
        } else {
            let (Some(authors), Some(kinds)) = (strings(&Field::Header("author")), kinds) else {
                return Ok(None);
            };
            let mut addresses = HashSet::new();
            for kind in kinds {
                if !kind.is_addressable() {
                    // It has none: what of it matches is found otherwise.
                    return Ok(None);
                }
                let slots = strings(&Field::Header("slot"));
                for author in &authors {
                    let slots = match &slots {
                        Some(slots) => slots.iter().map(|s| (*s).to_owned()).collect(),
                        None => match slots_from(kind, author, &any) {
                            Some(slots) => slots,
                            None => return Ok(None),
                        },
                    };
                    addresses.extend(
                        slots
                            .into_iter()
                            .map(|slot| uri::address(author, kind.id(), &slot)),
                    );
                    if addresses.len() > MAX_RUNS {
                        return Ok(None);
                    }
                }
            }
            for address in addresses {
                at(&address, &mut out)?;
            }
        }
        out.sort_unstable();
        out.dedup();
        if !q.all_versions {
            let mut kept = Vec::with_capacity(out.len());
            for seq in out {
                if self.header(seq)?.is_some_and(|h| h.replaced.is_none()) {
                    kept.push(seq);
                }
            }
            out = kept;
        }
        Ok(Some(out))
    }

    /// The terms that a query could be read by: each has some that every
    /// match has one of.
    fn candidates(
        &self,
        q: &Prepared,
        conds: &[Cond],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Vec<Candidate>> {
        let mut out = self.candidates_by(q.filter.text(), conds, kinds)?;
        let mut all = Vec::new();
        ors(&q.filter, &mut all);
        for either in all {
            // Before what's always there, which is last.
            let at = out.len() - 1;
            if let Some(candidate) = self.either(q, either, kinds)? {
                out.insert(at, candidate);
            }
        }
        Ok(out)
    }

    /// The terms that an `$or` could be read by: those of each of its
    /// filters. `kinds` are those that the whole filter names.
    fn either(
        &self,
        q: &Prepared,
        filters: &[Filter],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Option<Candidate>> {
        let mut terms = Vec::new();
        for filter in filters {
            let mut conds = Vec::new();
            conditions(filter, &q.found, &mut conds);
            let own = self.named_in(&conds);
            let kinds: Option<Vec<Arc<Kind>>> = match (kinds, own) {
                (Some(kinds), Some(own)) => Some(
                    kinds
                        .iter()
                        .filter(|k| own.contains(k.id()))
                        .cloned()
                        .collect(),
                ),
                (Some(kinds), None) => Some(kinds.to_vec()),
                (None, Some(own)) => Some(self.listed(own)),
                (None, None) => None,
            };
            let mut best: Option<(usize, Vec<Hash>)> = None;
            for candidate in self.candidates_by(None, &conds, kinds.as_deref())? {
                let spans = View::spans(q, &[], &candidate, Order::Published);
                let n = self.estimate(self.t().terms, &spans)?;
                if best.as_ref().is_none_or(|(least, _)| n < *least) {
                    best = Some((n, candidate.terms));
                }
            }
            terms.extend(best.into_iter().flat_map(|(_, terms)| terms));
            if terms.len() > MAX_RUNS {
                return Ok(None);
            }
        }
        Ok(Some(Candidate {
            terms,
            words: false,
            covers: Vec::new(),
            several: true,
        }))
    }

    fn candidates_by(
        &self,
        text: Option<&ankh::text::Search>,
        conds: &[Cond],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Vec<Candidate>> {
        // Those that only a filter naming their kind finds have terms of
        // their own, so where some are named, they're looked up beside the rest.
        let mut places: Vec<Option<&str>> = Vec::new();
        if kinds.is_none_or(|kinds| kinds.iter().any(|k| !keys::is_hidden(k))) {
            places.push(None);
        }
        places.extend(
            kinds
                .into_iter()
                .flatten()
                .filter(|k| keys::is_hidden(k))
                .map(|k| Some(k.id())),
        );
        let mut out = Vec::new();
        let kind_cond: Vec<usize> = (0..conds.len())
            .filter(|i| {
                conds[*i].field == Field::Header("kind") && matches!(conds[*i].asks, Asks::Any(_))
            })
            .collect();
        let one_kind_cond = if kind_cond.len() == 1 {
            kind_cond.clone()
        } else {
            Vec::new()
        };
        for (i, cond) in conds.iter().enumerate() {
            match (&cond.field, &cond.asks) {
                (Field::Header("author"), Asks::Any(authors))
                    if kinds.is_some_and(|k| k.len() * authors.len() <= MAX_RUNS) =>
                {
                    let authors = || authors.iter().filter_map(Scalar::as_str);
                    let terms = kinds
                        .into_iter()
                        .flatten()
                        .flat_map(|k| authors().map(|a| keys::author_kind(a, k.id())))
                        .collect();
                    let covers = one_kind_cond.iter().copied().chain([i]).collect();
                    out.push(Candidate {
                        terms,
                        words: false,
                        covers,
                        several: false,
                    });
                }
                (
                    Field::Header(name @ ("author" | "key" | "slot" | "client" | "source")),
                    Asks::Any(values),
                ) if values.len() * places.len() <= MAX_RUNS => {
                    let values = || values.iter().filter_map(Scalar::as_str);
                    let terms = places
                        .iter()
                        .flat_map(|p| values().map(|v| term(*p, name, v.as_bytes())))
                        .collect();
                    out.push(Candidate {
                        terms,
                        words: false,
                        covers: vec![i],
                        several: false,
                    });
                }
                (Field::Meta(Meta::Deletes), Asks::Any(values))
                    if values.len() * places.len() <= MAX_RUNS =>
                {
                    let values = || values.iter().filter_map(Scalar::as_str);
                    let terms = places
                        .iter()
                        .flat_map(|p| values().map(|v| term(*p, keys::DELETES, v.as_bytes())))
                        .collect();
                    out.push(Candidate {
                        terms,
                        words: false,
                        covers: vec![i],
                        several: true,
                    });
                }
                (Field::Meta(Meta::Deletes), Asks::Exists) => {
                    let terms = places
                        .iter()
                        .map(|p| term(*p, keys::DELETES_ANY, b""))
                        .collect();
                    out.push(Candidate {
                        terms,
                        words: false,
                        covers: vec![i],
                        several: false,
                    });
                }
                (Field::Body(path), Asks::Any(values)) => {
                    // Those of kinds that don't index the path match nothing (08 §2.1).
                    let kinds = match kinds {
                        Some(kinds) => kinds
                            .iter()
                            .filter(|k| k.is_indexed(path, "exact"))
                            .cloned()
                            .collect(),
                        None => self.kinds_with(path, "exact", MAX_RUNS)?,
                    };
                    if kinds.len() * values.len() <= MAX_RUNS {
                        let values: Vec<_> = values.iter().map(scalar_bytes).collect();
                        let terms = kinds
                            .iter()
                            .flat_map(|k| values.iter().map(|v| term(Some(k.id()), path, v)))
                            .collect();
                        let covers = one_kind_cond.iter().copied().chain([i]).collect();
                        out.push(Candidate {
                            terms,
                            words: false,
                            covers,
                            several: values.len() > 1,
                        });
                    }
                }
                _ => {}
            }
        }
        for t in text
            .into_iter()
            .flat_map(|s| &s.terms)
            .filter(|t| !t.exclude)
        {
            for word in &t.words {
                let terms: Vec<_> = places
                    .iter()
                    .map(|p| term(*p, keys::TEXT, word.as_bytes()))
                    .collect();
                if terms.len() <= MAX_RUNS {
                    out.push(Candidate {
                        terms,
                        words: true,
                        covers: Vec::new(),
                        several: false,
                    });
                }
            }
        }
        // What's always there to read by.
        let terms = match kinds {
            Some(kinds) => kinds
                .iter()
                .map(|k| term(None, "kind", k.id().as_bytes()))
                .collect(),
            None => vec![term(None, keys::ALL, b"")],
        };
        out.push(Candidate {
            terms,
            words: false,
            covers: one_kind_cond,
            several: false,
        });
        Ok(out)
    }

    /// The stretches of `terms` that have a candidate's records, in an order.
    fn spans(q: &Prepared, conds: &[Cond], candidate: &Candidate, order: Order) -> Vec<Span> {
        let (lo, hi) = bounds_of(conds, order);
        let old: &[bool] = if q.all_versions {
            &[false, true]
        } else {
            &[false]
        };
        let mut terms = candidate.terms.clone();
        terms.sort_unstable();
        terms.dedup();
        terms
            .iter()
            .flat_map(|term| old.iter().map(move |old| order.prefix(*old, term)))
            .map(|prefix| Span {
                prefix,
                lo: lo.clone(),
                hi: hi.clone(),
            })
            .collect()
    }

    /// About how many entries some stretches have. Of one with more than
    /// `ENOUGH`, that many are counted, and the rest go by how much of its
    /// time those take up.
    fn estimate(&self, db: Db, spans: &[Span]) -> Result<usize> {
        const SAMPLE: usize = 16;
        let mut count = 0;
        let step = spans.len().div_ceil(SAMPLE).max(1);
        let mut sampled = 0;
        for span in spans.iter().step_by(step) {
            sampled += 1;
            let mut cursor = self.txn.cursor(db)?;
            let end = span.end();
            let mut entry = cursor.set_range(&span.start())?;
            let first = entry.map(|(key, _)| key);
            let mut n = 0;
            while let Some((key, _)) = entry
                && (key < &end[..] || end.is_empty())
                && n < ENOUGH
            {
                n += 1;
                entry = cursor.next()?;
            }
            if n == ENOUGH
                && db == self.t().terms
                && let (Some(first), Some((here, _))) = (first, entry)
                && here.starts_with(&span.prefix)
                && let Some((last, _)) = seek_before(&mut cursor, &end)?
            {
                let at = |key: &[u8]| when(&key[key.len() - TAIL..]);
                let (first, here, last) = (at(first), at(here), at(last));
                let share = (here - first) / (last - first).max(1.0);
                n = (n as f64 / share.clamp(1e-6, 1.0)) as usize;
            }
            count += n;
        }
        Ok((count * spans.len()).checked_div(sampled).unwrap_or(0))
    }

    /// How to read what a query finds, and what to check of each record
    /// before it's read.
    fn plan(&self, q: &Prepared) -> Result<(Plan, Checks)> {
        let mut checks = Checks::default();
        conditions(&q.filter, &q.found, &mut checks.conds);
        let conds = &checks.conds[..];
        let kinds = self.named(q, conds);
        let kinds = kinds.as_deref();
        if let Some(these) = self.these(q, conds, kinds)? {
            return Ok((Plan::These(these), checks));
        }
        let t = self.t();
        let order = match &q.sort.by {
            SortBy::Published => Some(Order::Published),
            SortBy::Updated => Some(Order::Updated),
            SortBy::Seq => Some(Order::Seq),
            SortBy::Score | SortBy::Body(_) => None,
        };
        // Each with which candidate it's by.
        let mut ordered: Option<(usize, Vec<Span>, usize)> = None;
        type Set = Option<(usize, Db, Vec<Span>, Order, Option<usize>)>;
        let mut set: Set = None;
        let least = |set: &mut Set, db, spans: Vec<Span>, by, which| -> Result<()> {
            let n = self.estimate(db, &spans)?;
            if set.as_ref().is_none_or(|(least, ..)| n < *least) {
                *set = Some((n, db, spans, by, which));
            }
            Ok(())
        };
        let candidates = self.candidates(q, conds, kinds)?;
        for (i, candidate) in candidates.iter().enumerate() {
            for by in Order::EACH {
                if candidate.words && by != Order::Published {
                    continue;
                }
                let spans = View::spans(q, conds, candidate, by);
                if order == Some(by) {
                    let n = self.estimate(t.terms, &spans)?;
                    if ordered.as_ref().is_none_or(|(least, ..)| n < *least) {
                        ordered = Some((n, spans, i));
                    }
                } else if (order.is_none() && by == Order::Published)
                    || candidate.words
                    || is_bound(conds, by)
                {
                    least(&mut set, t.terms, spans, by, Some(i))?;
                }
            }
        }
        for cond in conds {
            // The last word may only have been started. That they're in a
            // row is for the filter to check.
            if let (Field::Body(path), Asks::Autocomplete(words)) = (&cond.field, &cond.asks)
                && let Some(last) = words.last()
            {
                let kinds = match kinds {
                    Some(kinds) => kinds
                        .iter()
                        .filter(|k| k.is_indexed(path, "autocomplete"))
                        .cloned()
                        .collect(),
                    None => self.kinds_with(path, "autocomplete", MAX_RUNS)?,
                };
                let whole = words[..words.len() - 1]
                    .iter()
                    .map(|w| keys::sorted_str(w, true));
                for word in whole.chain([keys::sorted_str(last, false)]) {
                    least(
                        &mut set,
                        t.sorted,
                        sorted_spans(q, &kinds, path, "autocomplete", &word, Vec::new(), None),
                        Order::Published,
                        None,
                    )?;
                }
            }
        }
        let (plan, by) = if let SortBy::Body(path) = &q.sort.by
            && set.as_ref().is_none_or(|(n, ..)| *n >= ENOUGH)
        {
            let kinds = match kinds {
                Some(kinds) => kinds
                    .iter()
                    .filter(|k| k.is_indexed(path, "sort"))
                    .cloned()
                    .collect(),
                None => self.kinds_with(path, "sort", MAX_RUNS)?,
            };
            let (lo, hi) = values_bounds(conds, path);
            let spans = sorted_spans(q, &kinds, path, "sort", b"", lo, hi);
            (Plan::InOrder(t.sorted, spans), None)
        } else {
            match (ordered, set) {
                (Some((n, ..)), Some((m, db, spans, by, i))) if m < n && m < ENOUGH => {
                    (Plan::All(db, spans, by), i)
                }
                (Some((_, spans, i)), _) => (Plan::InOrder(t.terms, spans), Some(i)),
                (None, Some((_, db, spans, by, i))) => (Plan::All(db, spans, by), i),
                (None, None) => (Plan::These(Vec::new()), None),
            }
        };
        // Authors and kinds are in the header, and what's read by one
        // candidate has its terms.
        let in_header = |i: &usize| {
            matches!(conds[*i].field, Field::Header("author" | "kind"))
                && matches!(&conds[*i].asks, Asks::Any(values) if values.len() <= 64)
        };
        let last = candidates.len() - 1;
        checks.terms = candidates
            .into_iter()
            .enumerate()
            .filter(|(i, c)| {
                *i != last
                    && Some(*i) != by
                    && c.terms.len() <= LOOKED_FOR
                    && (c.covers.is_empty() || !c.covers.iter().all(in_header))
            })
            .map(|(_, c)| c.terms)
            .collect();
        Ok((plan, checks))
    }

    // Reading.

    /// Read one record, unless its header tells that it isn't a match, and
    /// check it.
    fn look(
        &self,
        seq: u64,
        q: &Prepared,
        checks: &Checks,
        read: &mut Read,
    ) -> Result<Option<Held>> {
        let Some(value) = self.txn.get(self.t().records, &seq.to_be_bytes())? else {
            return Ok(None);
        };
        let (header, _) = Header::decode(value)?;
        if header.is_expired(self.now)
            || checks
                .conds
                .iter()
                .any(|c| c.decide(&header) == Some(false))
            || !self.has_terms(&header, seq, &checks.terms)?
        {
            read.pass();
            return Ok(None);
        }
        read.records += 1;
        crate::capture::examined(1);
        Ok(Some(self.decode(seq, value)?).filter(|held| View::admits(self.now, held, q)))
    }

    /// Whether the indexes have a record by one of each of these terms.
    fn has_terms(&self, header: &Header, seq: u64, each: &[Vec<Hash>]) -> Result<bool> {
        let tail = Order::Published.tail(header, seq);
        for terms in each {
            let mut has = false;
            for term in terms {
                let mut key = Order::Published.prefix(header.replaced.is_some(), term);
                key.extend(tail);
                if self.txn.get(self.t().terms, &key)?.is_some() {
                    has = true;
                    break;
                }
            }
            if !has {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Every match, in no order, and unless there are more than may be read.
    fn all_of(
        &self,
        plan: Plan,
        q: &Prepared,
        checks: &Checks,
        bounds: &Bounds,
    ) -> Result<Vec<Held>> {
        let mut read = Read::default();
        let mut out = Vec::new();
        let mut see = |seq: u64, read: &mut Read| -> Result<()> {
            out.extend(self.look(seq, q, checks, read)?);
            if read.count() > bounds.set {
                Err(too_much())
            } else {
                Ok(())
            }
        };
        match plan {
            Plan::These(seqs) => {
                for seq in seqs {
                    see(seq, &mut read)?;
                }
            }
            Plan::InOrder(db, spans) | Plan::All(db, spans, _) => {
                let one = spans.len() == 1;
                let mut seen = HashSet::new();
                for span in spans {
                    let mut cursor = self.txn.cursor(db)?;
                    let end = span.end();
                    let mut entry = cursor.set_range(&span.start())?;
                    while let Some((key, _)) =
                        entry.filter(|(key, _)| *key < &end[..] || end.is_empty())
                    {
                        let seq = keys::seq_at_end(key);
                        if one || seen.insert(seq) {
                            see(seq, &mut read)?;
                        }
                        entry = cursor.next()?;
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn read_all(&self, q: &Prepared, bounds: &Bounds) -> Result<Vec<Held>> {
        let (plan, checks) = self.plan(q)?;
        self.all_of(plan, q, &checks, bounds)
    }

    /// The places in some stretches of an index, sorted, those after `from`,
    /// each once.
    fn sorted(
        &self,
        db: Db,
        spans: &[Span],
        descending: bool,
        from: Option<&[u8]>,
    ) -> Result<Vec<&'t [u8]>> {
        let mut out = Vec::new();
        for span in spans {
            let mut cursor = self.txn.cursor(db)?;
            let end = span.end();
            let mut entry = cursor.set_range(&span.start())?;
            while let Some((key, _)) = entry.filter(|(key, _)| *key < &end[..] || end.is_empty()) {
                let place = &key[key.len() - TAIL..];
                if from.is_none_or(|from| (place < from) == descending && place != from) {
                    out.push(place);
                }
                entry = cursor.next()?;
            }
        }
        out.sort_unstable();
        out.dedup();
        if descending {
            out.reverse();
        }
        Ok(out)
    }

    /// Read a page, up to `limit` matches after a place in the order, and
    /// where to go on from, if there may be more.
    fn find(
        &self,
        q: &Prepared,
        distinct: bool,
        limit: usize,
        from: Option<&[u8]>,
        bounds: &Bounds,
    ) -> Result<Found> {
        // Whether each author had their one match (08 §5.1).
        let mut had: HashSet<String> = [NOBODY.to_owned()].into();
        let descending = q.sort.descending;
        let (plan, checks) = self.plan(q)?;
        let mut places = match plan {
            Plan::InOrder(db, spans) => {
                Places::Merged(Merge::new(self, db, spans, descending, from)?)
            }
            // The index says the order, so no more are read than are sent.
            Plan::All(db, spans, Order::Published) if q.sort.by == SortBy::Published => {
                Places::Sorted(self.sorted(db, &spans, descending, from)?.into_iter())
            }
            plan => {
                let mut held: Vec<_> = self
                    .all_of(plan, q, &checks, bounds)?
                    .into_iter()
                    .map(|h| (View::place(&h, q), h))
                    .collect();
                held.sort_unstable_by(
                    |(a, _), (b, _)| if descending { b.cmp(a) } else { a.cmp(b) },
                );
                if distinct {
                    held.retain(|(_, h)| had.insert(h.record.author().to_owned()));
                }
                held.retain(|(place, _)| {
                    from.is_none_or(|from| {
                        if descending {
                            &place[..] < from
                        } else {
                            &place[..] > from
                        }
                    })
                });
                let more = held.len() > limit;
                held.truncate(limit);
                let next = held.last().filter(|_| more).map(|(place, _)| place.clone());
                return Ok(Found {
                    held: held.into_iter().map(|(place, h)| (h, place)).collect(),
                    next,
                });
            }
        };
        let mut read = Read::default();
        let mut found = Found {
            held: Vec::new(),
            next: None,
        };
        let mut last: Option<&[u8]> = None;
        while let Some(place) = places.next()? {
            if read.count() >= bounds.page {
                found.next = last.map(<[u8]>::to_vec);
                break;
            }
            let before = last.replace(place);
            let Some(held) = self.look(keys::seq_at_end(place), q, &checks, &mut read)? else {
                continue;
            };
            if distinct {
                if had.contains(held.record.author()) {
                    continue;
                }
                // Only a match before this page has to be looked for.
                let earlier = match from {
                    Some(from) => {
                        self.precedes(held.record.author(), q, from, bounds, &mut read)?
                    }
                    None => false,
                };
                had.insert(held.record.author().to_owned());
                if earlier {
                    continue;
                }
            }
            if found.held.len() == limit {
                // With distinct, after the last read, so that the next page
                // doesn't read again what this one passed over.
                let sent = found.held.last().map(|(_, place)| place.clone());
                found.next = if distinct {
                    before.map(<[u8]>::to_vec)
                } else {
                    sent
                };
                break;
            }
            found.held.push((held, place.to_vec()));
        }
        Ok(found)
    }

    /// Whether an author has a match no later in a query's order than a
    /// place, so in a page before (08 §5.1).
    fn precedes(
        &self,
        author: &str,
        q: &Prepared,
        place: &[u8],
        bounds: &Bounds,
        read: &mut Read,
    ) -> Result<bool> {
        let mut q = q.clone();
        q.filter.0.push(Clause::On(
            Field::Header("author"),
            vec![Op::Eq(Scalar::String(author.to_owned()))],
        ));
        let earlier = |at: &[u8]| {
            if q.sort.descending {
                at >= place
            } else {
                at <= place
            }
        };
        read.records += LOOKED_UP;
        let (plan, checks) = self.plan(&q)?;
        match plan {
            Plan::InOrder(db, spans) => {
                let mut merge = Merge::new(self, db, spans, q.sort.descending, None)?;
                let start = read.count();
                while let Some(at) = merge.next()?.filter(|at| earlier(at)) {
                    if self
                        .look(keys::seq_at_end(at), &q, &checks, read)?
                        .is_some()
                    {
                        return Ok(true);
                    }
                    if read.count() - start > bounds.set {
                        return Err(too_much());
                    }
                }
                Ok(false)
            }
            plan => Ok(self
                .all_of(plan, &q, &checks, bounds)?
                .iter()
                .any(|h| earlier(&View::place(h, &q)))),
        }
    }

    // Whole queries.

    /// Check a query against what the relay knows, and answer its
    /// subqueries, as who asks may see (08 §8).
    pub fn prepare(&self, query: &Query, viewer: Option<&str>, bounds: &Bounds) -> Result<Ready> {
        self.check_readers(query, viewer)?;
        query.check_kinds(&self.lookup())?;
        let mut found: Vec<HashSet<Scalar>> = Vec::new();
        let mut until: Option<i64> = None;
        let mut values = 0;
        let mut subqueries = Vec::new();
        let prepared = |filter: &Filter,
                        found: &Arc<Vec<HashSet<Scalar>>>,
                        all_versions: bool,
                        sort: Option<&Sort>| Prepared {
            filter: filter.clone(),
            found: found.clone(),
            sort: sort.cloned().unwrap_or(Sort {
                by: if all_versions {
                    SortBy::Updated
                } else {
                    SortBy::Published
                },
                descending: true,
            }),
            all_versions,
            accept: query.accept,
            viewer: viewer.map(str::to_owned),
        };
        for subquery in &query.subqueries {
            // Those in it came before it.
            let q = prepared(&subquery.from, &Arc::new(found.clone()), false, None);
            let mut set = HashSet::new();
            for held in self.read_all(&q, bounds)? {
                until = held.header.expires.into_iter().chain(until).min();
                set.extend(View::select(&held, &subquery.select));
            }
            subqueries.push(q);
            values += set.len();
            if values > bounds.limits.subquery_values {
                return Err(refuse(
                    "unsupported",
                    format!(
                        "the subqueries find more than {} values",
                        bounds.limits.subquery_values
                    ),
                ));
            }
            found.push(set);
        }
        let found = Arc::new(found);
        let includes = query
            .includes
            .iter()
            .map(|i| (i.clone(), prepared(&i.filter, &found, i.all_versions, None)))
            .collect();
        Ok(Ready {
            query: prepared(&query.filter, &found, query.all_versions, Some(&query.sort)),
            includes,
            subqueries,
            until,
        })
    }

    /// Only whoever says who they are may name a kind with readers (08 §12).
    pub fn check_readers(&self, query: &Query, viewer: Option<&str>) -> Result<()> {
        if viewer.is_none() && query.names_readers(&self.lookup()) {
            return Err(refuse(
                "auth-required",
                "only their readers can read records of a kind it names: authenticate as one",
            ));
        }
        Ok(())
    }

    /// What includes find for some records (08 §9), each from those and what
    /// the ones before it found, but for those in `seen`, to which it adds
    /// the rest. `values` says which of the values that an include selects
    /// to look up. And whether there was more than the limits allow.
    pub fn gather(
        &self,
        from: &[Held],
        ready: &Ready,
        first: usize,
        seen: &mut HashSet<String>,
        values: &mut dyn FnMut(usize, Vec<Scalar>) -> Vec<Scalar>,
        bounds: &Bounds,
    ) -> Result<(Vec<(usize, Held)>, bool)> {
        let mut out: Vec<(usize, Held)> = Vec::new();
        let mut over = false;
        for (i, (include, prepared)) in ready.includes.iter().enumerate().skip(first) {
            let pool = from.iter().chain(out.iter().map(|(_, h)| h));
            let mut once = HashSet::new();
            let mut wanted: Vec<Scalar> = pool
                .flat_map(|h| View::select(h, &include.select))
                .collect();
            wanted.retain(|v| once.insert(v.clone()));
            wanted = values(i, wanted);
            if wanted.len() > bounds.limits.query_values {
                over = true;
                wanted.truncate(bounds.limits.query_values);
            }
            if wanted.is_empty() {
                continue;
            }
            let q = Prepared {
                filter: include.of(wanted),
                ..prepared.clone()
            };
            let mut found: Vec<_> = self
                .read_all(&q, bounds)?
                .into_iter()
                .map(|h| (View::place(&h, &q), h))
                .collect();
            found.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
            for (_, held) in found {
                if seen.contains(held.id()) {
                    continue;
                }
                if out.len() >= bounds.limits.included {
                    over = true;
                    break;
                }
                seen.insert(held.id().to_owned());
                out.push((i, held));
            }
        }
        Ok((out, over))
    }

    /// A page of what a query finds (08 §5).
    pub fn page(
        &self,
        query: &Query,
        viewer: Option<&str>,
        cursor: Option<&str>,
        bounds: &Bounds,
    ) -> Result<Page> {
        let from = cursor.map(|c| from_cursor(c, &query.sort)).transpose()?;
        let ready = self.prepare(query, viewer, bounds)?;
        let limit = query.limit.unwrap_or(DEFAULT_LIMIT).min(bounds.max_limit);
        let Found { mut held, mut next } =
            self.find(&ready.query, query.distinct, limit, from.as_deref(), bounds)?;
        let gather = |held: &[(Held, Vec<u8>)]| {
            let records: Vec<Held> = held.iter().map(|(h, _)| h.clone()).collect();
            let mut seen = records.iter().map(|h| h.id().to_owned()).collect();
            self.gather(
                &records,
                &ready,
                0,
                &mut seen,
                &mut |_, values| values,
                bounds,
            )
        };
        let (mut included, mut over) = gather(&held)?;
        while over && held.len() > 1 {
            held.truncate(held.len().div_ceil(2));
            next = held.last().map(|(_, place)| place.clone());
            (included, over) = gather(&held)?;
        }
        Ok(Page {
            records: held
                .iter()
                .map(|(h, _)| shape(h, query.fields.as_ref(), Some(&ready.query)))
                .collect(),
            included: (!query.includes.is_empty()).then(|| {
                included
                    .iter()
                    .map(|(i, h)| shape(h, query.includes[*i].fields.as_ref(), None))
                    .collect()
            }),
            incomplete: over,
            next: next.map(|place| to_cursor(&place, &query.sort)),
            expires: held.iter().filter_map(|(h, _)| h.header.expires).min(),
        })
    }

    /// What a query matches after a place, up to `limit`, and where to go on
    /// from, if there may be more: for the relay itself.
    pub fn some_of(
        &self,
        q: &Prepared,
        from: Option<&[u8]>,
        limit: usize,
        bounds: &Bounds,
    ) -> Result<(Vec<Held>, Option<Vec<u8>>)> {
        let Found { held, next } = self.find(q, false, limit, from, bounds)?;
        Ok((held.into_iter().map(|(h, _)| h).collect(), next))
    }

    /// The first matches of a prepared query, for a stream, which has no
    /// `next`, so it reads on where a page would be cut short.
    pub fn first_of(&self, q: &Prepared, limit: usize, bounds: &Bounds) -> Result<Vec<Held>> {
        let mut out = Vec::new();
        let mut from: Option<Vec<u8>> = None;
        let mut read = 0;
        while out.len() < limit {
            let Found { held, next } =
                self.find(q, false, limit - out.len(), from.as_deref(), bounds)?;
            out.extend(held.into_iter().map(|(h, _)| h));
            read += bounds.page;
            match next {
                Some(_) if out.len() >= limit => break,
                Some(_) if read > bounds.set => return Err(too_much()),
                Some(next) => from = Some(next),
                None => break,
            }
        }
        Ok(out)
    }
}

/// How much was read for an answer.
#[derive(Debug, Default, Clone, Copy)]
struct Read {
    records: usize,
    passed: usize,
}

impl Read {
    fn pass(&mut self) {
        self.passed += 1;
    }

    fn count(&self) -> usize {
        self.records + self.passed / PASSED
    }
}

/// What to send of a record (08 §6).
pub fn shape(held: &Held, fields: Option<&Fields>, q: Option<&Prepared>) -> Value {
    match fields {
        None => Value::Object(held.record.as_object().clone()),
        Some(fields) => fields
            .of(&held.record, &|m| match (m, q) {
                (Meta::Score, Some(q)) => Some(Value::Integer(View::score(held, q))),
                _ => View::meta(held, m),
            })
            .into(),
    }
}

/// The slots of a kind that are made from what a filter says (03 §3.2), if it
/// says all that they're made from.
fn slots_from<'c>(
    kind: &Kind,
    author: &str,
    any: &dyn Fn(&Field) -> Option<&'c Vec<Scalar>>,
) -> Option<Vec<String>> {
    if kind.from().is_empty() {
        return None;
    }
    let mut bodies = vec![Object::new()];
    for path in kind.from() {
        let Path::Body(field) = path else { continue };
        // Of an array, a value named isn't all of it.
        if matches!(
            kind.fields().get(field)?.shape,
            ankh::kind::Shape::Array { .. }
        ) {
            return None;
        }
        let values = any(&Field::Body(format!("body.{field}")))?;
        if !kind.is_indexed(&format!("body.{field}"), "exact")
            || bodies.len() * values.len() > MAX_RUNS
        {
            return None;
        }
        bodies = bodies
            .iter()
            .flat_map(|body| {
                values.iter().map(move |v| {
                    let mut body = body.clone();
                    body.insert(field.clone(), v.clone().into());
                    body
                })
            })
            .collect();
    }
    Some(
        bodies
            .into_iter()
            .map(|body| {
                kind.slot_of(&Record::trusted(BTreeMap::from([
                    ("author".to_owned(), author.into()),
                    ("body".to_owned(), body.into()),
                ])))
            })
            .collect(),
    )
}

/// How far along a place is in its order: by its time, or in that of
/// `meta.seq`, which has none, by its number.
fn when(place: &[u8]) -> f64 {
    let number = |bytes: &[u8]| {
        bytes
            .iter()
            .fold(0.0, |n, byte| n * 256.0 + f64::from(*byte))
    };
    match &place[..7] {
        [0, 0, 0, 0, 0, 0, 0] => number(&place[TAIL - 8..]),
        time => number(time),
    }
}

/// The bounds that conditions put on an order's places.
fn bounds_of(conds: &[Cond], order: Order) -> (Vec<u8>, Option<Vec<u8>>) {
    let (mut lo, mut hi) = (Vec::new(), None::<Vec<u8>>);
    for cond in conds {
        let of: &dyn Fn(&Scalar) -> Option<i64> = match (order, &cond.field) {
            (Order::Published, Field::Header("published"))
            | (Order::Updated, Field::Header("updated")) => &|v| v.as_str().map(time::millis),
            (Order::Seq, Field::Meta(Meta::Seq)) => &|v| {
                if let Scalar::Integer(n) = v {
                    Some(*n)
                } else {
                    None
                }
            },
            _ => continue,
        };
        let key = |n: i64| {
            if order == Order::Seq {
                seq_tail(n.max(0) as u64).to_vec()
            } else {
                keys::time_key(n).to_vec()
            }
        };
        let mut narrow = |from: Option<i64>, to: Option<i64>| {
            if let Some(from) = from.map(key) {
                lo = std::mem::take(&mut lo).max(from);
            }
            if let Some(to) = to.map(key) {
                hi = Some(
                    hi.take()
                        .map_or_else(|| to.clone(), |hi| hi.min(to.clone())),
                );
            }
        };
        match &cond.asks {
            Asks::Any(values) => {
                let values = || values.iter().filter_map(of);
                narrow(values().min(), values().max().map(|n| n.saturating_add(1)));
            }
            Asks::Range(bounds) => {
                for (bound, v) in bounds {
                    let Some(v) = of(v) else { continue };
                    match bound {
                        Bound::Gt => narrow(Some(v.saturating_add(1)), None),
                        Bound::Gte => narrow(Some(v), None),
                        Bound::Lt => narrow(None, Some(v)),
                        Bound::Lte => narrow(None, Some(v.saturating_add(1))),
                    }
                }
            }
            _ => {}
        }
    }
    (lo, hi)
}

fn is_bound(conds: &[Cond], order: Order) -> bool {
    let (lo, hi) = bounds_of(conds, order);
    !lo.is_empty() || hi.is_some()
}

/// The bounds that conditions put on a path sorted by. They hold for one
/// value each, and a path that's sorted by has one.
fn values_bounds(conds: &[Cond], path: &str) -> (Vec<u8>, Option<Vec<u8>>) {
    let (mut lo, mut hi) = (Vec::new(), None::<Vec<u8>>);
    let bounds = conds
        .iter()
        .filter(|c| matches!(&c.field, Field::Body(p) if p == path))
        .filter_map(|c| {
            if let Asks::Range(bounds) = &c.asks {
                Some(bounds)
            } else {
                None
            }
        });
    for (bound, value) in bounds.flatten() {
        let Some(key) = keys::sorted_value(value) else {
            continue;
        };
        match bound {
            // Whether it's that value itself, the filter checks.
            Bound::Gt | Bound::Gte => lo = lo.max(key),
            Bound::Lt | Bound::Lte => {
                let key = after(&key);
                hi = Some(hi.map_or_else(|| key.clone(), |hi| hi.min(key.clone())));
            }
        }
    }
    (lo, hi)
}

fn sorted_spans(
    q: &Prepared,
    kinds: &[Arc<Kind>],
    path: &str,
    mode: &str,
    value: &[u8],
    lo: Vec<u8>,
    hi: Option<Vec<u8>>,
) -> Vec<Span> {
    let old: &[u8] = if q.all_versions { &[0, 1] } else { &[0] };
    let mut out = Vec::new();
    for kind in kinds {
        let field = keys::sorted_field(kind.id(), path, mode);
        out.extend(old.iter().map(|old| Span {
            prefix: [&[*old][..], &field, value].concat(),
            lo: lo.clone(),
            hi: hi.clone(),
        }));
    }
    out
}

/// What a cursor starts with: what it's a place in the order of.
fn cursor_tag(sort: &Sort) -> u8 {
    match sort.by {
        SortBy::Published => 1,
        SortBy::Updated => 2,
        SortBy::Seq => 3,
        SortBy::Score => 4,
        SortBy::Body(_) => 5,
    }
}

/// A place in a query's order (08 §5): the value sorted by, the time and the
/// id that break ties.
fn to_cursor(place: &[u8], sort: &Sort) -> String {
    BASE64_URL_SAFE_NO_PAD.encode([&[cursor_tag(sort)], place].concat())
}

fn from_cursor(cursor: &str, sort: &Sort) -> Result<Vec<u8>> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(cursor).unwrap_or_default();
    match bytes.split_first() {
        Some((tag, place)) if *tag == cursor_tag(sort) && (TAIL..450).contains(&place.len()) => {
            Ok(place.to_vec())
        }
        _ => Err(refuse(
            "invalid",
            "after isn't a cursor that this relay made for this query",
        )),
    }
}

// Counts (08 §11).

/// How a count can be read from the indexes alone.
struct Exactly {
    /// The conditions that the terms don't decide, but headers do.
    left: Vec<Cond>,
    spans: Vec<Span>,
    several: bool,
}

impl View<'_, '_> {
    /// How to count what a filter finds without reading the records, if the
    /// indexes decide all that it says, in an order.
    fn exactly(&self, q: &Prepared, order: Order) -> Result<Option<Exactly>> {
        let mut conds = Vec::new();
        if !conditions(&q.filter, &q.found, &mut conds) || q.accept != Accept::default() {
            return Ok(None);
        }
        let kinds = self.named(q, &conds);
        // Who may read them, or that they're named right, takes the records.
        if kinds.iter().flatten().any(|k| keys::is_hidden(k)) {
            return Ok(None);
        }
        let probe = Header {
            received: 0,
            published: 0,
            updated: 0,
            expires: None,
            replaced: None,
            bytes: 0,
            work: 0,
            step: 0,
            author: [0; 8],
            kind: [0; 8],
            id: [0; 33],
        };
        let mut best: Option<(usize, Exactly)> = None;
        for candidate in self.candidates(q, &conds, kinds.as_deref())? {
            let left: Vec<Cond> = conds
                .iter()
                .enumerate()
                .filter(|(i, _)| !candidate.covers.contains(i))
                .map(|(_, c)| c.clone())
                .collect();
            if candidate.words || left.iter().any(|c| c.decide(&probe).is_none()) {
                continue;
            }
            let spans = View::spans(q, &conds, &candidate, order);
            let n = self.estimate(self.t().terms, &spans)?;
            if best.as_ref().is_none_or(|(least, _)| n < *least) {
                best = Some((
                    n,
                    Exactly {
                        left,
                        spans,
                        several: candidate.several,
                    },
                ));
            }
        }
        Ok(best.map(|(_, exactly)| exactly))
    }

    /// How many matches have expired, and are still in the indexes, as
    /// they're only dropped once in a while.
    fn expired(&self, q: &Prepared) -> Result<HashSet<u64>> {
        let mut out = HashSet::new();
        let mut seqs = Vec::new();
        let end = keys::time_key(self.now + 1);
        self.each(self.t().expires, b"", |key, _| {
            let expired = key < &end[..];
            if expired {
                seqs.push(keys::seq_at_end(key));
            }
            Ok(expired)
        })?;
        for seq in seqs {
            if let Some(held) = self
                .load(seq)?
                .filter(|h| q.all_versions || h.header.replaced.is_none())
                && View::admits(i64::MIN, &held, q)
            {
                out.insert(seq);
            }
        }
        Ok(out)
    }
}

/// Counts, in as many read transactions as it takes.
impl Store {
    /// Go through what the indexes have for a count, each record once,
    /// until all is seen.
    fn walk(
        &self,
        exactly: &Exactly,
        need_header: bool,
        mut f: impl FnMut(u64, Option<&Header>),
    ) -> Result<()> {
        let mut seen = HashSet::new();
        let need_header = need_header || !exactly.left.is_empty();
        for span in &exactly.spans {
            let end = span.end();
            let mut start = Some(span.start());
            while let Some(from) = start.take() {
                self.read(|view| {
                    let mut cursor = view.txn.cursor(view.t().terms)?;
                    let mut entry = cursor.set_range(&from)?;
                    let mut n = 0;
                    while let Some((key, _)) = entry.filter(|(key, _)| *key < &end[..]) {
                        n += 1;
                        if n > COUNTED_AT_ONCE {
                            start = Some(key.to_vec());
                            break;
                        }
                        let seq = keys::seq_at_end(key);
                        entry = cursor.next()?;
                        if exactly.several && !seen.insert(seq) {
                            continue;
                        }
                        if !need_header {
                            f(seq, None);
                        } else if let Some(header) = view
                            .header(seq)?
                            .filter(|h| exactly.left.iter().all(|c| c.decide(h) == Some(true)))
                        {
                            f(seq, Some(&header));
                        }
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    fn count_one(&self, q: &Prepared, distinct: bool, bounds: &Bounds) -> Result<Option<usize>> {
        let Some(exactly) = self.read(|view| view.exactly(q, Order::Published))? else {
            return Ok(None);
        };
        let expired = self.read(|view| view.expired(q))?;
        let _ = bounds;
        let nobody = keys::short(NOBODY);
        let mut count = 0;
        let mut authors = HashSet::new();
        self.walk(&exactly, distinct, |seq, header| {
            if expired.contains(&seq) {
                return;
            }
            count += 1;
            if let Some(header) = header.filter(|h| distinct && h.author != nobody) {
                authors.insert(header.author);
            }
        })?;
        Ok(Some(if distinct { authors.len() } else { count }))
    }

    /// Answer a count (08 §11).
    pub fn count(
        &self,
        query: &Query,
        by: &CountBy,
        viewer: Option<&str>,
        bounds: &Bounds,
    ) -> Result<Value> {
        let q = self.read(|view| view.prepare(query, viewer, bounds))?.query;
        let tally = |held: &[&Held]| {
            if !query.distinct {
                return held.len();
            }
            held.iter()
                .map(|h| h.record.author())
                .filter(|a| *a != NOBODY)
                .collect::<HashSet<_>>()
                .len()
        };
        let mut out = Object::new();
        match by {
            CountBy::All => {
                let count = match self.count_one(&q, query.distinct, bounds)? {
                    Some(count) => count,
                    None => tally(
                        &self
                            .read(|view| view.read_all(&q, bounds))?
                            .iter()
                            .collect::<Vec<_>>(),
                    ),
                };
                out.insert("count".into(), Value::Integer(count as i64));
            }
            CountBy::Value(field, values) => {
                let one = |v: &Scalar| {
                    let mut q = q.clone();
                    q.filter
                        .0
                        .push(Clause::On(field.clone(), vec![Op::Eq(v.clone())]));
                    self.count_one(&q, query.distinct, bounds)
                };
                let each = match self.count_one(&q, query.distinct, bounds)? {
                    Some(count) => values
                        .iter()
                        .map(one)
                        .collect::<Result<Option<Vec<_>>>>()?
                        .map(|each| (count, each)),
                    None => None,
                };
                let (count, each) = match each {
                    Some(each) => each,
                    // All are read, once.
                    None => {
                        let all = self.read(|view| view.read_all(&q, bounds))?;
                        let mut having: HashMap<Scalar, Vec<&Held>> = HashMap::new();
                        for held in &all {
                            for value in View::select(held, field)
                                .into_iter()
                                .collect::<HashSet<_>>()
                            {
                                having.entry(value).or_default().push(held);
                            }
                        }
                        (
                            tally(&all.iter().collect::<Vec<_>>()),
                            values
                                .iter()
                                .map(|v| having.get(v).map_or(0, |held| tally(held)))
                                .collect(),
                        )
                    }
                };
                out.insert("count".into(), Value::Integer(count as i64));
                out.insert(
                    "by".into(),
                    Value::Array(each.into_iter().map(|n| Value::Integer(n as i64)).collect()),
                );
            }
            CountBy::Split(most) => {
                let (count, ranges) = self.split(&q, *most, bounds)?;
                out.insert("count".into(), Value::Integer(count as i64));
                out.insert("ranges".into(), Value::Array(ranges));
            }
        }
        Ok(out.into())
    }

    /// Count in ranges of time, each with a fingerprint (08 §11.1).
    fn split(&self, q: &Prepared, most: usize, bounds: &Bounds) -> Result<(usize, Vec<Value>)> {
        let Some(exactly) = self.read(|view| view.exactly(q, Order::Updated))? else {
            let mut entries: Vec<_> = self
                .read(|view| view.read_all(q, bounds))?
                .iter()
                .map(|h| (h.header.updated, h.header.id))
                .collect();
            entries.sort_unstable();
            let mut ranges = Ranges::new(entries.len(), most);
            entries.iter().for_each(|(at, id)| ranges.push(*at, id));
            return Ok(ranges.finish());
        };
        let expired = self.read(|view| view.expired(q))?;
        let mut count = 0;
        self.walk(&exactly, false, |seq, _| {
            count += usize::from(!expired.contains(&seq))
        })?;
        // Then again, in order, as each range has so many of them. What
        // arrives between is in the last.
        let mut ranges = Ranges::new(count, most);
        let mut from: Option<Vec<u8>> = None;
        loop {
            let done = self.read(|view| {
                let mut merge = Merge::new(
                    view,
                    view.t().terms,
                    exactly.spans.clone(),
                    false,
                    from.as_deref(),
                )?;
                let mut last = None;
                for _ in 0..COUNTED_AT_ONCE {
                    let Some(place) = merge.next()? else {
                        return Ok(true);
                    };
                    last = Some(place);
                    let seq = keys::seq_at_end(place);
                    if let Some(header) = view.header(seq)?.filter(|h| {
                        !expired.contains(&seq)
                            && exactly.left.iter().all(|c| c.decide(h) == Some(true))
                    }) {
                        ranges.push(header.updated, &header.id);
                    }
                }
                from = last.map(<[u8]>::to_vec);
                Ok(false)
            })?;
            if done {
                return Ok(ranges.finish());
            }
        }
    }
}

/// Puts records, given in order, in ranges.
struct Ranges {
    /// How many go in each, but for the last.
    each: usize,
    most: usize,
    count: usize,
    now: Option<(i64, i64, usize, Fingerprint)>,
    out: Vec<Value>,
}

impl Ranges {
    fn new(count: usize, most: usize) -> Ranges {
        Ranges {
            each: count.div_ceil(most).max(1),
            most,
            count: 0,
            now: None,
            out: Vec::new(),
        }
    }

    fn push(&mut self, at: i64, id: &[u8]) {
        // Records of one time are in one range.
        if self.out.len() + 1 < self.most
            && self
                .now
                .as_ref()
                .is_some_and(|(_, last, n, _)| *n >= self.each && *last != at)
        {
            self.cut();
        }
        let (_, last, n, fingerprint) = self
            .now
            .get_or_insert_with(|| (at, at, 0, Fingerprint::default()));
        *last = at;
        *n += 1;
        fingerprint.push(&keys::id_of(id));
        self.count += 1;
    }

    fn cut(&mut self) {
        if let Some((from, _, count, fingerprint)) = self.now.take() {
            let range = [
                ("from".to_owned(), time::timestamp(from).into()),
                ("count".to_owned(), Value::Integer(count as i64)),
                ("fingerprint".to_owned(), fingerprint.finish().into()),
            ];
            self.out.push(Object::from(range).into());
        }
    }

    fn finish(mut self) -> (usize, Vec<Value>) {
        self.cut();
        (self.count, self.out)
    }
}

#[cfg(test)]
mod random;
