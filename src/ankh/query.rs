//! Queries, pages, includes and counts (08).
//!
//! A filter's conditions that name values are looked up in the indexes; the
//! one with the fewest records is read, in the query's order where it can
//! be, and [`ankh::filter`] decides each record found. So what's here never
//! says what a query means: it only narrows, and orders. But most queries
//! say no more than who wrote something of what kind, or what it's about:
//! when the indexes and headers decide all that the filter says, that's
//! what goes, and records are sent as they're stored, without being read.
//!
//! Each answer is read in one transaction, bounded by how many records it
//! may read; counts, which the indexes answer, go on in another after a
//! while.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::Arc;

use ankh::filter::{Bound, Clause, Field, Filter, Meta, Op, Scalar, Subject, Values, texts};
use ankh::json::{Object, Value};
use ankh::key::NOBODY;
use ankh::kind::{Kind, Path};
use ankh::query::{Accept, CountBy, DEFAULT_LIMIT, Fields, Include, Limits, Query, Sort, SortBy};
use ankh::record::{Record, Text};
use ankh::sync::Fingerprint;
use ankh::time;
use ankh::uri::{self, Address, RecordUri};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use hashbrown::{HashMap, HashSet};

use super::keys::{self, Hash, IdKey, TAIL, scalar_bytes, term};
use super::store::{
    Fail, Header, Held, Order, Reads, Result, View, after, refuse, seek_before, seq_tail,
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
/// Or only up to this many, if something has less.
const FEW: usize = 64;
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

/// A page (08 §5).
#[derive(Debug)]
pub struct Page {
    /// It, in canonical form.
    pub json: Vec<u8>,
    /// How many records it has, but for those included.
    pub found: usize,
    pub next: Option<String>,
    /// When the first of its records expires.
    pub expires: Option<i64>,
    /// What tells it from what the same query finds another time: the
    /// records it has, and where it ends.
    pub tag: Vec<u8>,
}

/// A record that a query found, as the store has it. It's only read once
/// something of it is asked for that its header and its text don't tell.
#[derive(Debug, Clone)]
pub struct Hit<'t> {
    seq: u64,
    pub header: Header,
    text: Text<'t>,
    /// Its kind, if that's known without looking.
    kind: Option<Arc<Kind>>,
    held: OnceCell<Held>,
}

impl<'t> Hit<'t> {
    /// One that was read already.
    pub fn of(held: &'t Held) -> Hit<'t> {
        Hit {
            seq: held.seq,
            header: held.header,
            text: Text(held.record.canonical().as_bytes()),
            kind: Some(held.kind.clone()),
            held: OnceCell::from(held.clone()),
        }
    }

    /// The record, read.
    pub fn held(&self, view: &View) -> Result<&Held> {
        if let Some(held) = self.held.get() {
            return Ok(held);
        }
        view.spend(READ)?;
        let held = view.parse(self.seq, self.header, self.text)?;
        Ok(self.held.get_or_init(|| held))
    }

    /// The values it has at a path (08 §8).
    pub fn select(&self, view: &View, field: &Field) -> Result<Vec<Scalar>> {
        if self.held.get().is_none() {
            let look = || view.kind(self.text.kind());
            let values = match &self.kind {
                Some(kind) => self.text.select(kind, field),
                None => look().and_then(|kind| self.text.select(&kind, field)),
            };
            if let Some(values) = values {
                return Ok(values);
            }
        }
        Ok(View::select(self.held(view)?, field))
    }

    fn score(&self, view: &View, q: &Prepared) -> Result<i64> {
        if self.held.get().is_none()
            && let Some(search) = q.filter.text()
        {
            view.spend(SEEK)?;
            let kind = self.kind.clone().or_else(|| view.kind(self.text.kind()));
            if let Some(texts) = kind.and_then(|kind| self.text.texts(&kind)) {
                return Ok(search.score(&texts));
            }
        }
        Ok(View::score(self.held(view)?, q))
    }

    /// What to send of it (08 §6).
    pub fn shape(
        &self,
        view: &View,
        fields: Option<&Fields>,
        q: Option<&Prepared>,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.write(view, fields, q, &mut out)?;
        Ok(out)
    }

    fn write(
        &self,
        view: &View,
        fields: Option<&Fields>,
        q: Option<&Prepared>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        match fields {
            None => out.extend(self.text.0),
            Some(_) => out.extend(shape(self.held(view)?, fields, q).as_bytes()),
        }
        Ok(())
    }
}

/// What to send of a record (08 §6), in canonical form.
pub fn shape(held: &Held, fields: Option<&Fields>, q: Option<&Prepared>) -> String {
    let Some(fields) = fields else {
        return held.record.canonical().to_owned();
    };
    let meta = |m: &Meta| match (m, q) {
        (Meta::Score, Some(q)) => Some(Value::Integer(View::score(held, q))),
        _ => View::meta(held, m),
    };
    Value::from(fields.of(&held.record, &meta)).canonical()
}

/// A condition that every match meets, which an index may find, or a
/// record's header or text decide.
#[derive(Debug, Clone)]
pub(super) enum Cond<'q> {
    /// A value there is one of these.
    Any(&'q Field, Vec<&'q Scalar>),
    Range(&'q Field, &'q [(Bound, Scalar)]),
    Exists(&'q Field),
    Autocomplete(&'q Field, &'q [String]),
    /// One of its texts has this word.
    Word(&'q str),
    /// It matches one of these.
    Either(&'q [Filter]),
}

/// The conditions every match meets: the filter's own, and those of its
/// `$and`s. Whether that's all that the filter says.
pub(super) fn conditions<'q>(
    filter: &'q Filter,
    found: &'q [HashSet<Scalar>],
    out: &mut Vec<Cond<'q>>,
) -> bool {
    let mut all = true;
    for clause in &filter.0 {
        match clause {
            Clause::And(filters) => {
                for filter in filters {
                    all &= conditions(filter, found, out);
                }
            }
            Clause::Or(filters) => out.push(Cond::Either(filters)),
            Clause::Text(search) => {
                out.extend(search.required().map(Cond::Word));
                all &= search.is_by_words();
            }
            Clause::Unknown(_) => all = false,
            Clause::On(field, ops) => {
                for op in ops {
                    let cond = match op {
                        Op::Eq(v) => Cond::Any(field, vec![v]),
                        Op::In(Values::List(list)) => {
                            Cond::Any(field, list.values.iter().collect())
                        }
                        Op::In(Values::Found(n)) => {
                            Cond::Any(field, found.get(*n).into_iter().flatten().collect())
                        }
                        Op::Range(bounds) => Cond::Range(field, bounds),
                        Op::All(values) if !values.is_empty() => {
                            out.extend(values.iter().map(|v| Cond::Any(field, vec![v])));
                            continue;
                        }
                        // These ask for more than is looked up.
                        op => {
                            all = false;
                            match op {
                                Op::Only(list) => Cond::Any(field, list.values.iter().collect()),
                                Op::Exists(true) => Cond::Exists(field),
                                Op::Autocomplete(words) => Cond::Autocomplete(field, words),
                                _ => continue,
                            }
                        }
                    };
                    out.push(cond);
                }
            }
        }
    }
    all
}

/// A number that a record's header has of it, a time in milliseconds.
#[derive(Debug, Clone, Copy)]
enum Number {
    Published,
    Updated,
    Expires,
    Received,
    Bytes,
    Work,
    Seq,
}

impl Number {
    fn at(field: &Field) -> Option<Number> {
        match field {
            Field::Header("published") => Some(Number::Published),
            Field::Header("updated") => Some(Number::Updated),
            Field::Header("expires") => Some(Number::Expires),
            Field::Meta(Meta::Received) => Some(Number::Received),
            Field::Meta(Meta::Bytes) => Some(Number::Bytes),
            Field::Meta(Meta::Work(_)) => Some(Number::Work),
            Field::Meta(Meta::Seq) => Some(Number::Seq),
            _ => None,
        }
    }

    fn of(self, h: &Header, seq: u64) -> Option<i64> {
        match self {
            Number::Published => Some(h.published),
            Number::Updated => Some(h.updated),
            Number::Expires => h.expires,
            Number::Received => Some(h.received),
            Number::Bytes => Some(i64::from(h.bytes)),
            Number::Work => Some(i64::from(h.work)),
            Number::Seq => Some(seq as i64),
        }
    }

    /// A value that it's compared with, as such a number.
    fn value(self, v: &Scalar) -> Option<i64> {
        match (self, v) {
            (Number::Bytes | Number::Work | Number::Seq, v) => match v {
                Scalar::Integer(n) => Some(*n),
                _ => None,
            },
            (_, v) => v.as_str().map(time::millis),
        }
    }
}

/// A condition that a record's header decides, ready to.
#[derive(Debug, Clone)]
enum ByHeader {
    /// By the starts of hashes, which other kinds may have too, if someone
    /// looked for that long enough: what has none of these isn't a match,
    /// but what has one may not be either.
    Kind(Vec<[u8; 8]>),
    Any(Number, Vec<i64>),
    Within(Number, Vec<(Bound, i64)>),
    Has(Number),
    /// That it's its address's current version.
    Current,
    Never,
}

/// The most kinds that are told by their hashes.
const HASHED: usize = 8;

impl ByHeader {
    fn of(cond: &Cond) -> Option<ByHeader> {
        match cond {
            Cond::Any(Field::Header("kind"), values) if values.len() <= HASHED => {
                let values = values.iter().filter_map(|v| v.as_str());
                Some(ByHeader::Kind(values.map(keys::short).collect()))
            }
            Cond::Any(field, values) => {
                let number = Number::at(field)?;
                let values = values.iter().filter_map(|v| number.value(v));
                Some(ByHeader::Any(number, values.collect()))
            }
            Cond::Range(field, bounds) => {
                let number = Number::at(field)?;
                let bounds: Option<Vec<_>> = bounds
                    .iter()
                    .map(|(bound, v)| Some((*bound, number.value(v)?)))
                    .collect();
                Some(bounds.map_or(ByHeader::Never, |bounds| ByHeader::Within(number, bounds)))
            }
            Cond::Exists(field) => Number::at(field).map(ByHeader::Has),
            Cond::Autocomplete(..) | Cond::Word(_) | Cond::Either(_) => None,
        }
    }

    fn admits(&self, h: &Header, seq: u64) -> bool {
        match self {
            ByHeader::Kind(values) => values.contains(&h.kind),
            ByHeader::Any(number, values) => {
                number.of(h, seq).is_some_and(|own| values.contains(&own))
            }
            ByHeader::Within(number, bounds) => number.of(h, seq).is_some_and(|own| {
                bounds.iter().all(|(bound, v)| match bound {
                    Bound::Gt => own > *v,
                    Bound::Gte => own >= *v,
                    Bound::Lt => own < *v,
                    Bound::Lte => own <= *v,
                })
            }),
            ByHeader::Has(number) => number.of(h, seq).is_some(),
            ByHeader::Current => h.replaced.is_none(),
            ByHeader::Never => false,
        }
    }
}

/// A condition that a record's text decides, without reading the record: on
/// one of the members that say who or what.
#[derive(Debug)]
struct ByText<'q> {
    name: &'static str,
    values: Among<'q>,
}

/// Strings to look for one in.
#[derive(Debug)]
enum Among<'q> {
    Few(Vec<&'q str>),
    Many(HashSet<&'q str>),
}

impl<'q> ByText<'q> {
    fn of(cond: &Cond<'q>) -> Option<ByText<'q>> {
        let Cond::Any(
            Field::Header(name @ ("id" | "author" | "key" | "kind" | "slot" | "client" | "source")),
            values,
        ) = cond
        else {
            return None;
        };
        let strings = values.iter().filter_map(|v| v.as_str());
        Some(ByText {
            name,
            values: if values.len() <= 8 {
                Among::Few(strings.collect())
            } else {
                Among::Many(strings.collect())
            },
        })
    }

    fn admits(&self, text: Text) -> bool {
        text.string(self.name)
            .is_some_and(|own| match &self.values {
                Among::Few(values) => values.contains(&&*own),
                Among::Many(values) => values.contains(&*own),
            })
    }
}

/// Some stretches of an index, each of the keys that start with a prefix, and
/// go on with something from `lo` on, and before `hi`, if there's one.
#[derive(Debug, Clone)]
struct Spans {
    db: Db,
    prefixes: Vec<Vec<u8>>,
    lo: Vec<u8>,
    hi: Option<Vec<u8>>,
}

impl Spans {
    fn len(&self) -> usize {
        self.prefixes.len()
    }

    /// The first key that one may have.
    fn start(&self, i: usize) -> Vec<u8> {
        [&self.prefixes[i][..], &self.lo].concat()
    }

    /// The first after all that it may have.
    fn end(&self, i: usize) -> Vec<u8> {
        match &self.hi {
            Some(hi) => [&self.prefixes[i][..], hi].concat(),
            None => after(&self.prefixes[i]),
        }
    }

    /// What comes after the prefix in a key, if that's one of a stretch's:
    /// its place in the index's order.
    fn place<'k>(&self, i: usize, key: &'k [u8]) -> Option<&'k [u8]> {
        let place = key.strip_prefix(&self.prefixes[i][..])?;
        let before_end = self.hi.as_ref().is_none_or(|hi| place < &hi[..]);
        (place >= &self.lo[..] && before_end).then_some(place)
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
    /// Whether it's what's always there to read by.
    always: bool,
}

/// Of some candidates, those that there may be least to read by, which is
/// never one that finds all that another does. `any_kind` says that what's
/// always there finds every record.
fn narrowest(all: Vec<Candidate>, any_kind: bool) -> Vec<Candidate> {
    let is_within = |this: &Candidate, other: &Candidate| {
        let covers =
            !other.covers.is_empty() && other.covers.iter().all(|i| this.covers.contains(i));
        !this.several && (covers || (any_kind && other.always))
    };
    // Words, of which there may be many, can't be read in any order but one,
    // so they don't do instead of others.
    let (mut words, others): (Vec<_>, Vec<_>) = all.into_iter().partition(|c| c.words);
    let mut out = Vec::<Candidate>::with_capacity(others.len());
    for candidate in others {
        if !out.iter().any(|other| is_within(other, &candidate)) {
            out.retain(|other| !is_within(&candidate, other));
            out.push(candidate);
        }
    }
    words.extend(out);
    words
}

/// The condition on what kind a record is, if there's one and no more.
fn one_kind(conds: &[Cond]) -> Option<usize> {
    let mut found =
        (0..conds.len()).filter(|i| matches!(conds[*i], Cond::Any(Field::Header("kind"), _)));
    found.next().filter(|_| found.next().is_none())
}

/// What to read a query by, and the order of the places that the keys there
/// end with.
struct Way {
    spans: Spans,
    order: Order,
    /// The candidate that it's for.
    by: Option<usize>,
}

/// How a query is read.
enum Plan {
    /// These records, in any order.
    These(Vec<u64>),
    /// What's in some stretches of an index, in the query's order.
    InOrder(Spans),
    /// All that's in some stretches, to be sorted, whose entries end with
    /// their places in this order.
    All(Spans, Order),
}

/// What tells whether a record is a match without reading it.
#[derive(Default)]
struct Checks<'q> {
    header: Vec<ByHeader>,
    text: Vec<ByText<'q>>,
    /// A match has one of each of these, by the indexes.
    terms: Vec<Vec<Hash>>,
    /// Whether what passes all of these is a match. If not, the filter
    /// decides.
    decide: bool,
    /// Whether that's only so of kinds that anyone may find (08 §12), and
    /// what's found may be of others.
    any_kind: bool,
    /// What every match is, if the query names one kind.
    kind: Option<Arc<Kind>>,
}

impl<'q> Checks<'q> {
    /// Those of some conditions, but for what where a record is found
    /// decides. `all` says whether that's all that's asked.
    fn of(conds: &[Cond<'q>], covers: &[usize], all: bool) -> Checks<'q> {
        let mut out = Checks {
            decide: all,
            ..Checks::default()
        };
        for (i, cond) in conds.iter().enumerate() {
            if covers.contains(&i) {
                continue;
            }
            let header = ByHeader::of(cond);
            let exact = header
                .as_ref()
                .is_some_and(|h| !matches!(h, ByHeader::Kind(_)));
            out.header.extend(header);
            if !exact {
                match ByText::of(cond) {
                    Some(text) => out.text.push(text),
                    None => out.decide = false,
                }
            }
        }
        out
    }
}

/// How many terms looking for one of them is still quicker than reading the
/// record.
const LOOKED_FOR: usize = 4;

// What an answer takes, in about as many thousand instructions, for those
// that have to be quick: see [`View::spend`].
/// To look for a place in an index, or to get a record and look at its
/// header and its text.
const SEEK: usize = 2;
/// To make a term, and look for its records.
const TERM: usize = 3;
/// To read a record.
const READ: usize = 20;
/// So many entries of an index, one after another, take as long as one of
/// these.
const ENTRIES: usize = 32;

/// The places that a page is read from, in order.
enum Places<'t> {
    Merged(Merge<'t>),
    Sorted(std::vec::IntoIter<&'t [u8]>),
}

impl<'t> Places<'t> {
    fn next(&mut self, view: &View<'t, '_>) -> lmdb::Result<Option<&'t [u8]>> {
        match self {
            Places::Merged(merge) => merge.next(view),
            Places::Sorted(places) => Ok(places.next()),
        }
    }
}

/// Reads several stretches of an index as one, in order. Of each entry, it
/// gives its place in the order, and each only once.
struct Merge<'t> {
    spans: Spans,
    /// Where each of them is. Most, of all whom someone follows say, have
    /// nothing that gets read, and need no cursor of their own.
    runs: Vec<(&'t [u8], Option<Cursor<'t>>)>,
    heap: BinaryHeap<Next<'t>>,
    descending: bool,
    last: Option<&'t [u8]>,
    /// The stretch that the last was of, until the one after it is read.
    read: Option<usize>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Next<'t> {
    Up(Reverse<&'t [u8]>, usize),
    Down(&'t [u8], usize),
}

impl<'t> Merge<'t> {
    fn new(
        view: &View<'t, '_>,
        spans: Spans,
        descending: bool,
        from: Option<&[u8]>,
    ) -> lmdb::Result<Merge<'t>> {
        let mut cursor = view.txn.cursor(spans.db)?;
        let mut out = Merge {
            runs: (0..spans.len()).map(|_| (&[][..], None)).collect(),
            heap: BinaryHeap::with_capacity(spans.len()),
            spans,
            descending,
            last: None,
            read: None,
        };
        for i in 0..out.runs.len() {
            let from = from.map(|from| [&out.spans.prefixes[i][..], from].concat());
            let entry = if descending {
                let end = out.spans.end(i);
                let end = from
                    .filter(|from| *from < end || end.is_empty())
                    .unwrap_or(end);
                if end.is_empty() {
                    cursor.last()?
                } else {
                    seek_before(&mut cursor, &end)?
                }
            } else {
                let start = out.spans.start(i);
                match from.filter(|from| *from >= start) {
                    None => cursor.set_range(&start)?,
                    Some(from) => match cursor.set_range(&from)? {
                        Some((key, _)) if key == from => cursor.next()?,
                        entry => entry,
                    },
                }
            };
            out.offer(i, entry.map(|(key, _)| key));
        }
        if let [(_, own)] = &mut out.runs[..] {
            *own = Some(cursor);
        }
        Ok(out)
    }

    fn offer(&mut self, run: usize, key: Option<&'t [u8]>) {
        if let Some(key) = key
            && let Some(place) = self.spans.place(run, key)
        {
            self.runs[run].0 = key;
            self.heap.push(if self.descending {
                Next::Down(place, run)
            } else {
                Next::Up(Reverse(place), run)
            });
        }
    }

    fn next(&mut self, view: &View<'t, '_>) -> lmdb::Result<Option<&'t [u8]>> {
        loop {
            if let Some(run) = self.read.take() {
                let (key, own) = &mut self.runs[run];
                let cursor = match own {
                    Some(cursor) => cursor,
                    None => {
                        let mut cursor = view.txn.cursor(self.spans.db)?;
                        cursor.set_range(key)?;
                        own.insert(cursor)
                    }
                };
                let entry = if self.descending {
                    cursor.prev()?
                } else {
                    cursor.next()?
                };
                self.offer(run, entry.map(|(key, _)| key));
            }
            let (place, run) = match self.heap.pop() {
                Some(Next::Up(Reverse(place), run) | Next::Down(place, run)) => (place, run),
                None => return Ok(None),
            };
            self.read = Some(run);
            if self.last != Some(place) {
                self.last = Some(place);
                return Ok(Some(place));
            }
        }
    }
}

/// Records found, in order, each with its place there.
struct Found<'t> {
    hits: Vec<(Hit<'t>, Cow<'t, [u8]>)>,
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
    fn place(&self, hit: &Hit, q: &Prepared) -> Result<Vec<u8>> {
        let tail = |order: Order| order.tail(&hit.header, hit.seq);
        let mut out = match &q.sort.by {
            SortBy::Published => Vec::new(),
            SortBy::Updated => return Ok(tail(Order::Updated).to_vec()),
            SortBy::Seq => return Ok(tail(Order::Seq).to_vec()),
            SortBy::Score => hit.score(self, q)?.to_be_bytes().to_vec(),
            SortBy::Body(path) => hit
                .select(self, &Field::Body(path.clone()))?
                .first()
                .and_then(keys::sorted_value)
                .unwrap_or_default(),
        };
        out.extend(tail(Order::Published));
        Ok(out)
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
    fn named_in<'q>(&self, conds: &[Cond<'q>]) -> Option<HashSet<&'q str>> {
        conds.iter().find_map(|cond| match cond {
            Cond::Any(Field::Header("kind"), values) => {
                Some(values.iter().filter_map(|v| v.as_str()).collect())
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

    /// The records that a filter names one by one, by id, URI or address,
    /// and the conditions that decides.
    fn these(
        &self,
        q: &Prepared,
        conds: &[Cond],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Option<(Vec<u64>, Vec<usize>)>> {
        let any = |field: &Field| {
            conds.iter().enumerate().find_map(|(i, c)| match c {
                Cond::Any(f, values) if *f == field => Some((i, &values[..])),
                _ => None,
            })
        };
        let strings = |field: &Field| {
            any(field).map(|(i, values)| {
                let values = values.iter().filter_map(|v| v.as_str());
                (i, values.collect::<Vec<_>>())
            })
        };
        let at = |address: &str, out: &mut Vec<u64>| -> Result<()> {
            self.spend(SEEK)?;
            if q.all_versions {
                out.extend(self.versions(address)?)
            } else {
                out.extend(self.current_seq(address)?)
            }
            Ok(())
        };
        let (mut out, mut covers) = (Vec::new(), Vec::new());
        if let Some((i, ids)) = strings(&Field::Header("id")) {
            covers.push(i);
            for id in ids {
                self.spend(SEEK)?;
                out.extend(self.seq_of(id)?);
            }
        } else if let Some((_, uris)) = strings(&Field::Meta(Meta::Uri)) {
            for uri in uris {
                if let Some(record) = RecordUri::parse(uri) {
                    self.spend(SEEK)?;
                    out.extend(self.seq_of(&record.id)?);
                } else if Address::parse(uri).is_some() {
                    at(uri, &mut out)?;
                }
            }
        } else {
            let (Some((i, authors)), Some(kinds)) = (strings(&Field::Header("author")), kinds)
            else {
                return Ok(None);
            };
            covers.push(i);
            covers.extend(one_kind(conds));
            let named = strings(&Field::Header("slot"));
            covers.extend(named.iter().map(|(i, _)| *i));
            let mut addresses = HashSet::new();
            for kind in kinds {
                if !kind.is_addressable() {
                    // It has none: what of it matches is found otherwise.
                    return Ok(None);
                }
                if addresses.len() + authors.len() > MAX_RUNS {
                    return Ok(None);
                }
                for author in &authors {
                    let slots = match &named {
                        Some((_, slots)) => slots.iter().map(|s| (*s).to_owned()).collect(),
                        None => match slots_from(kind, author, &any) {
                            Some((slots, from)) => {
                                // Another kind's are made from something else.
                                if kinds.len() == 1 {
                                    covers.extend(from);
                                }
                                slots
                            }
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
        Ok(Some((out, covers)))
    }

    /// The terms that a query could be read by: each candidate has some that
    /// every match has one of.
    fn candidates(
        &self,
        q: &Prepared,
        conds: &[Cond],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Vec<Candidate>> {
        let mut out = self.candidates_by(conds, kinds)?;
        for (i, cond) in conds.iter().enumerate() {
            if let Cond::Either(filters) = cond
                && let Some(candidate) = self.either(q, i, filters, kinds)?
            {
                // Before what's always there, which is last.
                out.insert(out.len() - 1, candidate);
            }
        }
        Ok(narrowest(out, kinds.is_none()))
    }

    /// The terms that an `$or`, the `i`th of a query's conditions, could be
    /// read by: those of each of its filters. `kinds` are those that the
    /// whole query names.
    fn either(
        &self,
        q: &Prepared,
        i: usize,
        filters: &[Filter],
        kinds: Option<&[Arc<Kind>]>,
    ) -> Result<Option<Candidate>> {
        let mut out = Candidate {
            terms: Vec::new(),
            words: false,
            // Unless one of them asks for more than its terms say.
            covers: vec![i],
            several: true,
            always: false,
        };
        for filter in filters {
            let mut conds = Vec::new();
            let all = conditions(filter, &q.found, &mut conds);
            let own = self.named_in(&conds);
            let kinds: Option<Vec<Arc<Kind>>> = match (kinds, own) {
                (Some(kinds), Some(own)) => {
                    let both = kinds.iter().filter(|k| own.contains(k.id()));
                    Some(both.cloned().collect())
                }
                (Some(kinds), None) => Some(kinds.to_vec()),
                (None, Some(own)) => Some(self.listed(own)),
                (None, None) => None,
            };
            let candidates = self.candidates_by(&conds, kinds.as_deref())?;
            let mut candidates = narrowest(candidates, kinds.is_none());
            let best = if candidates.len() == 1 {
                0
            } else {
                let ways: Vec<Way> = candidates
                    .iter()
                    .map(|c| self.way(q, &[], c, Order::Published))
                    .collect();
                self.least(&ways, usize::MAX)?.map_or(0, |(i, _)| i)
            };
            let Candidate { terms, covers, .. } = candidates.swap_remove(best);
            if !all || (0..conds.len()).any(|i| !covers.contains(&i)) {
                out.covers.clear();
            }
            out.terms.extend(terms);
            if out.terms.len() > MAX_RUNS {
                return Ok(None);
            }
        }
        Ok(Some(out))
    }

    fn candidates_by(&self, conds: &[Cond], kinds: Option<&[Arc<Kind>]>) -> Result<Vec<Candidate>> {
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
        let mut out: Vec<Candidate> = Vec::new();
        let kind = one_kind(conds);
        // For each of some values, in each of those places.
        let of_each = |name: &'static str, values: &[&Scalar], covers: usize, several: bool| {
            let values = || values.iter().filter_map(|v| v.as_str());
            let terms = places
                .iter()
                .flat_map(|p| values().map(move |v| term(*p, name, v.as_bytes())));
            self.candidate(
                places.len() * values().count(),
                terms,
                vec![covers],
                several,
            )
        };
        for (i, cond) in conds.iter().enumerate() {
            out.push(match cond {
                Cond::Any(Field::Header("author"), authors)
                    if kinds.is_some_and(|k| k.len() * authors.len() <= MAX_RUNS) =>
                {
                    let kinds = kinds.unwrap_or_default();
                    let authors = || authors.iter().filter_map(|v| v.as_str());
                    let terms = kinds
                        .iter()
                        .flat_map(|k| authors().map(|a| keys::author_kind(a, k.id())));
                    let covers = kind.into_iter().chain([i]).collect();
                    self.candidate(kinds.len() * authors().count(), terms, covers, false)?
                }
                Cond::Any(
                    Field::Header(name @ ("author" | "key" | "slot" | "client" | "source")),
                    values,
                ) if values.len() * places.len() <= MAX_RUNS => of_each(name, values, i, false)?,
                Cond::Any(Field::Meta(Meta::Deletes), values)
                    if values.len() * places.len() <= MAX_RUNS =>
                {
                    of_each(keys::DELETES, values, i, values.len() > 1)?
                }
                Cond::Exists(Field::Meta(Meta::Deletes)) => {
                    let terms = places.iter().map(|p| term(*p, keys::DELETES_ANY, b""));
                    self.candidate(places.len(), terms, vec![i], false)?
                }
                Cond::Any(Field::Body(path), values) => {
                    // Those of kinds that don't index the path match nothing (08 §2.1).
                    let kinds = self.indexing(kinds, path, "exact")?;
                    let many = kinds.len() * values.len();
                    if many > MAX_RUNS {
                        continue;
                    }
                    let bytes: Vec<_> = values.iter().map(|v| scalar_bytes(v)).collect();
                    let terms = kinds
                        .iter()
                        .flat_map(|k| bytes.iter().map(|v| term(Some(k.id()), path, v)));
                    let covers = kind.into_iter().chain([i]).collect();
                    self.candidate(many, terms, covers, values.len() > 1)?
                }
                Cond::Word(word) if places.len() <= MAX_RUNS => {
                    let terms = places.iter().map(|p| term(*p, keys::TEXT, word.as_bytes()));
                    Candidate {
                        words: true,
                        ..self.candidate(places.len(), terms, vec![i], false)?
                    }
                }
                _ => continue,
            });
        }
        // What's always there to read by.
        let all = [term(None, keys::ALL, b"")];
        let by_kind = kinds.into_iter().flatten();
        let by_kind = by_kind.map(|k| term(None, "kind", k.id().as_bytes()));
        let covers = kind.into_iter().collect();
        let candidate = match kinds {
            Some(kinds) => self.candidate(kinds.len(), by_kind, covers, false)?,
            None => self.candidate(1, all.into_iter(), covers, false)?,
        };
        out.push(Candidate {
            always: true,
            ..candidate
        });
        Ok(out)
    }

    /// One that has so many terms.
    fn candidate(
        &self,
        many: usize,
        terms: impl Iterator<Item = Hash>,
        covers: Vec<usize>,
        several: bool,
    ) -> Result<Candidate> {
        self.spend(many * TERM)?;
        let mut all = Vec::with_capacity(many);
        all.extend(terms);
        Ok(Candidate {
            terms: all,
            words: false,
            covers,
            several,
            always: false,
        })
    }

    /// Those of a query's kinds, or else of all that needn't be named, that
    /// index a path so.
    fn indexing(
        &self,
        kinds: Option<&[Arc<Kind>]>,
        path: &str,
        mode: &str,
    ) -> Result<Vec<Arc<Kind>>> {
        Ok(match kinds {
            Some(kinds) => {
                let kinds = kinds.iter().filter(|k| k.is_indexed(path, mode));
                kinds.cloned().collect()
            }
            None => self.kinds_with(path, mode, MAX_RUNS)?,
        })
    }

    /// Where a candidate's records are, in an order, as far as conditions
    /// bound that.
    fn way(&self, q: &Prepared, conds: &[Cond], candidate: &Candidate, order: Order) -> Way {
        let (lo, hi) = bounds_of(conds, order);
        let old: &[bool] = if q.all_versions {
            &[false, true]
        } else {
            &[false]
        };
        let mut terms = candidate.terms.clone();
        terms.sort_unstable();
        terms.dedup();
        let prefixes = terms
            .iter()
            .flat_map(|term| old.iter().map(move |old| order.prefix(*old, term)));
        Way {
            spans: Spans {
                db: self.t().terms,
                prefixes: prefixes.collect(),
                lo,
                hi,
            },
            order,
            by: None,
        }
    }

    /// Where records are by what some kinds have at a path, in its values'
    /// order: those that start with `value`, and then are between `bounds`.
    fn by_value(
        &self,
        q: &Prepared,
        kinds: &[Arc<Kind>],
        path: &str,
        mode: &str,
        value: &[u8],
        (lo, hi): (Vec<u8>, Option<Vec<u8>>),
    ) -> Spans {
        let old: &[u8] = if q.all_versions { &[0, 1] } else { &[0] };
        let prefixes = kinds.iter().flat_map(|kind| {
            let field = keys::sorted_field(kind.id(), path, mode);
            old.iter()
                .map(move |old| [&[*old][..], &field, value].concat())
        });
        Spans {
            db: self.t().sorted,
            prefixes: prefixes.collect(),
            lo,
            hi,
        }
    }

    /// About how many entries some stretches have, if that's less than
    /// `most`. Of one with more than `ENOUGH`, that many are counted, and the
    /// rest go by how much of its time those take up.
    fn estimate(&self, way: &Way, most: usize) -> Result<usize> {
        const SAMPLE: usize = 16;
        let spans = &way.spans;
        let step = spans.len().div_ceil(SAMPLE).max(1);
        let samples = spans.len().div_ceil(step);
        // As many in the samples as say that there are `most` in all.
        let most_here = most.saturating_mul(samples).div_ceil(spans.len().max(1));
        let mut count = 0;
        let mut cursor = self.txn.cursor(spans.db)?;
        for i in (0..spans.len()).step_by(step) {
            let enough = ENOUGH.min(most_here - count);
            let end = spans.end(i);
            let mut entry = cursor.set_range(&spans.start(i))?;
            let first = entry.map(|(key, _)| key);
            let mut n = 0;
            while let Some((key, _)) = entry
                && (key < &end[..] || end.is_empty())
                && n < enough
            {
                n += 1;
                entry = cursor.next()?;
            }
            self.spend(SEEK + n / ENTRIES)?;
            if n == ENOUGH
                && spans.db == self.t().terms
                && let (Some(first), Some((here, _))) = (first, entry)
                && here.starts_with(&spans.prefixes[i])
                && let Some((last, _)) = seek_before(&mut cursor, &end)?
            {
                let at = |key: &[u8]| when(&key[key.len() - TAIL..]);
                let (first, here, last) = (at(first), at(here), at(last));
                let share = (here - first) / (last - first).max(1.0);
                n = (n as f64 / share.clamp(1e-6, 1.0)) as usize;
            }
            count += n;
            if count >= most_here {
                return Ok(most);
            }
        }
        Ok((count * spans.len()).checked_div(samples).unwrap_or(0))
    }

    /// Which of some ways has the least to read, if that's less than `most`,
    /// and about how much that is.
    fn least(&self, ways: &[Way], most: usize) -> Result<Option<(usize, usize)>> {
        let mut best = None;
        // Most often one has few, which is soon told.
        for most in [most.min(FEW), most] {
            for (i, way) in ways.iter().enumerate() {
                let least = best.map_or(most, |(_, n)| n);
                let n = self.estimate(way, least)?;
                if n < least {
                    best = Some((i, n));
                }
            }
            if best.is_some() {
                break;
            }
        }
        Ok(best)
    }

    /// How to read what a query finds, and what to check of each record
    /// before it's read.
    fn plan<'q>(&self, q: &'q Prepared) -> Result<(Plan, Checks<'q>)> {
        let mut conds = Vec::new();
        let all = conditions(&q.filter, &q.found, &mut conds);
        let kinds = self.named(q, &conds);
        let kinds = kinds.as_deref();
        let one = kinds.filter(|k| k.len() == 1).map(|k| k[0].clone());
        let by_time = match &q.sort.by {
            SortBy::Published => Some(Order::Published),
            SortBy::Updated => Some(Order::Updated),
            SortBy::Seq => Some(Order::Seq),
            SortBy::Score | SortBy::Body(_) => None,
        };
        // What else there is to being a match: that whoever asks takes it
        // and may read it, and that it has what it's sorted by.
        let all = all
            && q.accept == Accept::default()
            && !matches!(q.sort.by, SortBy::Body(_))
            && !kinds.into_iter().flatten().any(|k| keys::is_hidden(k));
        if let Some((these, covers)) = self.these(q, &conds, kinds)? {
            let mut checks = Checks::of(&conds, &covers, all);
            if !q.all_versions {
                checks.header.push(ByHeader::Current);
            }
            checks.any_kind = kinds.is_none();
            checks.kind = one;
            return Ok((Plan::These(these), checks));
        }
        let candidates = self.candidates(q, &conds, kinds)?;
        // Those in the query's order, and those of which everything has to
        // be read first.
        let (mut ordered, mut whole) = (Vec::new(), Vec::new());
        for (i, candidate) in candidates.iter().enumerate() {
            for order in Order::EACH {
                let in_order = by_time == Some(order);
                let is_useful = if candidate.words {
                    order == Order::Published
                } else {
                    in_order
                        || (by_time.is_none() && order == Order::Published)
                        || is_bound(&conds, order)
                };
                if is_useful {
                    let way = Way {
                        by: Some(i),
                        ..self.way(q, &conds, candidate, order)
                    };
                    if in_order { &mut ordered } else { &mut whole }.push(way);
                }
            }
        }
        for cond in &conds {
            // The last word may only have been started. That they're in a
            // row is for the filter to check.
            if let Cond::Autocomplete(Field::Body(path), words) = cond
                && let Some((last, before)) = words.split_last()
            {
                let kinds = self.indexing(kinds, path, "autocomplete")?;
                let before = before.iter().map(|w| keys::sorted_str(w, true));
                for word in before.chain([keys::sorted_str(last, false)]) {
                    let any = (Vec::new(), None);
                    whole.push(Way {
                        spans: self.by_value(q, &kinds, path, "autocomplete", &word, any),
                        order: Order::Published,
                        by: None,
                    });
                }
            }
        }
        let (plan, by) = if let SortBy::Body(path) = &q.sort.by {
            if let Some((i, _)) = self.least(&whole, ENOUGH)? {
                let way = whole.swap_remove(i);
                (Plan::All(way.spans, way.order), way.by)
            } else {
                let kinds = self.indexing(kinds, path, "sort")?;
                let bounds = values_bounds(&conds, path);
                let spans = self.by_value(q, &kinds, path, "sort", b"", bounds);
                (Plan::InOrder(spans), None)
            }
        } else {
            let first = match (ordered.len(), whole.is_empty()) {
                (0, _) => None,
                (1, true) => Some((0, usize::MAX)),
                _ => self.least(&ordered, usize::MAX)?,
            };
            // If not in order, there have to be few.
            let most = first.map_or(usize::MAX, |(_, n)| n.min(ENOUGH));
            let whole_first = match whole.len() {
                0 => None,
                1 if first.is_none() => Some((0, 0)),
                _ => self.least(&whole, most)?,
            };
            match (whole_first, first) {
                (Some((i, _)), _) => {
                    let way = whole.swap_remove(i);
                    (Plan::All(way.spans, way.order), way.by)
                }
                (None, Some((i, _))) => {
                    let way = ordered.swap_remove(i);
                    (Plan::InOrder(way.spans), way.by)
                }
                (None, None) => (Plan::These(Vec::new()), None),
            }
        };
        // The others are looked for, where that's quicker than reading a
        // record, unless its header or its text tells as much.
        let mut covers = by.map_or(Vec::new(), |i| candidates[i].covers.clone());
        let mut terms = Vec::new();
        for (i, candidate) in candidates.into_iter().enumerate() {
            let told = |i: &usize| {
                covers.contains(i)
                    || matches!(conds[*i], Cond::Any(Field::Header("author" | "kind"), _))
            };
            if Some(i) != by
                && !candidate.always
                && candidate.terms.len() <= LOOKED_FOR
                && (candidate.covers.is_empty() || !candidate.covers.iter().all(told))
            {
                covers.extend(candidate.covers);
                terms.push(candidate.terms);
            }
        }
        let mut checks = Checks::of(&conds, &covers, all);
        checks.terms = terms;
        checks.kind = one;
        Ok((plan, checks))
    }

    // Reading.

    /// A record's header and its text, unless what's checked of it without
    /// reading it says that it isn't a match.
    fn peek(&self, seq: u64, checks: &Checks) -> Result<Option<(Header, Text<'t>)>> {
        let Some(value) = self.txn.get(self.t().records, &seq.to_be_bytes())? else {
            return Ok(None);
        };
        let (header, text) = Header::decode(value)?;
        let text = Text(text);
        let passes = checks.header.iter().all(|c| c.admits(&header, seq))
            && checks.text.iter().all(|c| c.admits(text))
            && self.has_terms(&header, seq, &checks.terms)?;
        Ok(passes.then_some((header, text)))
    }

    /// Find one record, unless it isn't a match.
    fn look(
        &self,
        seq: u64,
        q: &Prepared,
        checks: &Checks,
        read: &mut Read,
    ) -> Result<Option<Hit<'t>>> {
        self.spend(SEEK)?;
        let found = self.peek(seq, checks)?;
        let Some((header, text)) = found.filter(|(header, _)| !header.is_expired(self.now)) else {
            read.passed += 1;
            return Ok(None);
        };
        read.records += 1;
        crate::capture::examined(1);
        let hit = Hit {
            seq,
            header,
            text,
            kind: checks.kind.clone(),
            held: OnceCell::new(),
        };
        let decided = checks.decide
            && (!checks.any_kind || self.kind(text.kind()).is_some_and(|k| !keys::is_hidden(&k)));
        let is_match = decided || View::admits(self.now, hit.held(self)?, q);
        Ok(is_match.then_some(hit))
    }

    /// Whether the indexes have a record by one of each of these terms.
    fn has_terms(&self, header: &Header, seq: u64, each: &[Vec<Hash>]) -> Result<bool> {
        let tail = Order::Published.tail(header, seq);
        for terms in each {
            let mut has = false;
            for term in terms {
                self.spend(SEEK)?;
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
    ) -> Result<Vec<Hit<'t>>> {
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
            Plan::InOrder(spans) | Plan::All(spans, _) => {
                let one = spans.len() == 1;
                let mut seen = HashSet::new();
                let mut cursor = self.txn.cursor(spans.db)?;
                for i in 0..spans.len() {
                    let end = spans.end(i);
                    let mut entry = cursor.set_range(&spans.start(i))?;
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

    fn read_all(&self, q: &Prepared, bounds: &Bounds) -> Result<Vec<Hit<'t>>> {
        let (plan, checks) = self.plan(q)?;
        self.all_of(plan, q, &checks, bounds)
    }

    /// The places in some stretches of an index, sorted, those after `from`,
    /// each once.
    fn sorted(
        &self,
        spans: &Spans,
        descending: bool,
        from: Option<&[u8]>,
    ) -> Result<Vec<&'t [u8]>> {
        let mut out = Vec::new();
        let mut cursor = self.txn.cursor(spans.db)?;
        for i in 0..spans.len() {
            let end = spans.end(i);
            let before = out.len();
            let mut entry = cursor.set_range(&spans.start(i))?;
            while let Some((key, _)) = entry.filter(|(key, _)| *key < &end[..] || end.is_empty()) {
                let place = &key[key.len() - TAIL..];
                if from.is_none_or(|from| (place < from) == descending && place != from) {
                    out.push(place);
                }
                entry = cursor.next()?;
            }
            self.spend((out.len() - before) / ENTRIES)?;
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
    ) -> Result<Found<'t>> {
        // Whether each author had their one match (08 §5.1).
        let mut had: HashSet<&str> = [NOBODY].into();
        let descending = q.sort.descending;
        let (plan, checks) = self.plan(q)?;
        let mut places = match plan {
            Plan::InOrder(spans) => Places::Merged(Merge::new(self, spans, descending, from)?),
            // The index says the order, so no more are read than are sent.
            Plan::All(spans, Order::Published) if q.sort.by == SortBy::Published => {
                Places::Sorted(self.sorted(&spans, descending, from)?.into_iter())
            }
            plan => {
                let mut hits: Vec<(Hit, Cow<[u8]>)> = Vec::new();
                for hit in self.all_of(plan, q, &checks, bounds)? {
                    let place = self.place(&hit, q)?;
                    hits.push((hit, Cow::Owned(place)));
                }
                hits.sort_unstable_by(
                    |(_, a), (_, b)| {
                        if descending { b.cmp(a) } else { a.cmp(b) }
                    },
                );
                if distinct {
                    hits.retain(|(hit, _)| had.insert(hit.text.author()));
                }
                if let Some(from) = from {
                    hits.retain(|(_, place)| {
                        (place[..] < *from) == descending && place[..] != *from
                    });
                }
                let more = hits.len() > limit;
                hits.truncate(limit);
                let last = hits.last().filter(|_| more);
                let next = last.map(|(_, place)| place.to_vec());
                return Ok(Found { hits, next });
            }
        };
        let mut read = Read::default();
        let mut found = Found {
            hits: Vec::new(),
            next: None,
        };
        let mut last: Option<&[u8]> = None;
        while let Some(place) = places.next(self)? {
            if read.count() >= bounds.page {
                found.next = last.map(<[u8]>::to_vec);
                break;
            }
            let before = last.replace(place);
            let Some(hit) = self.look(keys::seq_at_end(place), q, &checks, &mut read)? else {
                continue;
            };
            if distinct {
                let author = hit.text.author();
                if had.contains(author) {
                    continue;
                }
                // Only a match before this page has to be looked for.
                let earlier = match from {
                    Some(from) => self.precedes(author, q, from, bounds, &mut read)?,
                    None => false,
                };
                had.insert(author);
                if earlier {
                    continue;
                }
            }
            if found.hits.len() == limit {
                // With distinct, after the last read, so that the next page
                // doesn't read again what this one passed over.
                let sent = found.hits.last().map(|(_, place)| place.to_vec());
                found.next = if distinct {
                    before.map(<[u8]>::to_vec)
                } else {
                    sent
                };
                break;
            }
            found.hits.push((hit, Cow::Borrowed(place)));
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
            Plan::InOrder(spans) => {
                let mut merge = Merge::new(self, spans, q.sort.descending, None)?;
                let start = read.count();
                while let Some(at) = merge.next(self)?.filter(|at| earlier(at)) {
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
            plan => {
                for hit in self.all_of(plan, &q, &checks, bounds)? {
                    if earlier(&self.place(&hit, &q)?) {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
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
            for hit in self.read_all(&q, bounds)? {
                until = hit.header.expires.into_iter().chain(until).min();
                set.extend(hit.select(self, &subquery.select)?);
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
        from: &[&Hit],
        ready: &Ready,
        first: usize,
        seen: &mut HashSet<IdKey>,
        values: &mut dyn FnMut(usize, Vec<Scalar>) -> Vec<Scalar>,
        bounds: &Bounds,
    ) -> Result<(Vec<(usize, Hit<'t>)>, bool)> {
        let mut out: Vec<(usize, Hit<'t>)> = Vec::new();
        let mut over = false;
        for (i, (include, prepared)) in ready.includes.iter().enumerate().skip(first) {
            let mut wanted: Vec<Scalar> = Vec::new();
            for hit in from {
                wanted.extend(hit.select(self, &include.select)?);
            }
            for (_, hit) in &out {
                wanted.extend(hit.select(self, &include.select)?);
            }
            let mut once = HashSet::new();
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
            let mut found = Vec::new();
            for hit in self.read_all(&q, bounds)? {
                found.push((self.place(&hit, &q)?, hit));
            }
            found.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
            for (_, hit) in found {
                if seen.contains(&hit.header.id) {
                    continue;
                }
                if out.len() >= bounds.limits.included {
                    over = true;
                    break;
                }
                seen.insert(hit.header.id);
                out.push((i, hit));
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
        let Found { mut hits, mut next } =
            self.find(&ready.query, query.distinct, limit, from.as_deref(), bounds)?;
        let gather = |hits: &[(Hit<'t>, Cow<[u8]>)]| {
            if ready.includes.is_empty() {
                return Ok((Vec::new(), false));
            }
            let hits: Vec<&Hit> = hits.iter().map(|(hit, _)| hit).collect();
            let mut seen = hits.iter().map(|hit| hit.header.id).collect();
            self.gather(&hits, &ready, 0, &mut seen, &mut |_, v| v, bounds)
        };
        let (mut included, mut over) = gather(&hits)?;
        while over && hits.len() > 1 {
            hits.truncate(hits.len().div_ceil(2));
            next = hits.last().map(|(_, place)| place.to_vec());
            (included, over) = gather(&hits)?;
        }
        let next = next.map(|place| to_cursor(&place, &query.sort));

        let all = || {
            hits.iter()
                .map(|(h, _)| h)
                .chain(included.iter().map(|(_, h)| h))
        };
        let mut json = Vec::with_capacity(all().map(|h| h.text.0.len() + 1).sum::<usize>() + 256);
        let mut tag = Vec::with_capacity(all().count() * 42 + 128);
        tag.extend((hits.len() as u64).to_be_bytes());
        for hit in all() {
            tag.extend(hit.seq.to_be_bytes());
            tag.extend(hit.header.id);
            // The one thing of a record that changes.
            tag.push(hit.header.work);
        }
        tag.push(u8::from(over));
        tag.extend(next.iter().flat_map(|next| next.as_bytes()));

        // Its members, in the order that the canonical form has them.
        json.push(b'{');
        if !query.includes.is_empty() {
            json.extend(b"\"included\":[");
            for (n, (i, hit)) in included.iter().enumerate() {
                json.extend((n > 0).then_some(b','));
                hit.write(self, query.includes[*i].fields.as_ref(), None, &mut json)?;
            }
            json.extend(b"],");
        }
        if over {
            json.extend(b"\"incomplete\":true,");
        }
        if let Some(next) = &next {
            json.extend(b"\"next\":\"");
            json.extend(next.as_bytes());
            json.extend(b"\",");
        }
        json.extend(b"\"records\":[");
        for (n, (hit, _)) in hits.iter().enumerate() {
            json.extend((n > 0).then_some(b','));
            hit.write(self, query.fields.as_ref(), Some(&ready.query), &mut json)?;
        }
        json.extend(b"]}");
        Ok(Page {
            json,
            found: hits.len(),
            next,
            expires: hits.iter().filter_map(|(h, _)| h.header.expires).min(),
            tag,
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
        let Found { hits, next } = self.find(q, false, limit, from, bounds)?;
        let held = hits.iter().map(|(hit, _)| hit.held(self).cloned());
        Ok((held.collect::<Result<_>>()?, next))
    }

    /// The first matches of a prepared query, for a stream, which has no
    /// `next`, so it reads on where a page would be cut short.
    pub fn first_of(&self, q: &Prepared, limit: usize, bounds: &Bounds) -> Result<Vec<Hit<'t>>> {
        let mut out = Vec::new();
        let mut from: Option<Vec<u8>> = None;
        let mut read = 0;
        while out.len() < limit {
            let Found { hits, next } =
                self.find(q, false, limit - out.len(), from.as_deref(), bounds)?;
            out.extend(hits.into_iter().map(|(hit, _)| hit));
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
    fn count(&self) -> usize {
        self.records + self.passed / PASSED
    }
}

/// Which of a query's conditions one is, and the values it names.
type Named<'c, 'q> = (usize, &'c [&'q Scalar]);

/// The slots of a kind that are made from what a filter says (03 §3.2), if it
/// says all that they're made from, and the conditions that say so.
fn slots_from<'c, 'q: 'c>(
    kind: &Kind,
    author: &str,
    any: &dyn Fn(&Field) -> Option<Named<'c, 'q>>,
) -> Option<(Vec<String>, Vec<usize>)> {
    if kind.from().is_empty() {
        return None;
    }
    let mut bodies = vec![Object::new()];
    let mut by = Vec::new();
    for path in kind.from() {
        let Path::Body(field) = path else { continue };
        // Of an array, a value named isn't all of it.
        if matches!(
            kind.fields().get(field)?.shape,
            ankh::kind::Shape::Array { .. }
        ) {
            return None;
        }
        let (i, values) = any(&Field::Body(format!("body.{field}")))?;
        by.push(i);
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
                    body.insert(field.clone(), Value::from((*v).clone()));
                    body
                })
            })
            .collect();
    }
    let slots = bodies.into_iter().map(|body| {
        kind.slot_of(&Record::trusted(Object::from([
            ("author".to_owned(), author.into()),
            ("body".to_owned(), body.into()),
        ])))
    });
    Some((slots.collect(), by))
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
    let number = match order {
        Order::Published => Number::Published,
        Order::Updated => Number::Updated,
        Order::Seq => Number::Seq,
    };
    let is_on = |field: &Field| match order {
        Order::Published => *field == Field::Header("published"),
        Order::Updated => *field == Field::Header("updated"),
        Order::Seq => *field == Field::Meta(Meta::Seq),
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
            hi = Some(match hi.take() {
                Some(hi) => hi.min(to),
                None => to,
            });
        }
    };
    for cond in conds {
        match cond {
            Cond::Any(field, values) if is_on(field) => {
                let values = || values.iter().filter_map(|v| number.value(v));
                narrow(values().min(), values().max().map(|n| n.saturating_add(1)));
            }
            Cond::Range(field, bounds) if is_on(field) => {
                for (bound, v) in *bounds {
                    let Some(v) = number.value(v) else { continue };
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
    let bounds = conds.iter().filter_map(|cond| match cond {
        Cond::Range(Field::Body(p), bounds) if p == path => Some(*bounds),
        _ => None,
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

/// How a count can be read without reading a record.
struct Exactly<'q> {
    spans: Spans,
    /// Whether a record may be in several of them.
    several: bool,
    checks: Checks<'q>,
}

/// How many some records are, or their authors, who aren't nobody.
fn tally<'h, 't: 'h>(hits: impl Iterator<Item = &'h Hit<'t>>, distinct: bool) -> usize {
    if distinct {
        let authors: HashSet<_> = hits.map(|hit| hit.text.author()).collect();
        authors.iter().filter(|author| **author != NOBODY).count()
    } else {
        hits.count()
    }
}

impl View<'_, '_> {
    /// How to count what a filter finds without reading the records, if the
    /// indexes, and the records' headers and text, decide all that it says.
    fn exactly<'q>(&self, q: &'q Prepared, order: Order) -> Result<Option<Exactly<'q>>> {
        let mut conds = Vec::new();
        if !conditions(&q.filter, &q.found, &mut conds) || q.accept != Accept::default() {
            return Ok(None);
        }
        let kinds = self.named(q, &conds);
        // Who may read them, or that they're named right, takes the records.
        if kinds.iter().flatten().any(|k| keys::is_hidden(k)) {
            return Ok(None);
        }
        let (mut ways, mut of) = (Vec::new(), Vec::new());
        for candidate in self.candidates(q, &conds, kinds.as_deref())? {
            let checks = Checks::of(&conds, &candidate.covers, !candidate.words);
            if checks.decide {
                ways.push(self.way(q, &conds, &candidate, order));
                of.push((candidate.several, checks));
            }
        }
        let best = if ways.len() == 1 {
            Some(0)
        } else {
            self.least(&ways, usize::MAX)?.map(|(i, _)| i)
        };
        Ok(best.map(|i| {
            let (several, checks) = of.swap_remove(i);
            Exactly {
                spans: ways.swap_remove(i).spans,
                several,
                checks,
            }
        }))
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
            self.spend(SEEK + READ)?;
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
impl Reads<'_> {
    /// Go through what the indexes have for a count, each record once,
    /// until all is seen.
    fn walk(
        &self,
        exactly: &Exactly,
        need_header: bool,
        mut f: impl FnMut(u64, Option<&Header>),
    ) -> Result<()> {
        let mut seen = HashSet::new();
        let checks = &exactly.checks;
        let need_header = need_header || !checks.header.is_empty() || !checks.text.is_empty();
        let spans = &exactly.spans;
        for i in 0..spans.len() {
            let end = spans.end(i);
            let mut start = Some(spans.start(i));
            while let Some(from) = start.take() {
                self.read(|view| {
                    let mut cursor = view.txn.cursor(spans.db)?;
                    let mut entry = cursor.set_range(&from)?;
                    let mut n = 0;
                    while let Some((key, _)) = entry.filter(|(key, _)| *key < &end[..]) {
                        n += 1;
                        if n > COUNTED_AT_ONCE {
                            start = Some(key.to_vec());
                            break;
                        }
                        view.spend(usize::from(n % ENTRIES == 0))?;
                        let seq = keys::seq_at_end(key);
                        entry = cursor.next()?;
                        if exactly.several && !seen.insert(seq) {
                            continue;
                        }
                        if !need_header {
                            f(seq, None);
                            continue;
                        }
                        view.spend(SEEK)?;
                        if let Some((header, _)) = view.peek(seq, checks)? {
                            f(seq, Some(&header));
                        }
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    fn count_one(&self, q: &Prepared, distinct: bool) -> Result<Option<usize>> {
        let (exactly, expired) = self.read(|view| {
            let exactly = view.exactly(q, Order::Published)?;
            let expired = exactly.as_ref().map(|_| view.expired(q)).transpose()?;
            Ok((exactly, expired.unwrap_or_default()))
        })?;
        let Some(exactly) = exactly else {
            return Ok(None);
        };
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
        let distinct = query.distinct;
        let mut out = Object::new();
        match by {
            CountBy::All => {
                let count = match self.count_one(&q, distinct)? {
                    Some(count) => count,
                    None => {
                        self.read(|view| Ok(tally(view.read_all(&q, bounds)?.iter(), distinct)))?
                    }
                };
                out.insert("count".into(), Value::Integer(count as i64));
            }
            CountBy::Value(field, values) => {
                let one = |v: &Scalar| {
                    let mut q = q.clone();
                    q.filter
                        .0
                        .push(Clause::On(field.clone(), vec![Op::Eq(v.clone())]));
                    self.count_one(&q, distinct)
                };
                let each = match self.count_one(&q, distinct)? {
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
                    None => self.read(|view| {
                        let all = view.read_all(&q, bounds)?;
                        let mut having: HashMap<Scalar, Vec<&Hit>> = HashMap::new();
                        for hit in &all {
                            let own: HashSet<_> = hit.select(view, field)?.into_iter().collect();
                            for value in own {
                                having.entry(value).or_default().push(hit);
                            }
                        }
                        let of = |v: &Scalar| {
                            let hits = having.get(v).into_iter().flatten().copied();
                            tally(hits, distinct)
                        };
                        Ok((tally(all.iter(), distinct), values.iter().map(of).collect()))
                    })?,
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
            let mut entries: Vec<_> = self.read(|view| {
                let all = view.read_all(q, bounds)?;
                let all = all.iter().map(|h| (h.header.updated, h.header.id));
                Ok(all.collect())
            })?;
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
                let mut merge = Merge::new(view, exactly.spans.clone(), false, from.as_deref())?;
                let mut last = None;
                for _ in 0..COUNTED_AT_ONCE {
                    let Some(place) = merge.next(view)? else {
                        return Ok(true);
                    };
                    view.spend(SEEK)?;
                    last = Some(place);
                    let seq = keys::seq_at_end(place);
                    if !expired.contains(&seq)
                        && let Some((header, _)) = view.peek(seq, &exactly.checks)?
                    {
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
