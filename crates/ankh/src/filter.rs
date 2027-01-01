//! Filters: of queries (08 §2), and conditions on one record by itself (03 §5.17), which are written the same way
//! with fewer names, and mean the same whatever becomes of queries.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashSet;
use std::sync::OnceLock;

use crate::Error;
use crate::json::{self, Object, Value};
use crate::kind::Kind;
use crate::query::{Limits, Subquery};
use crate::record::{MEMBERS, Record, WORK};
use crate::text::{self, Search};
use crate::time;

/// A value that conditions compare. Integers come before strings, as they do in a sort.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scalar {
    Bool(bool),
    Integer(i64),
    String(String),
}

impl Scalar {
    pub fn of(value: &Value) -> Option<Self> {
        match value {
            Value::Bool(b) => Some(Scalar::Bool(*b)),
            Value::Integer(n) => Some(Scalar::Integer(*n)),
            Value::String(s) => Some(Scalar::String(s.clone())),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Scalar::String(s) => Some(s),
            _ => None,
        }
    }

    fn is(&self, value: &Value) -> bool {
        match (self, value) {
            (Scalar::Bool(a), Value::Bool(b)) => a == b,
            (Scalar::Integer(a), Value::Integer(b)) => a == b,
            (Scalar::String(a), Value::String(b)) => a == b,
            _ => false,
        }
    }
}

impl From<Scalar> for Value {
    fn from(s: Scalar) -> Self {
        match s {
            Scalar::Bool(b) => Value::Bool(b),
            Scalar::Integer(n) => Value::Integer(n),
            Scalar::String(s) => Value::String(s),
        }
    }
}

/// What a condition is on.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// A member of the envelope.
    Header(&'static str),
    /// A path in the body, such as `body.topics`.
    Body(String),
    Meta(Meta),
    /// A path in an element of the array at a path in the body: from the element, and from the top.
    Element { path: String, whole: String },
}

/// What relays know of a record (02 §4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Meta {
    Uri,
    Seq,
    Received,
    Bytes,
    Work(&'static str),
    Deletes,
    Score,
}

/// The members of the envelope that conditions can be on (08 §13).
const HEADER: [&str; 10] = ["id", "author", "key", "kind", "slot", "published", "updated", "expires", "client", "source"];

impl Meta {
    /// Parses a path in `meta`. One that this library doesn't have is `unsupported`.
    pub fn parse(path: &str) -> Result<Self, Error> {
        let name = path.strip_prefix("meta.").unwrap_or_default();
        Ok(match name {
            "uri" => Meta::Uri,
            "seq" => Meta::Seq,
            "received" => Meta::Received,
            "bytes" => Meta::Bytes,
            "deletes" => Meta::Deletes,
            "score" => Meta::Score,
            _ => match WORK.iter().find(|w| name.strip_prefix("work.") == Some(w)) {
                Some(work) => Meta::Work(work),
                None if json::is_name(name.strip_prefix("work.").unwrap_or(name)) => return Err(Error::new("unsupported", format!("this relay doesn't give {path}"))),
                None => return Err(Error::invalid(format!("{path} is no path"))),
            },
        })
    }

    /// The value it has in the record alone, or in it and its kind.
    pub fn of(&self, record: &Record, kind: &Kind) -> Option<Value> {
        match self {
            Meta::Uri => Some(record.uri().into()),
            Meta::Bytes => Some(Value::Integer(record.bytes() as i64)),
            Meta::Work(algorithm) => Some(Value::Integer(record.work(algorithm))),
            Meta::Deletes => {
                let deleted: Vec<Value> = kind.deleted(record).iter().map(|d| d.as_str().into()).collect();
                (!deleted.is_empty()).then(|| deleted.into())
            }
            Meta::Seq | Meta::Received | Meta::Score => None,
        }
    }
}

impl Field {
    /// Parses a path that a condition may be on, or that a subquery or an include may select.
    pub(crate) fn parse(path: &str) -> Result<Self, Error> {
        if let Some(name) = HEADER.iter().find(|name| **name == path) {
            return Ok(Field::Header(name));
        }
        if path.starts_with("meta.") {
            return match Meta::parse(path)? {
                Meta::Score => Err(Error::invalid("meta.score is only sorted by and sent")),
                meta => Ok(Field::Meta(meta)),
            };
        }
        match path.strip_prefix("body.") {
            Some(rest) if rest.split('.').all(json::is_name) => Ok(Field::Body(path.to_owned())),
            _ => Err(refused(path, format!("{path} is no path"))),
        }
    }

    /// The path in the body whose index decides a condition on it, if any does.
    fn indexed(&self) -> Option<&str> {
        match self {
            Field::Body(path) | Field::Element { whole: path, .. } => Some(path),
            _ => None,
        }
    }

    fn is_timestamp(&self) -> bool {
        matches!(self, Field::Header("published" | "updated" | "expires") | Field::Meta(Meta::Received))
    }

    fn has_one_value(&self) -> bool {
        matches!(self, Field::Header(_)) || matches!(self, Field::Meta(m) if *m != Meta::Deletes)
    }
}

/// Conditions that must all be met.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter(pub Vec<Clause>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clause {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Text(Search),
    On(Field, Vec<Op>),
    /// Something, by its name, that a later version may define for a filter of one record.
    Unknown(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Eq(Scalar),
    Ne(Scalar),
    In(Values),
    Nin(Values),
    All(Vec<Scalar>),
    Only(List),
    /// The bounds of a range, which one value must be within.
    Range(Vec<(Bound, Scalar)>),
    Exists(bool),
    Not(Vec<Op>),
    /// An element that meets a filter.
    Element(Filter),
    /// An element that meets operators.
    ElementIs(Vec<Op>),
    /// Words.
    Autocomplete(Vec<String>),
    /// An operator, by its name, that a later version may define for a filter of one record.
    Unknown(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Gt,
    Gte,
    Lt,
    Lte,
}

/// What an `$in` or `$nin` has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Values {
    List(List),
    /// What the subquery of this number finds.
    Found(usize),
    /// What an include selects of a page.
    Page,
}

/// An array of values, and the same as a set, once something's looked for in it.
#[derive(Clone, Debug)]
pub struct List {
    pub values: Vec<Scalar>,
    set: OnceLock<HashSet<Scalar>>,
}

impl PartialEq for List {
    fn eq(&self, other: &Self) -> bool {
        self.values == other.values
    }
}

impl Eq for List {}

impl List {
    pub fn new(values: Vec<Scalar>) -> Self {
        List { values, set: OnceLock::new() }
    }

    fn has(&self, value: &Value) -> bool {
        // A few are found as fast without.
        if self.values.len() <= 8 {
            return self.values.iter().any(|v| v.is(value));
        }
        let set = self.set.get_or_init(|| self.values.iter().cloned().collect());
        Scalar::of(value).is_some_and(|v| set.contains(&v))
    }
}

/// The operators that a filter of one record has (03 §5.17).
const ALONE: [&str; 11] = ["$eq", "$ne", "$in", "$nin", "$all", "$only", "$gt", "$gte", "$lt", "$lte", "$exists"];

/// Whether a name in a filter of one record is one that a later version may define: an operator, or a path that
/// doesn't start with a member that records have.
fn is_later(name: &str) -> bool {
    if let Some(operator) = name.strip_prefix('$') {
        return json::is_name(operator) && !ALONE.contains(&name) && !["$and", "$or"].contains(&name);
    }
    let first = name.split('.').next().unwrap_or_default();
    name != "meta.deletes" && !MEMBERS.contains(&first) && name.split('.').all(json::is_name)
}

/// The operators of a query's filters, wherever they go (08 §2, §3, §8).
const OPERATORS: [&str; 19] = [
    "$eq", "$ne", "$in", "$nin", "$all", "$only", "$gt", "$gte", "$lt", "$lte", "$exists", "$and", "$or", "$not", "$elemMatch", "$autocomplete", "$text", "$from", "$select",
];

/// Why a name in a query is refused that can't be where it is (08 §1): `unsupported` if this version doesn't know
/// it, as a later one may define it, and otherwise `invalid`.
pub(crate) fn refused(name: &str, why: impl Into<String>) -> Error {
    let later = match name.strip_prefix('$') {
        Some(operator) => json::is_name(operator) && !OPERATORS.contains(&name),
        None => is_later(name),
    };
    if later { Error::new("unsupported", why) } else { Error::invalid(why) }
}

/// The same, where only operators go: without a `$`, a name is `invalid`.
fn refused_operator(name: &str, why: String) -> Error {
    if name.starts_with('$') { refused(name, why) } else { Error::invalid(why) }
}

/// What reading a filter goes by, and finds.
pub(crate) struct Reading<'a> {
    pub limits: &'a Limits,
    /// Whether it's of one record by itself.
    pub alone: bool,
    pub conditions: usize,
    pub subqueries: Vec<Subquery>,
    /// What an include looks up by, whose one `$in` is what the page has.
    pub page: Option<Field>,
}

impl Reading<'_> {
    pub fn filter(&mut self, value: &Value, top: bool, within: Option<&str>) -> Result<Filter, Error> {
        let members = value.as_object().ok_or_else(|| Error::invalid("a filter is an object"))?;
        let mut clauses = Vec::new();
        for (name, value) in members {
            clauses.push(match name.as_str() {
                later if self.alone && is_later(later) => Clause::Unknown(later.to_owned()),
                "$and" | "$or" => {
                    self.count()?;
                    let filters = value.as_array().filter(|a| !a.is_empty()).ok_or_else(|| Error::invalid(format!("{name} takes an array of filters")))?;
                    let filters = filters.iter().map(|f| self.filter(f, false, within)).collect::<Result<_, _>>()?;
                    if name == "$and" { Clause::And(filters) } else { Clause::Or(filters) }
                }
                "$text" => {
                    self.count()?;
                    if !top {
                        return Err(Error::invalid("$text goes only at the top level of a query's where"));
                    }
                    let search = Search::parse(value.as_str().ok_or_else(|| Error::invalid("$text takes a string"))?)?;
                    if search.size() > self.limits.query_values {
                        return Err(Error::new("unsupported", format!("$text: more than {} words", self.limits.query_values)));
                    }
                    Clause::Text(search)
                }
                _ if name.starts_with('$') => return Err(refused(name, format!("there's no {name} here"))),
                path => {
                    let field = self.field(path, within)?;
                    let ops = match value {
                        Value::Object(ops) => self.ops(&field, ops)?,
                        value => {
                            self.count()?;
                            vec![Op::Eq(scalar(&field, value)?)]
                        }
                    };
                    Clause::On(field, ops)
                }
            });
        }
        Ok(Filter(clauses))
    }

    fn count(&mut self) -> Result<(), Error> {
        self.conditions += 1;
        if self.conditions > self.limits.conditions && !self.alone { Err(Error::new("unsupported", format!("more than {} conditions", self.limits.conditions))) } else { Ok(()) }
    }

    fn field(&self, path: &str, within: Option<&str>) -> Result<Field, Error> {
        if let Some(array) = within {
            return if path.split('.').all(json::is_name) { Ok(Field::Element { path: path.to_owned(), whole: format!("{array}.{path}") }) } else { Err(Error::invalid(format!("{path} is no path in an element"))) };
        }
        match Field::parse(path) {
            Err(_) if self.alone => Err(Error::invalid(format!("{path} is no path"))),
            field => field,
        }
    }

    fn ops(&mut self, field: &Field, ops: &Object) -> Result<Vec<Op>, Error> {
        if ops.is_empty() {
            return Err(Error::invalid("a condition has a value, or operators"));
        }
        let mut out = Vec::new();
        let mut range = Vec::new();
        for (name, value) in ops {
            self.count()?;
            let mut bound = |bound| {
                let value = scalar(field, value)?;
                if matches!(value, Scalar::Bool(_)) {
                    return Err(Error::invalid(format!("{name} takes a string or an integer")));
                }
                range.push((bound, value));
                Ok(())
            };
            out.push(match name.as_str() {
                later if self.alone && later.starts_with('$') && is_later(later) => Op::Unknown(later.to_owned()),
                "$eq" => Op::Eq(scalar(field, value)?),
                "$ne" => Op::Ne(scalar(field, value)?),
                "$gt" => { bound(Bound::Gt)?; continue }
                "$gte" => { bound(Bound::Gte)?; continue }
                "$lt" => { bound(Bound::Lt)?; continue }
                "$lte" => { bound(Bound::Lte)?; continue }
                "$in" => Op::In(self.values(field, value, true)?),
                "$nin" => Op::Nin(self.values(field, value, false)?),
                "$all" | "$only" if field.has_one_value() => return Err(Error::invalid(format!("{name} is for fields with several values"))),
                "$all" => Op::All(self.list(field, value)?),
                "$only" => Op::Only(List::new(self.list(field, value)?)),
                "$exists" => Op::Exists(value.as_bool().ok_or_else(|| Error::invalid("$exists takes true or false"))?),
                "$not" => Op::Not(self.ops(field, value.as_object().ok_or_else(|| Error::invalid("$not takes operators"))?)?),
                "$elemMatch" => {
                    let filter = value.as_object().ok_or_else(|| Error::invalid("$elemMatch takes a filter"))?;
                    let is_operators = |o: &Object| !o.is_empty() && o.keys().all(|k| k.starts_with('$') && k != "$and" && k != "$or");
                    // What elements are in has no name in the filter, so conditions on their members need the array's.
                    if is_operators(filter) {
                        Op::ElementIs(self.ops(&element_of(field), filter)?)
                    } else {
                        Op::Element(self.filter(value, false, Some(field.indexed().unwrap_or("")))?)
                    }
                }
                "$autocomplete" => {
                    let words = text::words(value.as_str().unwrap_or_default());
                    if words.is_empty() {
                        return Err(Error::invalid("$autocomplete takes a word or more"));
                    }
                    Op::Autocomplete(words)
                }
                _ => return Err(refused_operator(name, format!("there's no operator {name} here"))),
            });
        }
        if !range.is_empty() {
            out.push(Op::Range(range));
        }
        Ok(out)
    }

    fn list(&self, field: &Field, value: &Value) -> Result<Vec<Scalar>, Error> {
        let values = value.as_array().ok_or_else(|| Error::invalid("an array of values is needed"))?;
        if values.len() > self.limits.query_values && !self.alone {
            return Err(Error::new("unsupported", format!("more than {} values", self.limits.query_values)));
        }
        values.iter().map(|v| scalar(field, v)).collect()
    }

    fn values(&mut self, field: &Field, value: &Value, positive: bool) -> Result<Values, Error> {
        let Some(subquery) = value.as_object() else { return Ok(Values::List(List::new(self.list(field, value)?))) };
        if self.alone || matches!(field, Field::Element { .. }) {
            return Err(Error::invalid("no subqueries here"));
        }
        if let Some(name) = subquery.keys().find(|k| !["$from", "$select"].contains(&k.as_str())) {
            return Err(refused_operator(name, format!("a subquery has $from and $select, not {name}")));
        }
        let select = subquery.get("$select").and_then(Value::as_str).ok_or_else(|| Error::invalid("a subquery has $from and $select"))?;
        let select = Field::parse(select)?;
        let Some(from) = subquery.get("$from") else {
            // Without $from, it's what an include selects, of which there's one.
            return if positive && self.page.take_if(|page| page == field).is_some() { Ok(Values::Page) } else { Err(Error::invalid("a subquery has $from and $select")) };
        };
        let key = value.canonical();
        let filter = self.filter(from, false, None)?;
        if let Some(n) = self.subqueries.iter().position(|s| s.key == key) {
            return Ok(Values::Found(n));
        }
        self.subqueries.push(Subquery { key, from: filter, select });
        if self.subqueries.len() > self.limits.subqueries {
            return Err(Error::new("unsupported", format!("more than {} subqueries", self.limits.subqueries)));
        }
        Ok(Values::Found(self.subqueries.len() - 1))
    }
}

/// An array's own elements: values at the same path, which its index decides, compared one at a time.
fn element_of(field: &Field) -> Field {
    match field.indexed() {
        Some(path) => Field::Element { path: String::new(), whole: path.to_owned() },
        None => field.clone(),
    }
}

fn scalar(field: &Field, value: &Value) -> Result<Scalar, Error> {
    let scalar = Scalar::of(value).ok_or_else(|| Error::invalid("conditions compare strings, integers and booleans"))?;
    if field.is_timestamp() && !scalar.as_str().is_some_and(time::is_timestamp) {
        return Err(Error::invalid("a time is compared with a timestamp"));
    }
    Ok(scalar)
}

/// What a filter is decided from.
pub struct Subject<'a> {
    pub record: &'a Record,
    pub kind: &'a Kind,
    /// What a relay knows of the record; the rest is worked out from it.
    pub meta: &'a dyn Fn(&Meta) -> Option<Value>,
    /// What each of the query's subqueries found.
    pub found: &'a dyn Fn(usize, &Value) -> bool,
}

impl Subject<'_> {
    /// The values the record has at a path, an array's one by one, as `$select` finds them (08 §8).
    pub fn select(&self, field: &Field) -> Vec<Scalar> {
        let deciding = Deciding { subject: self, body: OnceCell::new(), alone: false };
        let values = deciding.values(field, None);
        let leaves = values.iter().flat_map(|v| match &**v {
            Value::Array(items) => &items[..],
            one => std::slice::from_ref(one),
        });
        leaves.filter_map(Scalar::of).collect()
    }
}

/// True, false or unknown (08 §2.1).
type Tri = Option<bool>;

fn all(parts: impl Iterator<Item = Tri>) -> Tri {
    let mut out = Some(true);
    for part in parts {
        match part {
            Some(false) => return Some(false),
            None => out = None,
            Some(true) => {}
        }
    }
    out
}

fn any(parts: impl Iterator<Item = Tri>) -> Tri {
    all(parts.map(|p| p.map(|b| !b))).map(|b| !b)
}

/// What deciding a filter keeps at hand.
struct Deciding<'a> {
    subject: &'a Subject<'a>,
    /// The body as paths see it, once one does.
    body: OnceCell<Cow<'a, Object>>,
    /// Whether it's decided from the record alone, whatever is indexed (03 §5.17).
    alone: bool,
}

impl Filter {
    /// Reads a filter of one record by itself, as key records and relays' rules have (03 §5.17). It may have
    /// names that a later version may define: whoever makes one has to see that there's no [`Filter::unknown`].
    pub fn parse_alone(value: &Value) -> Result<Self, Error> {
        Reading { limits: &Limits::default(), alone: true, conditions: 0, subqueries: Vec::new(), page: None }.filter(value, true, None)
    }

    /// A name in a filter of one record that this version doesn't know, if there's any.
    pub fn unknown(&self) -> Option<&str> {
        self.0.iter().find_map(|clause| match clause {
            Clause::And(filters) | Clause::Or(filters) => filters.iter().find_map(Filter::unknown),
            Clause::Text(_) => None,
            Clause::On(_, ops) => ops.iter().find_map(|op| match op {
                Op::Unknown(name) => Some(&name[..]),
                _ => None,
            }),
            Clause::Unknown(name) => Some(name),
        })
    }

    /// Whether a record that follows its kind matches a filter of it by itself. `None` if that depends on
    /// something that this version doesn't know, which mustn't be taken for either.
    pub fn matches_alone(&self, record: &Record, kind: &Kind) -> Option<bool> {
        let subject = Subject { record, kind, meta: &|m| m.of(record, kind), found: &|_, _| false };
        self.decide(&Deciding { subject: &subject, body: OnceCell::new(), alone: true }, None)
    }

    /// Whether a record matches. Who may read it is for others to check, but not whether an unlisted one is
    /// named, or one with readers has its kind named: see [`Filter::finds`].
    pub fn matches(&self, subject: &Subject) -> bool {
        self.decide(&Deciding { subject, body: OnceCell::new(), alone: false }, None) == Some(true)
    }

    /// Whether records like this one can be found by the filter, whatever else it says (08 §12): one of a kind
    /// with readers or `unlisted` only if its kind is named, and one of the latter only if its value is too.
    pub fn finds(&self, subject: &Subject) -> bool {
        let kind = subject.kind;
        let names = |field: &Field, value: &Value| {
            self.top(field).any(|op| match op {
                Op::Eq(v) => v.is(value),
                Op::In(Values::List(list)) => list.has(value),
                Op::In(Values::Found(n)) => (subject.found)(*n, value),
                _ => false,
            })
        };
        if kind.readers().is_none() && kind.unlisted().is_none() {
            return true;
        }
        let value = kind.unlisted().and_then(|field| Some((field, subject.record.body().get(field)?)));
        names(&Field::Header("kind"), &kind.id().into()) && value.is_none_or(|(field, value)| names(&Field::Body(format!("body.{field}")), value))
    }

    /// The operators that the filter has at its top level on a field.
    pub fn top<'a>(&'a self, field: &Field) -> impl Iterator<Item = &'a Op> {
        self.0.iter().filter_map(move |c| match c {
            Clause::On(f, ops) if f == field => Some(ops),
            _ => None,
        }).flatten()
    }

    /// The kinds that it names at its top level, by value, `$eq` or `$in`. `None` if it doesn't name any so.
    pub fn kinds(&self) -> Option<Vec<&str>> {
        let mut out: Option<Vec<&str>> = None;
        for op in self.top(&Field::Header("kind")) {
            let named: Vec<&str> = match op {
                Op::Eq(kind) => vec![kind.as_str().unwrap_or_default()],
                Op::In(Values::List(list)) => list.values.iter().filter_map(Scalar::as_str).collect(),
                _ => continue,
            };
            out = Some(match out {
                None => named,
                Some(before) => before.into_iter().filter(|k| named.contains(k)).collect(),
            });
        }
        out
    }

    pub fn text(&self) -> Option<&Search> {
        self.0.iter().find_map(|c| match c {
            Clause::Text(search) => Some(search),
            _ => None,
        })
    }

    fn decide(&self, d: &Deciding, element: Option<&Value>) -> Tri {
        all(self.0.iter().map(|clause| match clause {
            Clause::And(filters) => all(filters.iter().map(|f| f.decide(d, element))),
            Clause::Or(filters) => any(filters.iter().map(|f| f.decide(d, element))),
            Clause::Text(search) => Some(search.matches(&texts(d.subject.record, d.subject.kind))),
            Clause::On(field @ Field::Header(name), ops) => decide_ops(ops, field, d.header(name).map(Cow::Borrowed).as_slice(), d),
            Clause::On(field, ops) => decide_ops(ops, field, &d.values(field, element), d),
            Clause::Unknown(_) => None,
        }))
    }
}

/// A record's texts that its kind indexes `text`.
pub fn texts<'a>(record: &'a Record, kind: &Kind) -> Vec<&'a str> {
    kind.texts().iter().flat_map(|path| kind.values(record, path)).filter_map(Value::as_str).collect()
}

/// The values at a path, through arrays of objects.
fn values_at<'a>(object: &'a Object, path: &str, out: &mut Vec<&'a Value>) {
    fn within<'a>(value: &'a Value, path: &str, out: &mut Vec<&'a Value>) {
        match value {
            Value::Object(object) => values_at(object, path, out),
            Value::Array(items) => items.iter().filter_map(Value::as_object).for_each(|o| values_at(o, path, out)),
            _ => {}
        }
    }
    match path.split_once('.') {
        Some((name, rest)) => object.get(name).into_iter().for_each(|v| within(v, rest, out)),
        None => out.extend(object.get(path)),
    }
}

impl Deciding<'_> {
    fn body(&self) -> &Object {
        let record = self.subject.record;
        self.body.get_or_init(|| if self.alone { Cow::Borrowed(record.body()) } else { self.subject.kind.visible(record) })
    }

    /// The value of a member of the envelope, if it has one.
    fn header(&self, name: &str) -> Option<&Value> {
        let get = |name| self.subject.record.get(name);
        match name {
            // A regular record's `updated` is its `published`, and a null member is absent (08 §2.2).
            "updated" => get("updated").or_else(|| get("published")),
            name => get(name).filter(|v| **v != Value::Null),
        }
    }

    fn values<'a>(&'a self, field: &Field, element: Option<&'a Value>) -> Vec<Cow<'a, Value>> {
        let mut found = Vec::new();
        match field {
            Field::Header(name) => found.extend(self.header(name)),
            Field::Body(path) => values_at(self.body(), &path["body.".len()..], &mut found),
            Field::Meta(meta) => return (self.subject.meta)(meta).into_iter().map(Cow::Owned).collect(),
            Field::Element { path, .. } => {
                if let Some(Value::Object(object)) = element {
                    values_at(object, path, &mut found);
                }
            }
        }
        found.into_iter().map(Cow::Borrowed).collect()
    }

    /// Whether the record's kind indexes a field so that a condition on it can be decided.
    fn knows(&self, field: &Field, mode: &str) -> bool {
        self.alone || field.indexed().is_none_or(|path| self.subject.kind.is_indexed(path, mode))
    }
}

fn decide_ops<'a>(ops: &[Op], field: &Field, values: &[Cow<'a, Value>], d: &Deciding) -> Tri {
    let leaves = || {
        values.iter().flat_map(|v| match &**v {
            Value::Array(items) => &items[..],
            one => std::slice::from_ref(one),
        })
    };
    let has = |v: &Scalar| leaves().any(|l| v.is(l));
    let within = |list: &Values, l: &Value| match list {
        Values::List(list) => list.has(l),
        Values::Found(n) => (d.subject.found)(*n, l),
        Values::Page => false,
    };
    all(ops.iter().map(|op| {
        let known = match op {
            Op::Not(_) => true,
            Op::Unknown(_) => false,
            Op::Autocomplete(_) => d.knows(field, "autocomplete"),
            // Something at or under the path has to be indexed.
            Op::Element(_) | Op::ElementIs(_) => {
                let under = |path: &str| d.subject.kind.indexes().keys().any(|p| p == path || p.strip_prefix(path).is_some_and(|rest| rest.starts_with('.')));
                d.alone || field.indexed().is_none_or(under)
            }
            _ => d.knows(field, "exact"),
        };
        if !known {
            return None;
        }
        let elements = || values.iter().filter_map(|v| v.as_array()).flatten();
        Some(match op {
            Op::Eq(v) => has(v),
            Op::Ne(v) => !has(v),
            Op::In(list) => leaves().any(|l| within(list, l)),
            Op::Nin(list) => !leaves().any(|l| within(list, l)),
            Op::All(list) => !list.is_empty() && list.iter().all(has),
            Op::Only(list) => leaves().next().is_some() && leaves().all(|l| list.has(l)),
            Op::Range(bounds) => leaves().any(|l| bounds.iter().all(|(bound, v)| meets(*bound, l, v))),
            Op::Exists(exists) => leaves().next().is_some() == *exists,
            Op::Autocomplete(want) => leaves().filter_map(Value::as_str).any(|l| text::starts(l, want)),
            Op::Not(ops) => return decide_ops(ops, field, values, d).map(|b| !b),
            Op::Unknown(_) => return None,
            Op::Element(filter) => return any(elements().map(|e| if e.as_object().is_some() { filter.decide(d, Some(e)) } else { Some(false) })),
            Op::ElementIs(ops) => return any(elements().map(|e| decide_ops(ops, field, &[Cow::Borrowed(e)], d))),
        })
    }))
}

fn meets(bound: Bound, value: &Value, v: &Scalar) -> bool {
    let order = match (value, v) {
        (Value::Integer(a), Scalar::Integer(b)) => a.cmp(b),
        (Value::String(a), Scalar::String(b)) => a.cmp(b),
        _ => return false,
    };
    match bound {
        Bound::Gt => order.is_gt(),
        Bound::Gte => order.is_ge(),
        Bound::Lt => order.is_lt(),
        Bound::Lte => order.is_le(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a filter of one record has that no version does is well-formed, if a later one could add it.
    #[test]
    fn leaves_room_for_later_names() {
        let parse = |json: &str| Filter::parse_alone(&Value::parse(json).unwrap());
        for (json, unknown) in [
            (r#"{"license":{"anything":[1]}}"#, "license"),
            (r#"{"meta.bytes":5}"#, "meta.bytes"),
            (r#"{"$text":5}"#, "$text"),
            (r#"{"$or":[{"slot":"a"},{"body.a":{"$eq":1,"$elemMatch":{}}}]}"#, "$elemMatch"),
            (r#"{"slot":{"$autocomplete":"a"}}"#, "$autocomplete"),
        ] {
            assert_eq!(parse(json).unwrap().unknown(), Some(unknown), "{json}");
        }
        assert_eq!(parse(r#"{"meta.deletes":"a","body.a.b":{"$only":["a"]},"$and":[{}]}"#).unwrap().unknown(), None);
        for json in [
            r#"{"body":1}"#,
            r#"{"sig":"a"}"#,
            r#"{"work.hashwx":1}"#,
            r#"{"slot.a":"a"}"#,
            r#"{"Topics":"a"}"#,
            r#"{"a..b":"a"}"#,
            r#"{"$No":1}"#,
            r#"{"slot":{"$":1}}"#,
            r#"{"slot":{"eq":1}}"#,
            r#"{"slot":{}}"#,
            r#"{"slot":{"$all":["a"]}}"#,
            r#"{"slot":{"$in":{"$from":{},"$select":"slot"}}}"#,
            r#"{"$or":[]}"#,
        ] {
            assert_eq!(parse(json).map_err(|e| e.code), Err("invalid"), "{json}");
        }
        // A query is refused for them.
        let query = Value::parse(r#"{"where":{"license":"a"}}"#).unwrap();
        assert_eq!(crate::query::Query::parse(&query, &Limits::default()).map_err(|e| e.code), Err("unsupported"));
    }
}
