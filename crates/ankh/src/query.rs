//! Queries and counts (08), checked before they're run.

use std::sync::Arc;

use crate::filter::{Clause, Field, Filter, List, Meta, Op, Reading, Scalar, Values, refused};
use crate::json::{self, Object, Value};
use crate::key::{Algorithm, NOBODY};
use crate::kind::{ENCRYPTION_KEY, Kind, Lookup, Path, Shape, Signer};
use crate::record::{MEMBERS, Record};
use crate::Error;

/// The records that a page has if a query doesn't say (08 §1).
pub const DEFAULT_LIMIT: usize = 20;

/// A relay's limits on what a query has (10 §1.2). By default, the least they may be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub conditions: usize,
    pub query_values: usize,
    pub subqueries: usize,
    pub subquery_values: usize,
    pub includes: usize,
    pub included: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { conditions: 100, query_values: 1000, subqueries: 4, subquery_values: 10_000, includes: 8, included: 1000 }
    }
}

/// A well-formed query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub filter: Filter,
    pub sort: Sort,
    pub limit: Option<usize>,
    /// Whether it's of every version, or only the current ones.
    pub all_versions: bool,
    /// Whether it's of one record of each author.
    pub distinct: bool,
    pub fields: Option<Fields>,
    pub accept: Accept,
    pub includes: Vec<Include>,
    /// Those of all its filters, each once, and after those that are in it.
    pub subqueries: Vec<Subquery>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sort {
    pub by: SortBy,
    pub descending: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SortBy {
    Published,
    Updated,
    Seq,
    Score,
    /// A path in the body, such as `body.depth`.
    Body(String),
}

/// What a filter finds the values of (08 §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subquery {
    /// Its canonical form, by which two are the same.
    pub key: String,
    pub from: Filter,
    pub select: Field,
}

/// What to send with a page (08 §9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Include {
    /// Its filter, with [`Values::Page`] where the page's values go.
    pub filter: Filter,
    /// What it looks up by.
    pub by: Field,
    /// Where the values are, in the page's records.
    pub select: Field,
    pub all_versions: bool,
    pub fields: Option<Fields>,
}

/// What a count has beside its query (08 §11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CountBy {
    All,
    /// In so many ranges of time at most.
    Split(usize),
    /// For each value of the `$in` on this field.
    Value(Field, Vec<Scalar>),
}

fn invalid(why: impl Into<String>) -> Error {
    Error::invalid(why)
}

/// The members of a query (08 §1).
const HAS: [&str; 8] = ["where", "sort", "limit", "versions", "distinct", "fields", "accept", "include"];

/// Why a member that a query, or an include, doesn't have is refused: `unsupported` if a later version may define
/// it, and `invalid` if this one has it elsewhere, a count's own too, or no version could (08 §1).
fn no_member(name: &str, why: String) -> Error {
    if json::is_name(name) && !HAS.contains(&name) && !["split", "by"].contains(&name) { Error::new("unsupported", why) } else { invalid(why) }
}

impl Query {
    /// Reads one for a page.
    pub fn parse(value: &Value, limits: &Limits) -> Result<Self, Error> {
        let query = Query::parse_live(value, limits)?;
        if query.limit == Some(0) { Err(invalid("limit is at least 1, but for a subscription")) } else { Ok(query) }
    }

    /// Reads one for a subscription, whose `limit` may be 0 (08 §10).
    pub fn parse_live(value: &Value, limits: &Limits) -> Result<Self, Error> {
        let query = value.as_object().ok_or_else(|| invalid("a query is an object"))?;
        if let Some(name) = query.keys().find(|k| !HAS.contains(&k.as_str())) {
            return Err(no_member(name, format!("a query has no {name}")));
        }
        let mut reading = Reading { limits, alone: false, conditions: 0, subqueries: Vec::new(), page: None };
        let filter = reading.filter(query.get("where").ok_or_else(|| invalid("a query has where"))?, true, None)?;
        let all_versions = versions(query)?;
        let sort = match query.get("sort") {
            None => Sort { by: if all_versions { SortBy::Updated } else { SortBy::Published }, descending: true },
            Some(sort) => Sort::parse(sort, &filter)?,
        };
        let limit = match query.get("limit") {
            None => None,
            Some(n) => Some(n.as_integer().filter(|n| *n >= 0).ok_or_else(|| invalid("limit is a whole number"))? as usize),
        };
        let distinct = match query.get("distinct") {
            None => false,
            Some(d) if d.as_str() == Some("author") && sort.by != SortBy::Score => true,
            Some(_) => return Err(invalid("distinct is \"author\", and not with a sort by meta.score")),
        };
        let fields = query.get("fields").map(|f| Fields::parse(f, filter.text().is_some())).transpose()?;
        let accept = query.get("accept").map(Accept::parse).transpose()?.unwrap_or_default();
        let includes = match query.get("include") {
            None => Vec::new(),
            Some(value) => {
                let includes = value.as_array().filter(|a| !a.is_empty()).ok_or_else(|| invalid("include is an array of includes"))?;
                if includes.len() > limits.includes {
                    return Err(Error::new("unsupported", format!("more than {} includes", limits.includes)));
                }
                includes.iter().map(|i| Include::parse(i, &mut reading)).collect::<Result<_, _>>()?
            }
        };
        Ok(Query { filter, sort, limit, all_versions, distinct, fields, accept, includes, subqueries: reading.subqueries })
    }

    /// Reads what a count takes.
    pub fn parse_count(value: &Value, limits: &Limits) -> Result<(Self, CountBy), Error> {
        let mut query = value.as_object().ok_or_else(|| invalid("a query is an object"))?.clone();
        if let Some(name) = ["sort", "limit", "fields", "include"].into_iter().find(|name| query.contains_key(*name)) {
            return Err(invalid(format!("a count has no {name}")));
        }
        let (split, by) = (query.remove("split"), query.remove("by"));
        let query = Query::parse(&query.into(), limits)?;
        let by = match (split, by) {
            (None, None) => CountBy::All,
            (Some(n), None) => match n.as_integer() {
                Some(n @ 2..=256) if !query.distinct => CountBy::Split(n as usize),
                _ => return Err(invalid("split is from 2 to 256, and not with distinct")),
            },
            (None, Some(by)) => {
                let field = Field::parse(by.as_str().unwrap_or_default())?;
                let values = query.filter.top(&field).find_map(|op| match op {
                    Op::In(Values::List(list)) => Some(list.values.clone()),
                    _ => None,
                });
                CountBy::Value(field, values.ok_or_else(|| invalid("by is a path that the top level of where has $in values on"))?)
            }
            (Some(_), Some(_)) => return Err(invalid("a count has split or by, and not both")),
        };
        Ok((query, by))
    }

    /// Every filter that finds records, with whether it's the query's own.
    fn filters(&self) -> impl Iterator<Item = (&Filter, bool)> {
        std::iter::once((&self.filter, true)).chain(self.includes.iter().map(|i| (&i.filter, false))).chain(self.subqueries.iter().map(|s| (&s.from, false)))
    }

    /// Checks what takes the definitions of the kinds it names: that something could match, and that includes
    /// are lookups (08 §2.1, 08 §9, 08 §12).
    pub fn check_kinds(&self, lookup: Lookup) -> Result<(), Error> {
        for (filter, own) in self.filters() {
            let named = filter.kinds().unwrap_or_default();
            let mut inside = Vec::new();
            kinds_inside(filter, &mut inside);
            if let Some(kind) = inside.iter().find(|k| !named.contains(k) && lookup(k).is_some_and(|k| k.readers().is_some())) {
                return Err(invalid(format!("{kind} has readers, so only a filter that names it at its top level finds its records")));
            }
            let kinds: Option<Vec<Arc<Kind>>> = named.iter().map(|k| lookup(k)).collect();
            let Some(kinds) = kinds.filter(|k| !k.is_empty()) else { continue };
            let mut asked = Vec::new();
            paths_asked(filter, &mut asked);
            if let (true, SortBy::Body(path)) = (own, &self.sort.by) {
                asked.push((path, "sort"));
            }
            let has = |kind: &Kind, path: &str, mode: &str| match mode {
                "" => kind.indexes().keys().any(|p| p == path || p.strip_prefix(path).is_some_and(|rest| rest.starts_with('.'))),
                _ => kind.is_indexed(path, mode),
            };
            if let Some((path, mode)) = asked.iter().find(|(path, mode)| !kinds.iter().any(|k| has(k, path, mode))) {
                return Err(invalid(format!("no kind that it names indexes {path} {mode}, so it could find nothing")));
            }
        }
        self.includes.iter().try_for_each(|i| i.check_kind(lookup))
    }

    /// Whether a filter in it names a kind that has readers, whose records depend on who asks (08 §12).
    pub fn names_readers(&self, lookup: Lookup) -> bool {
        self.filters().any(|(filter, _)| filter.kinds().unwrap_or_default().iter().any(|k| lookup(k).is_some_and(|k| k.readers().is_some())))
    }
}

/// The kinds that filters inside this one's `$and` and `$or` name.
fn kinds_inside<'a>(filter: &'a Filter, out: &mut Vec<&'a str>) {
    for clause in &filter.0 {
        if let Clause::And(filters) | Clause::Or(filters) = clause {
            for f in filters {
                out.extend(f.kinds().unwrap_or_default());
                kinds_inside(f, out);
            }
        }
    }
}

/// The paths in the body that a filter has conditions on, and the mode that decides each. An empty one needs
/// anything indexed at the path or under it.
fn paths_asked<'a>(filter: &'a Filter, out: &mut Vec<(&'a str, &'static str)>) {
    fn of_ops<'a>(path: &'a str, ops: &'a [Op], out: &mut Vec<(&'a str, &'static str)>) {
        for op in ops {
            match op {
                Op::Not(ops) | Op::ElementIs(ops) => of_ops(path, ops, out),
                Op::Element(filter) if filter.0.is_empty() => out.push((path, "")),
                Op::Element(filter) => paths_asked(filter, out),
                Op::Autocomplete(_) => out.push((path, "autocomplete")),
                _ => out.push((path, "exact")),
            }
        }
    }
    for clause in &filter.0 {
        match clause {
            Clause::And(filters) | Clause::Or(filters) => filters.iter().for_each(|f| paths_asked(f, out)),
            Clause::On(Field::Body(path) | Field::Element { whole: path, .. }, ops) => of_ops(path, ops, out),
            _ => {}
        }
    }
}

fn versions(query: &Object) -> Result<bool, Error> {
    match query.get("versions") {
        None => Ok(false),
        Some(v) => match v.as_str() {
            Some("current") => Ok(false),
            Some("all") => Ok(true),
            _ => Err(invalid("versions is \"current\" or \"all\"")),
        },
    }
}

impl Sort {
    fn parse(value: &Value, filter: &Filter) -> Result<Self, Error> {
        let one = value.as_object().filter(|o| o.len() == 1).and_then(|o| o.iter().next());
        let (path, direction) = one.ok_or_else(|| invalid("sort names one path"))?;
        let descending = match direction.as_integer() {
            Some(1) => false,
            Some(-1) => true,
            _ => return Err(invalid("sort is 1 or -1")),
        };
        let by = match path.as_str() {
            "published" => SortBy::Published,
            "updated" => SortBy::Updated,
            path if path.starts_with("meta.") => match Meta::parse(path)? {
                Meta::Seq => SortBy::Seq,
                Meta::Score if descending && filter.text().is_some() => SortBy::Score,
                _ => return Err(invalid(format!("can't sort by {path} so"))),
            },
            path => match Field::parse(path)? {
                Field::Body(path) => SortBy::Body(path),
                _ => return Err(invalid(format!("can't sort by {path}"))),
            },
        };
        Ok(Sort { by, descending })
    }
}

impl Include {
    fn parse(value: &Value, reading: &mut Reading) -> Result<Self, Error> {
        let include = value.as_object().ok_or_else(|| invalid("an include is an object"))?;
        if let Some(name) = include.keys().find(|k| !["where", "versions", "fields"].contains(&k.as_str())) {
            return Err(no_member(name, format!("an include has where, versions and fields, not {name}")));
        }
        let filter = include.get("where").and_then(Value::as_object).ok_or_else(|| invalid("an include has where"))?;
        let mut selects = filter.iter().filter_map(|(path, ops)| Some((path, ops.get("$in")?.as_object().filter(|o| !o.contains_key("$from"))?.get("$select")?)));
        let one = || invalid("an include has one $in, at the top level of where, that is a $select without $from");
        let (path, select) = selects.next().ok_or_else(one)?;
        if selects.next().is_some() {
            return Err(one());
        }
        let by = Field::parse(path)?;
        let select = Field::parse(select.as_str().ok_or_else(one)?)?;
        reading.page = Some(by.clone());
        // $text isn't for includes, so this isn't the top level.
        let filter = reading.filter(&Value::Object(filter.clone()), false, None);
        reading.page = None;
        let include = Include { filter: filter?, by, select, all_versions: versions(include)?, fields: include.get("fields").map(|f| Fields::parse(f, false)).transpose()? };
        let needs: &[&'static str] = match &include.by {
            Field::Header("id") | Field::Meta(Meta::Uri) => &[],
            Field::Header("author") => &["kind", "slot"],
            Field::Header("slot") => &["kind"],
            Field::Body(_) => &["kind", "author"],
            _ => return Err(invalid(format!("an include doesn't look up by {path}"))),
        };
        match needs.iter().find(|name| !include.names_one(&Field::Header(name))) {
            Some(name) => Err(invalid(format!("an include by {path} names one {name}"))),
            None => Ok(include),
        }
    }

    /// Its filter, with these values where a page's go.
    pub fn of(&self, values: Vec<Scalar>) -> Filter {
        let mut filter = self.filter.clone();
        for clause in &mut filter.0 {
            if let Clause::On(field, ops) = clause
                && *field == self.by
                && let Some(op) = ops.iter_mut().find(|op| matches!(op, Op::In(Values::Page)))
            {
                *op = Op::In(Values::List(List::new(values)));
                break;
            }
        }
        filter
    }

    /// Whether it says what one value a field has.
    fn names_one(&self, field: &Field) -> bool {
        self.filter.top(field).any(|op| matches!(op, Op::Eq(Scalar::String(_))))
    }

    /// Each value must find at most one address, or one record, which its kind's slots decide (08 §9).
    pub fn check_kind(&self, lookup: Lookup) -> Result<(), Error> {
        let Some(kind) = self.filter.kinds().and_then(|k| lookup(k.first()?)) else { return Ok(()) };
        let right = match &self.by {
            Field::Header("slot") => self.names_one(&Field::Header("author")) || kind.from().contains(&Path::Author),
            Field::Body(path) => {
                let one_value = |field: &String| kind.fields().get(field).is_some_and(|t| !matches!(t.shape, Shape::Array { .. } | Shape::Union(_)));
                let own = kind.from().iter().any(|p| matches!(p, Path::Body(field) if path["body.".len()..] == *field));
                own && kind.from().iter().all(|p| match p {
                    Path::Body(field) => one_value(field) && (path["body.".len()..] == *field || self.names_one(&Field::Body(format!("body.{field}")))),
                    _ => true,
                })
            }
            _ => true,
        };
        if right { Ok(()) } else { Err(invalid("an include must find one address at most by each value, which its kind's slots don't make so")) }
    }
}

/// What to send of a record (08 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    /// Whether the paths are what to send, rather than what to leave out.
    only: bool,
    paths: Tree,
    pub meta: Vec<Meta>,
}

/// Paths by their first names. One without any ends there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Tree(std::collections::BTreeMap<String, Tree>);

impl Fields {
    fn parse(value: &Value, has_text: bool) -> Result<Self, Error> {
        let fields = value.as_object().filter(|o| !o.is_empty()).ok_or_else(|| invalid("fields has a path at least"))?;
        let mut meta = Vec::new();
        let mut modes = Vec::new();
        let mut paths = Tree::default();
        for (path, value) in fields {
            let send = match value.as_integer() {
                Some(1) => true,
                Some(0) => false,
                _ => return Err(invalid("fields: a path is 1 or 0")),
            };
            if path.starts_with("meta.") {
                let m = Meta::parse(path)?;
                if !send || (m == Meta::Score && !has_text) {
                    return Err(invalid(format!("fields: {path} is only 1, and meta.score only with $text")));
                }
                meta.push(m);
                continue;
            }
            let mut names = path.split('.');
            let member = names.next().unwrap_or_default();
            let in_body = path.len() > member.len();
            if !MEMBERS.contains(&member) || (in_body && (member != "body" || !names.all(json::is_name))) || (path == "id" && !send) {
                return Err(refused(path, format!("fields: {path} is no path, or is always sent")));
            }
            modes.push(send);
            path.split('.').fold(&mut paths, |at, name| at.0.entry(name.to_owned()).or_default());
            if fields.keys().any(|other| other.strip_prefix(path.as_str()).is_some_and(|rest| rest.starts_with('.'))) {
                return Err(invalid(format!("fields: {path} overlaps with another")));
            }
        }
        if modes.contains(&true) && modes.contains(&false) {
            return Err(invalid("fields: paths of the record are all 1, or all 0"));
        }
        Ok(Fields { only: modes.first() == Some(&true), paths, meta })
    }

    /// What to send of a record, given what the relay knows of it.
    pub fn of(&self, record: &Record, meta: &dyn Fn(&Meta) -> Option<Value>) -> Object {
        let mut out = if self.only {
            let mut out = self.paths.only_object(record.as_object());
            out.insert("id".to_owned(), record.id().into());
            out
        } else {
            self.paths.without_object(record.as_object())
        };
        if !self.meta.is_empty() {
            let mut values = Object::new();
            for m in &self.meta {
                let Some(value) = meta(m) else { continue };
                let name = match m {
                    Meta::Uri => "uri",
                    Meta::Seq => "seq",
                    Meta::Received => "received",
                    Meta::Bytes => "bytes",
                    Meta::Deletes => "deletes",
                    Meta::Score => "score",
                    Meta::Work(algorithm) => {
                        if let Value::Object(work) = values.entry("work".to_owned()).or_insert_with(|| Object::new().into()) {
                            work.insert((*algorithm).to_owned(), value);
                        }
                        continue;
                    }
                };
                values.insert(name.to_owned(), value);
            }
            out.insert("meta".to_owned(), values.into());
        }
        out
    }
}

impl Tree {
    fn only_object(&self, object: &Object) -> Object {
        self.0.iter().filter_map(|(name, tree)| Some((name.clone(), tree.only(object.get(name)?)?))).collect()
    }

    /// What of a value the paths lead to, if anything.
    fn only(&self, value: &Value) -> Option<Value> {
        if self.0.is_empty() {
            return Some(value.clone());
        }
        match value {
            Value::Object(object) => Some(self.only_object(object)).filter(|o| !o.is_empty()).map(Value::Object),
            Value::Array(items) => {
                let items: Vec<_> = items.iter().filter(|v| v.as_object().is_some()).filter_map(|v| self.only(v)).collect();
                (!items.is_empty()).then_some(Value::Array(items))
            }
            _ => None,
        }
    }

    fn without_object(&self, object: &Object) -> Object {
        let mut out = Object::new();
        for (name, value) in object {
            match self.0.get(name) {
                None => out.insert(name.clone(), value.clone()),
                Some(tree) if tree.0.is_empty() => continue,
                Some(tree) => out.insert(name.clone(), tree.without(value)),
            };
        }
        out
    }

    fn without(&self, value: &Value) -> Value {
        match value {
            Value::Object(object) => self.without_object(object).into(),
            Value::Array(items) => Value::Array(items.iter().map(|v| if v.as_object().is_some() { self.without(v) } else { v.clone() }).collect()),
            other => other.clone(),
        }
    }
}

/// What the client can use (08 §7), as whether it can use each of the forms that this version has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accept {
    did: bool,
    root: bool,
    signing: bool,
    encryption: bool,
    cid: bool,
}

impl Default for Accept {
    fn default() -> Self {
        Accept { did: true, root: true, signing: true, encryption: true, cid: true }
    }
}

impl Accept {
    fn parse(value: &Value) -> Result<Self, Error> {
        let accept = value.as_object().ok_or_else(|| invalid("accept is an object"))?;
        let lists = |member: &str, form: &str| match accept.get(member) {
            None => Ok(true),
            Some(value) => {
                let forms: Option<Vec<&str>> = value.as_array().and_then(|a| a.iter().map(Value::as_str).collect());
                Ok(forms.ok_or_else(|| invalid(format!("accept: {member} is an array of strings")))?.contains(&form))
            }
        };
        Ok(Accept {
            did: lists("did", "key")?,
            root: lists("root", Algorithm::SlhDsa.name())?,
            signing: lists("signing", Algorithm::Falcon.name())?,
            encryption: lists("encryption", Algorithm::MlKem.name())?,
            cid: lists("cid", "raw/sha2-256")?,
        })
    }

    /// Whether a record that this version can check is one that the client can use.
    pub fn takes(&self, record: &Record, kind: &Kind) -> bool {
        self.cid
            && (record.author() == NOBODY || (self.did && self.root && (self.signing || kind.signer() == Signer::Root)))
            && (self.encryption || record.kind() != ENCRYPTION_KEY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_which_names_a_later_version_may_have() {
        let code = |query: &str| Query::parse(&Value::parse(query).unwrap(), &Limits::default()).map(|_| ()).map_err(|e| e.code);
        for query in [
            r#"{"where":{},"group":"author"}"#,
            r#"{"where":{"license":"a"}}"#,
            r#"{"where":{"license.name":"a"}}"#,
            r#"{"where":{"license":{"$eq":"a"}}}"#,
            r#"{"where":{"$nor":[]}}"#,
            r#"{"where":{"body.n":{"$regex":"a"}}}"#,
            r#"{"where":{"$or":[{"body.n":{"$not":{"$near":1}}}]}}"#,
            r#"{"where":{"body.n":{"$elemMatch":{"$size":1}}}}"#,
            r#"{"where":{"author":{"$in":{"$from":{},"$select":"slot","$limit":1}}}}"#,
            r#"{"where":{"author":{"$in":{"$from":{"license":"a"},"$select":"author"}}}}"#,
            r#"{"where":{"author":{"$in":{"$from":{},"$select":"license"}}}}"#,
            r#"{"where":{},"sort":{"license":1}}"#,
            r#"{"where":{},"fields":{"license":1}}"#,
            r#"{"where":{},"include":[{"where":{"id":{"$in":{"$select":"body.quote"}}},"group":1}]}"#,
        ] {
            assert_eq!(code(query), Err("unsupported"), "{query}");
        }
        for query in [
            r#"{"where":{},"Group":1}"#,
            r#"{"where":{},"$where":1}"#,
            r#"{"where":{},"split":4}"#,
            r#"{"where":{"License":"a"}}"#,
            r#"{"where":{"sig":"a"}}"#,
            r#"{"where":{"author.a":"a"}}"#,
            r#"{"where":{"$eq":1}}"#,
            r#"{"where":{"body.n":{"$and":[]}}}"#,
            r#"{"where":{"body.n":{"$Regex":1}}}"#,
            r#"{"where":{"body.n":{"value":1}}}"#,
            r#"{"where":{"author":{"$in":{"$from":{},"$select":"slot","limit":1}}}}"#,
            r#"{"where":{},"sort":{"author":1}}"#,
            r#"{"where":{},"sort":{"meta.bytes":1}}"#,
            r#"{"where":{},"fields":{"author.a":1}}"#,
            r#"{"where":{},"include":[{"where":{"id":{"$in":{"$select":"body.quote"}}},"limit":1}]}"#,
        ] {
            assert_eq!(code(query), Err("invalid"), "{query}");
        }
    }
}
