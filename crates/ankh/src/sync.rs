//! Fingerprints, by which relays compare what they have (08 §11.1), and finding what one has that you
//! lack (07 §6.2).

use std::collections::HashSet;

use crate::json::{Object, Value};
use crate::{Error, cid, query_url, time};

/// Makes the fingerprint of a range from its ids, given in order, without keeping them all.
#[derive(Debug, Default)]
pub struct Fingerprint {
    piece: Vec<Value>,
    pieces: Vec<Value>,
}

impl Fingerprint {
    pub fn push(&mut self, id: &str) {
        self.piece.push(id.into());
        if id.ends_with("aa") {
            self.cut();
        }
    }

    fn cut(&mut self) {
        let piece = Value::Array(std::mem::take(&mut self.piece));
        self.pieces.push(cid::of(&piece).into());
    }

    pub fn finish(mut self) -> String {
        if !self.piece.is_empty() {
            self.cut();
        }
        cid::of(&Value::Array(self.pieces))
    }
}

/// The fingerprint of a range with these ids, in order.
pub fn fingerprint<S: AsRef<str>>(ids: &[S]) -> String {
    let mut fingerprint = Fingerprint::default();
    ids.iter().for_each(|id| fingerprint.push(id.as_ref()));
    fingerprint.finish()
}

/// What a comparison takes of a record: its time (02 §2.7), then its id, which is their order.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub updated: String,
    pub id: String,
}

/// What to ask the other next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// The answer to this count, which has `split`.
    Count(Value),
    /// The answer to this query, or the page of it that starts after this.
    Page(Value, Option<String>),
}

/// From one time up to but without another, or from the first and to the last.
#[derive(Clone, Debug, Default)]
struct Span {
    from: Option<String>,
    to: Option<String>,
}

#[derive(Clone, Debug)]
enum Step {
    Compare(Span),
    List(Span, Option<String>),
}

/// How many ranges to ask for at a time.
const SPLIT: i64 = 16;
/// The ids of a range with no more records than this are listed, rather than split again.
const LIST: i64 = 100;

/// Finds the ids of the records in a scope that another relay has and you don't (07 §6.2). It asks nothing
/// itself: put each [`ask`](Self::ask) to the relay, and give its answer to [`answer`](Self::answer), until
/// there's no more to ask. A relay that answers with nonsense may keep it going for as long as it's asked,
/// so stop at some number.
#[derive(Clone, Debug)]
pub struct Comparison {
    scope: Object,
    mine: Vec<Entry>,
    have: HashSet<String>,
    steps: Vec<Step>,
}

impl Comparison {
    /// `scope` has a query's `where`, and `versions` or `accept` if need be. `mine` are all the records you
    /// have in it, and those that you once refused or dropped, in any order.
    pub fn new(scope: Object, mut mine: Vec<Entry>) -> Self {
        mine.sort_unstable();
        mine.dedup();
        let have = mine.iter().map(|e| e.id.clone()).collect();
        Comparison { scope, mine, have, steps: vec![Step::Compare(Span::default())] }
    }

    /// What to ask next, if there's anything.
    pub fn ask(&self) -> Option<Ask> {
        Some(match self.steps.last()? {
            Step::Compare(span) => {
                let mut query = self.scoped(span);
                query.insert("split".into(), SPLIT.into());
                Ask::Count(query.into())
            }
            Step::List(span, after) => {
                let mut query = self.scoped(span);
                query.insert("fields".into(), [("id", 1.into())].into());
                query.insert("sort".into(), [("updated", 1.into())].into());
                query.insert("limit".into(), LIST.into());
                Ask::Page(query.into(), after.clone())
            }
        })
    }

    /// Takes the answer to what was asked, and gives the ids in it that you lack.
    pub fn answer(&mut self, answer: &Value) -> Result<Vec<String>, Error> {
        let bad = |why: &str| Error::invalid(format!("the relay answered with {why}"));
        match self.steps.pop() {
            None => Ok(Vec::new()),
            Some(Step::List(span, _)) => {
                let records = answer.get("records").and_then(Value::as_array).ok_or_else(|| bad("no records"))?;
                if let Some(next) = answer.get("next") {
                    let next = query_url::cursor(next.as_str().unwrap_or_default())?;
                    self.steps.push(Step::List(span, Some(next)));
                }
                let ids = records.iter().filter_map(|r| r.get("id")?.as_str());
                Ok(ids.filter(|id| !self.have.contains(*id)).map(str::to_owned).collect())
            }
            Some(Step::Compare(span)) => {
                let ranges = answer.get("ranges").and_then(Value::as_array).ok_or_else(|| bad("no ranges"))?;
                self.compare(span, ranges).ok_or_else(|| bad("ranges that aren't those it was asked for"))?;
                Ok(Vec::new())
            }
        }
    }

    /// Says what to do about each range, unless they aren't in order within what was asked.
    fn compare(&mut self, span: Span, ranges: &[Value]) -> Option<()> {
        let mut read = Vec::with_capacity(ranges.len());
        for range in ranges {
            let from = range.get("from")?.as_str().filter(|f| time::is_timestamp(f))?;
            let is_after = |t: &Option<String>| t.as_deref().is_none_or(|t| t <= from);
            let is_in_order = read.last().is_none_or(|(last, ..): &(&str, _, _)| *last < from);
            if !is_in_order || !is_after(&span.from) || span.to.as_deref().is_some_and(|to| to <= from) {
                return None;
            }
            read.push((from, range.get("count")?.as_integer().filter(|n| *n > 0)?, range.get("fingerprint")?.as_str()?));
        }
        // Neighbors that differ and are few enough to list, in one request.
        let mut few: Option<(Span, i64)> = None;
        for (i, (from, count, theirs)) in read.iter().enumerate() {
            // The first and last reach to the ends of what was asked, so that no record falls between two answers.
            let range = Span {
                from: if i == 0 { span.from.clone() } else { Some((*from).to_owned()) },
                to: read.get(i + 1).map(|(next, ..)| (*next).to_owned()).or_else(|| span.to.clone()),
            };
            if self.fingerprint(&range) == *theirs {
                self.steps.extend(few.take().map(|(span, _)| Step::List(span, None)));
            } else if *count > LIST && read.len() > 1 {
                self.steps.extend(few.take().map(|(span, _)| Step::List(span, None)));
                self.steps.push(Step::Compare(range));
            } else if let Some((span, so_far)) = few.as_mut().filter(|(_, so_far)| so_far.saturating_add(*count) <= LIST) {
                span.to = range.to;
                *so_far += count;
            } else {
                // One range is all of one time, or a single record, and never splits further.
                self.steps.extend(few.replace((range, *count)).map(|(span, _)| Step::List(span, None)));
            }
        }
        self.steps.extend(few.map(|(span, _)| Step::List(span, None)));
        Some(())
    }

    /// The scope with a span's bounds beside the filter's own members, some of which count only at its top level (08 §2.3).
    fn scoped(&self, span: &Span) -> Object {
        let mut query = self.scope.clone();
        let mut updated = Object::new();
        updated.extend(span.from.as_ref().map(|t| ("$gte".to_owned(), t.clone().into())));
        updated.extend(span.to.as_ref().map(|t| ("$lt".to_owned(), t.clone().into())));
        if !updated.is_empty() {
            let mut filter = query.get("where").and_then(Value::as_object).cloned().unwrap_or_default();
            let mut all = filter.get("$and").and_then(Value::as_array).unwrap_or_default().to_vec();
            all.push([("updated", updated.into())].into());
            filter.insert("$and".into(), all.into());
            query.insert("where".into(), filter.into());
        }
        query
    }

    fn fingerprint(&self, span: &Span) -> String {
        let at = |t: &str| self.mine.partition_point(|e| *e.updated < *t);
        let from = span.from.as_deref().map_or(0, at);
        let to = span.to.as_deref().map_or(self.mine.len(), at);
        let mut out = Fingerprint::default();
        self.mine[from..to.max(from)].iter().for_each(|e| out.push(&e.id));
        out.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: i64) -> Entry {
        // Three at each time.
        Entry { updated: time::timestamp(n / 3 * 1000), id: cid::of(&n.into()) }
    }

    fn string<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
        path.iter().try_fold(value, |v, name| v.get(name))?.as_str()
    }

    /// What a relay with these answers, which has them in order.
    fn answer(theirs: &[Entry], ask: &Ask) -> Value {
        let (Ask::Count(query) | Ask::Page(query, _)) = ask;
        let bounds = query.get("where").and_then(|w| w.get("$and")?.as_array()?.last()?.get("updated").cloned()).unwrap_or(Object::new().into());
        let within = |e: &&Entry| string(&bounds, &["$gte"]).is_none_or(|t| *t <= *e.updated) && string(&bounds, &["$lt"]).is_none_or(|t| *e.updated < *t);
        let found: Vec<&Entry> = theirs.iter().filter(within).collect();
        match ask {
            Ask::Page(_, after) => {
                let start = after.as_ref().map_or(0, |a| a.parse().unwrap());
                let records: Vec<Value> = found.iter().skip(start).take(LIST as usize).map(|e| [("id", e.id.clone().into())].into()).collect();
                let mut page = Object::from([("records".to_owned(), records.into())]);
                if start + (LIST as usize) < found.len() {
                    page.insert("next".into(), (start + LIST as usize).to_string().into());
                }
                page.into()
            }
            Ask::Count(_) => {
                let size = found.len().div_ceil(SPLIT as usize);
                let (mut ranges, mut start) = (Vec::new(), 0);
                while start < found.len() {
                    let mut end = (start + size).min(found.len());
                    while end < found.len() && found[end].updated == found[end - 1].updated {
                        end += 1;
                    }
                    let ids: Vec<&str> = found[start..end].iter().map(|e| &*e.id).collect();
                    ranges.push([("from", found[start].updated.clone().into()), ("count", (ids.len() as i64).into()), ("fingerprint", fingerprint(&ids).into())].into());
                    start = end;
                }
                [("count", (found.len() as i64).into()), ("ranges", ranges.into())].into()
            }
        }
    }

    fn found(theirs: Vec<i64>, mine: Vec<i64>) -> (HashSet<String>, usize) {
        let mut theirs: Vec<Entry> = theirs.into_iter().map(entry).collect();
        theirs.sort();
        let scope = Object::from([("where".to_owned(), Object::new().into())]);
        let mut comparison = Comparison::new(scope, mine.into_iter().map(entry).collect());
        let (mut out, mut asked) = (HashSet::new(), 0);
        while let Some(ask) = comparison.ask() {
            out.extend(comparison.answer(&answer(&theirs, &ask)).unwrap());
            asked += 1;
        }
        (out, asked)
    }

    #[test]
    fn finds_what_is_missing() {
        let ids = |of: &dyn Fn(i64) -> bool, to: i64| (0..to).filter(|n| of(*n)).map(|n| entry(n).id).collect::<HashSet<_>>();
        assert_eq!(found((0..3_000).collect(), (0..3_000).collect()), (HashSet::new(), 1));
        assert_eq!(found(vec![], (0..10).collect()), (HashSet::new(), 1));
        assert_eq!(found((0..2_000).collect(), vec![]).0, ids(&|_| true, 2_000));
        let (missing, asked) = found((0..3_000).collect(), (0..4_000).filter(|n| *n != 7 && *n != 2_900).collect());
        assert_eq!(missing, ids(&|n| n == 7 || n == 2_900, 3_000));
        // Little is asked if little is missing.
        assert!(asked < 10, "{asked}");
        assert_eq!(found((0..3_000).collect(), (0..3_000).filter(|n| n % 97 != 0).collect()).0, ids(&|n| n % 97 == 0, 3_000));
    }

    #[test]
    fn refuses_nonsense() {
        let range = |from: &str| Value::from([("from", from.into()), ("count", 200.into()), ("fingerprint", "x".into())]);
        let (early, late) = (time::timestamp(1000), time::timestamp(2000));
        let ranges = |all: &[&str]| Value::from([("ranges", Value::from(all.iter().map(|f| range(f)).collect::<Vec<_>>()))]);
        let new = || Comparison::new(Object::from([("where".to_owned(), Object::new().into())]), Vec::new());
        for bad in [Object::new().into(), ranges(&["now"]), ranges(&[&late, &early]), ranges(&[&early, &early])] {
            assert!(new().answer(&bad).is_err(), "{}", bad.canonical());
        }
        // Each range that's split again has to be within itself.
        let mut comparison = new();
        comparison.answer(&ranges(&[&early, &late])).unwrap();
        assert!(comparison.answer(&ranges(&[&early, &late])).is_err());
    }
}
