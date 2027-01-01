//! Random queries of random records, each answered as if every record were
//! looked at: which index a query is read by must never be told by what it
//! finds.

use ankh::cid;
use ankh::kind::Kind;
use ankh::sign::RootKey;

use super::*;
use crate::ankh::answer;
use crate::ankh::rules::{Rules, Sent};
use crate::ankh::store::{Store, system_clock};

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }

    fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.below(all.len())]
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

const WORDS: [&str; 9] = [
    "ankh", "relay", "river", "stone", "bread", "falcon", "delta", "papyrus", "reed",
];

const KINDS: [&str; 2] = [
    r#"{"name":"random-post","body":{"type":"object","fields":{
        "text":{"type":"string","max":500,"index":["text","autocomplete"]},
        "tags":{"type":"array","max":8,"of":{"type":"string","max":20},"index":["exact"]},
        "stars":{"type":"integer","index":["exact","sort"]},
        "plain":{"type":"string","max":20}}}}"#,
    r#"{"name":"random-page","slot":{"type":"string","max":20},"body":{"type":"object","fields":{
        "title":{"type":"string","max":100,"index":["exact","autocomplete","text"]},
        "tags":{"type":"array","max":8,"of":{"type":"string","max":20},"index":["exact"]},
        "stars":{"type":"integer","index":["exact","sort"]}}}}"#,
];

struct Made {
    store: Arc<Store>,
    authors: Vec<String>,
    kinds: Vec<String>,
    _dir: tempfile::TempDir,
}

const START: i64 = 1_760_000_000_000;

fn texts_of(r: &mut Random, n: usize) -> String {
    (0..1 + r.below(n))
        .map(|_| *r.of(&WORDS))
        .collect::<Vec<_>>()
        .join(" ")
}

fn make(r: &mut Random, records: usize) -> Made {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        dir.path().join("files"),
        1 << 34,
        Rules::default(),
        system_clock(),
    )
    .unwrap();
    let definitions = KINDS.map(|k| Value::parse_query(k).unwrap());
    let kinds: Vec<String> = definitions
        .iter()
        .map(|d| Kind::parse(d).unwrap().id().to_owned())
        .collect();
    let authors: Vec<String> = (1..=7)
        .map(|n| RootKey::from_seed(&[n; 48]).identity())
        .collect();
    let time = |ms: i64| Value::from(ankh::time::timestamp(ms));
    let mut left = records;
    while left > 0 {
        let batch: Vec<Sent> = (0..left.min(2_000))
            .map(|_| {
                let k = usize::from(r.one_in(3));
                let tags: Vec<Value> = (0..r.below(4)).map(|_| (*r.of(&WORDS)).into()).collect();
                let mut body = answer::object([]);
                if !r.one_in(4) {
                    body.insert("tags".into(), tags.into());
                }
                if !r.one_in(5) {
                    body.insert("stars".into(), Value::Integer(r.below(12) as i64));
                }
                body.insert(["text", "title"][k].into(), texts_of(r, 6).into());
                // Few enough times that many are at the same one.
                let at = START + r.below(records / 2 + 1) as i64 * 1_000;
                // Mostly the first author's.
                let author = if r.one_in(2) {
                    &authors[0]
                } else {
                    r.of(&authors)
                };
                let mut record = answer::object([
                    ("author", author.clone().into()),
                    ("key", cid::of_bytes(b"key").into()),
                    ("kind", kinds[k].clone().into()),
                    ("published", time(at)),
                    ("body", body.into()),
                ]);
                if k == 1 {
                    record.insert(
                        "slot".into(),
                        format!("s{}", r.below(records / 30 + 1)).into(),
                    );
                    record.insert("updated".into(), time(at + r.below(100_000) as i64));
                }
                if r.one_in(20) {
                    let ahead = if r.one_in(2) { 1_000_000_000_000 } else { 1 };
                    record.insert("expires".into(), time(START + 1_000_000_000 + ahead));
                }
                let id = cid::of(&Value::Object(record.clone()));
                record.insert("id".into(), id.into());
                record.insert("sig".into(), "AAAA".into());
                let request = answer::object([
                    ("record", record.into()),
                    ("definition", definitions[k].clone()),
                ]);
                Sent::parse(&Value::from(request).canonical(), None, &ankh::kind::Anew)
                    .unwrap_or_else(|e| panic!("{}", e.message))
            })
            .collect();
        left -= batch.len();
        store
            .write_now(move |w| batch.iter().try_for_each(|sent| w.put_record(sent)))
            .unwrap();
    }
    Made {
        store,
        authors,
        kinds,
        _dir: dir,
    }
}

impl Made {
    /// A condition on something, at random.
    fn condition(&self, r: &mut Random, out: &mut Object, records: usize) {
        let word = |r: &mut Random| Value::from(*r.of(&WORDS));
        let stars = |r: &mut Random| Value::Integer(r.below(12) as i64);
        let ops = |ops: Vec<(&str, Value)>| -> Value {
            let ops = ops
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value));
            ops.collect::<Object>().into()
        };
        let time = |r: &mut Random| {
            Value::from(ankh::time::timestamp(
                START + r.below(records / 2 + 1) as i64 * 1_000,
            ))
        };
        let (path, value) = match r.below(12) {
            0 | 1 => ("author", Value::from(r.of(&self.authors).clone())),
            2 => {
                let some: Vec<Value> = self.authors[r.below(5)..]
                    .iter()
                    .cloned()
                    .map(Value::from)
                    .collect();
                (
                    "author",
                    ops(vec![(["$in", "$nin"][r.below(2)], some.into())]),
                )
            }
            3 => ("body.tags", word(r)),
            4 => {
                let two =
                    Value::Array(vec![WORDS[r.below(4)].into(), WORDS[4 + r.below(5)].into()]);
                (
                    "body.tags",
                    ops(vec![(*r.of(&["$in", "$all", "$nin", "$only"]), two)]),
                )
            }
            5 => ("body.stars", stars(r)),
            6 => (
                "body.stars",
                ops(vec![(
                    *r.of(&["$gt", "$gte", "$lt", "$lte", "$ne"]),
                    stars(r),
                )]),
            ),
            7 => (
                "published",
                ops(vec![(*r.of(&["$gt", "$gte", "$lt", "$lte"]), time(r))]),
            ),
            8 => ("updated", ops(vec![("$gte", time(r))])),
            9 => (
                *r.of(&["body.title", "body.text"]),
                ops(vec![(
                    "$autocomplete",
                    (*r.of(&["ri", "del", "stone b", "a"])).into(),
                )]),
            ),
            10 => (
                "$text",
                format!("{}{}", r.of(&["", "-reed "]), r.of(&WORDS)).into(),
            ),
            _ => (
                *r.of(&["body.tags", "body.stars", "slot"]),
                ops(vec![("$exists", Value::Bool(r.one_in(2)))]),
            ),
        };
        out.insert(path.into(), value);
    }

    fn filter(&self, r: &mut Random, records: usize) -> Object {
        let mut out = answer::object([]);
        match r.below(5) {
            0 => {}
            1 => {
                let both = self
                    .kinds
                    .iter()
                    .cloned()
                    .map(Value::from)
                    .collect::<Vec<_>>();
                out.insert("kind".into(), answer::object([("$in", both.into())]).into());
            }
            _ => drop(out.insert("kind".into(), r.of(&self.kinds).clone().into())),
        }
        for _ in 0..r.below(4) {
            self.condition(r, &mut out, records);
        }
        if r.one_in(3) {
            let either: Vec<Value> = (0..2)
                .map(|_| {
                    let mut o = answer::object([]);
                    while o.is_empty() {
                        self.condition(r, &mut o, records);
                        o.remove("$text");
                    }
                    // As notifications have them.
                    if r.one_in(3) {
                        o.insert("kind".into(), r.of(&self.kinds).clone().into());
                    }
                    o.into()
                })
                .collect();
            out.insert((*r.of(&["$or", "$and"])).into(), either.into());
        }
        out
    }

    fn query(&self, r: &mut Random, records: usize) -> Value {
        let mut filter = self.filter(r, records);
        if r.one_in(8) {
            let mut from = self.filter(r, records);
            from.remove("$text");
            let sub = answer::object([
                ("$from", from.into()),
                ("$select", (*r.of(&["author", "body.tags"])).into()),
            ]);
            let to = if sub["$select"].as_str() == Some("author") {
                "author"
            } else {
                "body.tags"
            };
            filter.insert(to.into(), answer::object([("$in", sub.into())]).into());
        }
        let text = filter.contains_key("$text");
        let mut out = answer::object([("where", filter.into())]);
        if r.one_in(3) {
            out.insert("versions".into(), "all".into());
        }
        if r.one_in(6) {
            out.insert("distinct".into(), "author".into());
        }
        let sorts = [
            "published",
            "updated",
            "meta.seq",
            "body.stars",
            "meta.score",
        ];
        if !r.one_in(3) {
            let by = r.of(&sorts[..if text { 5 } else { 4 }]);
            let way = if *by == "meta.score" || r.one_in(2) {
                -1
            } else {
                1
            };
            out.insert(
                "sort".into(),
                answer::object([(by, Value::Integer(way))]).into(),
            );
        }
        out.into()
    }
}

/// What a query finds, by looking at all there is.
fn by_looking(view: &View, query: &Query, bounds: &Bounds) -> Result<Vec<Held>> {
    let ready = view.prepare(query, None, bounds)?;
    let mut all = Vec::new();
    view.each(view.t().records, b"", |key, _| {
        let seq = u64::from_be_bytes(key.try_into().unwrap());
        all.extend(view.load(seq)?);
        Ok(true)
    })?;
    let q = &ready.query;
    let mut found: Vec<(Vec<u8>, Held)> = all
        .into_iter()
        .filter(|h| (q.all_versions || h.header.replaced.is_none()) && View::admits(view.now, h, q))
        .map(|h| (view.place(&Hit::of(&h), q).unwrap(), h))
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    if q.sort.descending {
        found.reverse();
    }
    let mut seen = HashSet::new();
    found.retain(|(_, h)| !query.distinct || seen.insert(h.record.author().to_owned()));
    Ok(found.into_iter().map(|(_, h)| h).collect())
}

fn compare(seed: u64, records: usize, queries: usize) {
    let r = &mut Random(seed);
    let made = make(r, records);
    let (mut answered, mut found_some) = (0, 0);
    for _ in 0..queries {
        let mut value = made.query(r, records);
        // Pages cut short by how much they read, and not.
        let bounds = Bounds {
            page: *r.of(&[40, 5_000]),
            ..Bounds::default()
        };
        if let Value::Object(q) = &mut value {
            q.insert("limit".into(), Value::Integer(*r.of(&[1, 7, 100, 500])));
        }
        let Ok(query) = Query::parse(&value, &bounds.limits) else {
            continue;
        };
        let expected = match made.store.read(|view| by_looking(view, &query, &bounds)) {
            Ok(found) => found.iter().map(|h| h.id().to_owned()).collect::<Vec<_>>(),
            Err(Fail::Refused(_)) => continue,
            Err(err) => panic!("{err:?}"),
        };
        // Thousands, a few at a time, take long.
        if expected.len() / query.limit.unwrap_or(1) > 100 {
            continue;
        }
        let mut got = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = made
                .store
                .read(|view| view.page(&query, None, after.as_deref(), &bounds));
            let page = match page {
                Ok(page) => page,
                Err(err) => panic!("{}: {err:?}", value.canonical()),
            };
            let sent = Value::parse(std::str::from_utf8(&page.json).unwrap()).unwrap();
            let records = sent.get("records").and_then(Value::as_array).unwrap();
            assert_eq!(page.found, records.len());
            got.extend(
                records
                    .iter()
                    .map(|x| x.get("id").and_then(Value::as_str).unwrap().to_owned()),
            );
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert!(
            got == expected,
            "{} of {}: {}",
            got.len(),
            expected.len(),
            value.canonical()
        );
        answered += 1;
        found_some += usize::from(!expected.is_empty());

        let mut counted = value.as_object().unwrap().clone();
        ["limit", "sort"]
            .iter()
            .for_each(|m| drop(counted.remove(m)));
        if let Ok((query, by)) = Query::parse_count(&counted.clone().into(), &bounds.limits) {
            let count = made
                .store
                .reads()
                .count(&query, &by, None, &bounds)
                .unwrap();
            // Those without what they're sorted by aren't found, but count.
            let sorted_by_stars = value
                .get("sort")
                .is_some_and(|s| s.get("body.stars").is_some());
            if !sorted_by_stars {
                assert_eq!(
                    count.get("count").and_then(Value::as_integer),
                    Some(expected.len() as i64),
                    "{}",
                    Value::Object(counted).canonical()
                );
            }
        }
    }
    println!("{answered} queries, of which {found_some} found something");
    assert!(answered > queries / 2 && found_some > queries / 5);
}

#[test]
fn finds_what_looking_at_everything_does() {
    compare(0x5eed, 400, 200);
}

/// The same with more of everything: for changes to how queries are read.
#[test]
#[ignore]
fn finds_what_looking_at_everything_does_in_more() {
    for seed in 1..=4 {
        compare(seed * 0x9e37_79b9, 5_000, 400);
    }
}

/// How long queries take of a store with many records, and storing them.
#[test]
#[ignore]
fn speed() {
    let r = &mut Random(7);
    let start = std::time::Instant::now();
    let made = make(r, 200_000);
    println!("made 200,000 records in {:?}", start.elapsed());
    let (post, page) = (&made.kinds[0], &made.kinds[1]);
    let someone = &made.authors[3];
    let bounds = Bounds::default();
    let queries = [
        ("newest", r#"{"where":{},"limit":20}"#.to_string()),
        (
            "of a kind",
            format!(r#"{{"where":{{"kind":"{post}"}},"limit":20}}"#),
        ),
        (
            "of an author and kind",
            format!(r#"{{"where":{{"author":"{someone}","kind":"{post}"}},"limit":20}}"#),
        ),
        (
            "of a tag",
            format!(r#"{{"where":{{"kind":"{post}","body.tags":"reed"}},"limit":20}}"#),
        ),
        (
            "of two tags",
            format!(
                r#"{{"where":{{"kind":"{post}","body.tags":{{"$all":["ankh","reed"]}}}},"limit":20}}"#
            ),
        ),
        (
            "by stars",
            format!(r#"{{"where":{{"kind":"{post}"}},"sort":{{"body.stars":-1}},"limit":20}}"#),
        ),
        (
            "by how a word starts",
            format!(
                r#"{{"where":{{"kind":"{page}","body.title":{{"$autocomplete":"pap"}}}},"limit":20}}"#
            ),
        ),
        (
            "text",
            format!(r#"{{"where":{{"kind":"{post}","$text":"papyrus river"}},"limit":20}}"#),
        ),
        (
            "text by score",
            format!(
                r#"{{"where":{{"kind":"{page}","$text":"papyrus river"}},"sort":{{"meta.score":-1}},"limit":20}}"#
            ),
        ),
        (
            "one of each author",
            format!(r#"{{"where":{{"kind":"{post}"}},"distinct":"author","limit":20}}"#),
        ),
        (
            "joined",
            format!(
                r#"{{"where":{{"kind":"{post}","author":{{"$in":{{"$from":{{"kind":"{page}","slot":"s7"}},"$select":"author"}}}}}},"limit":20}}"#
            ),
        ),
    ];
    for (name, query) in queries {
        let value = Value::parse_query(&query).unwrap();
        let query = Query::parse(&value, &bounds.limits)
            .unwrap_or_else(|e| panic!("{name}: {}", e.message));
        let start = std::time::Instant::now();
        let mut found = Ok(0);
        for _ in 0..50 {
            found = made
                .store
                .read(|view| Ok(view.page(&query, None, None, &bounds)?.found));
        }
        println!("{name}: {:?} ({found:?})", start.elapsed() / 50);
        if let Ok((query, by)) = Query::parse_count(
            &Value::from(answer::object([(
                "where",
                value
                    .get("where")
                    .cloned()
                    .unwrap_or(answer::object([]).into()),
            )])),
            &bounds.limits,
        ) {
            let start = std::time::Instant::now();
            let count = made
                .store
                .reads()
                .count(&query, &by, None, &bounds)
                .map(|c| c.canonical());
            println!("    counted in {:?} ({count:?})", start.elapsed());
        }
    }
}

/// What checking a record costs, before it's stored.
#[test]
#[ignore]
fn speed_of_work() {
    let id = cid::of_bytes(b"a record");
    let mut record = answer::object([("author", RootKey::from_seed(&[1; 48]).identity().into())]);
    record.insert("id".into(), id.into());
    record.insert(
        "work".into(),
        answer::object([("hashwx", Value::Integer(5))]).into(),
    );
    let record = Record::trusted(record);
    let start = std::time::Instant::now();
    let bits: i64 = (0..1_000).map(|_| record.work("hashwx")).sum();
    println!("work: {:?} ({bits})", start.elapsed() / 1_000);
}
