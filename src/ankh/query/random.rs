//! Random queries of random records, each answered as if every record were
//! looked at: which index a query is read by must never be told by what it
//! finds. Nor what a stream is filed by, by what it says.

use std::task::{Context, Poll, Waker};

use ankh::cid;
use ankh::kind::{DELETION, Kind};
use ankh::sign::RootKey;

use super::*;
use crate::ankh::answer::{self, object};
use crate::ankh::live::{Live, Message};
use crate::ankh::rules::{Rules, Sent};
use crate::ankh::store::{Change, Store, system_clock};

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
        "notes":{"type":"array","max":3,"of":{"type":"string","max":100},"index":["text"]},
        "tags":{"type":"array","max":8,"of":{"type":"string","max":20},"index":["exact"]},
        "stars":{"type":"integer","index":["exact","sort"]}}}}"#,
];

struct Made {
    store: Arc<Store>,
    authors: Vec<String>,
    definitions: [Value; 2],
    kinds: Vec<String>,
    _dir: tempfile::TempDir,
}

const START: i64 = 1_760_000_000_000;

fn texts_of(r: &mut Random, n: usize) -> String {
    let mut out = String::new();
    for _ in 0..1 + r.below(n) {
        let word = *r.of(&WORDS);
        out += &if r.one_in(5) {
            word.to_uppercase()
        } else {
            word.to_owned()
        };
        out += *r.of(&[" ", " ", " ", ", ", "-", " é", "\"\n"]);
    }
    out.trim_end().to_owned()
}

/// What to search for: a word or more, perhaps in a row, and perhaps others
/// left out.
fn search(r: &mut Random) -> String {
    let mut terms = Vec::new();
    for i in 0..1 + r.below(3) {
        let words = [*r.of(&WORDS), *r.of(&WORDS)];
        let term = match r.below(5) {
            0 => format!("\"{}\"", words.join(" ")),
            1 => words.join("-"),
            _ => words[0].to_owned(),
        };
        let minus = if i > 0 && r.one_in(3) { "-" } else { "" };
        terms.push(format!("{minus}{term}"));
    }
    terms.join(" ")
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
    let made = Made {
        store,
        authors,
        definitions,
        kinds,
        _dir: dir,
    };
    let mut left = records;
    while left > 0 {
        let batch: Vec<Sent> = (0..left.min(2_000))
            .map(|_| made.record(r, records))
            .collect();
        left -= batch.len();
        made.store
            .write_now(move |w| batch.iter().try_for_each(|sent| w.put_record(sent)))
            .unwrap();
    }
    made
}

impl Made {
    /// A record, at random, among so many.
    fn record(&self, r: &mut Random, records: usize) -> Sent {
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
        if k == 1 && r.one_in(4) {
            let notes: Vec<Value> = (0..1 + r.below(3)).map(|_| texts_of(r, 3).into()).collect();
            body.insert("notes".into(), notes.into());
        }
        // Few enough times that many are at the same one.
        let at = START + r.below(records / 2 + 1) as i64 * 1_000;
        // Mostly the first author's.
        let author = if r.one_in(2) {
            &self.authors[0]
        } else {
            r.of(&self.authors)
        };
        let mut more = answer::object([]);
        if k == 1 {
            let slot = format!("s{}", r.below(records / 30 + 1));
            more.insert("slot".into(), slot.into());
            let updated = ankh::time::timestamp(at + r.below(100_000) as i64);
            more.insert("updated".into(), updated.into());
        }
        if r.one_in(20) {
            let ahead = if r.one_in(2) { 1_000_000_000_000 } else { 1 };
            let expires = ankh::time::timestamp(START + 1_000_000_000 + ahead);
            more.insert("expires".into(), expires.into());
        }
        self.sent(&self.definitions[k], author, at, body, more)
    }

    fn sent(&self, definition: &Value, author: &str, at: i64, body: Object, more: Object) -> Sent {
        let mut record = answer::object([
            ("author", author.into()),
            ("key", cid::of_bytes(b"key").into()),
            ("kind", cid::of(definition).into()),
            ("published", ankh::time::timestamp(at).into()),
            ("body", body.into()),
        ]);
        record.extend(more);
        let id = cid::of(&Value::Object(record.clone()));
        record.insert("id".into(), id.into());
        record.insert("sig".into(), "AAAA".into());
        let request = answer::object([
            ("record", record.into()),
            ("definition", definition.clone()),
        ]);
        Sent::parse(&Value::from(request).canonical(), None, &ankh::kind::Anew)
            .unwrap_or_else(|e| panic!("{}", e.message))
    }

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
            10 => ("$text", search(r).into()),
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
        let mut filter = if r.one_in(4) {
            // As people search, which the indexes mostly decide.
            let mut filter = object([("$text", search(r).into())]);
            if !r.one_in(3) {
                filter.insert("kind".into(), r.of(&self.kinds).clone().into());
            }
            filter
        } else {
            self.filter(r, records)
        };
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

impl Made {
    /// A query as feeds have them, of what some others say who or what it's
    /// of, and with something of who or what each is.
    fn feed(&self, r: &mut Random, records: usize) -> Value {
        let any = |name: &str, by: Value| {
            let by = object([("$in", by)]);
            object([(name, by.into())])
        };
        let word = |r: &mut Random| Value::from(*r.of(&WORDS));
        let slot = |r: &mut Random| Value::from(format!("s{}", r.below(records / 30 + 1)));
        let page = || ("kind", Value::from(self.kinds[1].clone()));
        let what = *r.of(&["author", "body.tags"]);
        let from = match r.below(3) {
            0 => object([page(), ("body.tags", word(r))]),
            1 => object([
                page(),
                ("slot", slot(r)),
                ("author", r.of(&self.authors).clone().into()),
            ]),
            _ => object([("body.stars", Value::Integer(r.below(12) as i64))]),
        };
        let from = object([("$from", from.into()), ("$select", what.into())]);
        let mut filter = match r.below(3) {
            // Only what includes find depends on others then.
            0 => object([("body.stars", Value::Integer(r.below(12) as i64))]),
            _ => any(what, from.into()),
        };
        if !r.one_in(3) {
            filter.insert("kind".into(), r.of(&self.kinds).clone().into());
        }
        let mut out = object([("where", filter.into())]);
        if !r.one_in(3) {
            let what = *r.of(&["author", "body.tags"]);
            let mut filter = any(what, object([("$select", what.into())]).into());
            filter.extend(if what == "author" {
                object([page(), ("slot", slot(r))])
            } else {
                object([
                    ("kind", r.of(&self.kinds).clone().into()),
                    ("author", r.of(&self.authors).clone().into()),
                ])
            });
            let include = Value::from(object([("where", filter.into())]));
            out.insert("include".into(), vec![include].into());
        }
        out.into()
    }
}

/// All there is.
fn everything(view: &View) -> Result<Vec<Held>> {
    let mut all = Vec::new();
    view.each(view.t().records, b"", |key, _| {
        let seq = u64::from_be_bytes(key.try_into().unwrap());
        all.extend(view.load(seq)?);
        Ok(true)
    })?;
    Ok(all)
}

/// What a query finds, by looking at all there is.
fn by_looking(view: &View, query: &Query, bounds: &Bounds) -> Result<Vec<Held>> {
    let ready = view.prepare(query, None, bounds)?;
    let q = &ready.query;
    let mut found: Vec<(Vec<u8>, Held)> = everything(view)?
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
    compare(0x5eed, 400, 400);
}

/// Streams that are told what they're filed by say what they would if they
/// were told everything.
fn compare_streams(seed: u64, records: usize, streams: usize, rounds: usize) {
    let r = &mut Random(seed);
    let made = make(r, records);
    let (bounds, mut told) = (Bounds::default(), made.store.changes());
    let mut open = Vec::new();
    while open.len() < streams {
        let value = if r.one_in(2) {
            made.query(r, records)
        } else {
            made.feed(r, records)
        };
        let Ok(query) = Query::parse_live(&value, &bounds.limits) else {
            continue;
        };
        if query.distinct {
            continue;
        }
        let (query, ear) = (Arc::new(query), made.store.listen());
        let live = || Live::new(made.store.clone(), query.clone(), None, bounds.clone());
        let mut both = [live(), live()];
        // Few, so that what's included is mostly found later.
        let stored = r.below(3);
        let opened = made.store.read(|view| {
            both.iter_mut().try_for_each(|live| {
                live.refresh(view)?;
                live.stored(view, stored).map(drop)
            })
        });
        if opened.is_err() {
            continue;
        }
        let (keys, also) = both[0].to_file().unwrap();
        ear.file(keys, also);
        open.push((value, ear, both));
    }
    let say = |live: &mut Live, change: &Change| -> Vec<String> {
        let messages = live.change(change).unwrap().into_iter();
        let say = |message| match message {
            Message::Own(name, data) => format!("{name} {}", String::from_utf8(data).unwrap()),
            Message::Whole(arrived) => format!("record {}", arrived.held.record.canonical()),
        };
        messages.map(say).collect()
    };
    let deletion = ankh::kind::protocol().iter().find(|k| k.id() == DELETION);
    let deletion = Value::parse(deletion.unwrap().canonical()).unwrap();
    let cx = &Context::from_waker(Waker::noop());
    let (mut changes, mut heard, mut said) = (0, 0, 0);
    for _ in 0..rounds {
        for _ in 0..=r.below(8) {
            let sent = if r.one_in(5) {
                // One that's deleted, by who wrote it.
                let all = made.store.read(everything).unwrap();
                let gone = r.of(&all).record.clone();
                let ids = object([("ids", vec![Value::from(gone.id())].into())]);
                let at = START + 2_000_000_000;
                made.sent(&deletion, gone.author(), at, ids, object([]))
            } else {
                made.record(r, records)
            };
            made.store.write_now(move |w| w.put_record(&sent)).unwrap();
        }
        let all: Vec<_> = std::iter::from_fn(|| told.try_recv().ok()).collect();
        changes += all.len();
        for (value, ear, [filed, other]) in &mut open {
            let expected: Vec<_> = all.iter().flat_map(|change| say(other, change)).collect();
            let mut got = Vec::new();
            while let Poll::Ready(change) = ear.poll_next(cx) {
                got.extend(say(filed, &change.expect("it missed nothing")));
                if let Some((keys, also)) = filed.to_file() {
                    ear.file(keys, also);
                }
                heard += 1;
            }
            assert!(
                got == expected,
                "{}: said {got:#?}, and would have {expected:#?}",
                value.canonical()
            );
            said += got.len();
        }
    }
    println!("of {changes} changes, {streams} streams heard {heard}, and said {said}");
    assert!(heard < changes * streams * 3 / 4 && said > heard / 5);
}

#[test]
fn says_what_it_would_if_told_everything() {
    compare_streams(0xea5, 300, 150, 60);
}

/// The same with more of everything: for changes to how streams are filed.
#[test]
#[ignore]
fn says_what_it_would_if_told_everything_in_more() {
    for seed in 1..=8 {
        compare_streams(seed * 0x9e37_79b9, 1_000, 300, 100);
    }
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
