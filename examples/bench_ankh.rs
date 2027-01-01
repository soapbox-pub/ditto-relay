//! Time what an Ankh relay does most, on made-up records.
//!
//! ```sh
//! cargo run --release --example bench_ankh -- fill DIR [RECORDS]
//! cargo run --release --example bench_ankh -- run DIR [NAME]
//! cargo run --release --example bench_ankh -- http DIR URL [CONNECTIONS]
//! ```
//!
//! `fill` makes a store in `DIR/ankh` of so many records, 100,000 unless
//! told, always the same ones, and writes the queries to time in
//! `DIR/queries.jsonl`: those that Ditto makes, and some that are hard.
//! `run` times them on the store itself, or those with `NAME` in their name,
//! then what arrives for open streams, and says how many instructions one
//! took, in thousands: what else the machine does hardly changes that, so
//! it's what to compare two builds by. `http` asks them of a relay with
//! `data_dir = DIR`.
//!
//! What's made has signatures that aren't any, as storing takes them to be
//! checked: how long that takes isn't timed here.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use ankh::json::{Object, Value};
use ankh::kind::Kind;
use ankh::query::Query;
use ankh::record::Record;
use ankh::{cid, query_url, time};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use ditto_relay::ankh::live::Live;
use ditto_relay::ankh::query::Bounds;
use ditto_relay::ankh::rules::{Rules, Sent};
use ditto_relay::ankh::store::{Fail, Store, system_clock};
use ditto_relay::capture;
use serde_json::json;

mod counter;

use counter::Counter;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// When the first record is published, in milliseconds: October 2025.
const T0: i64 = 1_760_000_000_000;
/// Records are published this far apart.
const STEP: i64 = 1_000;
const WORDS: [&str; 24] = [
    "ankh",
    "nostr",
    "relay",
    "quantum",
    "lattice",
    "falcon",
    "signature",
    "chess",
    "go",
    "music",
    "film",
    "garden",
    "coffee",
    "rust",
    "typescript",
    "sqlite",
    "index",
    "query",
    "feed",
    "home",
    "river",
    "papyrus",
    "stone",
    "bread",
];

struct Random(u64);

impl Random {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }

    fn below(&mut self, n: usize) -> usize {
        (self.unit() * n as f64) as usize
    }

    /// Of `n`, the first far more often than the last, as people post.
    fn skewed(&mut self, n: usize) -> usize {
        (self.unit().powi(3) * n as f64) as usize
    }

    fn words(&mut self, n: usize) -> Vec<&'static str> {
        (0..n).map(|_| WORDS[self.below(WORDS.len())]).collect()
    }
}

fn value(json: &serde_json::Value) -> Value {
    Value::parse_query(&json.to_string()).expect("it's Ankh's JSON")
}

/// An identity nobody has the key of.
fn someone(n: usize) -> String {
    let real = "oCQQnGsZ-dIxVle5epMwCPflv5uCpUS1ZQzZALMZeg3qfg";
    let mut bytes = BASE64_URL_SAFE_NO_PAD.decode(real).expect("base64url");
    let rest = bytes.len() - 32;
    for (i, chunk) in bytes[rest..].chunks_mut(8).enumerate() {
        let mixed = (n as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15 ^ (i as u64) << 7);
        chunk.copy_from_slice(&mixed.to_be_bytes());
    }
    format!("did:key:u{}", BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

struct Kinds(HashMap<&'static str, (Arc<Kind>, Value)>);

const KINDS: [&str; 6] = ["post", "comment", "reaction", "repost", "follow", "profile"];

impl Kinds {
    /// The specification's, as its test vectors have them.
    fn new() -> Kinds {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/ankh/vectors/kinds.json"
        );
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors are there"))
                .expect("they're JSON");
        Kinds(
            file["valid"]
                .as_array()
                .expect("an array")
                .iter()
                .filter_map(|k| {
                    let name = KINDS.iter().find(|n| k["definition"]["name"] == **n)?;
                    let definition = value(&k["definition"]);
                    let kind = Kind::parse(&definition).expect("a kind");
                    Some((*name, (Arc::new(kind), definition)))
                })
                .collect(),
        )
    }

    fn id(&self, name: &str) -> &str {
        self.0[name].0.id()
    }

    fn make(
        &self,
        name: &str,
        author: &str,
        at: i64,
        slot: Option<String>,
        body: &serde_json::Value,
    ) -> Sent {
        let (kind, _) = &self.0[name];
        let mut record = Object::new();
        let published = time::timestamp(at);
        record.insert("author".into(), author.into());
        record.insert("key".into(), cid::of(&author.into()).into());
        record.insert("kind".into(), kind.id().into());
        record.insert("published".into(), published.clone().into());
        record.insert("updated".into(), published.into());
        record.insert("body".into(), value(body));
        let slot = slot.unwrap_or_else(|| kind.slot_of(&Record::trusted(record.clone())));
        record.insert("slot".into(), slot.into());
        let id = cid::of(&Value::Object(record.clone()));
        record.insert("id".into(), id.into());
        record.insert("sig".into(), "A".repeat(888).into());
        Sent {
            record: Record::parse(record.into())
                .expect("it's well formed")
                .into(),
            kind: kind.clone(),
            replaces: None,
            viewer: None,
            copy: None,
        }
    }
}

fn open(dir: &Path) -> anyhow::Result<Arc<Store>> {
    let ankh = dir.join("ankh");
    Store::open(
        &ankh,
        ankh.join("files"),
        1 << 40,
        Rules::default(),
        system_clock(),
    )
}

/// Makes records, always the same.
struct Maker {
    kinds: Kinds,
    random: Random,
    authors: Vec<String>,
    at: i64,
    /// The latest posts, and how much was done with each.
    posts: Vec<(String, usize)>,
    made: usize,
}

impl Maker {
    fn new(records: usize) -> Maker {
        Maker {
            kinds: Kinds::new(),
            random: Random(0x5eed_5eed),
            authors: (0..(records / 50).max(2_000)).map(someone).collect(),
            at: T0,
            posts: Vec::new(),
            made: 0,
        }
    }

    fn author(&mut self) -> String {
        let n = self.random.skewed(self.authors.len());
        self.authors[n].clone()
    }

    /// One of the last few hundred posts, the latest most often.
    fn post(&mut self) -> usize {
        let back = (self.random.unit().powi(4) * self.posts.len().min(500) as f64) as usize;
        self.posts.len() - 1 - back
    }

    fn next(&mut self) -> Sent {
        self.at += STEP;
        self.made += 1;
        let author = self.author();
        if self.made <= self.authors.len() {
            let who = &self.authors[self.made - 1];
            let name = format!("{} {}", self.random.words(1)[0], self.made);
            let body = json!({"name": name, "content": self.random.words(8).join(" ")});
            return self
                .kinds
                .make("profile", who, self.at, Some(String::new()), &body);
        }
        let dice = self.random.below(100);
        let slot = Some(format!("s{}", self.made));
        if dice < 50 || self.posts.len() < 10 {
            let words = self.random.words(24);
            let mut topics = words[..2].to_vec();
            topics.dedup();
            let mut body =
                json!({"content": words.join(" "), "topics": topics, "languages": ["en"]});
            if self.random.below(10) == 0 {
                body["mentions"] = json!([self.author()]);
            }
            if self.random.below(20) == 0 && !self.posts.is_empty() {
                let quoted = self.post();
                body["quote"] = json!(self.posts[quoted].0);
            }
            let sent = self.kinds.make("post", &author, self.at, slot, &body);
            self.posts.push((sent.record.uri(), 0));
            return sent;
        }
        let post = self.post();
        self.posts[post].1 += 1;
        let uri = self.posts[post].0.clone();
        // `ankh:<author>/<kind>/<slot>`
        let whose = uri["ankh:".len()..].split('/').next().expect("an author");
        match dice {
            50..75 => {
                let body = json!({"subject": uri, "reactions": ["❤️"], "mentions": [whose]});
                self.kinds.make("reaction", &author, self.at, None, &body)
            }
            75..87 => {
                let body = json!({
                    "content": self.random.words(12).join(" "), "parent": uri, "ancestors": [uri],
                    "depth": 1, "mentions": [whose],
                });
                self.kinds.make("comment", &author, self.at, slot, &body)
            }
            87..93 => {
                let body = json!({"subject": uri, "mentions": [whose]});
                self.kinds.make("repost", &author, self.at, None, &body)
            }
            _ => {
                let subject = self.author();
                self.follow(&author, &subject)
            }
        }
    }

    fn follow(&self, who: &str, whom: &str) -> Sent {
        self.kinds
            .make("follow", who, self.at, None, &json!({"subject": whom}))
    }

    /// What to time: each a name, a path, and queries of that sort.
    fn queries(&mut self) -> Vec<serde_json::Value> {
        let k = |name: &str| self.kinds.id(name).to_owned();
        let (post, comment, reaction) = (k("post"), k("comment"), k("reaction"));
        let (repost, follow, profile) = (k("repost"), k("follow"), k("profile"));
        let n = self.authors.len();
        // Some who post much, and some who hardly do.
        let busy: Vec<String> = self.authors[..10].to_vec();
        let quiet: Vec<String> = (0..10)
            .map(|i| self.authors[n - 1 - i * 7].clone())
            .collect();
        let some = |i: usize, many: usize| -> Vec<&String> {
            (0..many)
                .map(|j| &self.authors[(i * 31 + j * 7) % n])
                .collect()
        };
        let authors_of = |kind: &str| json!({"where": {"kind": kind, "slot": "", "author": {"$in": {"$select": "author"}}}});
        // As Ditto's feeds have them.
        let include = json!([
            {"where": {"meta.uri": {"$in": {"$select": "body.subject"}}}},
            {"where": {"meta.uri": {"$in": {"$select": "body.quote"}}}},
            authors_of(&profile),
        ]);
        let feed_kinds = json!({"$in": [post, repost]});
        let mut popular = self.posts.clone();
        popular.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let popular: Vec<String> = popular.into_iter().take(200).map(|(uri, _)| uri).collect();
        let latest: Vec<String> = self
            .posts
            .iter()
            .rev()
            .step_by(3)
            .take(200)
            .map(|(uri, _)| uri.clone())
            .collect();
        let notifications = |me: &String| {
            json!({
                "where": {"$or": [{"body.mentions": me}, {"kind": follow, "body.subject": me}]},
                "limit": 30,
                "include": [{"where": {"meta.uri": {"$in": {"$select": "body.subject"}}}}, authors_of(&profile)],
            })
        };
        let follows = |me: &String| json!({"$in": {"$from": {"kind": follow, "author": me}, "$select": "body.subject"}});
        let feed =
            |filter: serde_json::Value| json!({"where": filter, "limit": 20, "include": include});
        let middle = time::timestamp(T0 + (self.at - T0) / 2);
        let lately = time::timestamp(self.at - (self.at - T0) / 30);
        let each = |all: &[String], f: &dyn Fn(&String) -> serde_json::Value| {
            all.iter().map(f).collect::<Vec<_>>()
        };
        let tens = |f: &dyn Fn(usize) -> serde_json::Value| (0..10).map(f).collect::<Vec<_>>();
        let mut out = Vec::new();
        let mut add = |name: &str, path: &str, queries: Vec<serde_json::Value>| {
            out.push(json!({"name": name, "path": path, "queries": queries}));
        };
        // Ditto's.
        add(
            "feed: everyone's",
            "/query",
            vec![feed(json!({"kind": feed_kinds}))],
        );
        add(
            "feed: everyone's, from halfway",
            "/query",
            vec![feed(
                json!({"kind": feed_kinds, "published": {"$lte": middle}}),
            )],
        );
        add(
            "feed: 300 people's",
            "/query",
            tens(&|i| feed(json!({"kind": feed_kinds, "author": {"$in": some(i, 300)}}))),
        );
        add(
            "feed: 1,000 people's",
            "/query",
            tens(&|i| feed(json!({"kind": feed_kinds, "author": {"$in": some(i, 1000)}}))),
        );
        add(
            "feed: whom one follows",
            "/query",
            each(&busy, &|me| {
                feed(json!({"kind": feed_kinds, "author": follows(me)}))
            }),
        );
        add(
            "feed: a topic",
            "/query",
            tens(&|i| feed(json!({"kind": feed_kinds, "body.topics": WORDS[i]}))),
        );
        add(
            "feed: a busy profile",
            "/query",
            each(&busy, &|who| {
                feed(json!({"kind": feed_kinds, "author": who}))
            }),
        );
        add(
            "feed: a quiet profile",
            "/query",
            each(&quiet, &|who| {
                feed(json!({"kind": feed_kinds, "author": who}))
            }),
        );
        add("notifications: busy", "/query", each(&busy, &notifications));
        add(
            "notifications: quiet",
            "/query",
            each(&quiet, &notifications),
        );
        add(
            "thread",
            "/query",
            each(
                &popular[..10],
                &|uri| json!({"where": {"kind": comment, "body.ancestors": uri}, "limit": 200, "include": [authors_of(&profile)]}),
            ),
        );
        add(
            "stats: reactions to 20",
            "/count",
            tens(
                &|i| json!({"where": {"kind": reaction, "body.subject": {"$in": &popular[i * 20..i * 20 + 20]}}, "by": "body.subject"}),
            ),
        );
        add(
            "stats: comments on 20 new",
            "/count",
            tens(
                &|i| json!({"where": {"kind": comment, "body.parent": {"$in": &latest[i * 20..i * 20 + 20]}}, "by": "body.parent"}),
            ),
        );
        add(
            "profiles of 50",
            "/query",
            tens(
                &|i| json!({"where": {"kind": {"$in": [profile]}, "slot": "", "author": {"$in": some(i, 50)}}, "limit": 100}),
            ),
        );
        add(
            "one's reactions to 20",
            "/query",
            tens(
                &|i| json!({"where": {"kind": {"$in": [reaction, repost]}, "author": busy[i], "body.subject": {"$in": &popular[i * 20..i * 20 + 20]}}, "limit": 40}),
            ),
        );
        add(
            "people by name",
            "/query",
            tens(
                &|i| json!({"where": {"kind": profile, "body.name": {"$autocomplete": &WORDS[i][..2]}}, "limit": 10}),
            ),
        );
        add(
            "followers",
            "/query",
            each(
                &busy,
                &|who| json!({"where": {"kind": follow, "body.subject": who}, "limit": 500}),
            ),
        );
        add(
            "count followers",
            "/count",
            each(
                &busy,
                &|who| json!({"where": {"kind": follow, "body.subject": who}}),
            ),
        );
        add(
            "records by address, 20",
            "/query",
            tens(
                &|i| json!({"where": {"meta.uri": {"$in": &latest[i * 20..i * 20 + 20]}}, "limit": 20}),
            ),
        );
        // As the reference relay's benchmark has them.
        add(
            "search: two words",
            "/query",
            tens(
                &|i| json!({"where": {"$text": format!("{} {}", WORDS[i], WORDS[i + 9])}, "limit": 20}),
            ),
        );
        add(
            "search: in feed's kinds",
            "/query",
            tens(&|i| {
                feed(json!({"kind": feed_kinds, "$text": format!("{} {}", WORDS[i], WORDS[i + 9])}))
            }),
        );
        add(
            "search: best first",
            "/query",
            tens(
                &|i| json!({"where": {"kind": post, "$text": format!("{} {} {}", WORDS[i], WORDS[i + 5], WORDS[i + 9])}, "sort": {"meta.score": -1}, "limit": 20}),
            ),
        );
        add(
            "search: no match",
            "/query",
            vec![json!({"where": {"$text": "nothing has thisword"}, "limit": 20})],
        );
        add(
            "two topics at once",
            "/query",
            tens(
                &|i| json!({"where": {"kind": post, "body.topics": {"$all": [WORDS[i], WORDS[i + 9]]}}, "limit": 50}),
            ),
        );
        add(
            "posts without three topics",
            "/query",
            vec![
                json!({"where": {"kind": post, "body.topics": {"$nin": ["ankh", "nostr", "relay"]}}, "limit": 50}),
            ],
        );
        add(
            "posts of no topic: none",
            "/query",
            vec![json!({"where": {"kind": post, "body.topics": {"$exists": false}}, "limit": 20})],
        );
        add(
            "latest, one of each author",
            "/query",
            vec![json!({"where": {"kind": post}, "distinct": "author", "limit": 20})],
        );
        add(
            "count all posts",
            "/count",
            vec![json!({"where": {"kind": post}})],
        );
        add(
            "count posts lately",
            "/count",
            vec![json!({"where": {"kind": post, "published": {"$gte": lately}}})],
        );
        add(
            "count who posted lately",
            "/count",
            vec![
                json!({"where": {"kind": post, "published": {"$gte": lately}}, "distinct": "author"}),
            ],
        );
        add(
            "everything, split in 16",
            "/count",
            vec![json!({"where": {}, "split": 16})],
        );
        add(
            "one's records, split in 16",
            "/count",
            each(&busy, &|who| json!({"where": {"author": who}, "split": 16})),
        );
        out
    }
}

fn fail(fail: Fail) -> anyhow::Error {
    fail.into_error()
}

fn fill(dir: &Path, records: usize) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let store = open(dir)?;
    let mut maker = Maker::new(records);
    let mut making = Duration::ZERO;
    let start = Instant::now();
    while maker.made < records {
        let began = Instant::now();
        let batch: Vec<Sent> = (0..1_000.min(records - maker.made))
            .map(|_| maker.next())
            .collect();
        making += began.elapsed();
        store
            .write_now(move |w| {
                for sent in &batch {
                    w.publish(sent)?;
                }
                Ok(())
            })
            .map_err(fail)?;
    }
    // Someone who follows a few hundred: the feed of whom one follows.
    let more: Vec<Sent> = (0..10)
        .flat_map(|i| (0..300).map(move |j| (i, j)))
        .map(|(i, j)| {
            let whom = &maker.authors[(i * 31 + j * 7) % maker.authors.len()];
            maker.follow(&maker.authors[i], whom)
        })
        .collect();
    store
        .write_now(move |w| {
            for sent in &more {
                w.publish(sent)?;
            }
            Ok(())
        })
        .map_err(fail)?;
    let took = start.elapsed() - making;
    store.stop();
    println!(
        "stored {records} records in {took:.1?}: {:.0} a second, without checking signatures; {} MB",
        records as f64 / took.as_secs_f64(),
        std::fs::metadata(dir.join("ankh/data.mdb"))?.len() / 1_000_000,
    );
    let mut file = std::fs::File::create(dir.join("queries.jsonl"))?;
    for query in maker.queries() {
        writeln!(file, "{query}")?;
    }
    Ok(())
}

struct Case {
    name: String,
    path: String,
    queries: Vec<Value>,
}

fn cases(dir: &Path) -> anyhow::Result<Vec<Case>> {
    std::io::BufReader::new(std::fs::File::open(dir.join("queries.jsonl"))?)
        .lines()
        .map(|line| {
            let case: serde_json::Value = serde_json::from_str(&line?)?;
            let text = |name: &str| case[name].as_str().expect("a string").to_owned();
            Ok(Case {
                name: text("name"),
                path: text("path"),
                queries: case["queries"]
                    .as_array()
                    .expect("an array")
                    .iter()
                    .map(value)
                    .collect(),
            })
        })
        .collect()
}

fn quantile(sorted: &[Duration], share: f64) -> f64 {
    let at = ((sorted.len() as f64 * share).ceil() as usize).clamp(1, sorted.len());
    sorted[at - 1].as_secs_f64() * 1e3
}

/// Answer a query, and say how many it found.
fn answer(store: &Arc<Store>, path: &str, query: &Value, bounds: &Bounds) -> Result<usize, Fail> {
    if path == "/count" {
        let (query, by) = Query::parse_count(query, &bounds.limits)?;
        let count = store.reads().count(&query, &by, None, bounds)?;
        let count = count.get("count").and_then(Value::as_integer);
        return Ok(count.unwrap_or(0) as usize);
    }
    let query = Query::parse(query, &bounds.limits)?;
    let page = store.read(|view| view.page(&query, None, None, bounds))?;
    std::hint::black_box(&page.json);
    Ok(page.found)
}

fn run(dir: &Path, only: &str) -> anyhow::Result<()> {
    let store = open(dir)?;
    let bounds = Bounds::default();
    let counter = Counter::of(0);
    let instructions = || counter.as_ref().map_or(0, Counter::read);
    println!(
        "{:>9} {:>9} {:>9} {:>9} {:>9} {:>7}  query",
        "p50 ms", "p99 ms", "max ms", "instr k", "read", "found"
    );
    for case in cases(dir)?.iter().filter(|c| c.name.contains(only)) {
        // Once untimed, as a relay's memory has what's asked often.
        for query in &case.queries {
            let _ = answer(&store, &case.path, query, &bounds);
        }
        let mut took = Vec::new();
        let (mut found, mut refused) = (0, None);
        let read = capture::examined_here();
        let ran = instructions();
        let start = Instant::now();
        while took.len() < case.queries.len()
            || (took.len() < 500 && start.elapsed() < Duration::from_secs(2))
        {
            for query in &case.queries {
                let began = Instant::now();
                match answer(&store, &case.path, query, &bounds) {
                    Ok(n) => found += n,
                    Err(err) => refused = Some(fail(err)),
                }
                took.push(began.elapsed());
            }
        }
        let ran = instructions() - ran;
        let n = took.len() as f64;
        took.sort_unstable();
        println!(
            "{:>9.3} {:>9.3} {:>9.3} {:>9.0} {:>9.0} {:>7.0}  {}{}",
            quantile(&took, 0.5),
            quantile(&took, 0.99),
            quantile(&took, 1.0),
            ran as f64 / n / 1e3,
            (capture::examined_here() - read) as f64 / n,
            found as f64 / n,
            case.name,
            refused.map_or(String::new(), |err| format!(" (refused: {err})")),
        );
    }
    if "streams".contains(only) || only.is_empty() {
        streams(&store, &bounds)?;
    }
    store.stop();
    Ok(())
}

/// What a record that arrives costs, with many streams open.
fn streams(store: &Arc<Store>, bounds: &Bounds) -> anyhow::Result<()> {
    const STREAMS: usize = 1_000;
    const ARRIVE: usize = 20;
    let mut maker = Maker::new(0);
    maker.at = system_clock()();
    let (post, follow) = (
        maker.kinds.id("post").to_owned(),
        maker.kinds.id("follow").to_owned(),
    );
    let authors = maker.authors.clone();
    let some = |i: usize| -> Vec<&String> {
        (0..300)
            .map(|j| &authors[(i + j * 7) % authors.len()])
            .collect()
    };
    type Make<'a> = Box<dyn Fn(usize) -> serde_json::Value + 'a>;
    let sorts: [(&str, Make); 4] = [
        (
            "one author's posts",
            Box::new(|i| json!({"kind": post, "author": authors[i]})),
        ),
        (
            "300 authors' posts",
            Box::new(|i| json!({"kind": post, "author": {"$in": some(i)}})),
        ),
        (
            "the feed of whom one follows",
            Box::new(
                |i| json!({"kind": post, "author": {"$in": {"$from": {"kind": follow, "author": authors[i]}, "$select": "body.subject"}}}),
            ),
        ),
        (
            "notifications",
            Box::new(
                |i| json!({"$or": [{"body.mentions": authors[i]}, {"kind": follow, "body.subject": authors[i]}]}),
            ),
        ),
    ];
    for (name, make) in &sorts {
        let mut streams = Vec::new();
        for i in 0..STREAMS {
            let query = Query::parse_live(&value(&json!({"where": make(i)})), &bounds.limits)
                .map_err(|e| anyhow::anyhow!(e.message))?;
            let ear = store.listen();
            let mut live = Live::new(store.clone(), query.into(), None, bounds.clone());
            store.read(|view| live.refresh(view)).map_err(fail)?;
            if let Some((keys, also)) = live.to_file() {
                ear.file(keys, also);
            }
            streams.push((live, ear));
        }
        for what in ["post", "follow"] {
            for i in 0..ARRIVE {
                maker.at += 1;
                maker.made += 1;
                let who = &maker.authors[i];
                let sent = if what == "post" {
                    let slot = Some(format!("live{}-{}", maker.at, maker.made));
                    let body = json!({"content": "hello", "mentions": [maker.authors[i + 1]]});
                    maker.kinds.make("post", who, maker.at, slot, &body)
                } else {
                    maker.follow(who, &maker.authors[1_000 + maker.made % 900])
                };
                store
                    .write_now(move |w| w.publish(&sent).map(drop))
                    .map_err(fail)?;
            }
            let (mut heard, mut told, start) = (0, 0, Instant::now());
            let cx = &Context::from_waker(Waker::noop());
            for (live, ear) in &mut streams {
                while let Poll::Ready(Some(change)) = ear.poll_next(cx) {
                    heard += 1;
                    told += live.change(&change).map_err(fail)?.len();
                    if let Some((keys, also)) = live.to_file() {
                        ear.file(keys, also);
                    }
                }
            }
            println!(
                "{:>9.3} ms for a {what} to {STREAMS} streams of {name}, {:.1} of which hear of it, and {:.1} are sent it",
                start.elapsed().as_secs_f64() * 1e3 / ARRIVE as f64,
                heard as f64 / ARRIVE as f64,
                told as f64 / ARRIVE as f64,
            );
        }
    }
    Ok(())
}

/// Ask a relay, on so many connections at once, each its next query as soon
/// as it has the last one's answer.
async fn http(dir: &Path, url: &str, connections: usize) -> anyhow::Result<()> {
    use http_body_util::BodyExt;
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    println!(
        "{:>9} {:>9} {:>9} {:>9}  query, on {connections} connections",
        "p50 ms", "p99 ms", "a second", "bytes"
    );
    for case in cases(dir)? {
        let targets: Arc<Vec<String>> = Arc::new(
            case.queries
                .iter()
                .map(|q| query_url::target(&case.path, q, None))
                .collect(),
        );
        // Longer ones are sent with POST.
        let bodies: Arc<Vec<String>> =
            Arc::new(case.queries.iter().map(Value::canonical).collect());
        let next = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..connections {
            let stream = tokio::net::TcpStream::connect(host).await?;
            stream.set_nodelay(true)?;
            let io = hyper_util::rt::TokioIo::new(stream);
            let (mut send, connection) =
                hyper::client::conn::http1::handshake::<_, String>(io).await?;
            tokio::spawn(connection);
            let (targets, bodies, next) = (targets.clone(), bodies.clone(), next.clone());
            let (path, host) = (case.path.clone(), host.to_owned());
            tasks.spawn(async move {
                let (mut took, mut bytes) = (Vec::new(), 0);
                while start.elapsed() < Duration::from_secs(2) {
                    let n = next.fetch_add(1, Ordering::Relaxed) % targets.len();
                    let request = hyper::Request::builder().header("host", &host);
                    let request = if targets[n].len() <= 4_000 {
                        request.uri(&targets[n]).body(String::new())
                    } else {
                        request
                            .method("POST")
                            .uri(&path)
                            .header("content-type", "application/json")
                            .body(bodies[n].clone())
                    }?;
                    let began = Instant::now();
                    let answer = send.send_request(request).await?;
                    let status = answer.status();
                    let body = answer.into_body().collect().await?.to_bytes();
                    took.push(began.elapsed());
                    anyhow::ensure!(
                        status.is_success(),
                        "{status}: {}",
                        String::from_utf8_lossy(&body)
                    );
                    bytes += body.len();
                }
                Ok((took, bytes))
            });
        }
        let (mut took, mut bytes, mut failed) = (Vec::new(), 0, None);
        while let Some(done) = tasks.join_next().await {
            match done? {
                Ok((t, b)) => {
                    took.extend(t);
                    bytes += b;
                }
                Err(err) => failed = Some(err),
            }
        }
        if let Some(err) = failed {
            println!("{}: {err}", case.name);
            continue;
        }
        let seconds = start.elapsed().as_secs_f64();
        took.sort_unstable();
        println!(
            "{:>9.3} {:>9.3} {:>9.0} {:>9}  {}",
            quantile(&took, 0.5),
            quantile(&took, 0.99),
            took.len() as f64 / seconds,
            bytes / took.len(),
            case.name
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["fill", dir] => fill(Path::new(dir), 100_000),
        ["fill", dir, records] => fill(Path::new(dir), records.parse()?),
        ["run", dir] => run(Path::new(dir), ""),
        ["run", dir, only] => run(Path::new(dir), only),
        ["http", dir, url] => http(Path::new(dir), url, 1).await,
        ["http", dir, url, connections] => http(Path::new(dir), url, connections.parse()?).await,
        _ => anyhow::bail!(
            "bench_ankh fill DIR [RECORDS] | run DIR [NAME] | http DIR URL [CONNECTIONS]"
        ),
    }
}
