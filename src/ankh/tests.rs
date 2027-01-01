//! The specification's test vectors, through the store.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use ankh::json::{Object, Value};
use ankh::kind::Definitions;
use ankh::query::Query;
use ankh::record::Record;
use ankh::time;

use super::answer;
use super::query::{Bounds, Page};
use super::rules::{self, Rule, Rules, Sent, What};
use super::store::{Result, Store, Taken};

/// The members of a file of vectors. Some are of what isn't Ankh's JSON,
/// which are left out: only `crates/ankh` has something to say of them.
fn read(name: &str) -> Value {
    let path = format!("{}/crates/ankh/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let file: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let parse = |v: &serde_json::Value| Value::parse_query(&v.to_string()).ok();
    file.iter()
        .filter_map(|(name, v)| {
            Some((
                name.clone(),
                match v {
                    serde_json::Value::Array(all) => {
                        Value::Array(all.iter().filter_map(parse).collect())
                    }
                    v => parse(v)?,
                },
            ))
        })
        .collect::<Object>()
        .into()
}

/// The vectors under this name. There must be some, or a test of them is of nothing.
fn cases<'a>(file: &'a Value, name: &str) -> &'a [Value] {
    let cases = file.get(name).and_then(Value::as_array).unwrap();
    assert!(!cases.is_empty(), "{name}");
    cases
}

fn text<'a>(case: &'a Value, name: &str) -> &'a str {
    case.get(name)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no {name}"))
}

fn ids(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect()
}

pub struct Tested {
    pub store: Arc<Store>,
    now: Arc<AtomicI64>,
    definitions: HashMap<String, Value>,
    _dir: tempfile::TempDir,
}

impl Tested {
    pub fn new(rules: Rules) -> Tested {
        let dir = tempfile::tempdir().unwrap();
        let now = Arc::new(AtomicI64::new(0));
        let clock = now.clone();
        let store = Store::open(
            dir.path(),
            dir.path().join("files"),
            1 << 28,
            rules,
            Arc::new(move || clock.load(Ordering::Relaxed)),
        )
        .unwrap();
        let definitions = cases(&read("kinds.json"), "valid")
            .iter()
            .map(|k| {
                (
                    text(k, "id").to_owned(),
                    k.get("definition").unwrap().clone(),
                )
            })
            .collect();
        Tested {
            store,
            now,
            definitions,
            _dir: dir,
        }
    }

    pub fn at(&self, timestamp: &str) {
        self.now.store(time::millis(timestamp), Ordering::Relaxed);
    }

    /// The body of a request to publish, with the definition it needs.
    fn request(&self, record: &Value, replaces: Option<&Value>) -> Value {
        let mut out = answer::object([("record", record.clone())]);
        let kind = record.get("kind").and_then(Value::as_str);
        if let Some(definition) = kind.and_then(|id| self.definitions.get(id)) {
            out.insert("definition".into(), definition.clone());
        }
        if let Some(replaces) = replaces {
            out.insert("replaces".into(), replaces.clone());
        }
        out.into()
    }

    /// Store a record, whatever the rules.
    pub fn put(&self, record: &Value) {
        let body = self.request(record, None).canonical();
        let sent = self
            .store
            .read(|view| Ok(Sent::parse(&body, None, view)?))
            .unwrap();
        self.store.write_now(move |w| w.put_record(&sent)).unwrap();
    }

    fn receive(&self, body: Value, viewer: Option<&str>, what: What) -> (u16, Value) {
        let id = body
            .get("record")
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut unindexed = None;
        let out: Result<Taken> = (|| {
            let body = body.canonical();
            let sent = self
                .store
                .read(|view| Ok(Sent::parse(&body, viewer, view)?))?;
            unindexed = sent.unindexed();
            match self.store.read(|view| rules::check(view, &sent, what))? {
                Some(taken) => Ok(taken),
                None => self.store.write_now(move |w| {
                    let out = w.publish(&sent);
                    w.settle()?;
                    out
                }),
            }
        })();
        if let Err(super::store::Fail::Failed(err)) = &out {
            panic!("{err:?}");
        }
        answer::taken(&id, unindexed, &out)
    }

    fn query(&self, value: &Value) -> Result<Query> {
        Ok(Query::parse(value, &Bounds::default().limits)?)
    }

    fn page(&self, query: &Value, viewer: Option<&str>) -> Result<Value> {
        let query = self.query(query)?;
        let page = self
            .store
            .read(|view| view.page(&query, viewer, None, &Bounds::default()))?;
        let sent = value_of(&page);
        // It's sent as it's written, so that has to be as the canonical form is.
        assert_eq!(sent.canonical().as_bytes(), page.json);
        Ok(sent)
    }

    /// Every id a query finds, a few at a time.
    fn paged(&self, query: &Value, viewer: Option<&str>, limit: usize) -> Vec<String> {
        let whole = self.query(query).unwrap().limit.unwrap_or(usize::MAX);
        let mut object = query.as_object().unwrap().clone();
        object.insert("limit".into(), Value::Integer(limit as i64));
        let query = self.query(&object.into()).unwrap();
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        while out.len() < whole {
            let page = self
                .store
                .read(|view| view.page(&query, viewer, after.as_deref(), &Bounds::default()))
                .unwrap();
            let sent = value_of(&page);
            let records = sent.get("records").and_then(Value::as_array).unwrap();
            out.extend(records.iter().map(|r| text(r, "id").to_owned()));
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        out.truncate(whole);
        out
    }

    /// With the key records of the vectors, and Judy's.
    fn with_keys(self, queries: &Value) -> Tested {
        self.at(text(queries, "now"));
        cases(&read("keys.json"), "keyRecords")
            .iter()
            .for_each(|r| self.put(r));
        self.put(queries.get("judyKey").unwrap());
        self
    }
}

fn value_of(page: &Page) -> Value {
    Value::parse(std::str::from_utf8(&page.json).unwrap()).unwrap()
}

/// An answer but for its message, which is each relay's own.
fn untold(value: &Value) -> Value {
    let mut value = value.as_object().unwrap().clone();
    if let Some(Value::Object(error)) = value.get_mut("error") {
        error.remove("message");
    }
    value.into()
}

fn check_answer(step: &Value, (status, body): (u16, Value)) {
    let expected = step.get("expected").unwrap();
    let name = text(step, "name");
    assert_eq!(
        (i64::from(status), untold(&body).canonical()),
        (
            expected.get("status").unwrap().as_integer().unwrap(),
            untold(expected.get("body").unwrap()).canonical()
        ),
        "{name}: {}",
        body.canonical()
    );
}

fn viewer(step: &Value) -> Option<&str> {
    step.get("as").and_then(Value::as_str)
}

#[test]
fn requests() {
    let v = read("queries.json");
    let t = Tested::new(Rules::default()).with_keys(&v);
    for step in cases(&v, "requests") {
        check_answer(
            step,
            t.receive(step.get("body").unwrap().clone(), None, What::Publish),
        );
    }
}

/// A definition is known again by its text, in each form that it's sent in,
/// and is that of its own kind only.
#[test]
fn definitions() {
    let v = read("queries.json");
    let t = Tested::new(Rules::default()).with_keys(&v);
    let record = cases(&v, "publishing")[0].get("record").unwrap();
    let canonical = t.definitions[text(record, "kind")].canonical();
    let spaced: serde_json::Value = serde_json::from_str(&canonical).unwrap();
    let spaced = serde_json::to_string_pretty(&spaced).unwrap();
    let publish = |definition: &str| {
        let body = format!(
            r#"{{"definition": {definition}, "record": {}}}"#,
            record.canonical()
        );
        t.store.read(|view| Ok(Sent::parse(&body, None, view)?))
    };
    let seen = |text: &str| {
        let seen = t.store.read(|view| Ok(view.seen(text))).unwrap();
        seen.map(|(kind, length)| (kind.id().to_owned(), length))
    };

    // None is kept of a kind that no record is held of.
    let sent = publish(&spaced).unwrap();
    assert_eq!(seen(&spaced), None);
    t.store.write_now(move |w| w.put_record(&sent)).unwrap();
    for form in [&spaced, &canonical] {
        assert_eq!(seen(form), None);
        publish(form).unwrap();
        let known = Some((text(record, "kind").to_owned(), form.len()));
        assert_eq!(seen(&format!("{form}, more")), known);
        assert_eq!(seen(&form[..form.len() - 1]), None);
        publish(form).unwrap();
    }

    let key = v.get("judyKey").unwrap();
    let other = t.definitions[text(key, "kind")].canonical();
    let body = t.request(key, None).canonical();
    let sent = t.store.read(|view| Ok(Sent::parse(&body, None, view)?));
    assert!(sent.is_ok() && seen(&other).is_some());
    for wrong in [&other[..], "{}", "null", &spaced[..spaced.len() - 1]] {
        assert!(publish(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn publishing() {
    let v = read("queries.json");
    let t = Tested::new(Rules::default()).with_keys(&v);
    for step in cases(&v, "publishing") {
        check_answer(
            step,
            t.receive(
                t.request(step.get("record").unwrap(), step.get("replaces")),
                viewer(step),
                What::Publish,
            ),
        );
    }
}

#[test]
fn scheduling() {
    let v = read("queries.json");
    let t = Tested::new(Rules::default()).with_keys(&v);
    for step in cases(&v, "scheduled") {
        t.at(text(step, "now"));
        let what = match text(step, "request") {
            "publish" => What::Publish,
            "schedule" => What::Schedule,
            _ => What::Release,
        };
        check_answer(
            step,
            t.receive(
                t.request(step.get("record").unwrap(), step.get("replaces")),
                viewer(step),
                what,
            ),
        );
    }
}

#[test]
fn rollback() {
    let v = read("queries.json");
    let t = Tested::new(Rules::default());
    let key = v.get("judyKey").unwrap();
    t.put(key);
    let not = answer::object([("$ne", text(key, "kind").into())]);
    let filter = answer::object([("author", text(key, "author").into()), ("kind", not.into())]);
    let query: Value = answer::object([("where", filter.into())]).into();
    for step in cases(&v, "rollback") {
        t.at(text(step, "received"));
        check_answer(
            step,
            t.receive(
                t.request(step.get("record").unwrap(), None),
                None,
                What::Publish,
            ),
        );
        let mut found = t.paged(&query, Some(text(key, "author")), 500);
        found.sort();
        assert_eq!(
            found,
            ids(step.get("current").unwrap()),
            "{}",
            text(step, "name")
        );
    }
}

#[test]
fn challenges() {
    let v = read("queries.json");
    let info = v.get("relayInfo").unwrap();
    let publish = cases(info, "publish").iter().map(|given| {
        let filter = Object::from([("where".to_owned(), given.get("where").unwrap().clone())]);
        let mut rule = Rule::new(filter["where"].clone()).unwrap();
        rule.work = given
            .get("work")
            .and_then(|w| w.get("hashwx"))
            .and_then(Value::as_integer)
            .unwrap_or(0);
        rule.max_bytes = given
            .get("maxBytes")
            .and_then(Value::as_integer)
            .map_or(rules::MAX_RECORD_BYTES, |n| n as usize);
        rule
    });
    let t = Tested::new(Rules {
        publish: publish.collect(),
        auth_work: 8,
        ..Rules::default()
    })
    .with_keys(&v);
    for step in cases(&v, "challenges") {
        let record = step.get("record").unwrap();
        if text(step, "request") == "publish" {
            check_answer(
                step,
                t.receive(t.request(record, None), None, What::Publish),
            );
            continue;
        }
        let record = Record::parse(record.clone()).unwrap();
        match rules::check_work(&record, t.store.rules.auth_work) {
            Ok(()) => assert_eq!(
                text(step.get("expected").unwrap(), "author"),
                record.author()
            ),
            Err(fail) => {
                let told = answer::told(&fail);
                check_answer(step, (answer::status(told.code), answer::refusal(&told)));
            }
        }
    }
}

#[test]
fn queries() {
    let v = read("queries.json");
    let t = Tested::new(Rules::default());
    t.at(text(&v, "now"));
    cases(&read("keys.json"), "keyRecords")
        .iter()
        .for_each(|r| t.put(r));
    for case in cases(&read("records.json"), "cases") {
        if case.get("expected").and_then(|e| e.get("valid")) == Some(&Value::Bool(true)) {
            t.put(case.get("record").unwrap());
        }
    }
    let mut wrong = Vec::new();
    let mut check = |name: &str, got: String, expected: String| {
        if got != expected {
            wrong.push(format!("{name}\n  got      {got}\n  expected {expected}"));
        }
    };
    let told = |out: Result<Value>| match out {
        Ok(value) => value,
        Err(fail) => answer::refusal(&answer::told(&fail)),
    };
    let query = |case: &Value| case.get("query").unwrap().clone();
    let expected = |case: &Value| case.get("expected").unwrap().canonical();
    let only_ids = |value: &Value| {
        Value::Array(
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.get("id").unwrap().clone())
                .collect(),
        )
    };
    for case in cases(&v, "queries") {
        let (name, query) = (text(case, "name"), query(case));
        let page = told(t.page(&query, viewer(case)));
        let got = page.get("records").map_or(page.clone(), only_ids);
        check(name, got.canonical(), expected(case));
        if page.get("records").is_some() && query.get("limit").is_none() {
            for limit in [1, 3] {
                let got = t.paged(&query, viewer(case), limit);
                check(
                    &format!("{name}, {limit} at a time"),
                    format!("{got:?}"),
                    format!("{:?}", ids(case.get("expected").unwrap())),
                );
            }
        }
    }
    for case in cases(&v, "answers") {
        let page = told(t.page(&query(case), None));
        check(
            text(case, "name"),
            page.get("records").unwrap_or(&page).canonical(),
            expected(case),
        );
    }
    for case in cases(&v, "pages") {
        let page = told(t.page(&query(case), viewer(case)));
        let got = match (page.get("records"), page.get("included")) {
            (Some(records), Some(included)) => answer::object([
                ("records", only_ids(records)),
                ("included", only_ids(included)),
            ])
            .into(),
            _ => page,
        };
        check(text(case, "name"), got.canonical(), expected(case));
    }
    for case in cases(&v, "refused") {
        let page = told(t.page(&query(case), None));
        let code = page
            .get("error")
            .and_then(|e| e.get("code"))
            .map_or_else(|| page.canonical(), |c| c.as_str().unwrap().to_owned());
        check(text(case, "name"), code, text(case, "error").to_owned());
    }
    for name in ["counts", "countsBy", "splits"] {
        for case in cases(&v, name) {
            let count = |case: &Value| -> Result<Value> {
                let (query, by) = Query::parse_count(&query(case), &Bounds::default().limits)?;
                t.store
                    .reads()
                    .count(&query, &by, viewer(case), &Bounds::default())
            };
            let got = told(count(case));
            let got = if name == "counts" {
                got.get("count").unwrap_or(&got)
            } else {
                &got
            };
            check(text(case, "name"), got.canonical(), expected(case));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} are wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
