//! Files (11).

use std::collections::HashSet;

use ankh::auth::operation;
use ankh::kind::protocol;

use super::*;

const DAY: i64 = 24 * 60 * 60 * 1000;

fn path(file: &str) -> String {
    format!("/files/{}", cid::of_bytes(file.as_bytes()))
}

fn named(file: &str) -> Value {
    object([
        ("cid", cid::of_bytes(file.as_bytes()).into()),
        ("size", Value::Integer(file.len() as i64)),
    ])
    .into()
}

fn code(answer: &Value) -> Option<&str> {
    answer.get("error")?.get("code")?.as_str()
}

impl Relay {
    async fn put(&self, file: &str, token: &str) -> (u16, Value) {
        self.send("PUT", &path(file), Some(token), file.into())
            .await
    }

    async fn status(&self, method: &str, target: &str, token: Option<&str>) -> u16 {
        self.send(method, target, token, String::new()).await.0
    }

    /// What it makes of a request to keep files: each one's state, or why
    /// it's refused.
    async fn keep(&self, files: Vec<Value>, from: &[&str], token: &str) -> Vec<String> {
        let mut request = object([("files", Value::Array(files))]);
        if !from.is_empty() {
            let from = from.iter().map(|&f| f.into()).collect();
            request.insert("from".into(), Value::Array(from));
        }
        let body = Value::from(request).canonical();
        let (status, answer) = self.send("POST", "/files", Some(token), body).await;
        assert_eq!(status, 200, "{}", answer.canonical());
        let files = answer.get("files").and_then(Value::as_array).unwrap();
        let state = |f: &Value| {
            code(f)
                .or_else(|| f.get("state")?.as_str())
                .unwrap()
                .to_owned()
        };
        files.iter().map(state).collect()
    }

    async fn list(&self, token: &str) -> (Vec<String>, i64) {
        let (status, list) = self.send("GET", "/files", Some(token), String::new()).await;
        assert_eq!(status, 200, "{}", list.canonical());
        let files = list.get("files").and_then(Value::as_array).unwrap();
        let cid = |f: &Value| f.get("cid").and_then(Value::as_str).unwrap().to_owned();
        let used = list.get("used").and_then(Value::as_integer).unwrap();
        (files.iter().map(cid).collect(), used)
    }

    fn stored(&self) -> Arc<crate::ankh::store::Store> {
        self.state.ankh_store().unwrap()
    }

    /// Files on the disk: those kept, and those being written.
    fn on_disk(&self) -> (usize, usize) {
        let (mut kept, mut new) = (0, 0);
        for dir in std::fs::read_dir(&self.stored().files).unwrap() {
            let dir = dir.unwrap();
            let files = std::fs::read_dir(dir.path()).unwrap().count();
            if dir.file_name() == "new" {
                new += files;
            } else {
                kept += files;
            }
        }
        (kept, new)
    }

    async fn two(&self) -> [Person; 2] {
        let people = [Person::new(1), Person::new(2)];
        for person in &people {
            self.publish(person.key_record()).await;
        }
        people
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keeps_a_file_and_gives_it() {
    let relay = Relay::start().await;
    let [mut ann, _] = relay.two().await;
    let token = ann.token();
    let file = "<script>alert(1)</script>";
    let html = [("content-type", "Text/HTML; charset=utf-8")];
    let at = path(file);
    let (status, headers, body) = relay
        .raw("PUT", &at, Some(&token), &html, file.into())
        .await;
    let made = Value::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(status, 201, "{}", made.canonical());
    assert_eq!(headers["location"], format!("{URL}{at}")[..]);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(
        made.get("type").and_then(Value::as_str),
        Some("application/octet-stream")
    );
    let (status, again) = relay.put(file, &token).await;
    assert_eq!((status, again), (200, made));

    let get = async |method, target: &str, headers: &[(&str, &str)]| {
        relay.raw(method, target, None, headers, Bytes::new()).await
    };
    let (status, headers, body) = get("GET", &at, &[]).await;
    assert_eq!((status, &body[..]), (200, file.as_bytes()));
    let etag = format!("\"{}\"", cid::of_bytes(file.as_bytes()));
    for (name, value) in [
        ("content-type", "application/octet-stream"),
        ("content-length", "25"),
        ("etag", &etag),
        ("accept-ranges", "bytes"),
        ("cache-control", "public, max-age=31536000, immutable"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", "sandbox"),
        ("cross-origin-resource-policy", "cross-origin"),
    ] {
        assert_eq!(headers[name], value, "{name}");
    }
    assert!(!headers.contains_key("link"));
    let (status, headers, body) = get("HEAD", &at, &[]).await;
    assert_eq!(
        (status, &headers["content-length"], body.len()),
        (200, &hyper::header::HeaderValue::from_static("25"), 0)
    );
    assert_eq!(get("GET", &at, &[("if-none-match", &etag)]).await.0, 304);
    // It's named by its CID alone, and its bytes say what it is, whatever it
    // was sent as.
    for more in [".webp", ".json", "?a=b"] {
        let (status, _, _) = get("GET", &format!("{at}{more}"), &[]).await;
        assert_eq!(status, 400, "{more}");
    }
    let song = "ID3 and so on";
    let sent_as = [("content-type", "text/html")];
    let (status, _, _) = relay
        .raw("PUT", &path(song), Some(&token), &sent_as, song.into())
        .await;
    assert_eq!(status, 201);
    let (_, headers, _) = get("GET", &path(song), &[]).await;
    assert_eq!(headers["content-type"], "audio/mpeg");

    relay.put("0123456789", &token).await;
    let digits = path("0123456789");
    for (range, status, text, said) in [
        ("bytes=0-3", 206, "0123", Some("bytes 0-3/10")),
        ("bytes=7-", 206, "789", Some("bytes 7-9/10")),
        ("bytes=-2", 206, "89", Some("bytes 8-9/10")),
        ("bytes=8-99", 206, "89", Some("bytes 8-9/10")),
        ("bytes=5-2", 200, "0123456789", None),
        ("bytes=0-1,4-5", 200, "0123456789", None),
    ] {
        let (got, headers, body) = get("GET", &digits, &[("range", range)]).await;
        let shown = headers.get("content-range").map(|v| v.to_str().unwrap());
        assert_eq!(
            (got, &body[..], shown),
            (status, text.as_bytes(), said),
            "{range}"
        );
    }
    for range in ["bytes=10-", "bytes=-0"] {
        let (status, headers, _) = get("GET", &digits, &[("range", range)]).await;
        assert_eq!(status, 416);
        assert_eq!(headers["content-range"], "bytes */10");
    }

    // One of several chunks.
    let long: String = (0..60_000).map(|n| format!("{n:05} ")).collect();
    assert_eq!(relay.put(&long, &token).await.0, 201);
    let (_, _, body) = get("GET", &path(&long), &[]).await;
    assert!(body == long.as_bytes());
    let (_, _, body) = get("GET", &path(&long), &[("range", "bytes=100000-300000")]).await;
    assert!(body == long.as_bytes()[100_000..=300_000]);

    let (status, headers, _) = get("GET", &path("none"), &[]).await;
    assert_eq!(status, 404);
    assert_eq!(headers["cache-control"], "public, max-age=5");
    assert_eq!(relay.status("GET", "/files/nonsense", None).await, 400);
    assert_eq!(relay.status("GET", &format!("{at}?a"), None).await, 400);
    assert_eq!(relay.status("POST", &at, None).await, 405);
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_what_it_does_not_take() {
    let relay = Relay::start_with(|config| {
        let files = config.files.as_mut().unwrap();
        files.types = Some(vec!["image/*".into(), "application/octet-stream".into()]);
        files.max_bytes = 2_000;
        files.quota = Some(1_000);
        files.authors = Some(HashSet::from([Person::new(1).root.identity()]));
    })
    .await;
    let [mut ann, mut ben] = relay.two().await;
    let token = ann.token();
    let (_, info) = relay.send("GET", INFO_PATH, None, String::new()).await;
    assert_eq!(
        info.get("files").unwrap().canonical(),
        r#"{"maxBytes":2000,"restricted":true,"types":["image/*","application/octet-stream"]}"#
    );

    let refused = async |file: &str, body: &str, token: Option<&str>, headers: &[(&str, &str)]| {
        let (status, _, answer) = relay
            .raw("PUT", &path(file), token, headers, body.to_owned().into())
            .await;
        let answer = Value::parse(std::str::from_utf8(&answer).unwrap()).unwrap();
        (status, code(&answer).unwrap_or_default().to_owned())
    };
    let is = |status: u16, code: &str| (status, code.to_owned());
    let ann_s = Some(&token[..]);
    assert_eq!(refused("a", "a", None, &[]).await, is(401, "auth-required"));
    assert_eq!(
        refused("a", "a", Some(&ben.token()), &[]).await,
        is(403, "restricted")
    );
    assert_eq!(refused("a", "b", ann_s, &[]).await, is(400, "invalid"));
    assert_eq!(
        refused("a", "a", ann_s, &[("content-type", "text/html")]).await,
        is(403, "refused")
    );
    assert_eq!(
        refused("a", "a", ann_s, &[("content-encoding", "gzip")]).await,
        is(415, "invalid")
    );
    let big = "x".repeat(3_000);
    assert_eq!(refused(&big, &big, ann_s, &[]).await, is(413, "too-large"));
    assert_eq!(relay.on_disk(), (0, 0));

    let (x, y) = ("x".repeat(600), "y".repeat(600));
    assert_eq!(relay.put(&x, &token).await.0, 201);
    assert_eq!(refused(&y, &y, ann_s, &[]).await, is(413, "too-large"));
    assert_eq!(relay.put(&x, &token).await.0, 200);
    assert_eq!(
        relay.keep(vec![named(&y), named("z")], &[], &token).await,
        ["too-large", "missing"]
    );
    // What's deleted counts until it's dropped.
    assert_eq!(relay.status("DELETE", &path(&x), Some(&token)).await, 204);
    assert_eq!(refused(&y, &y, ann_s, &[]).await, is(413, "too-large"));
    assert_eq!(relay.list(&token).await, (vec![], 600));
    // An empty file.
    assert_eq!(relay.put("", &token).await.0, 201);
    assert_eq!(relay.status("GET", &path(""), None).await, 200);
    assert_eq!(relay.on_disk(), (2, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn holds_tokens_to_what_they_are_for() {
    let relay = Relay::start().await;
    let [mut ann, _] = relay.two().await;
    let kinds = Value::Array(vec![operation("file-upload").into()]);
    let uploads = ann.token_with([("kinds", kinds)]);
    let mut bound = |method: &str, target: &str, body: Option<&str>| {
        let mut request = object([("method", method.into()), ("target", target.into())]);
        if let Some(body) = body {
            request.insert("cid".into(), cid::of_bytes(body.as_bytes()).into());
        }
        ann.token_with([("request", request.into())])
    };
    let two = bound("PUT", &path("two"), Some("two"));
    let three = bound("PUT", &path("three"), Some("two"));
    let empty = bound("PUT", &path(""), None);
    let not_empty = bound("PUT", &path("four"), None);
    // The second time, the relay knows them.
    for _ in 0..2 {
        assert!(relay.put("one", &uploads).await.0 < 300);
        let at = path("one");
        assert_eq!(relay.status("DELETE", &at, Some(&uploads)).await, 403);
        assert_eq!(relay.status("GET", "/files", Some(&uploads)).await, 403);
        assert!(relay.put("two", &two).await.0 < 300);
        assert_eq!(relay.put("one", &two).await.0, 401);
        let (status, _) = relay
            .send("PUT", &path("two"), Some(&two), "not".into())
            .await;
        assert_eq!(status, 400);
        assert_eq!(relay.put("three", &three).await.0, 401);
        assert!(relay.put("", &empty).await.0 < 300);
        assert_eq!(relay.put("four", &not_empty).await.0, 401);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keeps_files_for_each_and_what_is_deleted_for_a_while() {
    let relay = Relay::start().await;
    let [mut ann, mut ben] = relay.two().await;
    let (a, b) = (ann.token(), ben.token());
    relay.put("one", &a).await;
    relay.put("two", &a).await;
    let mut wrong = named("one");
    if let Value::Object(wrong) = &mut wrong {
        wrong.insert("size".into(), Value::Integer(4));
    }
    assert_eq!(
        relay
            .keep(vec![named("two"), named("none"), wrong], &[], &b)
            .await,
        ["kept", "missing", "invalid"]
    );
    let cids = |files: &[&str]| -> Vec<String> {
        files.iter().map(|f| cid::of_bytes(f.as_bytes())).collect()
    };
    assert_eq!(relay.list(&a).await, (cids(&["two", "one"]), 6));
    assert_eq!(relay.list(&b).await, (cids(&["two"]), 3));

    let delete =
        async |file: &str, token: &str| relay.status("DELETE", &path(file), Some(token)).await;
    assert_eq!(delete("two", &a).await, 204);
    assert_eq!(delete("two", &a).await, 404);
    assert_eq!(delete("one", &b).await, 404);
    assert_eq!(relay.status("GET", &path("two"), None).await, 200);
    assert_eq!(delete("two", &b).await, 204);
    assert_eq!(relay.status("GET", &path("two"), None).await, 404);
    assert_eq!(delete("one", &a).await, 204);
    assert_eq!(relay.status("GET", &path("one"), None).await, 404);

    // Only who deleted it is told that it's there.
    assert_eq!(relay.keep(vec![named("one")], &[], &b).await, ["missing"]);
    let purge = async || {
        while relay.stored().write(|w| w.purge(100)).await.unwrap() {}
    };
    relay.ahead.store(30 * DAY - 60_000, Ordering::Relaxed);
    purge().await;
    assert_eq!(relay.on_disk().0, 2);
    relay.ahead.store(0, Ordering::Relaxed);
    assert_eq!(relay.keep(vec![named("one")], &[], &a).await, ["kept"]);
    assert_eq!(relay.status("GET", &path("one"), None).await, 200);
    assert_eq!(delete("one", &a).await, 204);
    relay.ahead.store(30 * DAY + 60_000, Ordering::Relaxed);
    purge().await;
    relay.ahead.store(0, Ordering::Relaxed);
    assert_eq!(relay.on_disk(), (0, 0));
    assert_eq!(relay.keep(vec![named("one")], &[], &a).await, ["missing"]);
    assert_eq!(relay.list(&a).await.1, 0);

    // Pages.
    for i in 0..101 {
        assert_eq!(relay.put(&format!("file {i}"), &a).await.0, 201);
    }
    let (_, first) = relay.send("GET", "/files", Some(&a), String::new()).await;
    let next = first.get("next").and_then(Value::as_str).unwrap();
    let (_, second) = relay
        .send(
            "GET",
            &format!("/files?after={next}"),
            Some(&a),
            String::new(),
        )
        .await;
    let listed = |page: &Value| {
        page.get("files")
            .and_then(Value::as_array)
            .unwrap()
            .to_vec()
    };
    assert_eq!(listed(&first).len(), 100);
    assert_eq!(listed(&second).len(), 1);
    assert_eq!(
        listed(&second)[0].get("cid").and_then(Value::as_str),
        Some(&cids(&["file 0"])[0][..])
    );
    assert!(second.get("next").is_none());
    assert_eq!(relay.status("GET", "/files?after=x", Some(&a)).await, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_erasure_ends_what_was_deleted() {
    let relay = Relay::start().await;
    let [mut ann, _] = relay.two().await;
    let token = ann.token();
    relay.put("deleted", &token).await;
    relay.put("kept", &token).await;
    let deleted = path("deleted");
    assert_eq!(relay.status("DELETE", &deleted, Some(&token)).await, 204);
    assert_eq!(relay.on_disk().0, 2);
    let erasure = protocol().iter().find(|k| k.name() == "erasure").unwrap();
    let root = key::name(&ann.root.identity(), &ann.root.public_key(), None);
    let identity: Value = ann.root.identity().into();
    let record = object([
        ("author", identity.clone()),
        ("kind", erasure.id().into()),
        ("key", root.into()),
        ("published", now(0)),
        ("body", object([("identity", identity)]).into()),
    ]);
    relay
        .publish(id_of(record, |id| ann.root.sign(id, RECORD).unwrap()))
        .await;
    tokio::time::timeout(WAIT, async {
        while relay.on_disk().0 > 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("it's dropped");
    assert_eq!(relay.status("GET", &path("kept"), None).await, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn blocks_a_file() {
    let relay = Relay::start().await;
    let [mut ann, mut ben] = relay.two().await;
    let token = ann.token();
    relay.put("bad", &token).await;
    relay.keep(vec![named("bad")], &[], &ben.token()).await;
    let block = async |undo| {
        let cid = cid::of_bytes(b"bad");
        relay
            .stored()
            .write(move |w| crate::ankh::files::block(w, &cid, undo))
            .await
            .unwrap()
    };
    assert!(block(false).await);
    assert_eq!(relay.status("GET", &path("bad"), None).await, 404);
    let (status, answer) = relay.put("bad", &token).await;
    assert_eq!((status, code(&answer)), (403, Some("blocked")));
    assert_eq!(
        relay.keep(vec![named("bad")], &[], &token).await,
        ["blocked"]
    );
    assert_eq!(relay.list(&token).await, (vec![], 0));
    assert_eq!(relay.on_disk(), (0, 0));
    assert!(block(true).await);
    assert_eq!(relay.put("bad", &token).await.0, 201);
}

#[tokio::test(flavor = "multi_thread")]
async fn gets_files_from_elsewhere() {
    let relay = Relay::start_with(|config| {
        config.files.as_mut().unwrap().quota = Some(20);
    })
    .await;
    let [mut ann, mut ben] = relay.two().await;
    let (a, b) = (ann.token(), ben.token());
    let from = ["https://one.example/{cid}", "https://two.example/{cid}"];
    let at = |mirror: &str, file: &str| mirror.replace("{cid}", &cid::of_bytes(file.as_bytes()));
    {
        let mut others = relay.others.lock().unwrap();
        // The first has something else.
        others.insert(at(from[0], "there"), (b"other".to_vec(), 0));
        others.insert(at(from[1], "there"), (b"there".to_vec(), 0));
    }
    let done = async |file: &str, token: &str| {
        let ask = async {
            loop {
                let state = relay.keep(vec![named(file)], &[], token).await.remove(0);
                if state != "fetching" {
                    return state;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(WAIT, ask).await.expect("it's done")
    };
    // Together they'd be more than Ann may have.
    let sixteen = "sixteen letters.";
    assert_eq!(
        relay
            .keep(
                vec![named("there"), named(sixteen), named("not")],
                &from,
                &a
            )
            .await,
        ["fetching", "too-large", "fetching"]
    );
    assert_eq!(
        relay.keep(vec![named("there")], &from, &b).await,
        ["fetching"]
    );
    assert_eq!(done("there", &a).await, "kept");
    assert_eq!(done("there", &b).await, "kept");
    assert_eq!(done("not", &a).await, "missing");
    let asked = relay.others.lock().unwrap()[&at(from[1], "there")].1;
    assert_eq!(asked, 1, "it's got once for both");
    let (status, _, body) = relay
        .raw("GET", &path("there"), None, &[], Bytes::new())
        .await;
    assert_eq!((status, &body[..]), (200, &b"there"[..]));
    assert_eq!(relay.on_disk(), (1, 0));
    // What was on its way counts no more.
    assert_eq!(relay.put("fifteen letters", &a).await.0, 201);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_definition_stays_whoever_uploads_or_deletes_it() {
    let relay = Relay::start().await;
    let [mut ann, _] = relay.two().await;
    let token = ann.token();
    relay.note(&mut ann, "hello").await;
    let definition = note().canonical();
    let at = path(&definition);
    assert_eq!(relay.put(&definition, &token).await.0, 201);
    let get = || relay.raw("GET", &at, None, &[], Bytes::new());
    let (_, headers, _) = get().await;
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(relay.status("DELETE", &at, Some(&token)).await, 204);
    let (status, _, body) = get().await;
    assert_eq!((status, &body[..]), (200, definition.as_bytes()));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_files_there_are_definitions_alone() {
    let relay = Relay::start_with(|config| config.files = None).await;
    let [mut ann, _] = relay.two().await;
    let token = ann.token();
    let (status, answer) = relay.put("x", &token).await;
    assert_eq!((status, code(&answer)), (422, Some("unsupported")));
    assert_eq!(relay.status("GET", "/files", Some(&token)).await, 422);
    assert_eq!(relay.status("DELETE", &path("x"), Some(&token)).await, 422);
    let definition = format!("/files/{SIGNING_KEY}");
    assert_eq!(relay.status("GET", &definition, None).await, 200);
    let (_, info) = relay.send("GET", INFO_PATH, None, String::new()).await;
    assert!(info.get("files").is_none());
    let (_, _, openapi) = relay
        .raw("GET", "/openapi.json", None, &[], Bytes::new())
        .await;
    let openapi: serde_json::Value = serde_json::from_slice(&openapi).unwrap();
    assert!(openapi["paths"]["/query"].is_object() && openapi["paths"].get("/files").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn removes_what_a_stopped_machine_left() {
    let relay = Relay::start().await;
    let [mut ann, _] = relay.two().await;
    let store = relay.stored();
    let stray = crate::ankh::files::path_of(&store.files, &cid::of_bytes(b"stray"));
    std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
    std::fs::write(&stray, "stray").unwrap();
    let files = relay.state.ankh_files().unwrap();
    // A new database, beside the files of an old one.
    files.clone().sweep().await;
    assert!(stray.exists());
    relay.put("kept", &ann.token()).await;
    files.sweep().await;
    assert!(!stray.exists());
    assert_eq!(relay.status("GET", &path("kept"), None).await, 200);
    // One that the store names, and that isn't there.
    std::fs::remove_file(crate::ankh::files::path_of(
        &store.files,
        &cid::of_bytes(b"kept"),
    ))
    .unwrap();
    assert_eq!(relay.status("GET", &path("kept"), None).await, 404);
    let kept = relay.keep(vec![named("kept")], &[], &ann.token()).await;
    assert_eq!(kept, ["missing"]);
    assert!(relay.put("kept", &ann.token()).await.0 < 300);
    assert_eq!(relay.status("GET", &path("kept"), None).await, 200);
}
