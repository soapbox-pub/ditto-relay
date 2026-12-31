//! Ankh and Nostr on one port, and what goes on without a request, which the
//! protocol's own tests of a relay can't see.

mod files;
mod follows;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ankh::json::{Object, Value};
use ankh::kind::{AUTH, SIGNING_KEY};
use ankh::sign::{RECORD, RootKey, SigningKey};
use ankh::uri::INFO_PATH;
use ankh::{cid, key, time};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::answer::object;
use super::internet::{Ask, Get, Outside, Remote, Talk, Told};
use super::push::{Deliver, Delivered};
use super::rules::Rules;
use super::store::system_clock;
use crate::config;
use crate::relay::{AppState, router, tests_config};

const URL: &str = "http://relay.test";
const WAIT: Duration = Duration::from_secs(10);

/// Someone with a key.
struct Person {
    root: RootKey,
    key: SigningKey,
    slot: String,
}

fn now(ahead: i64) -> Value {
    time::timestamp(system_clock()() + ahead).into()
}

fn id_of(mut record: Object, sign: impl FnOnce(&cid::Cid) -> String) -> Value {
    let id = cid::of(&Value::Object(record.clone()));
    record.insert("sig".into(), sign(&cid::Cid::parse(&id).unwrap()).into());
    record.insert("id".into(), id.into());
    record.into()
}

impl Person {
    fn new(seed: u8) -> Person {
        let (root, key) = (RootKey::from_seed(&[seed; 48]), SigningKey::generate());
        let slot = key::name(&root.identity(), &key.public_key(), None);
        Person { root, key, slot }
    }

    fn key_record(&self) -> Value {
        let root = key::name(&self.root.identity(), &self.root.public_key(), None);
        let body = object([("publicKey", self.key.public_key().into())]);
        let record = object([
            ("author", self.root.identity().into()),
            ("kind", SIGNING_KEY.into()),
            ("key", root.into()),
            ("slot", self.slot.clone().into()),
            ("published", now(-1000)),
            ("updated", now(-1000)),
            ("body", body.into()),
        ]);
        id_of(record, |id| self.root.sign(id, RECORD).unwrap())
    }

    fn sign(&mut self, kind: &str, body: Object, expires: Option<Value>) -> Value {
        let more = expires.map(|at| ("expires", at));
        self.sign_at(0, kind, body, more)
    }

    /// Signed so many milliseconds from now.
    fn sign_at<'a>(
        &mut self,
        ahead: i64,
        kind: &str,
        body: Object,
        more: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Value {
        let mut record = object([
            ("author", self.root.identity().into()),
            ("key", self.slot.clone().into()),
            ("kind", kind.into()),
            ("published", now(ahead)),
            ("body", body.into()),
        ]);
        record.extend(more.into_iter().map(|(name, v)| (name.to_owned(), v)));
        id_of(record, |id| self.key.sign(id, RECORD))
    }

    fn token(&mut self) -> String {
        self.token_with([])
    }

    fn token_with<const N: usize>(&mut self, more: [(&str, Value); N]) -> String {
        let mut body = object(more);
        body.insert("url".into(), format!("{URL}/").into());
        let token = self.sign(AUTH, body, Some(now(300_000)));
        format!("Ankh {}", BASE64_URL_SAFE_NO_PAD.encode(token.canonical()))
    }
}

/// A kind of notes with a text.
fn note() -> Value {
    Value::parse(r#"{"name":"test-note","body":{"type":"object","fields":{"text":{"type":"string","max":9000}},"required":["text"]}}"#).unwrap()
}

fn request(record: Value) -> String {
    let kind = record.get("kind").and_then(Value::as_str).unwrap();
    let own = ankh::kind::protocol().iter().find(|k| k.id() == kind);
    let definition = match own {
        Some(kind) => Value::parse(kind.canonical()).unwrap(),
        None if kind == super::follows::FOLLOW => follows::follow_kind(),
        None => note(),
    };
    // What's deleted here by its address is a follow.
    let addresses = record.get("body").and_then(|b| b.get("addresses"));
    let more = addresses.map(|_| follows::follow_kind());
    Value::from(object([
        ("record", record),
        (
            "definitions",
            Value::Array([definition].into_iter().chain(more).collect()),
        ),
    ]))
    .canonical()
}

/// Where each relay is, by its host: they reach each other there.
type Hosts = Arc<Mutex<HashMap<String, SocketAddr>>>;

type Others = Arc<Mutex<HashMap<String, (Vec<u8>, usize)>>>;

struct Relay {
    addr: SocketAddr,
    state: AppState,
    pushed: mpsc::UnboundedReceiver<String>,
    /// What the push service answers.
    answers: Arc<AtomicU16>,
    /// What others have, by its URL, and how often each was asked for.
    others: Others,
    /// How far ahead the relay's clock is.
    ahead: Arc<AtomicI64>,
    dirs: [tempfile::TempDir; 2],
}

impl Relay {
    async fn start() -> Relay {
        Relay::start_with(|_| ()).await
    }

    async fn start_with(change: impl FnOnce(&mut config::Ankh)) -> Relay {
        Relay::start_at("/", change).await
    }

    async fn start_at(path: &str, change: impl FnOnce(&mut config::Ankh)) -> Relay {
        let ankh = tempfile::tempdir().unwrap();
        Relay::open(format!("{URL}{path}"), ankh, Hosts::default(), change).await
    }

    /// One whose Ankh database is in a folder, which may be there already.
    async fn open(
        url: String,
        ankh: tempfile::TempDir,
        hosts: Hosts,
        change: impl FnOnce(&mut config::Ankh),
    ) -> Relay {
        let (dir, store) = crate::store::tests::open();
        let mut config = tests_config();
        config.public_url = url;
        let mut ankh_config = config::Ankh {
            dir: ankh.path().join("ankh"),
            files_dir: ankh.path().join("files"),
            files: Some(super::files::Settings {
                dir: ankh.path().join("files"),
                max_bytes: 100 << 20,
                types: None,
                authors: None,
                quota: None,
                fetch: true,
            }),
            follows: None,
            rules: Rules::default(),
            max_subscriptions: 50,
            rules_table: vec![],
        };
        change(&mut ankh_config);
        config.ankh = Some(ankh_config);
        let keypair = secp256k1::Keypair::from_secret_bytes([1; 32]).unwrap();
        let (send, pushed) = mpsc::unbounded_channel();
        let answers = Arc::new(AtomicU16::new(201));
        let answer = answers.clone();
        let deliver: Deliver = Arc::new(move |url, authorization, body| {
            assert!(authorization.starts_with("vapid ") && !body.is_empty());
            let status = answer.load(Ordering::Relaxed);
            let _ = send.send(url);
            Box::pin(async move {
                Delivered {
                    status,
                    retry_after: None,
                }
            })
        });
        let others = Others::default();
        let had = others.clone();
        let get: Get = Arc::new(move |url, _| {
            let found = had.lock().unwrap().get_mut(&url).map(|(bytes, asked)| {
                *asked += 1;
                bytes.clone()
            });
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let bytes = found.ok_or_else(|| anyhow::anyhow!("not there"))?;
                Ok(Remote {
                    content_type: Some("image/png".into()),
                    body: futures_util::stream::iter([Ok(bytes.into())]).boxed(),
                })
            })
        });
        let ahead = Arc::new(AtomicI64::new(0));
        let (clock, by) = (system_clock(), ahead.clone());
        let clock = Arc::new(move || clock() + by.load(Ordering::Relaxed));
        let state = AppState::new(config, keypair, Arc::new(store), None, None)
            .with_ankh(
                clock,
                Outside {
                    deliver,
                    get,
                    talk: between(hosts),
                },
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (app, stop) = (router(state.clone()), state.shutdown.clone());
        tokio::spawn(
            async move { crate::serve::serve(listener, app, stop.cancelled_owned()).await },
        );
        Relay {
            addr,
            state,
            pushed,
            answers,
            others,
            ahead,
            dirs: [dir, ankh],
        }
    }

    /// Over HTTP/2.
    async fn send(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        body: String,
    ) -> (u16, Value) {
        let (status, _, body) = self.raw(method, target, token, &[], body.into()).await;
        (
            status,
            Value::parse_query(std::str::from_utf8(&body).unwrap()).unwrap_or(Value::Null),
        )
    }

    async fn raw(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> (u16, hyper::HeaderMap, Bytes) {
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{URL}{target}"));
        if let Some(token) = token {
            request = request.header("authorization", token);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let answer = sender
            .send_request(request.body(Full::new(body)).unwrap())
            .await
            .unwrap();
        let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    async fn publish(&self, record: Value) {
        let (status, answer) = self.send("POST", "/records", None, request(record)).await;
        assert_eq!(status, 201, "{}", answer.canonical());
    }

    async fn note(&self, by: &mut Person, text: &str) -> String {
        let record = by.sign(&cid::of(&note()), object([("text", text.into())]), None);
        let id = record.get("id").and_then(Value::as_str).unwrap().to_owned();
        self.publish(record).await;
        id
    }

    async fn pushed(&mut self) {
        let url = tokio::time::timeout(WAIT, self.pushed.recv())
            .await
            .expect("a push")
            .unwrap();
        assert_eq!(url, "https://push.example.com/push/1");
    }

    async fn quiet(&mut self) {
        let more = tokio::time::timeout(Duration::from_millis(300), self.pushed.recv()).await;
        assert!(more.is_err(), "pushed again");
    }

    async fn registrations(&self, token: &str) -> usize {
        let (status, list) = self.send("GET", "/push", Some(token), String::new()).await;
        assert_eq!(status, 200, "{}", list.canonical());
        list.get("registrations")
            .and_then(Value::as_array)
            .unwrap()
            .len()
    }
}

/// Asks a relay over HTTP/1.1, by what its host is in the test.
fn between(hosts: Hosts) -> Talk {
    Arc::new(move |ask: Ask| {
        let url = url::Url::parse(&ask.url).unwrap();
        let host = url.host_str().unwrap().to_owned();
        let addr = hosts.lock().unwrap().get(&host).copied();
        Box::pin(async move {
            let addr = addr.ok_or_else(|| anyhow::anyhow!("{host} isn't there"))?;
            let tcp = TcpStream::connect(addr).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
            let connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
            let request = Request::builder()
                .method(if ask.post.is_some() { "POST" } else { "GET" })
                .uri(&url[url::Position::BeforePath..])
                .header("host", host)
                .header("accept", ask.accept)
                .body(Full::<Bytes>::from(ask.post.unwrap_or_default()))?;
            let answer = sender.send_request(request).await?;
            let wait = answer.headers().get("retry-after");
            Ok(Told {
                status: answer.status().as_u16(),
                retry_after: wait.map(|v| v.to_str().unwrap().parse().unwrap()),
                body: answer
                    .into_body()
                    .into_data_stream()
                    .map(move |chunk| {
                        let _ = &connection;
                        Ok(chunk?)
                    })
                    .boxed(),
            })
        })
    })
}

const REGISTRATION: &str = r#"{"name":"phone","target":{"url":"https://push.example.com/push/1",
"p256dh":"BKLToWS6z2C08EeiTt9ClKolKNZykFM0wLuOZLhis7dRQAbVLwted9tJrNLtwqM0XIL1kOqWDAXVaxXV71rST6g",
"auth":"RIj7a9FQLNpBj2Rdyfl8yQ","vapid":"f39GcVqiak0BuURcP70dpaW4MGQsa2GQvDQYZ0THbsY"},
"queries":{"notes":{"where":{"kind":"KIND"}}}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn speaks_both_on_one_port() {
    let relay = Relay::start().await;
    let mut ann = Person::new(1);
    relay.publish(ann.key_record()).await;

    // A stream, of what's stored and what comes, over HTTP/1.1.
    let stored = relay.note(&mut ann, "stored").await;
    let tcp = TcpStream::connect(relay.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(connection);
    let query = object([("where", object([("kind", cid::of(&note()).into())]).into())]);
    let target = ankh::query_url::target("/query", &query.into(), None);
    let request = Request::get(&target)
        .header("host", "relay.test")
        .header("accept", "text/event-stream")
        .body(Full::<Bytes>::default())
        .unwrap();
    let mut stream = sender.send_request(request).await.unwrap().into_body();
    let mut seen = String::new();
    let mut read_until = async |what: &str| {
        while !seen.contains(what) {
            let frame = tokio::time::timeout(WAIT, stream.frame())
                .await
                .expect("more of the stream")
                .unwrap()
                .unwrap();
            seen.push_str(std::str::from_utf8(frame.data_ref().unwrap()).unwrap());
        }
    };
    read_until("event: live").await;
    read_until(&stored).await;
    let came = relay.note(&mut ann, "came").await;
    read_until(&came).await;

    // Nostr, meanwhile, over a WebSocket at the same place.
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}", relay.addr))
        .await
        .unwrap();
    ws.send(r#"["REQ","a",{"kinds":[1]}]"#.into())
        .await
        .unwrap();
    let eose = tokio::time::timeout(WAIT, ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(eose.into_text().unwrap().as_str(), r#"["EOSE","a"]"#);
    let nip11 = Request::get("/")
        .header("host", "relay.test")
        .header("accept", "application/nostr+json")
        .body(Full::<Bytes>::default())
        .unwrap();
    let tcp = TcpStream::connect(relay.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(connection);
    let answer = sender.send_request(nip11).await.unwrap();
    assert_eq!(answer.headers()["vary"], "Accept");
    let nip11: serde_json::Value =
        serde_json::from_slice(&answer.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(nip11["ankh"], serde_json::json!({}));
    let (_, info) = relay.send("GET", INFO_PATH, None, String::new()).await;
    assert_eq!(
        info.get("nostr").map(Value::canonical).as_deref(),
        Some("{}")
    );
    assert_eq!(info.get("path").and_then(Value::as_str), Some(""));
    for gone in ["/info", "/live"] {
        assert_eq!(relay.send("GET", gone, None, String::new()).await.0, 404);
    }

    // It all stops when it's told to, streams too.
    tokio::time::timeout(6 * WAIT, relay.state.shut_down())
        .await
        .expect("it stops");
}

/// With a website at the same host, its endpoints are after a path, which a
/// proxy may leave out of what it passes on.
#[tokio::test(flavor = "multi_thread")]
async fn is_beside_a_website() {
    let relay = Relay::start_at("/ankh/", |_| ()).await;
    let (status, headers, info) = relay.raw("GET", INFO_PATH, None, &[], Bytes::new()).await;
    assert_eq!(status, 200);
    let link = headers["link"].to_str().unwrap();
    assert!(link.contains("</ankh/ankh.schema.json#"), "{link}");
    let info = Value::parse_query(std::str::from_utf8(&info).unwrap()).unwrap();
    assert_eq!(info.get("path").and_then(Value::as_str), Some("/ankh"));
    // Nostr's URL would have a path too, which nobody would look at.
    assert_eq!(info.get("nostr"), None);
    assert_eq!(info.get("icon"), None);
    let nip11 = [("accept", "application/nostr+json")];
    let (_, _, nip11) = relay.raw("GET", "/", None, &nip11, Bytes::new()).await;
    let nip11: serde_json::Value = serde_json::from_slice(&nip11).unwrap();
    assert!(nip11.get("name").is_some() && nip11.get("ankh").is_none());
    let (_, _, openapi) = relay
        .raw("GET", "/ankh/openapi.json", None, &[], Bytes::new())
        .await;
    let openapi: serde_json::Value = serde_json::from_slice(&openapi).unwrap();
    assert_eq!(openapi["servers"][0]["url"], format!("{URL}/ankh"));
    assert_eq!(openapi["paths"][INFO_PATH]["servers"][0]["url"], URL);

    let mut ann = Person::new(1);
    let body = request(ann.key_record()).into();
    let (status, headers, _) = relay.raw("POST", "/ankh/records", None, &[], body).await;
    assert_eq!(status, 201);
    let location = headers["location"].to_str().unwrap();
    assert!(
        location.starts_with(&format!("{URL}/ankh/query?")),
        "{location}"
    );
    // What a token is for is the whole path, as the client asked for it.
    let bound = |ann: &mut Person, target: &str| {
        let request = object([("method", "GET".into()), ("target", target.into())]);
        ann.token_with([("request", request.into())])
    };
    let whole = bound(&mut ann, "/ankh/scheduled");
    for asked in ["/ankh/scheduled", "/scheduled"] {
        let (status, _) = relay.send("GET", asked, Some(&whole), String::new()).await;
        assert_eq!(status, 200, "{asked}");
    }
    let part = bound(&mut ann, "/scheduled");
    let (status, _) = relay
        .send("GET", "/ankh/scheduled", Some(&part), String::new())
        .await;
    assert_eq!(status, 401);
}

/// A query in the URL of 8,000 bytes, and a token of 8,000 more.
#[tokio::test(flavor = "multi_thread")]
async fn takes_long_urls_and_headers() {
    let relay = Relay::start().await;
    let long = "x".repeat(7_800);
    let query = object([("where", object([("body.text", long.into())]).into())]);
    let target = ankh::query_url::target("/query", &query.into(), None);
    let (status, answer) = relay
        .send(
            "GET",
            &target,
            Some(&format!("Ankh {}", "x".repeat(8_000))),
            String::new(),
        )
        .await;
    // It was read, and isn't a token.
    assert_eq!(status, 401, "{}", answer.canonical());
    let (status, answer) = relay.send("GET", &target, None, String::new()).await;
    assert!(
        status == 200 || status == 422,
        "{status} {}",
        answer.canonical()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pushes_what_arrives() {
    let mut relay = Relay::start().await;
    let (mut ann, mut ben) = (Person::new(1), Person::new(2));
    relay.publish(ann.key_record()).await;
    relay.publish(ben.key_record()).await;
    let token = ann.token();
    let registration = REGISTRATION.replace("KIND", &cid::of(&note()));
    let (status, answer) = relay
        .send("POST", "/push", Some(&token), registration.clone())
        .await;
    assert_eq!(status, 200, "{}", answer.canonical());

    relay.note(&mut ben, "one").await;
    relay.pushed().await;
    relay.quiet().await;

    // Up to 30 in ten minutes, and no more until later.
    for i in 0..32 {
        relay.note(&mut ben, &format!("note {i}")).await;
    }
    for _ in 0..29 {
        relay.pushed().await;
    }
    relay.quiet().await;
    assert_eq!(relay.registrations(&token).await, 1);

    // Its push service knows it no more.
    let (status, _) = relay
        .send(
            "DELETE",
            &format!(
                "/push/{}",
                answer.get("id").and_then(Value::as_str).unwrap()
            ),
            Some(&token),
            String::new(),
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(relay.registrations(&token).await, 0);
    relay
        .send("POST", "/push", Some(&token), registration.clone())
        .await;
    relay.answers.store(410, Ordering::Relaxed);
    relay.note(&mut ben, "gone").await;
    relay.pushed().await;
    let gone = async {
        while relay.registrations(&token).await > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(WAIT, gone)
        .await
        .expect("it's forgotten");

    // One that fails is kept, and what waits isn't sent at once.
    relay.answers.store(503, Ordering::Relaxed);
    relay
        .send("POST", "/push", Some(&token), registration)
        .await;
    relay.note(&mut ben, "fails").await;
    relay.pushed().await;
    relay.note(&mut ben, "waits").await;
    relay.quiet().await;
    assert_eq!(relay.registrations(&token).await, 1);
}
