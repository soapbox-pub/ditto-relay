//! Live channels (15), over HTTP. What goes on in one is tested by itself, in
//! [`crate::ankh::channels`].

use ankh::auth::operation;
use ankh::live::{self, FromRelay, Locator, Way};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use super::super::channels::Settings;
use super::*;

const ROOM: Locator = [1; 32];
const SHOT: Way = Way::Reliable { lane: 1 };

struct Friend(WebSocketStream<MaybeTlsStream<TcpStream>>);

impl Friend {
    async fn visits(relay: &Relay, path: &str) -> Friend {
        let url = format!("ws://{}{path}", relay.addr);
        let (socket, answer) = tokio_tungstenite::connect_async(url).await.unwrap();
        assert_eq!(answer.status(), 101);
        Friend(socket)
    }

    async fn sends(&mut self, message: Vec<u8>) {
        self.0.send(Message::Binary(message.into())).await.unwrap();
    }

    async fn hears(&mut self) -> Message {
        let message = tokio::time::timeout(WAIT, self.0.next()).await;
        message.expect("something to hear").unwrap().unwrap()
    }

    /// The number they're given, or why they're refused.
    async fn joins(&mut self, token: &str) -> Result<u16, String> {
        self.sends(live::join(&ROOM, token)).await;
        let answer = self.hears().await.into_data();
        match live::read_from_relay(&answer).unwrap() {
            FromRelay::Welcome { you, .. } => Ok(you),
            FromRelay::Refused(body) => {
                let error = Value::parse(std::str::from_utf8(body).unwrap()).unwrap();
                let code = error.get("error").and_then(|e| e.get("code"));
                Err(code.and_then(Value::as_str).unwrap().to_owned())
            }
            other => panic!("{other:?}"),
        }
    }
}

fn bound_to(target: &str) -> (&'static str, Value) {
    let request = object([("method", "GET".into()), ("target", target.into())]);
    ("request", request.into())
}

/// Asked without a WebSocket: the status, and headers.
async fn plain(relay: &Relay, method: &str) -> (u16, hyper::HeaderMap, Value) {
    let tcp = TcpStream::connect(relay.addr).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(connection);
    let request = Request::builder()
        .method(method)
        .uri("/live")
        .header("host", "relay.test")
        .body(Full::<Bytes>::default())
        .unwrap();
    let answer = sender.send_request(request).await.unwrap();
    let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let body = Value::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    (status, headers, body)
}

/// What it says of them in its information document, and whether the API it
/// describes has them.
async fn documents(relay: &Relay) -> (Option<Value>, bool) {
    let (_, info) = relay.send("GET", INFO_PATH, None, String::new()).await;
    let (_, _, api) = relay
        .raw("GET", "/openapi.json", None, &[], Bytes::new())
        .await;
    let api: serde_json::Value = serde_json::from_slice(&api).unwrap();
    let has = api["paths"].get("/live").is_some();
    (info.get("live").cloned(), has)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_says_whether_it_has_them() {
    let without = Relay::start().await;
    assert_eq!(documents(&without).await, (None, false));
    let (status, _, body) = plain(&without, "GET").await;
    assert_eq!(status, 422, "{}", body.canonical());
    let url = format!("ws://{}/live", without.addr);
    assert!(tokio_tungstenite::connect_async(url).await.is_err());

    let with = Relay::start_with(|c| c.live = Some(Settings::default())).await;
    let said = r#"{"maxBitsPerSecond":4000000,"maxMinutes":240,"maxPeople":32}"#;
    assert_eq!(
        documents(&with).await,
        (Some(Value::parse(said).unwrap()), true)
    );
    let (status, headers, _) = plain(&with, "GET").await;
    assert_eq!(
        (status, &headers["upgrade"]),
        (426, &"websocket".parse().unwrap())
    );
    let (status, headers, _) = plain(&with, "POST").await;
    assert_eq!((status, &headers["allow"]), (405, &"GET".parse().unwrap()));
    // HTTP/2 has no such thing as an upgrade.
    assert_eq!(with.send("GET", "/live", None, String::new()).await.0, 426);

    // It knows what people show each other, and takes none of those itself.
    let hello = format!("/files/{}", live::HELLO);
    let (status, _, definition) = with.raw("GET", &hello, None, &[], Bytes::new()).await;
    assert_eq!(
        (status, &definition[..]),
        (200, live::hello().canonical().as_bytes())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_is_opened_with_a_token() {
    let relay = Relay::start_at("/ankh/", |c| c.live = Some(Settings::default())).await;
    let (mut ann, mut bob) = (Person::new(1), Person::new(2));
    for person in [&ann, &bob] {
        relay.publish(person.key_record()).await;
    }
    let of = |name: &str| ("kinds", Value::Array(vec![operation(name).into()]));
    let empty = cid::of_bytes(b"{}");
    let body = object([
        ("method", "GET".into()),
        ("target", "/ankh/live".into()),
        ("cid", empty.into()),
    ]);
    let refused = [
        (String::new(), "auth-required"),
        ("Ankh nonsense".into(), "auth-required"),
        (ann.token_with([of("relay-query")]), "restricted"),
        (ann.token_with([bound_to("/live")]), "auth-required"),
        (ann.token_with([("request", body.into())]), "auth-required"),
        (Person::new(3).token(), "key-missing"),
    ];
    for some in refused.chunks(3) {
        let mut a = Friend::visits(&relay, "/live").await;
        for (token, code) in some {
            assert_eq!(a.joins(token).await, Err((*code).to_owned()), "{token}");
        }
    }
    let mut a = Friend::visits(&relay, "/ankh/live").await;
    let token = ann.token_with([of("relay-live"), bound_to("/ankh/live")]);
    assert_eq!(a.joins(&token).await, Ok(1));
    let mut b = Friend::visits(&relay, "/live").await;
    assert_eq!(b.joins("").await, Ok(2));
    assert_eq!(a.hears().await.into_data()[..], live::joined(2));
    b.sends(live::send(SHOT, &[1], b"sealed").unwrap()).await;
    let passed = [&live::passed(SHOT, 2), &b"sealed"[..]].concat();
    assert_eq!(a.hears().await.into_data()[..], passed);

    // It all stops when it's told to, and says so.
    tokio::time::timeout(6 * WAIT, relay.state.shut_down())
        .await
        .expect("it stops");
    for friend in [&mut a, &mut b] {
        let Message::Close(Some(why)) = friend.hears().await else {
            panic!("not told");
        };
        assert_eq!(why.reason.as_str(), "the relay is stopping");
    }

    // Only some may open one, and whoever they ask may join.
    let only_ann = Settings {
        authors: Some([ann.root.identity()].into()),
        ..Settings::default()
    };
    let relay = Relay::start_with(|c| c.live = Some(only_ann)).await;
    for person in [&ann, &bob] {
        relay.publish(person.key_record()).await;
    }
    let mut b = Friend::visits(&relay, "/live").await;
    assert_eq!(b.joins(&bob.token()).await, Err("restricted".into()));
    let mut a = Friend::visits(&relay, "/live").await;
    assert_eq!(a.joins(&ann.token()).await, Ok(1));
    assert_eq!(b.joins("").await, Ok(2));
}
