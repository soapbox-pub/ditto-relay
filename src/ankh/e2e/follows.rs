//! Homes that get what those whom their users follow publish (13 §4.1).

use ankh::kind::{DELETION, HOMES, Kind};
use ankh::record::Record;
use ankh::uri;

use super::*;
use crate::ankh::follows::{FOLLOW, Follower, Settings, info};
use crate::ankh::rules::Rule;

const DAY: i64 = 24 * 60 * 60 * 1000;

/// The kind of a follow, from the protocol's vectors.
pub fn follow_kind() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/ankh/vectors/kinds.json"
    );
    let file = Value::parse_query(&std::fs::read_to_string(path).unwrap()).unwrap();
    let valid = file.get("valid").and_then(Value::as_array).unwrap();
    let is_follow = |k: &&Value| k.get("id").and_then(Value::as_str) == Some(FOLLOW);
    let found = valid.iter().find(is_follow).unwrap();
    found.get("definition").unwrap().clone()
}

fn id(record: &Value) -> &str {
    record.get("id").and_then(Value::as_str).unwrap()
}

impl Person {
    fn identity(&self) -> String {
        self.root.identity().to_string()
    }

    /// What has a slot, signed so many milliseconds ago.
    fn put(&mut self, ago: i64, kind: &str, slot: String, body: Object) -> Value {
        let at = now(-ago);
        let more = [
            ("slot", slot.into()),
            ("published", at.clone()),
            ("updated", at),
        ];
        self.sign_at(-ago, kind, body, more)
    }

    fn homes(&mut self, ago: i64, at: &[&str]) -> Value {
        let relays = at.iter().map(|h| format!("https://{h}/").into()).collect();
        let body = object([("relays", Value::Array(relays))]);
        self.put(ago, HOMES, String::new(), body)
    }

    /// Follow someone, with where to find them if that's said.
    fn follow(&mut self, whom: &Person, at: Option<&str>) -> Value {
        let subject = whom.identity();
        let mut body = object([("subject", subject.clone().into())]);
        if let Some(at) = at {
            let relays = Value::Array(vec![format!("https://{at}/").into()]);
            let named = object([("uri", subject.into()), ("relays", relays)]);
            body.insert("refs".into(), Value::Array(vec![named.into()]));
        }
        let kind = Kind::parse(&follow_kind()).unwrap();
        let slot = kind.slot_of(&Record::trusted(object([("body", body.clone().into())])));
        self.put(500, FOLLOW, slot, body)
    }

    fn post(&mut self, text: &str, ago: i64) -> Value {
        let body = object([("text", text.into())]);
        self.sign_at(-ago, &cid::of(&note()), body, [])
    }

    fn delete(&mut self, what: &str, name: String) -> Value {
        let body = object([(what, Value::Array(vec![name.into()]))]);
        self.sign_at(0, DELETION, body, [])
    }
}

/// Some relays that know where each other are.
#[derive(Default)]
struct World(Hosts);

impl World {
    async fn relay(&self, host: &str, change: impl FnOnce(&mut config::Ankh)) -> Relay {
        self.relay_in(host, tempfile::tempdir().unwrap(), change)
            .await
    }

    async fn relay_in(
        &self,
        host: &str,
        dir: tempfile::TempDir,
        change: impl FnOnce(&mut config::Ankh),
    ) -> Relay {
        let url = format!("https://{host}/");
        let relay = Relay::open(url, dir, self.0.clone(), change).await;
        self.0.lock().unwrap().insert(host.into(), relay.addr);
        relay
    }

    /// Ann at `here`, which follows, and Ben at `there`.
    async fn two(&self, change: impl FnOnce(&mut config::Ankh)) -> (Relay, Relay, Person, Person) {
        let (mut ann, mut ben) = (Person::new(1), Person::new(2));
        let there = self.relay("there.test", |_| ()).await;
        there.publish(ben.key_record()).await;
        there.publish(ben.homes(900, &["there.test"])).await;
        let follows = |c: &mut config::Ankh| {
            c.follows = Some(Settings::default());
            change(c);
        };
        let here = self.relay("here.test", follows).await;
        here.publish(ann.key_record()).await;
        here.publish(ann.homes(900, &["here.test"])).await;
        (here, there, ann, ben)
    }
}

async fn until(what: &str, is_so: impl AsyncFn() -> bool) {
    let wait = async {
        while !is_so().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let done = tokio::time::timeout(2 * WAIT, wait).await;
    assert!(done.is_ok(), "never: {what}");
}

impl Relay {
    fn follower(&self) -> Arc<Follower> {
        self.state.ankh_follower().unwrap()
    }

    fn has(&self, record: &Value) -> bool {
        let store = self.state.ankh_store().unwrap();
        store.read(|v| Ok(v.get(id(record))?.is_some())).unwrap()
    }

    async fn gets(&self, record: &Value) {
        until(&record.canonical(), async || self.has(record)).await;
    }

    async fn settles(&self) {
        let follower = self.follower();
        until("it's settled", async || follower.is_settled()).await;
    }

    /// Turn it off, and keep its database.
    async fn stop(self) -> tempfile::TempDir {
        self.state.shut_down().await;
        let [_, dir] = self.dirs;
        dir
    }
}

fn on(c: &mut config::Ankh) {
    c.follows = Some(Settings::default());
}

#[tokio::test(flavor = "multi_thread")]
async fn gets_what_those_followed_publish() {
    let world = World::default();
    let (mut here, there, mut ann, mut ben) = world.two(|_| ()).await;
    let (old, older) = (ben.post("old", 3 * DAY), ben.post("older", 40 * DAY));
    let empty = ben.homes(850, &["there.test"]);
    for record in [&old, &older, &empty] {
        there.publish(record.clone()).await;
    }
    let (_, says) = here.send("GET", INFO_PATH, None, String::new()).await;
    assert_eq!(says.get("follows"), Some(&info(&Settings::default())));

    let registration = REGISTRATION.replace("KIND", &cid::of(&note()));
    let token = ann.sign_token("https://here.test/");
    let (status, answer) = here.send("POST", "/push", Some(&token), registration).await;
    assert_eq!(status, 200, "{}", answer.canonical());

    here.publish(ann.follow(&ben, Some("there.test"))).await;
    here.gets(&old).await;
    here.settles().await;
    // What has an empty slot comes, however old, and what's older than
    // what's kept doesn't.
    assert!(here.has(&empty) && !here.has(&older));
    let follower = here.follower();
    assert_eq!(
        follower.at(&ben.identity()).as_deref(),
        Some("https://there.test/")
    );

    // Old news isn't pushed, and new is.
    here.quiet().await;
    let new = ben.post("new", 0);
    there.publish(new.clone()).await;
    here.gets(&new).await;
    here.pushed().await;
    here.quiet().await;

    // What's deleted there is gone here.
    there.publish(ben.delete("ids", id(&new).into())).await;
    until("a deletion", async || !here.has(&new)).await;

    // Only one step: whom Ben follows isn't followed.
    let mut cat = Person::new(3);
    there.publish(cat.key_record()).await;
    let theirs = cat.post("hi", 0);
    there.publish(theirs.clone()).await;
    there.publish(ben.follow(&cat, Some("there.test"))).await;
    let last = ben.post("last", 0);
    there.publish(last.clone()).await;
    here.gets(&last).await;
    here.settles().await;
    assert!(!follower.follows(&cat.identity()) && !here.has(&theirs));
}

#[tokio::test(flavor = "multi_thread")]
async fn takes_copies_whoever_may_publish_here() {
    let world = World::default();
    let ann = Person::new(1).identity();
    let (here, there, mut ann, mut ben) = world
        .two(move |c| {
            let mut rule = Rule::new(object([]).into()).unwrap();
            let mut first = rule.clone();
            first.filter = Rule::new(object([("author", ann.clone().into())]).into())
                .unwrap()
                .filter;
            rule.authors = Some([ann].into());
            rule.work = 40;
            c.rules.publish = vec![first, rule];
        })
        .await;
    let post = ben.post("hello", 0);
    there.publish(post.clone()).await;
    here.publish(ann.follow(&ben, Some("there.test"))).await;
    here.gets(&post).await;
    let by_himself = request(ben.post("by himself", 0));
    let (status, _) = here.send("POST", "/records", None, by_himself).await;
    assert_eq!(status, 403);
    // It's a copy still, as he may not publish it here.
    here.publish_again(&post).await;
    assert!(here.is_copy(&post));
}

#[tokio::test(flavor = "multi_thread")]
async fn drops_copies() {
    let world = World::default();
    let ten_days = |c: &mut config::Ankh| c.follows.as_mut().unwrap().keep = Some(10);
    let (here, there, mut ann, mut ben) = world.two(ten_days).await;
    let (copy, both) = (ben.post("copy", 0), ben.post("published here too", 0));
    let kind = ben.homes(850, &["there.test"]);
    for record in [&copy, &both, &kind] {
        there.publish(record.clone()).await;
    }
    let follow = ann.follow(&ben, Some("there.test"));
    here.publish(follow.clone()).await;
    here.gets(&copy).await;
    here.gets(&both).await;
    here.settles().await;
    here.publish_again(&both).await;
    assert!(here.is_copy(&copy) && !here.is_copy(&both));
    here.follower().drop_copies().await;
    assert!(here.has(&copy));

    here.ahead.store(11 * DAY, Ordering::Relaxed);
    here.follower().drop_copies().await;
    assert!(!here.has(&copy) && here.has(&both) && here.has(&kind));
    here.ahead.store(0, Ordering::Relaxed);
    let again = ben.post("again", 0);
    there.publish(again.clone()).await;
    here.gets(&again).await;

    // He's followed by nobody once that's deleted.
    let slot = follow.get("slot").and_then(Value::as_str).unwrap();
    let address = uri::address(&ann.identity(), FOLLOW, slot);
    here.publish(ann.delete("addresses", address)).await;
    let follower = here.follower();
    until("an unfollow", async || !follower.follows(&ben.identity())).await;
    here.settles().await;
    follower.drop_copies().await;
    assert!(!here.has(&again) && here.has(&both));
    // His keys and homes stay.
    assert!(here.has(&kind));
}

#[tokio::test(flavor = "multi_thread")]
async fn goes_on_where_it_was() {
    let world = World::default();
    let (here, there, mut ann, mut ben) = world.two(|_| ()).await;
    let first = ben.post("first", 0);
    there.publish(first.clone()).await;
    here.publish(ann.follow(&ben, Some("there.test"))).await;
    here.gets(&first).await;
    here.settles().await;
    let second = ben.post("second", 0);
    there.publish(second.clone()).await;
    here.gets(&second).await;
    // That it has it is noted after it's stored.
    until("how far it got", async || {
        here.follower().save().await;
        let store = here.state.ankh_store().unwrap();
        let saved = store.read(|v| Ok(v.followed(None, 10)?)).unwrap();
        !saved.is_empty()
    })
    .await;
    let dir = here.stop().await;

    let third = ben.post("third", 0);
    there.publish(third.clone()).await;
    there.publish(ben.delete("ids", id(&first).into())).await;
    let here = world.relay_in("here.test", dir, on).await;
    let store = here.state.ankh_store().unwrap();
    let was = store.read(|v| Ok(v.followed(None, 10)?)).unwrap();
    assert!(was.len() == 1 && was[0].0 == ben.identity(), "{was:?}");
    assert!(here.is_copy(&second));
    here.gets(&third).await;
    until("a deletion", async || !here.has(&first)).await;

    // One that follows nobody any more keeps nothing of theirs.
    let dir = here.stop().await;
    let here = world.relay_in("here.test", dir, |_| ()).await;
    until("no copies", async || !here.has(&third)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn follows_at_another_home() {
    let world = World::default();
    let (mut ann, mut ben) = (Person::new(1), Person::new(2));
    let mut homes = [
        Some(world.relay("one.test", |_| ()).await),
        Some(world.relay("two.test", |_| ()).await),
    ];
    let (key, named) = (ben.key_record(), ben.homes(900, &["one.test", "two.test"]));
    for relay in homes.iter().flatten() {
        relay.publish(key.clone()).await;
        relay.publish(named.clone()).await;
    }
    let here = world.relay("here.test", on).await;
    here.publish(ann.key_record()).await;
    here.publish(ann.homes(900, &["here.test"])).await;
    here.publish(ann.follow(&ben, Some("one.test"))).await;
    let follower = here.follower();
    let who = ben.identity();
    until("his homes", async || {
        here.has(&named) && follower.at(&who).is_some()
    })
    .await;
    here.settles().await;
    let at = usize::from(follower.at(&who).as_deref() == Some("https://two.test/"));

    // What the one leaves out is found at the other.
    let hidden = ben.post("left out", 0);
    let other = homes[1 - at].as_ref().unwrap();
    other.publish(hidden.clone()).await;
    follower.compare(DAY).await;
    assert!(here.has(&hidden));

    // And when it's down, he's followed there.
    homes[at].take().unwrap().stop().await;
    let late = ben.post("while it was down", 0);
    let other = homes[1 - at].as_ref().unwrap();
    other.publish(late.clone()).await;
    let moved = ["https://two.test/", "https://one.test/"][at];
    let wait = tokio::time::timeout(6 * WAIT, async {
        while !here.has(&late) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    wait.await.expect("a post from the other home");
    assert_eq!(follower.at(&who).as_deref(), Some(moved));
}

#[tokio::test(flavor = "multi_thread")]
async fn asks_the_users_other_homes() {
    let world = World::default();
    let (here, there, mut ann, mut ben) = world.two(|_| ()).await;
    let second = world.relay("second.test", |_| ()).await;
    let named = ben.homes(850, &["there.test"]);
    second.publish(ben.key_record()).await;
    second.publish(named.clone()).await;
    there.publish(ben.key_record()).await;
    let mut cat = Person::new(3);
    here.publish(cat.key_record()).await;
    here.publish(cat.homes(900, &["here.test"])).await;
    here.publish(ann.homes(800, &["here.test", "second.test"]))
        .await;
    here.publish(ann.follow(&cat, None)).await;
    here.publish(ann.follow(&ben, None)).await;
    let post = ben.post("hello", 0);
    there.publish(post.clone()).await;
    here.gets(&post).await;
    here.settles().await;
    let follower = here.follower();
    // What someone at home here publishes comes by itself.
    assert!(follower.follows(&cat.identity()) && follower.at(&cat.identity()).is_none());

    // So it does once Ben moves here.
    here.publish(ben.homes(0, &["here.test"])).await;
    let who = ben.identity();
    until("nobody to follow", async || follower.at(&who).is_none()).await;
    assert!(follower.follows(&who));
}

impl Relay {
    async fn publish_again(&self, record: &Value) {
        let body = request(record.clone());
        let (status, answer) = self.send("POST", "/records", None, body).await;
        assert_eq!(status, 200, "{}", answer.canonical());
    }

    fn is_copy(&self, record: &Value) -> bool {
        let store = self.state.ankh_store().unwrap();
        let key = crate::ankh::keys::id_key(id(record)).unwrap();
        store.read(|v| Ok(v.is_copy(&key)?)).unwrap()
    }
}

impl Person {
    fn sign_token(&mut self, url: &str) -> String {
        let body = object([("url", url.into())]);
        let token = self.sign(AUTH, body, Some(now(300_000)));
        format!("Ankh {}", BASE64_URL_SAFE_NO_PAD.encode(token.canonical()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn takes_up_what_an_earlier_draft_left() {
    let world = World::default();
    let here = world.relay("here.test", |_| ()).await;
    let (mut ann, mut ben) = (Person::new(1), Person::new(2));
    for key in [ann.key_record(), ben.key_record()] {
        here.publish(key).await;
    }
    let follow = ann.follow(&ben, None);
    here.publish(follow.clone()).await;
    let slot = follow.get("slot").and_then(Value::as_str).unwrap();
    let address = uri::address(&ann.identity(), FOLLOW, slot);
    // Anyone may name it, and only she deletes it.
    here.publish(ben.delete("addresses", address.clone())).await;
    assert!(here.has(&follow));
    here.publish(ann.delete("addresses", address.clone())).await;
    assert!(!here.has(&follow));
    let later = ann.post("later", -DAY);
    let token = ann.sign_token("https://here.test/");
    let body = request(later.clone());
    let (status, answer) = here.send("POST", "/scheduled", Some(&token), body).await;
    assert!(status < 300, "{status} {}", answer.canonical());

    let (store, who) = (here.state.ankh_store().unwrap(), ann.identity());
    store
        .write_now(move |w| w.forget_one_definition(&address, &who))
        .unwrap();
    drop(store);
    let here = world.relay_in("here.test", here.stop().await, |_| ()).await;
    let (status, _) = here
        .send("POST", "/records", None, request(follow.clone()))
        .await;
    assert_eq!(status, 410);
    let path = format!("/scheduled/{}", id(&later));
    let (status, held) = here.send("GET", &path, Some(&token), String::new()).await;
    assert_eq!(status, 200, "{}", held.canonical());
    assert_eq!(held.get("definition"), Some(&note()));
    assert_eq!(held.get("definitions"), None);
}
