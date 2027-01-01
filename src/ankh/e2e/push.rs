//! Push notifications: what arrives for those who registered for it.

use ankh::kind::Kind;
use ankh::record::Record;

use super::follows::follow_kind;
use super::*;
use crate::ankh::follows::FOLLOW;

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

#[tokio::test(flavor = "multi_thread")]
async fn pushes_what_those_followed_write() {
    const HOUR: i64 = 60 * 60 * 1000;
    let mut relay = Relay::start().await;
    let [mut ann, mut ben, mut cat] = [1, 2, 3].map(Person::new);
    for person in [&ann, &ben, &cat] {
        relay.publish(person.key_record()).await;
    }
    let who = |person: &Person| Value::from(person.root.identity().to_string());
    let follows = object([("kind", FOLLOW.into()), ("author", who(&ann))]);
    let those = object([
        ("$from", follows.into()),
        ("$select", "body.subject".into()),
    ]);
    let those = object([("$in", those.into())]);
    let theirs = object([("kind", cid::of(&note()).into()), ("author", those.into())]);
    let theirs = Value::from(theirs).canonical();
    let registration = REGISTRATION.replace(r#"{"kind":"KIND"}"#, &theirs);
    let token = ann.token();
    let (status, answer) = relay
        .send("POST", "/push", Some(&token), registration)
        .await;
    assert_eq!(status, 200, "{}", answer.canonical());
    relay.note(&mut ben, "before he's followed").await;
    relay.quiet().await;

    // Once he is, and when the relay was restarted.
    let body = object([("subject", who(&ben))]);
    let kind = Kind::parse(&follow_kind()).unwrap();
    let slot = kind.slot_of(&Record::trusted(object([("body", body.clone().into())])));
    let more = [
        ("slot", slot.into()),
        ("updated", now(0)),
        ("expires", now(HOUR)),
    ];
    relay.publish(ann.sign_at(-1000, FOLLOW, body, more)).await;
    relay.note(&mut ben, "to Ann").await;
    relay.pushed().await;
    relay.note(&mut cat, "to nobody").await;
    relay.quiet().await;
    relay.state.shut_down().await;
    let [_, dir] = relay.dirs;
    let mut relay = Relay::open(format!("{URL}/"), dir, Hosts::default(), |_| ()).await;
    relay.note(&mut ben, "to Ann again").await;
    relay.pushed().await;
    relay.note(&mut cat, "to nobody yet").await;
    relay.quiet().await;

    // No more, once what says that he's followed has expired.
    relay.ahead.store(2 * HOUR, Ordering::Relaxed);
    let store = relay.state.ankh_store().unwrap();
    store.write(|w| w.purge(100)).await.unwrap();
    relay.note(&mut ben, "after he's followed").await;
    relay.quiet().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pushes_nothing_once_its_key_is_revoked() {
    let mut relay = Relay::start().await;
    let [mut ann, mut ben] = [1, 2].map(Person::new);
    relay.publish(ann.key_record()).await;
    relay.publish(ben.key_record()).await;
    // For someone else's posts, which have nothing to do with her key.
    let registration = REGISTRATION.replace("KIND", &cid::of(&note()));
    let token = ann.token();
    relay
        .send("POST", "/push", Some(&token), registration)
        .await;
    relay.note(&mut ben, "before").await;
    relay.pushed().await;
    let store = relay.state.ankh_store().unwrap().clone();
    let kept = || {
        let waiting = |view: &crate::ankh::store::View| {
            let mut kept = 0;
            view.each(view.t().waiting, b"p", |_, _| {
                kept += 1;
                Ok(true)
            })?;
            Ok(kept)
        };
        store.read(waiting).unwrap()
    };
    assert_eq!(kept(), 1);
    let revoked = ann.key_record_with(0, [("revoked", "compromised".into())]);
    relay.publish(revoked).await;
    let forgotten = async {
        while kept() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let forgotten = tokio::time::timeout(WAIT, forgotten).await;
    forgotten.expect("it's forgotten");
    relay.note(&mut ben, "after").await;
    relay.quiet().await;
}
