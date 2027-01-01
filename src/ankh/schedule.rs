//! Scheduled records (07 §7), which the relay holds until their time comes.
//!
//! They're in a table that nothing that reads records looks at, `waiting`:
//!
//! | key                                  | value                        |
//! | ---                                  | ---                          |
//! | `s`, identity, id                    | the request, and how it went |
//! | `d`, when it's due, identity, id     |                              |
//! | `i`, id, identity                    |                              |
//! | `f`, when it failed, identity, id    |                              |

use std::sync::Arc;
use std::time::Duration;

use ankh::json::{Object, Value};
use ankh::kind::{Deleted, Kind};
use ankh::record::{Publish, Record};
use ankh::time;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::answer;
use super::keys::{self, id_key, time_key};
use super::rules::{self, Sent, What};
use super::store::{Fail, Result, Store, Taken, View, Write, refuse};

/// How long one that failed stays in the list: the least it may (07 §7.2).
const FAILED_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// The longest wait before looking again, as clocks are set.
const LOOK_EVERY: Duration = Duration::from_secs(60);

/// A record that's scheduled, or that failed.
#[derive(Debug, Clone)]
pub struct Scheduled {
    pub identity: String,
    /// The key that signed the token of the request that scheduled it.
    pub key: String,
    /// The request, as it was sent.
    pub request: Value,
    /// Why it failed, and when.
    failed: Option<(Value, i64)>,
}

impl Scheduled {
    pub fn new(identity: &str, key: &str, request: Value) -> Scheduled {
        Scheduled {
            identity: identity.into(),
            key: key.into(),
            request,
            failed: None,
        }
    }

    fn text(&self, name: &str) -> &str {
        self.request
            .get("record")
            .and_then(|r| r.get(name))
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    fn id(&self) -> &str {
        self.text("id")
    }

    /// When it's to be published.
    fn time(&self) -> &str {
        match self.text("updated") {
            "" => self.text("published"),
            updated => updated,
        }
    }

    /// What the list has of it (07 §7.3).
    fn listed(&self) -> Value {
        let mut out = answer::object([
            ("id", self.id().into()),
            ("kind", self.text("kind").into()),
            ("time", self.time().into()),
        ]);
        if let Some((error, _)) = &self.failed {
            out.insert("error".into(), error.clone());
        }
        out.into()
    }

    /// What its keys but the first have: whose it is, and its id.
    fn place(&self) -> Vec<u8> {
        [
            &keys::hash(&[self.identity.as_bytes()])[..],
            &id_key(self.id()).unwrap_or([0; 33]),
        ]
        .concat()
    }

    /// The keys that find it.
    fn keys(&self) -> [Vec<u8>; 2] {
        let place = self.place();
        let when = match &self.failed {
            Some((_, at)) => [&b"f"[..], &time_key(*at), &place].concat(),
            None => [&b"d"[..], &time_key(time::millis(self.time())), &place].concat(),
        };
        [when, [b"i", &place[16..], &place[..16]].concat()]
    }

    fn encode(&self) -> String {
        let mut out = answer::object([
            ("identity", self.identity.clone().into()),
            ("key", self.key.clone().into()),
            ("request", self.request.clone()),
        ]);
        if let Some((error, at)) = &self.failed {
            out.insert("error".into(), error.clone());
            out.insert("failed".into(), time::timestamp(*at).into());
        }
        Value::Object(out).canonical()
    }

    fn decode(value: &[u8]) -> Option<Scheduled> {
        let Value::Object(mut value) = Value::parse_query(std::str::from_utf8(value).ok()?).ok()?
        else {
            return None;
        };
        let text =
            |value: &Object, name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
        let failed = text(&value, "failed").map(|at| time::millis(&at));
        Some(Scheduled {
            identity: text(&value, "identity")?,
            key: text(&value, "key")?,
            failed: value.remove("error").zip(failed),
            request: value.remove("request")?,
        })
    }
}

/// What's held of a request with `definitions`, as requests were until draft
/// 49cbf6d, with the `definition` they have now.
pub(super) fn with_one_definition(value: &[u8]) -> Option<String> {
    let mut held = Scheduled::decode(value)?;
    let kind = held.text("kind").to_owned();
    let Value::Object(request) = &mut held.request else {
        return None;
    };
    let Some(Value::Array(all)) = request.remove("definitions") else {
        return None;
    };
    let own = all.into_iter().find(|d| ankh::cid::of(d) == kind)?;
    request.insert("definition".into(), own);
    Some(held.encode())
}

fn held_key(identity: &str, id: &str) -> Option<Vec<u8>> {
    Some([&b"s"[..], &keys::hash(&[identity.as_bytes()]), &id_key(id)?].concat())
}

impl View<'_, '_> {
    /// Whether a key sees all that's its identity's, or if it's limited,
    /// only its own (07 §7, 12 §1).
    pub fn sees_all(&self, identity: &str, key: &str) -> Result<bool> {
        Ok(self
            .key_state(identity, key)?
            .is_some_and(|k| k.allow.is_none()))
    }

    fn scheduled_of(&self, identity: &str) -> Result<Vec<Scheduled>> {
        let mut out = Vec::new();
        self.each(
            self.t().waiting,
            &[&b"s"[..], &keys::hash(&[identity.as_bytes()])].concat(),
            |_, value| {
                out.extend(Scheduled::decode(value));
                Ok(true)
            },
        )?;
        Ok(out)
    }

    /// One that an identity scheduled, if the key may see it.
    pub fn scheduled(&self, identity: &str, id: &str, key: &str) -> Result<Option<Scheduled>> {
        let Some(at) = held_key(identity, id) else {
            return Ok(None);
        };
        let Some(found) = self
            .txn
            .get(self.t().waiting, &at)?
            .and_then(Scheduled::decode)
        else {
            return Ok(None);
        };
        let sees = found.key == key || self.sees_all(identity, key)?;
        Ok(sees.then_some(found))
    }

    /// What `GET /scheduled` answers (07 §7.3), the earliest first.
    pub fn scheduled_list(&self, identity: &str, key: &str) -> Result<Value> {
        let all = self.sees_all(identity, key)?;
        let mut found = self.scheduled_of(identity)?;
        found.retain(|s| all || s.key == key);
        found.sort_by(|a, b| (a.time(), a.id()).cmp(&(b.time(), b.id())));
        Ok(answer::object([(
            "scheduled",
            Value::Array(found.iter().map(Scheduled::listed).collect()),
        )])
        .into())
    }

    /// The next that's due, and when.
    fn next_due(&self) -> Result<Option<(i64, Scheduled)>> {
        let mut at = None;
        self.each(self.t().waiting, b"d", |key, _| {
            at = Some([b"s", &key[8..]].concat());
            Ok(false)
        })?;
        let Some(at) = at else { return Ok(None) };
        let found = self
            .txn
            .get(self.t().waiting, &at)?
            .and_then(Scheduled::decode);
        Ok(found.map(|s| (time::millis(s.time()), s)))
    }
}

impl Write<'_, '_> {
    fn put_scheduled(&mut self, s: &Scheduled) -> Result<()> {
        let table = self.t().waiting;
        self.put(
            table,
            &[&b"s"[..], &s.place()].concat(),
            s.encode().as_bytes(),
        )?;
        for key in s.keys() {
            self.put(table, &key, b"")?;
        }
        Ok(())
    }

    fn drop_scheduled(&mut self, s: &Scheduled) -> Result<()> {
        let table = self.t().waiting;
        self.delete(table, &[&b"s"[..], &s.place()].concat())?;
        for key in s.keys() {
            self.delete(table, &key)?;
        }
        Ok(())
    }

    /// Hold a record that was [checked](rules::check), up to so many for one
    /// identity (07 §7.1).
    pub fn schedule(&mut self, mut s: Scheduled, most: usize) -> Result<Taken> {
        let mine = self.view().scheduled_of(&s.identity)?;
        if let Some(old) = mine.iter().find(|x| x.id() == s.id()) {
            self.drop_scheduled(old)?;
            s.key.clone_from(&old.key);
            self.put_scheduled(&s)?;
            return Ok(Taken::Duplicate);
        }
        if mine.len() >= most {
            return Err(refuse(
                "rate-limited",
                format!("at most {most} scheduled records: cancel one first"),
            ));
        }
        self.put_scheduled(&s)?;
        Ok(Taken::Fit)
    }

    /// Whether there was one to cancel.
    pub fn cancel(&mut self, identity: &str, id: &str, key: &str) -> Result<bool> {
        let found = self.view().scheduled(identity, id, key)?;
        if let Some(s) = &found {
            self.drop_scheduled(s)?;
        }
        Ok(found.is_some())
    }

    /// A record that was taken waits no longer, whoever scheduled it, nor
    /// does what it cancels by deleting all of someone's (07 §7.3).
    pub(super) fn waits_no_more(&mut self, record: &Record, kind: &Kind) -> Result<()> {
        let table = self.t().waiting;
        let Some(id) = id_key(record.id()) else {
            return Ok(());
        };
        let mut over = Vec::new();
        for key in self
            .view()
            .first(table, &[&b"i"[..], &id].concat(), usize::MAX)?
        {
            let at = [b"s", &key[34..], &key[1..34]].concat();
            over.extend(self.view().txn.get(table, &at)?.and_then(Scheduled::decode));
        }
        for name in kind.deleted(record) {
            let Deleted::Identity(who) = name else {
                continue;
            };
            for s in self.view().scheduled_of(who)? {
                let sent = Publish::parse(s.request.clone(), &|id| self.view().kind(id));
                if let Ok(sent) = &sent
                    && rules::cancels(who, &sent.record, &sent.kind)
                {
                    over.push(s);
                }
            }
        }
        over.iter().try_for_each(|s| self.drop_scheduled(s))
    }

    /// Publish one whose time has come, if it passed the checks, or say why
    /// it failed (07 §7.2).
    fn release(&mut self, mut s: Scheduled, checked: Result<(Sent, Option<Taken>)>) -> Result<()> {
        // It may have been canceled meanwhile.
        if !self
            .view()
            .scheduled_of(&s.identity)?
            .iter()
            .any(|x| x.id() == s.id())
        {
            return Ok(());
        }
        let out = match checked {
            Ok((_, Some(taken))) => Ok(taken),
            Ok((sent, None)) => self.publish_one(&sent),
            Err(fail) => Err(fail),
        };
        self.told()?;
        self.drop_scheduled(&s)?;
        match out {
            Ok(_) => Ok(()),
            Err(fail @ Fail::Failed(_)) => Err(fail),
            Err(Fail::Refused(refusal)) => {
                let error = answer::refusal(&refusal);
                s.failed = error.get("error").map(|e| (e.clone(), self.now));
                self.put_scheduled(&s)
            }
        }
    }

    /// Forget what failed long ago.
    pub fn forget_failed(&mut self) -> Result<()> {
        let table = self.t().waiting;
        let long_ago = time_key(self.now - FAILED_MS);
        for key in self.view().first(table, b"f", 1_000)? {
            if key[1..8] > long_ago[..] {
                break;
            }
            let found = self
                .view()
                .txn
                .get(table, &[b"s", &key[8..]].concat())?
                .and_then(Scheduled::decode);
            match found {
                Some(s) => self.drop_scheduled(&s)?,
                None => drop(self.delete(table, &key)),
            }
        }
        Ok(())
    }
}

/// Publish what's due now, the earliest first, and say when the next is.
pub async fn run_due(store: &Arc<Store>) -> Result<Option<i64>> {
    loop {
        let reading = store.clone();
        let next = tokio::task::spawn_blocking(move || -> Result<_> {
            let Some((at, s)) = reading.read(|view| view.next_due())? else {
                return Ok(Err(None));
            };
            if at > reading.now() {
                return Ok(Err(Some(at)));
            }
            let checked = Sent::parse(s.request.clone(), Some(&s.identity), &|id| reading.kind(id))
                .map_err(Fail::from)
                .and_then(|sent| {
                    let taken = reading.read(|view| rules::check(view, &sent, What::Release))?;
                    Ok((sent, taken))
                });
            Ok(Ok((s, checked)))
        });
        match next.await.map_err(anyhow::Error::from)?? {
            Err(at) => return Ok(at),
            Ok((s, checked)) => store.write(move |w| w.release(s, checked)).await?,
        }
    }
}

/// Publish what's due when it is, starting with what came due while the
/// relay was off. `more` says that something was scheduled.
pub async fn run(store: Arc<Store>, more: Arc<Notify>, stop: CancellationToken) {
    loop {
        let wait = match run_due(&store).await {
            Ok(None) => LOOK_EVERY,
            Ok(Some(at)) => Duration::from_millis((at - store.now()).max(1) as u64).min(LOOK_EVERY),
            Err(err) => {
                tracing::error!("publishing a scheduled Ankh record failed: {err:?}");
                LOOK_EVERY
            }
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = more.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}
