//! What the relay checks of a record before it's stored (07 §2), and its own
//! rules on which it takes (10 §1.1).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use ankh::auth::MAX_AHEAD;
use ankh::filter::{Filter, Scalar};
use ankh::json::Value;
use ankh::kind::{self, DELETION, ENCRYPTION_KEY, ERASURE, HOMES, Kind, SIGNING_KEY, Signer};
use ankh::record::{KeyState, Record};
use ankh::{key, time};

use super::keys::{self, scalar_bytes, term};
use super::store::{Result, Taken, View, With, refuse, refuse_with};

/// The largest record a rule takes if it doesn't say (10 §1.1).
pub const MAX_RECORD_BYTES: usize = 65_536;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// One of the relay's rules: a record goes by the first that it matches.
#[derive(Debug, Clone)]
pub struct Rule {
    /// As it was given, for the information document.
    pub given: Value,
    pub filter: Filter,
    /// The least bits of work by `hashwx`.
    pub work: i64,
    /// Whose records it takes, if not anyone's.
    pub authors: Option<HashSet<String>>,
    pub max_bytes: usize,
}

impl Rule {
    pub fn new(given: Value) -> std::result::Result<Rule, ankh::Error> {
        let filter = Filter::parse_alone(&given)?;
        // Of someone else's rule it could be something newer, but in the
        // relay's own it's a mistake (03 §5.17).
        if let Some(name) = filter.unknown() {
            return Err(ankh::Error::new(
                "unsupported",
                format!("there's no {name} in a filter of records that this version has"),
            ));
        }
        Ok(Rule {
            given,
            filter,
            work: 0,
            authors: None,
            max_bytes: MAX_RECORD_BYTES,
        })
    }
}

/// What the relay asks (10 §1).
#[derive(Debug, Clone)]
pub struct Rules {
    pub publish: Vec<Rule>,
    /// The least work of a request's auth record.
    pub auth_work: i64,
    pub max_schedule_days: i64,
}

impl Default for Rules {
    /// Every record is taken, for free.
    fn default() -> Rules {
        let all = Rule::new(ankh::json::Object::new().into()).expect("an empty filter is one");
        Rules {
            publish: vec![all],
            auth_work: 0,
            max_schedule_days: 90,
        }
    }
}

/// A request to publish or schedule, as it's read.
#[derive(Debug, Clone)]
pub struct Sent {
    pub record: Record,
    pub kind: Arc<Kind>,
    /// The kinds it came with.
    pub kinds: BTreeMap<String, Arc<Kind>>,
    pub replaces: Option<Option<String>>,
    /// Who the request is authenticated as.
    pub viewer: Option<String>,
    /// Set if nobody sent it, but the relay got it from its author's home for
    /// its own users (13 §4.1).
    pub copy: Option<Copied>,
}

/// How the relay came by a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Copied {
    /// As it was published.
    New,
    /// Later, when it's no news to anyone.
    Late,
}

impl Sent {
    pub fn parse(
        body: Value,
        viewer: Option<&str>,
        known: ankh::kind::Lookup,
    ) -> std::result::Result<Sent, ankh::Error> {
        let request = ankh::record::Publish::parse(body, known)?;
        let mut record = request.record;
        // No proof is kept that the relay can't check (02 §7).
        record.drop_unknown_work();
        let kind = request.kinds.get(record.kind()).cloned().ok_or_else(|| {
            ankh::Error::new("invalid", "definitions: the record's kind is missing")
        })?;
        Ok(Sent {
            record,
            kind,
            kinds: request.kinds,
            replaces: request.replaces,
            viewer: viewer.map(str::to_owned),
            copy: None,
        })
    }

    /// A record that another relay has, to be taken as a copy, or the kind
    /// that checking it takes the definition of, if that isn't known.
    pub fn copied(
        record: Value,
        how: Copied,
        known: ankh::kind::Lookup,
    ) -> std::result::Result<std::result::Result<Sent, String>, ankh::Error> {
        let mut record = Record::parse(record)?;
        let kinds = std::cell::RefCell::new(BTreeMap::new());
        let missing = std::cell::RefCell::new(None);
        let lookup = |id: &str| {
            let kind = known(id);
            match &kind {
                Some(kind) => drop(kinds.borrow_mut().insert(id.to_owned(), kind.clone())),
                None => *missing.borrow_mut() = Some(id.to_owned()),
            }
            kind
        };
        let checked = record.check_kind(&lookup);
        if let Some(missing) = missing.take() {
            return Ok(Err(missing));
        }
        let kind = checked?;
        record.drop_unknown_work();
        Ok(Ok(Sent {
            record,
            kind,
            kinds: kinds.into_inner(),
            replaces: None,
            viewer: None,
            copy: Some(how),
        }))
    }

    /// What of its kind's indexes the relay leaves out, by path (08 §13).
    pub fn unindexed(&self) -> Option<Value> {
        let mut out = ankh::json::Object::new();
        for (path, modes) in self.kind.indexes() {
            let skipped: Vec<Value> = modes
                .iter()
                .filter(|m| !kind::INDEX_MODES.contains(&m.as_str()))
                .map(|m| m.as_str().into())
                .collect();
            if !skipped.is_empty() {
                out.insert(path.clone(), skipped.into());
            }
        }
        (!out.is_empty()).then(|| out.into())
    }
}

/// What a request does with a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Publish,
    /// Hold it until its time comes (07 §7.1).
    Schedule,
    /// Publish what was held, as its time has come (07 §7.2).
    Release,
}

/// Check a request against what the relay has, up to all that storing the
/// record doesn't check anyway. `Some`, if there's nothing left to do.
pub fn check(view: &View, sent: &Sent, what: What) -> Result<Option<Taken>> {
    let Sent {
        record,
        kind,
        viewer,
        ..
    } = sent;
    let rules = &view.store.rules;
    let nobody = record.is_by_nobody();
    if what == What::Schedule && !nobody && viewer.as_deref() != Some(record.author()) {
        return Err(refuse("restricted", "a record is scheduled by its author"));
    }
    if let Some(held) = view.has(record)? {
        let better = record
            .proofs()
            .any(|(a, _)| record.work(a) > i64::from(held.header.work));
        // Whoever publishes what was a copy makes it one no more.
        let settles = sent.copy.is_none()
            && what != What::Schedule
            && view.is_copy(&held.header.id)?
            && is_admitted(view, sent);
        // More work is kept with the record, which is for the writer to do.
        return Ok(if settles || (better && what != What::Schedule) {
            None
        } else {
            Some(Taken::Duplicate)
        });
    }

    let Admitted { open, work } = admit(view, sent)?;

    // That it's valid (02 §8). It follows its kind, as reading it checked.
    let state = match (kind.signer(), record.key()) {
        (Signer::Key, Some(key)) => view.key_state(record.author(), key)?,
        _ => None,
    };
    record.verify(kind, state.as_ref()).map_err(|e| {
        if e.code == "key-missing" {
            refuse_with(
                e.code,
                e.message,
                With::Key(record.key().unwrap_or_default().to_owned()),
            )
        } else {
            e.into()
        }
    })?;
    // Valid, but nobody's `accept` could be told to let it through.
    if record.kind() == ENCRYPTION_KEY {
        let public = record
            .body()
            .get("publicKey")
            .and_then(Value::as_str)
            .and_then(key::Key::parse);
        if public.is_none_or(|k| k.type_name().is_none()) {
            return Err(refuse(
                "unsupported",
                "the encryption key is of a type this relay doesn't support",
            ));
        }
    }
    if kind.publish() == kind::Publish::Refuse {
        return Err(refuse(
            "invalid",
            format!("records of kind {} are never published", kind.name()),
        ));
    }
    if nobody && viewer.is_none() && !open {
        return Err(refuse(
            "auth-required",
            "records by nobody are taken from authenticated requests",
        ));
    }
    check_key(view, record, kind)?;
    let at = time::millis(record.time());
    if what == What::Schedule {
        if at <= view.now {
            return Err(refuse(
                "invalid",
                "the record's time has come: publish it instead",
            ));
        }
        if at > view.now + rules.max_schedule_days * DAY_MS {
            return Err(refuse(
                "future",
                format!(
                    "records are scheduled at most {} days ahead",
                    rules.max_schedule_days
                ),
            ));
        }
    } else if at > view.now + MAX_AHEAD {
        return Err(refuse(
            "future",
            "the record is dated more than ten minutes from now",
        ));
    }
    if what != What::Release {
        check_work(record, work)?;
    }

    // Which versions an address has is for those who may read them (08 §12).
    if sent.replaces.is_some() && !kind.may_read(viewer.as_deref(), record) {
        let code = if viewer.is_none() {
            "auth-required"
        } else {
            "restricted"
        };
        return Err(refuse(
            code,
            "replaces is for those who may read the record",
        ));
    }
    if what == What::Schedule {
        view.check_gone(record, kind)?;
        return Ok(Some(Taken::Fit));
    }
    Ok(None)
}

/// What the relay's rules say of a record that they take.
struct Admitted {
    /// Whether it's for a place that the relay keeps already.
    open: bool,
    /// The least work it needs.
    work: i64,
}

/// Go by the relay's rules, which refuse a record or take it for some work.
fn admit(view: &View, sent: &Sent) -> Result<Admitted> {
    let Sent {
        record,
        kind,
        viewer,
        ..
    } = sent;
    let rules = &view.store.rules;
    let nobody = record.is_by_nobody();
    let known = !nobody && view.knows(record.author())?;
    let always = known && is_always_taken(record);
    let who = if nobody {
        viewer.as_deref()
    } else {
        Some(record.author())
    };
    let open = is_open(view, record, kind)?;
    let mut work = 0;
    let mut max_bytes = MAX_RECORD_BYTES;
    if !always {
        let Some(rule) = rules
            .publish
            .iter()
            .find(|rule| rule.filter.matches_alone(record, kind) == Some(true))
        else {
            return Err(refuse(
                "refused",
                "none of this relay's rules takes this record",
            ));
        };
        // Its author asked for nothing here (13 §4.1).
        if !open
            && sent.copy.is_none()
            && rule
                .authors
                .as_ref()
                .is_some_and(|a| who.is_some_and(|who| !a.contains(who)))
        {
            return Err(refuse(
                "restricted",
                "this relay takes such records only from some authors",
            ));
        }
        max_bytes = rule.max_bytes;
        if !open && sent.copy.is_none() {
            work = rule.work;
        }
    }
    if record.bytes() > max_bytes {
        return Err(refuse(
            "too-large",
            format!("such records are at most {max_bytes} bytes in canonical form"),
        ));
    }
    Ok(Admitted { open, work })
}

/// Whether the rules take a record, with the work it has.
pub fn is_admitted(view: &View, sent: &Sent) -> bool {
    admit(view, sent).is_ok_and(|a| check_work(&sent.record, a.work).is_ok())
}

/// Whether relays take the record from its key (01 §8).
pub fn check_key(view: &View, record: &Record, kind: &Kind) -> Result<()> {
    if let (Signer::Key, Some(key)) = (kind.signer(), record.key())
        && let Some(state) = view.key_state(record.author(), key)?
    {
        state.takes(record.time())?;
    }
    Ok(())
}

/// Refuse a record or an auth record with less work than this, with the
/// challenge to do more (10 §2).
pub fn check_work(record: &Record, bits: i64) -> Result<()> {
    if bits <= 0 || record.work("hashwx") >= bits {
        return Ok(());
    }
    let s = if bits == 1 { "" } else { "s" };
    Err(refuse_with(
        "challenge-required",
        format!("this relay asks for {bits} bit{s} of work by hashwx"),
        With::Work(record.id().to_owned(), bits),
    ))
}

/// What a relay takes from an identity it knows, whatever its rules say, and
/// never challenges (10 §1.1, §2).
pub fn is_always_taken(record: &Record) -> bool {
    match record.kind() {
        DELETION | ERASURE | HOMES => true,
        SIGNING_KEY => KeyState::of(record).is_some_and(|k| k.compromised),
        _ => false,
    }
}

/// Whether it's a record by nobody for a place the relay keeps already,
/// which it takes from whoever knows the place (10 §1.1).
fn is_open(view: &View, record: &Record, kind: &Kind) -> Result<bool> {
    let Some(field) = kind.unlisted().filter(|_| record.is_by_nobody()) else {
        return Ok(false);
    };
    let Some(value) = record.body().get(field).and_then(Scalar::of) else {
        return Ok(false);
    };
    Ok(view.any_unexpired(&term(
        Some(kind.id()),
        &format!("body.{field}"),
        &scalar_bytes(&value),
    ))?)
}

/// Whether an erasure that the relay took cancels something that `who`
/// scheduled (07 §7.3): what it would delete if it were published already,
/// whatever its time, and what's by nobody.
pub fn cancels(who: &str, record: &Record, kind: &Kind) -> bool {
    record.is_by_nobody()
        || keys::deleters(record, kind).contains(&who)
        || (kind.can_delete() && record.author() == who)
}
