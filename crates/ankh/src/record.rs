//! Records (02), and what their keys say of them (01).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::cid::{self, Cid};
use crate::filter::Filter;
use crate::hashwx::HashWx;
use crate::json::{self, MAX_INTEGER, Object, Value};
use crate::key::{self, Identity, Key, NOBODY};
use crate::kind::{Kind, Lookup, SIGNING_KEY, Signer};
use crate::sign::{self, RECORD};
use crate::uri::{self, RecordUri};
use crate::{Error, time};

/// The members of a record. Those the id doesn't cover are `id`, `work` and `sig`.
pub const MEMBERS: [&str; 13] = ["id", "author", "key", "kind", "slot", "published", "updated", "expires", "client", "source", "work", "body", "sig"];
const REQUIRED: [&str; 7] = ["id", "author", "key", "kind", "published", "body", "sig"];

/// How many levels a body may have, itself among them (02 §3).
const MAX_BODY_DEPTH: usize = 8;
const MAX_URI: usize = 2048;
const MAX_PROOFS: usize = 8;
const MAX_PROOF: usize = 1024;
/// How many nonces are of one hash function (02 §7.1).
const NONCES: u64 = 65_536;

/// The algorithms of proofs of work that this version has (02 §7).
pub const WORK: [&str; 1] = ["hashwx"];

/// A record whose envelope is well formed, and whose id is right (02 §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record(Object);

impl Record {
    /// Checks all that needs no definition or key.
    pub fn parse(value: Value) -> Result<Self, Error> {
        let Value::Object(object) = value else { return Err(Error::invalid("a record is an object")) };
        let record = Record(object);
        record.check()?;
        Ok(record)
    }

    /// A record that was checked before, such as one from a relay's own database.
    pub fn trusted(object: Object) -> Self {
        Record(object)
    }

    fn check(&self) -> Result<(), Error> {
        let no = |why: &str| Err(Error::invalid(why));
        if let Some(name) = REQUIRED.iter().find(|name| !self.0.contains_key(**name)) {
            return Err(Error::invalid(format!("a record has {name}")));
        }
        if let Some(name) = self.0.keys().find(|name| !MEMBERS.contains(&name.as_str())) {
            // A later version may have added it, and may not hash it, so this goes before the id is checked (02 §2.13).
            return Err(if name == "meta" || !json::is_name(name) {
                Error::invalid(format!("{name} is no part of a record"))
            } else {
                Error::new("unsupported", format!("this version doesn't have the member {name}"))
            });
        }
        let string = |name: &str| self.0[name].as_str().ok_or_else(|| Error::invalid(format!("{name} must be a string")));
        let author = string("author")?;
        let nobody = author == NOBODY;
        for name in ["key", "sig"] {
            if nobody != (self.0[name] == Value::Null) {
                return no("a record has null as its key and sig if it's by nobody, and only then");
            }
        }
        match Identity::parse(author) {
            None => return no("author must be an identity"),
            Some(identity) if !identity.is_supported() => return Err(Error::new("unsupported", "the author is an identity of a type that this version doesn't have")),
            Some(_) => {}
        }
        let own_cid = |name: &str| match Cid::parse(string(name)?) {
            None => Err(Error::invalid(format!("{name} must be a CID"))),
            Some(cid) if !cid.is_supported() => Err(Error::new("unsupported", format!("{name} is a CID of a type that this version doesn't have"))),
            Some(_) => Ok(()),
        };
        own_cid("kind")?;
        if !nobody {
            own_cid("key")?;
            string("sig")?;
        }
        let timestamp = |name: &str| string(name).ok().filter(|s| time::is_timestamp(s)).ok_or_else(|| Error::invalid(format!("{name} must be a timestamp")));
        let mut time = timestamp("published")?;
        if self.0.contains_key("slot") != self.0.contains_key("updated") {
            return no("a record has both slot and updated, or neither");
        }
        if self.0.contains_key("slot") {
            if string("slot")?.len() > uri::MAX_SLOT {
                return no("slot has over 512 bytes");
            }
            let updated = timestamp("updated")?;
            if updated < time {
                return no("updated is earlier than published");
            }
            time = updated;
        }
        if self.0.contains_key("expires") && timestamp("expires")? <= time {
            return no("expires must be later than the record's time");
        }
        if nobody && (self.0.contains_key("client") || self.0.contains_key("source")) {
            return no("a record by nobody has no client or source");
        }
        for name in ["client", "source"] {
            if self.0.contains_key(name) {
                let given = string(name)?;
                if given.chars().count() > MAX_URI || !uri::is_url(given) {
                    return Err(Error::invalid(format!("{name} must be a URI in its one form, of at most 2,048 characters")));
                }
            }
        }
        if let Some(work) = self.0.get("work") {
            check_work(work)?;
        }
        if self.0["body"].as_object().is_none() {
            return no("body must be an object");
        }
        check_body(&self.0["body"], 1)?;
        own_cid("id")?;
        if self.id() != cid::without(&self.0, &["id", "work", "sig"]) {
            return no("the id isn't that of what's in it");
        }
        Ok(())
    }

    pub fn as_object(&self) -> &Object {
        &self.0
    }

    pub fn into_object(self) -> Object {
        self.0
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    fn string(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }

    fn known(&self, name: &str) -> &str {
        self.string(name).unwrap_or_default()
    }

    pub fn id(&self) -> &str {
        self.known("id")
    }

    pub fn author(&self) -> &str {
        self.known("author")
    }

    /// The name of the key that signed it, but for a record by nobody.
    pub fn key(&self) -> Option<&str> {
        self.string("key")
    }

    pub fn kind(&self) -> &str {
        self.known("kind")
    }

    pub fn slot(&self) -> Option<&str> {
        self.string("slot")
    }

    pub fn published(&self) -> &str {
        self.known("published")
    }

    pub fn updated(&self) -> Option<&str> {
        self.string("updated")
    }

    /// Its time: `updated` if it's addressable, or else `published` (02 §2.7).
    pub fn time(&self) -> &str {
        self.updated().unwrap_or_else(|| self.published())
    }

    pub fn expires(&self) -> Option<&str> {
        self.string("expires")
    }

    pub fn body(&self) -> &Object {
        static NONE: Object = Object::new();
        self.0.get("body").and_then(Value::as_object).unwrap_or(&NONE)
    }

    pub fn is_by_nobody(&self) -> bool {
        self.author() == NOBODY
    }

    /// Its URI: its address, or that of a regular record (02 §5.1).
    pub fn uri(&self) -> String {
        match self.slot() {
            Some(slot) => uri::address(self.author(), self.kind(), slot),
            None => RecordUri { author: self.author().to_owned(), id: self.id().to_owned() }.format(),
        }
    }

    /// Its size, without `work` (02 §4.4).
    pub fn bytes(&self) -> usize {
        // What `,"work":…` takes of the whole.
        let work = self.0.get("work").map_or(0, |work| r#","work":"#.len() + work.canonical().len());
        self.canonical().len() - work
    }

    pub fn canonical(&self) -> String {
        json::write_object(&self.0)
    }

    /// Whether it names its author's root as the key that signed it (03 §3.11).
    pub(crate) fn names_root(&self) -> bool {
        let root = Identity::parse(self.author()).and_then(|i| i.root());
        root.is_some_and(|root| self.key() == Some(&key::name(self.author(), root, None)))
    }

    /// Its proofs of work, by algorithm.
    pub fn proofs(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.get("work").and_then(Value::as_object).into_iter().flatten().map(|(name, proof)| (name.as_str(), proof))
    }

    /// Its work by an algorithm that this version has, in bits (02 §7).
    pub fn work(&self, algorithm: &str) -> i64 {
        let proof = self.proofs().find(|(name, _)| *name == algorithm);
        match (algorithm, proof.and_then(|(_, proof)| proof.as_integer())) {
            ("hashwx", Some(nonce)) => i64::from(hashwx_bits(self.id(), nonce as u64)),
            _ => 0,
        }
    }

    /// Puts a proof in place of any that it has by the same algorithm.
    pub fn set_proof(&mut self, algorithm: &str, proof: Value) {
        let work = self.0.entry("work".to_owned()).or_insert_with(|| Object::new().into());
        if let Value::Object(work) = work {
            work.insert(algorithm.to_owned(), proof);
        }
    }

    /// Leaves out the proofs that this version can't check, which relays don't keep (02 §7).
    pub fn drop_unknown_work(&mut self) {
        let Some(Value::Object(work)) = self.0.get_mut("work") else { return };
        work.retain(|name, _| WORK.contains(&name.as_str()));
        if work.is_empty() {
            self.0.remove("work");
        }
    }

    /// Checks that it follows its kind (03 §8.1), whose definition `lookup` gives, as it does those of the
    /// kinds of addresses it deletes. The error is `kind-missing` for one that it doesn't.
    pub fn check_kind(&self, lookup: Lookup) -> Result<Arc<Kind>, Error> {
        let kind = lookup(self.kind()).ok_or_else(|| Error::new("kind-missing", format!("the definition of {} is needed", self.kind())))?;
        kind.check(self, lookup)?;
        Ok(kind)
    }

    /// Checks its signature, and that its key may sign it (02 §8). It must follow its kind. `key` is what the
    /// author's key record at its `key` says, which only a record signed by a signing key needs.
    pub fn verify(&self, kind: &Kind, key: Option<&KeyState>) -> Result<(), Error> {
        let bad = || Error::invalid("bad signature");
        let id = Cid::parse(self.id()).ok_or_else(bad)?;
        let sig = self.known("sig");
        match kind.signer() {
            Signer::Nobody => Ok(()),
            Signer::Root => {
                let root = Identity::parse(self.author()).and_then(|i| i.root()).ok_or_else(bad)?;
                if sign::verify(root, sig, &id, RECORD) { Ok(()) } else { Err(bad()) }
            }
            Signer::Key => {
                let key = key.ok_or_else(|| Error::new("key-missing", "publish the key record first"))?;
                if matches!(Key::parse(&key.public_key), Some(Key::Unsupported { .. })) {
                    return Err(Error::new("unsupported", "its key is of a type that this version doesn't have"));
                }
                if !sign::verify(&key.public_key, sig, &id, RECORD) {
                    return Err(bad());
                }
                match key.allows(self, kind) {
                    Some(true) => Ok(()),
                    Some(false) => Err(Error::invalid("its key's limits don't allow it")),
                    None => Err(Error::new("unsupported", "whether its key's limits allow it depends on something that this version doesn't know")),
                }
            }
        }
    }
}

fn hashwx_bits(id: &str, nonce: u64) -> u32 {
    let Some(cid) = Cid::parse(id) else { return 0 };
    let seed = cid::hash(&[cid.as_bytes(), &(nonce / NONCES).to_le_bytes()].concat());
    HashWx::new(&seed).hash(nonce).leading_zeros()
}

/// 02 §2.11.
fn check_work(work: &Value) -> Result<(), Error> {
    let proofs = work.as_object().filter(|w| (1..=MAX_PROOFS).contains(&w.len())).ok_or_else(|| Error::invalid("work has from 1 to 8 proofs, by algorithm"))?;
    for (name, proof) in proofs {
        let right = match proof {
            Value::Integer(n) => (0..=MAX_INTEGER).contains(n),
            // The one algorithm this version has takes a nonce.
            Value::String(s) => s.chars().count() <= MAX_PROOF && !WORK.contains(&name.as_str()),
            _ => false,
        };
        if !right || !json::is_name(name) {
            return Err(Error::invalid(format!("work: {name} isn't in the form of a proof by it")));
        }
    }
    Ok(())
}

/// 02 §3. The names of its members are for its kind to check.
fn check_body(value: &Value, depth: usize) -> Result<(), Error> {
    let nested = matches!(value, Value::Object(_) | Value::Array(_));
    match value {
        Value::Null => return Err(Error::invalid("body: has null in it")),
        _ if nested && depth > MAX_BODY_DEPTH => return Err(Error::invalid("body: has over 8 levels")),
        Value::Object(members) => members.values().try_for_each(|v| check_body(v, depth + 1))?,
        Value::Array(items) => items.iter().try_for_each(|v| check_body(v, depth + 1))?,
        _ => {}
    }
    Ok(())
}

/// What the current version of a key record says of the key it issues (01 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyState {
    pub public_key: String,
    /// What it may sign, if it's limited (01 §4.1).
    pub allow: Option<Filter>,
    pub until: Option<String>,
    pub compromised: bool,
    /// Since when it was compromised, if it's that, and known (01 §8.1).
    pub since: Option<String>,
}

impl KeyState {
    /// Reads a valid key record.
    pub fn of(record: &Record) -> Option<Self> {
        if record.kind() != SIGNING_KEY {
            return None;
        }
        let text = |name: &str| record.body().get(name).and_then(Value::as_str).map(str::to_owned);
        let compromised = record.body().contains_key("revoked");
        let allow = record.body().get("allow").map(Filter::parse_alone).transpose().ok()?;
        Some(KeyState { public_key: text("publicKey")?, allow, until: text("until"), compromised, since: text("since").filter(|_| compromised) })
    }

    /// Whether its limits allow it to sign a record (01 §4.1). `None` if that depends on something in them that
    /// this version doesn't know.
    pub fn allows(&self, record: &Record, kind: &Kind) -> Option<bool> {
        self.allow.as_ref().map_or(Some(true), |filter| filter.matches_alone(record, kind))
    }

    /// Whether a relay takes a record that it doesn't have, of this time, from the key (01 §8).
    pub fn takes(&self, time: &str) -> Result<(), Error> {
        if self.compromised {
            Err(Error::new("key-revoked", "the key was compromised, so nothing more is taken from it"))
        } else if self.until.as_deref().is_some_and(|until| time > until) {
            Err(Error::new("key-expired", "it was made after the key stopped signing"))
        } else {
            Ok(())
        }
    }
}

/// Which of two versions at an address is current (04 §1): the greatest is, by how far along the kind's
/// ratchet they are, then by the latest `updated`, then by the lowest id.
pub fn is_ahead(kind: &Kind, a: &Record, b: &Record) -> bool {
    let place = |r: &Record| (kind.step(r), r.time().to_owned());
    place(a).cmp(&place(b)).then_with(|| b.id().cmp(a.id())).is_gt()
}

/// The body of a request to publish a record (07 §2).
#[derive(Debug)]
pub struct Publish {
    pub record: Record,
    /// The kinds it came with: the record's own, and those of the addresses it deletes.
    pub kinds: BTreeMap<String, Arc<Kind>>,
    /// What it replaces, if it says so: a version, or none.
    pub replaces: Option<Option<String>>,
}

impl Publish {
    /// Reads one, and checks the record but for its signature. `known` gives kinds that were checked before,
    /// which saves doing it again, but a request must have all their definitions anyway.
    pub fn parse(body: Value, known: Lookup) -> Result<Self, Error> {
        let Value::Object(mut body) = body else { return Err(Error::invalid("a request to publish is an object")) };
        if let Some(name) = body.keys().find(|name| !["record", "definitions", "replaces"].contains(&name.as_str())) {
            return Err(Error::invalid(format!("a request to publish has no {name}")));
        }
        let record = Record::parse(body.remove("record").ok_or_else(|| Error::invalid("a request to publish has a record"))?)?;
        let replaces = match body.remove("replaces") {
            None => None,
            Some(_) if record.slot().is_none() => return Err(Error::invalid("a regular record replaces nothing")),
            Some(Value::Null) => Some(None),
            Some(Value::String(id)) if cid::is_well_formed(&id) => Some(Some(id)),
            Some(_) => return Err(Error::invalid("replaces is the id of a version, or null")),
        };
        let Some(Value::Array(definitions)) = body.remove("definitions") else {
            return Err(Error::invalid("a request to publish has definitions, an array with that of the record's kind"));
        };
        let mut kinds = BTreeMap::new();
        for definition in &definitions {
            let id = cid::of(definition);
            let kind = match known(&id) {
                Some(kind) => kind,
                None => Arc::new(Kind::parse(definition)?),
            };
            if kinds.insert(id, kind).is_some() {
                return Err(Error::invalid("a definition is there twice"));
            }
        }
        let used = std::cell::RefCell::new(std::collections::BTreeSet::new());
        let lookup = |id: &str| {
            used.borrow_mut().insert(id.to_owned());
            kinds.get(id).cloned()
        };
        record.check_kind(&lookup).map_err(|e| if e.code == "kind-missing" { Error::invalid(format!("definitions: {}", e.message)) } else { e })?;
        if let Some(id) = kinds.keys().find(|id| !used.borrow().contains(*id)) {
            return Err(Error::invalid(format!("definitions: the record doesn't need {id}")));
        }
        Ok(Publish { record, kinds, replaces })
    }
}
