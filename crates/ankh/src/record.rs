//! Records (02), and what their keys say of them (01).

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};

use crate::cid::{self, Cid};
use crate::filter::{Field, Filter, Scalar};
use crate::hashwx::HashWx;
use crate::json::{self, Apart, MAX_INTEGER, Object, Value};
use crate::key::{self, Identity, Key, NOBODY};
use crate::kind::{Definitions, Kind, Lookup, SIGNING_KEY, Signer};
use crate::sign::{self, RECORD, Verifier};
use crate::uri::{self, RecordUri};
use crate::{Error, time};

/// The members of a record.
pub const MEMBERS: [&str; 13] = ["id", "author", "key", "kind", "slot", "published", "updated", "expires", "client", "source", "work", "body", "sig"];
/// Those that the id doesn't cover.
const UNCOVERED: [&str; 3] = ["id", "work", "sig"];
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
#[derive(Clone, Debug)]
pub struct Record {
    object: Object,
    /// Its canonical form, once it was written.
    canonical: OnceLock<String>,
    /// Its bits of work by `hashwx`, once they were worked out.
    hashwx: OnceLock<u32>,
}

impl PartialEq for Record {
    fn eq(&self, other: &Self) -> bool {
        self.object == other.object
    }
}

impl Eq for Record {}

impl Record {
    /// Checks all that needs no definition or key.
    pub fn parse(value: Value) -> Result<Self, Error> {
        let Value::Object(object) = value else { return Err(Error::invalid("a record is an object")) };
        let record = Record::trusted(object);
        record.check()?;
        Ok(record)
    }

    /// A record that was checked before.
    pub fn trusted(object: Object) -> Self {
        Record { object, canonical: OnceLock::new(), hashwx: OnceLock::new() }
    }

    /// A record that was checked before, in its canonical form, such as one from a relay's own database.
    pub fn from_canonical(json: &str) -> Result<Self, Error> {
        let Value::Object(object) = Value::parse(json)? else { return Err(Error::invalid("a record is an object")) };
        Ok(Record { canonical: OnceLock::from(json.to_owned()), ..Record::trusted(object) })
    }

    fn check(&self) -> Result<(), Error> {
        let no = |why: &str| Err(Error::invalid(why));
        if let Some(name) = REQUIRED.iter().find(|name| !self.object.contains_key(name)) {
            return Err(Error::invalid(format!("a record has {name}")));
        }
        if let Some(name) = self.object.keys().find(|name| !MEMBERS.contains(&name.as_str())) {
            // A later version may have added it, and may not hash it, so this goes before the id is checked (02 §2.13).
            return Err(if name == "meta" || !json::is_name(name) {
                Error::invalid(format!("{name} is no part of a record"))
            } else {
                Error::new("unsupported", format!("this version doesn't have the member {name}"))
            });
        }
        let string = |name: &str| self.object[name].as_str().ok_or_else(|| Error::invalid(format!("{name} must be a string")));
        let author = string("author")?;
        let nobody = author == NOBODY;
        for name in ["key", "sig"] {
            if nobody != (self.object[name] == Value::Null) {
                return no("a record has null as its key and sig if it's by nobody, and only then");
            }
        }
        match Identity::parse(author) {
            None => return no("author must be an identity"),
            Some(identity) if !identity.is_supported() => return Err(Error::new("unsupported", "the author is an identity of a type that this version doesn't have")),
            Some(_) => {}
        }
        let own_cid = |name: &str| match string(name)? {
            cid if cid::is_supported(cid) => Ok(()),
            cid if cid::is_well_formed(cid) => Err(Error::new("unsupported", format!("{name} is a CID of a type that this version doesn't have"))),
            _ => Err(Error::invalid(format!("{name} must be a CID"))),
        };
        own_cid("kind")?;
        if !nobody {
            own_cid("key")?;
            string("sig")?;
        }
        let timestamp = |name: &str| string(name).ok().filter(|s| time::is_timestamp(s)).ok_or_else(|| Error::invalid(format!("{name} must be a timestamp")));
        let mut time = timestamp("published")?;
        if self.object.contains_key("slot") != self.object.contains_key("updated") {
            return no("a record has both slot and updated, or neither");
        }
        if self.object.contains_key("slot") {
            if string("slot")?.len() > uri::MAX_SLOT {
                return no("slot has over 512 bytes");
            }
            let updated = timestamp("updated")?;
            if updated < time {
                return no("updated is earlier than published");
            }
            time = updated;
        }
        if self.object.contains_key("expires") && timestamp("expires")? <= time {
            return no("expires must be later than the record's time");
        }
        if nobody && (self.object.contains_key("client") || self.object.contains_key("source")) {
            return no("a record by nobody has no client or source");
        }
        for name in ["client", "source"] {
            if self.object.contains_key(name) {
                let given = string(name)?;
                if given.chars().count() > MAX_URI || !uri::is_url(given) {
                    return Err(Error::invalid(format!("{name} must be a URI in its one form, of at most 2,048 characters")));
                }
            }
        }
        if let Some(work) = self.object.get("work") {
            check_work(work)?;
        }
        if self.object["body"].as_object().is_none() {
            return no("body must be an object");
        }
        check_body(&self.object["body"], 1)?;
        own_cid("id")?;
        if self.id() != self.write() {
            return no("the id isn't that of what's in it");
        }
        Ok(())
    }

    /// Writes its canonical form, and gives the id that it has by what's in that. It has all that records must.
    fn write(&self) -> String {
        let mut out = String::with_capacity(json::ROOM);
        let mut hash = Sha256::new();
        let mut hashed = 0;
        out.push('{');
        for (i, (name, value)) in self.object.iter().enumerate() {
            let start = out.len();
            // What's first is covered, `author`, so what's left out of the hash takes its comma with it.
            if i > 0 {
                out.push(',');
            }
            json::write_member(name, value, &mut out);
            if UNCOVERED.contains(&name.as_str()) {
                hash.update(&out[hashed..start]);
                hashed = out.len();
            }
        }
        out.push('}');
        hash.update(&out[hashed..]);
        self.canonical.get_or_init(|| out);
        cid::of_hash(&hash.finalize().into())
    }

    pub fn as_object(&self) -> &Object {
        &self.object
    }

    pub fn into_object(self) -> Object {
        self.object
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Value> {
        self.object.get(name)
    }

    fn string(&self, name: &str) -> Option<&str> {
        self.object.get(name)?.as_str()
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
        self.object.get("body").and_then(Value::as_object).unwrap_or(&NONE)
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
        let work = self.object.get("work").map_or(0, |work| r#","work":"#.len() + work.canonical().len());
        self.canonical().len() - work
    }

    pub fn canonical(&self) -> &str {
        self.canonical.get_or_init(|| self.object.canonical())
    }

    /// Whether it names its author's root as the key that signed it (03 §3.11).
    pub(crate) fn names_root(&self) -> bool {
        let root = Identity::parse(self.author()).and_then(|i| i.root());
        root.is_some_and(|root| self.key() == Some(&key::name(self.author(), root, None)))
    }

    /// Its proofs of work, by algorithm.
    pub fn proofs(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.object.get("work").and_then(Value::as_object).into_iter().flatten().map(|(name, proof)| (name.as_str(), proof))
    }

    /// Its work by an algorithm that this version has, in bits (02 §7).
    pub fn work(&self, algorithm: &str) -> i64 {
        let proof = self.proofs().find(|(name, _)| *name == algorithm);
        match (algorithm, proof.and_then(|(_, proof)| proof.as_integer())) {
            ("hashwx", Some(nonce)) => i64::from(*self.hashwx.get_or_init(|| hashwx_bits(self.id(), nonce as u64))),
            _ => 0,
        }
    }

    /// Puts a proof in place of any that it has by the same algorithm.
    pub fn set_proof(&mut self, algorithm: &str, proof: Value) {
        (self.canonical, self.hashwx) = (OnceLock::new(), OnceLock::new());
        let work = self.object.get_or_insert_with("work", || Object::new().into());
        if let Value::Object(work) = work {
            work.insert(algorithm.to_owned(), proof);
        }
    }

    /// Leaves out the proofs that this version can't check, which relays don't keep (02 §7).
    pub fn drop_unknown_work(&mut self) {
        let Some(Value::Object(work)) = self.object.get_mut("work") else { return };
        let before = work.len();
        work.retain(|name, _| WORK.contains(&name));
        if work.len() == before {
            return;
        }
        if work.is_empty() {
            self.object.remove("work");
        }
        self.canonical = OnceLock::new();
    }

    /// Checks that it follows its kind (03 §8.1), whose definition `lookup` gives. The error is
    /// `kind-missing` if it doesn't.
    pub fn check_kind(&self, lookup: Lookup) -> Result<Arc<Kind>, Error> {
        let kind = lookup(self.kind()).ok_or_else(|| Error::new("kind-missing", format!("the definition of {} is needed", self.kind())))?;
        kind.check(self)?;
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
                let Some(verifier) = &key.verifier else {
                    return Err(match Key::parse(&key.public_key) {
                        Some(Key::Unsupported { .. }) => Error::new("unsupported", "its key is of a type that this version doesn't have"),
                        _ => bad(),
                    });
                };
                if !verifier.verify(sig, &id, RECORD) {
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
pub(crate) fn check_body(value: &Value, depth: usize) -> Result<(), Error> {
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

/// A record that was checked before, in its canonical form, as a relay's own database has it. Of it, only what's asked for
/// is read.
#[derive(Clone, Copy, Debug)]
pub struct Text<'a>(pub &'a [u8]);

impl<'a> Text<'a> {
    /// What one of its members is, if that's a string.
    pub fn string(&self, name: &str) -> Option<Cow<'a, str>> {
        json::string(json::member(self.0, name)?)
    }

    pub fn author(&self) -> &'a str {
        self.name("author")
    }

    pub fn kind(&self) -> &'a str {
        self.name("kind")
    }

    /// What a member that every record has says, in which nothing is ever escaped.
    fn name(&self, name: &str) -> &'a str {
        match self.string(name) {
            Some(Cow::Borrowed(name)) => name,
            _ => "",
        }
    }

    /// The values it has at a path, as [`Subject::select`](crate::filter::Subject::select) finds them. `None` if that
    /// takes reading it.
    pub fn select(&self, kind: &Kind, field: &Field) -> Option<Vec<Scalar>> {
        let found = match field {
            Field::Header("updated") => json::member(self.0, "updated").or_else(|| json::member(self.0, "published")),
            Field::Header(name) => json::member(self.0, name),
            Field::Body(path) => self.at(kind, path)?,
            _ => return None,
        };
        let Some(found) = found else { return Some(Vec::new()) };
        if let Some(string) = json::string(found) {
            return Some(vec![Scalar::String(string.into_owned())]);
        }
        let value = Value::parse(std::str::from_utf8(found).ok()?).ok()?;
        Some(value.as_array().unwrap_or(std::slice::from_ref(&value)).iter().filter_map(Scalar::of).collect())
    }

    /// Its texts that its kind indexes `text`, as [`texts`](crate::filter::texts) finds them. `None` if that takes reading
    /// it.
    pub fn texts(&self, kind: &Kind) -> Option<Vec<Cow<'a, str>>> {
        let mut out = Vec::with_capacity(kind.texts().len());
        for path in kind.texts() {
            if let Some(found) = self.at(kind, path)? {
                out.push(json::string(found)?);
            }
        }
        Some(out)
    }

    /// What there is at a path in its body, if anything. `None` if that takes reading it.
    fn at(&self, kind: &Kind, path: &str) -> Option<Option<&'a [u8]>> {
        let path = &path["body.".len()..];
        if kind.is_through_union(path) {
            return None;
        }
        let mut at = json::member(self.0, "body");
        for name in path.split('.') {
            at = match at {
                Some(object) if object.starts_with(b"{") => json::member(object, name),
                // Each element may have some.
                Some(array) if array.starts_with(b"[") => return None,
                _ => None,
            };
        }
        Some(at)
    }
}

/// What the current version of a key record says of the key it issues (01 §6).
#[derive(Clone, Debug)]
pub struct KeyState {
    pub public_key: String,
    /// The same, ready to check signatures with, if this version can.
    verifier: Option<Verifier>,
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
        let public_key = text("publicKey")?;
        Some(KeyState { verifier: Verifier::of(&public_key), public_key, allow, until: text("until"), compromised, since: text("since").filter(|_| compromised) })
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
    pub kind: Arc<Kind>,
    /// What it replaces, if it says so: a version, or none.
    pub replaces: Option<Option<String>>,
}

impl Publish {
    /// Reads one, and checks the record but for its signature.
    pub fn parse(body: &str, definitions: &dyn Definitions) -> Result<Self, Error> {
        enum Definition<'a> {
            Seen(Arc<Kind>),
            Text(&'a str),
        }
        let (mut record, mut definition, mut replaces) = (None, None, None);
        let mut members = Apart::new(body);
        while let Some(name) = members.name()? {
            let twice = match &name[..] {
                "record" => record.replace(members.value()?).is_some(),
                "replaces" => replaces.replace(members.value()?).is_some(),
                "definition" => {
                    let found = match definitions.seen(members.rest()) {
                        Some((kind, length)) => {
                            members.take(length);
                            Definition::Seen(kind)
                        }
                        None => Definition::Text(members.text()?),
                    };
                    definition.replace(found).is_some()
                }
                _ => return Err(Error::invalid(format!("a request to publish has no {name}"))),
            };
            if twice {
                return Err(Error::invalid("a member is given twice"));
            }
        }
        let record = Record::parse(record.ok_or_else(|| Error::invalid("a request to publish has a record"))?)?;
        let replaces = match replaces {
            None => None,
            Some(_) if record.slot().is_none() => return Err(Error::invalid("a regular record replaces nothing")),
            Some(Value::Null) => Some(None),
            Some(Value::String(id)) if cid::is_well_formed(&id) => Some(Some(id)),
            Some(_) => return Err(Error::invalid("replaces is the id of a version, or null")),
        };
        let kind = match definition.ok_or_else(|| Error::invalid("a request to publish has a definition, that of the record's kind"))? {
            Definition::Seen(kind) if kind.id() == record.kind() => kind,
            Definition::Seen(_) => return Err(Error::invalid(format!("the definition isn't that of {}, the record's kind", record.kind()))),
            Definition::Text(text) => definitions.read(record.kind(), text)?,
        };
        kind.check(&record)?;
        Ok(Publish { record, kind, replaces })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive;
    use crate::filter::Subject;
    use crate::sign::SigningKey;
    use crate::signer::issue;

    /// What's found in a record's text is what's found in the record, at any path of any kind's.
    #[test]
    fn finds_values_in_text_as_in_records() {
        let read = |name: &str| std::fs::read_to_string(format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let kinds: serde_json::Value = serde_json::from_str(&read("kinds.json")).unwrap();
        let kinds: Vec<Kind> = kinds["valid"].as_array().unwrap().iter().map(|k| Kind::parse(&Value::parse(&k["definition"].to_string()).unwrap()).unwrap()).collect();
        let cases: serde_json::Value = serde_json::from_str(&read("records.json")).unwrap();
        let (mut told, mut left, mut texts) = (0, 0, 0);
        for case in cases["cases"].as_array().unwrap() {
            let Ok(record) = Value::parse(&case["record"].to_string()).and_then(Record::parse) else { continue };
            let Some(kind) = kinds.iter().find(|k| k.id() == record.kind()).filter(|k| k.check(&record).is_ok()) else { continue };
            let subject = Subject { record: &record, kind, meta: &|_| None, found: &|_, _| false };
            let text = Text(record.canonical().as_bytes());
            assert_eq!((text.author(), text.kind()), (record.author(), record.kind()));
            if let Some(found) = text.texts(kind) {
                assert_eq!(found, crate::filter::texts(&record, kind), "{}", record.canonical());
                texts += found.len();
            }
            let header = ["id", "author", "key", "kind", "slot", "published", "updated", "expires", "client", "source"].map(Field::Header);
            let under = kind.fields().keys().flat_map(|name| ["", ".uri", ".a.b"].map(|rest| Field::Body(format!("body.{name}{rest}"))));
            let indexed = kind.indexes().keys().map(|path| Field::Body(path.clone()));
            for field in header.into_iter().chain(under).chain(indexed) {
                match text.select(kind, &field) {
                    Some(values) => {
                        assert_eq!(values, subject.select(&field), "{field:?} of {}", record.canonical());
                        told += usize::from(!values.is_empty());
                    }
                    None => left += 1,
                }
            }
        }
        assert!(told > 1000 && left > 10 && texts > 10, "{told} {left} {texts}");
    }

    #[test]
    fn keeps_what_it_worked_out_up_to_date() {
        let (root, key) = (derive::root_key(&[7; 24]), SigningKey::generate());
        let mut record = issue(&root, &key.public_key(), 0, 1).unwrap();
        let (bytes, written) = (record.bytes(), record.canonical().to_owned());
        assert_eq!((written.len(), &written), (bytes, &record.as_object().canonical()));
        record.set_proof("hashwx", 5.into());
        let (canonical, work) = (record.canonical().to_owned(), record.work("hashwx"));
        assert_eq!((&canonical, record.bytes()), (&record.as_object().canonical(), bytes));
        let more = (6..).find(|n| i64::from(hashwx_bits(record.id(), *n)) != work).unwrap();
        record.set_proof("hashwx", (more as i64).into());
        assert_eq!(record.work("hashwx"), i64::from(hashwx_bits(record.id(), more)));
        record.set_proof("later", "a".into());
        assert!(record.canonical().contains("later"));
        record.drop_unknown_work();
        assert_eq!(record.canonical(), record.as_object().canonical());
        let again = Record::from_canonical(record.canonical()).unwrap();
        assert_eq!((again.canonical(), again.work("hashwx"), &again), (record.canonical(), record.work("hashwx"), &record));
        // As one that's just read writes itself, with what its id covers and what it doesn't.
        let read = Record::parse(Value::parse(record.canonical()).unwrap()).unwrap();
        assert_eq!(read.canonical.get().map(String::as_str), Some(record.canonical()));
    }
}
