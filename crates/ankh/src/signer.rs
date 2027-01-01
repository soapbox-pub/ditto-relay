//! What a signer makes: records from clients' templates (14 §3.3), and those that a root signs for its keys (01 §4,
//! 06 §1). Who may ask, and asking the user, is for whoever calls this.

use std::sync::Arc;

use crate::cid::{self, Cid};
use crate::json::{Object, Value};
use crate::kind::{ENCRYPTION_KEY, Kind, SIGNING_KEY, Signer, protocol};
use crate::record::{KeyState, Record};
use crate::sign::{RECORD, RootKey, SigningKey};
use crate::{Error, key, time};

/// What a template may have (14 §3.3). Others that a record has are forbidden.
const TEMPLATE: [&str; 10] = ["author", "key", "kind", "published", "updated", "slot", "expires", "client", "source", "body"];
const FORBIDDEN: [&str; 4] = ["id", "work", "sig", "meta"];

/// Signs a client's template with a signing key, whose current key record is `key_record`. `definition` is that of the
/// template's kind, as the client sent it, and `now` is in milliseconds since 1970.
pub fn sign(template: Value, definition: &Value, key: &mut SigningKey, key_record: &Record, now: i64) -> Result<Record, Error> {
    let Value::Object(mut fields) = template else { return Err(Error::invalid("a template is an object")) };
    if let Some(name) = FORBIDDEN.iter().find(|name| fields.contains_key(**name)) {
        return Err(Error::invalid(format!("a template has no {name}")));
    }
    if let Some(name) = fields.keys().find(|name| !TEMPLATE.contains(&name.as_str())) {
        return Err(Error::new("unsupported", format!("this version doesn't have the member {name}")));
    }
    let name = key_record.slot().ok_or_else(|| Error::new("unavailable", "the key has no record"))?;
    let state = KeyState::of(key_record).filter(|state| state.public_key == key.public_key()).ok_or_else(|| Error::new("unavailable", "the key has no record"))?;
    let author = Value::from(key_record.author());
    if *fields.entry("author".into()).or_insert_with(|| author.clone()) != author {
        return Err(Error::invalid("author: not the identity that signs"));
    }
    let named = fields.entry("key".into()).or_insert_with(|| name.into()).clone();

    let kind = Arc::new(Kind::parse(definition)?);
    if fields.get("kind").and_then(Value::as_str) != Some(kind.id()) {
        return Err(Error::invalid("the definition isn't that of the record's kind"));
    }
    if kind.signer() != Signer::Key {
        return Err(Error::invalid("records of that kind aren't signed by a signing key"));
    }
    // All of it is checked before it's signed.
    let record = finish(fields, |_| Ok(String::new()))?;
    record.check_kind(&|_| Some(kind.clone()))?;
    if named.as_str() != Some(name) {
        return Err(Error::new("key-changed", "another key signs now"));
    }
    if state.takes(&time::timestamp(now)).is_err() || state.allows(&record, &kind) != Some(true) {
        return Err(Error::new("unavailable", "no key can sign this record"));
    }
    let record = finish(without_signature(record), |id| Ok(key.sign(id, RECORD)))?;
    record.verify(&kind, Some(&state))?;
    Ok(record)
}

fn without_signature(record: Record) -> Object {
    let mut fields = record.into_object();
    fields.remove("id");
    fields.remove("sig");
    fields
}

/// Gives a record its id and its signature, and checks its form.
fn finish(mut fields: Object, sign: impl FnOnce(&Cid) -> Result<String, Error>) -> Result<Record, Error> {
    let id = cid::of(&Value::Object(fields.clone()));
    let sig = sign(&Cid::parse(&id).expect("just made"))?;
    fields.insert("id".into(), id.into());
    fields.insert("sig".into(), sig.into());
    Record::parse(fields.into())
}

fn by_root(root: &RootKey, kind: &str, slot: String, body: Object, published: &str, updated: &str) -> Result<Record, Error> {
    let identity = root.identity();
    let fields = Object::from([
        ("author".into(), identity[..].into()),
        ("key".into(), key::name(&identity, &root.public_key(), None).into()),
        ("kind".into(), kind.into()),
        ("slot".into(), slot.into()),
        ("published".into(), published.into()),
        ("updated".into(), updated.into()),
        ("body".into(), body.into()),
    ]);
    let record = finish(fields, |id| root.sign(id, RECORD).map_err(|e| Error::new("unavailable", e.to_string())))?;
    record.check_kind(&|id| protocol().iter().find(|k| k.id() == id).cloned())?;
    Ok(record)
}

/// The record that issues a signing key, which signs anything until `until` (01 §4). Takes a good part of a second.
pub fn issue(root: &RootKey, public_key: &str, now: i64, until: i64) -> Result<Record, Error> {
    let body = Object::from([("publicKey".into(), public_key.into()), ("until".into(), time::timestamp(until).into())]);
    let at = time::timestamp(now);
    by_root(root, SIGNING_KEY, key::name(&root.identity(), public_key, None), body, &at, &at)
}

/// A later version of a key's record, with which it signs until `until` (01 §7). Refuses a key that was compromised,
/// which is for good.
pub fn renew(root: &RootKey, key_record: &Record, now: i64, until: i64) -> Result<Record, Error> {
    let slot = key_record.slot().filter(|_| key_record.kind() == SIGNING_KEY && key_record.author() == root.identity()).ok_or_else(|| Error::invalid("not a key record of this identity"))?;
    let mut body = key_record.body().clone();
    if body.contains_key("revoked") {
        return Err(Error::new("key-revoked", "the key was compromised"));
    }
    body.insert("until".into(), time::timestamp(until).into());
    // Later than the one before, whatever the clock of what made that.
    let updated = time::timestamp(now.max(time::millis(key_record.time()) + 1));
    by_root(root, SIGNING_KEY, slot.to_owned(), body, key_record.published(), &updated)
}

/// The record of an encryption key of the identity's (06 §1).
pub fn encryption_key(root: &RootKey, public_key: &str, now: i64) -> Result<Record, Error> {
    let at = time::timestamp(now);
    by_root(root, ENCRYPTION_KEY, key::name(&root.identity(), public_key, None), Object::from([("publicKey".into(), public_key.into())]), &at, &at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive;

    const NOW: i64 = 1_797_271_798_412;

    fn definition() -> Value {
        Value::parse(r#"{"name":"note","body":{"type":"object","fields":{"content":{"type":"string"}},"required":["content"]}}"#).unwrap()
    }

    fn template() -> Object {
        let body = Object::from([("content".into(), "hi".into())]);
        Object::from([("kind".into(), cid::of(&definition()).into()), ("published".into(), time::timestamp(NOW).into()), ("body".into(), body.into())])
    }

    #[test]
    fn signs_templates_as_the_key_may() {
        let root = derive::root_key(&[7; 24]);
        let mut key = SigningKey::generate();
        let issued = issue(&root, &key.public_key(), NOW, NOW + 1000).unwrap();
        let signing = protocol().iter().find(|k| k.id() == SIGNING_KEY).unwrap();
        issued.verify(signing, None).unwrap();

        let mut try_sign = |fields: Object, record: &Record, now| sign(fields.into(), &definition(), &mut key, record, now).map_err(|e| e.code);
        let signed = try_sign(template(), &issued, NOW).unwrap();
        assert_eq!((signed.author(), signed.key()), (&root.identity()[..], issued.slot()));

        let with = |name: &str, value: Value| {
            let mut t = template();
            t.insert(name.into(), value);
            t
        };
        assert_eq!(try_sign(with("sig", "x".into()), &issued, NOW), Err("invalid"));
        assert_eq!(try_sign(with("shiny", "x".into()), &issued, NOW), Err("unsupported"));
        assert_eq!(try_sign(with("author", "did:null:null".into()), &issued, NOW), Err("invalid"));
        assert_eq!(try_sign(with("key", cid::of_bytes(b"other").into()), &issued, NOW), Err("key-changed"));
        assert_eq!(try_sign(with("slot", "x".into()), &issued, NOW), Err("invalid"));
        assert_eq!(try_sign(template(), &issued, NOW + 2000), Err("unavailable"));

        let renewed = renew(&root, &issued, NOW, NOW + 5000).unwrap();
        renewed.verify(signing, None).unwrap();
        assert!(crate::record::is_ahead(signing, &renewed, &issued));
        assert!(try_sign(template(), &renewed, NOW + 2000).is_ok());
    }

    #[test]
    fn never_signs_for_the_root() {
        let root = derive::root_key(&[7; 24]);
        let mut key = SigningKey::generate();
        let issued = issue(&root, &key.public_key(), NOW, NOW + 1000).unwrap();
        let definition = Value::parse(protocol().iter().find(|k| k.id() == SIGNING_KEY).unwrap().canonical()).unwrap();
        let mut fields = without_signature(issued.clone());
        fields.remove("key");
        assert_eq!(sign(fields.into(), &definition, &mut key, &issued, NOW).map_err(|e| e.code), Err("invalid"));
    }
}
