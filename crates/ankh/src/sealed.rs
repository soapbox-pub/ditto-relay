//! Opening what's sealed to an identity (06 §2), as its signer does (14 §3.4). Sealing takes only a public key, so
//! clients do it, and it isn't here.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key as CipherKey, Nonce};
use data_encoding::BASE64URL_NOPAD;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::json::{Object, Value};
use crate::key::{Algorithm, Identity, NOBODY};
use crate::kind::{Kind, Lookup, Path, Publish, Shape, Type};
use crate::record::{Record, check_body};
use crate::sign::EncryptionKey;
use crate::{Error, varint};

/// The bytes of what ML-KEM-1024 encapsulated.
const ENCAPSULATED: usize = 1568;
const SEALED: &str = "ankh/v1/sealed";
const ENCRYPTED: &str = "ankh/v1/encrypted";

/// What was in the fields of a record that an identity can open.
#[derive(Debug, PartialEq, Eq)]
pub struct Decrypted {
    /// By the field's name: the value of an encrypted one, the whole record of a sealed one.
    pub fields: Object,
    /// The kinds that a client must be allowed to decrypt to have them, each once.
    pub kinds: Vec<String>,
}

/// Opens what a record holds for `identity`: its encrypted fields if it's the author, and the sealed ones that are to
/// it. `record` needs only its `author`, `kind` and `body`. `lookup` gives the definitions that came with the request
/// and no others (14 §2.3), and `keys` the identity's encryption keys, by name (01 §4), old ones too. If one field
/// can't be opened, all of it fails. Whether the client may have it is to be asked before it's given.
pub fn decrypt(record: Value, lookup: Lookup, identity: &str, keys: &dyn Fn(&str) -> Option<EncryptionKey>) -> Result<Decrypted, Error> {
    let Value::Object(record) = record else { return Err(Error::invalid("a record is an object")) };
    let record = &Record::trusted(record);
    if !Identity::parse(record.author()).is_some_and(|author| author.is_supported()) {
        return Err(Error::invalid("author must be an identity"));
    }
    let kind = lookup(record.kind()).ok_or_else(|| Error::invalid("definitions lacks that of the record's kind"))?;
    let mut out = Decrypted { fields: Object::new(), kinds: Vec::new() };
    for (field, t) in kind.fields() {
        let Some(value) = record.body().get(field) else { continue };
        let at = |path: &Path| path.get(record).and_then(Value::as_str).ok_or_else(|| invalid(field, "lacks what says how it's sealed"));
        let (opened, inside) = match &t.shape {
            Shape::Encrypted { of, key } if record.author() == identity => {
                let key = at(key)?;
                let aad = [("author", identity.into()), ("field", field[..].into()), ("key", key.into()), ("kind", record.kind().into())];
                let value = open(field, value, ENCRYPTED, &aad.into(), key, keys)?;
                check_plain(&kind, of, &value, field)?;
                (value, record.kind().to_owned())
            }
            Shape::Sealed { to, key, kind: named } => {
                let (to, key) = (at(to)?, at(key)?);
                if to != identity {
                    continue;
                }
                let aad = [("field", field[..].into()), ("key", key.into()), ("kind", record.kind().into()), ("to", to.into())];
                let inner = check_sealed(open(field, value, SEALED, &aad.into(), key, keys)?, lookup, identity, field)?;
                if let Some(path) = named && at(path)? != inner.kind() {
                    return Err(invalid(field, "holds a record of another kind than the one named"));
                }
                let inside = inner.kind().to_owned();
                (inner.into_object().into(), inside)
            }
            _ => continue,
        };
        out.fields.insert(field.clone(), opened);
        if !out.kinds.contains(&inside) {
            out.kinds.push(inside);
        }
    }
    if out.kinds.is_empty() { Err(Error::invalid("nothing in it is for the identity to open")) } else { Ok(out) }
}

fn invalid(field: &str, why: &str) -> Error {
    Error::invalid(format!("body.{field}: {why}"))
}

/// What a field holds, once opened and without its padding. `aad` is what it's bound to.
fn open(field: &str, value: &Value, context: &str, aad: &Value, key: &str, keys: &dyn Fn(&str) -> Option<EncryptionKey>) -> Result<Value, Error> {
    let bytes = value.as_str().and_then(|s| BASE64URL_NOPAD.decode(s.as_bytes()).ok()).ok_or_else(|| invalid(field, "must be a ciphertext"))?;
    let (code, sealed) = varint::decode(&bytes).ok_or_else(|| invalid(field, "must be a ciphertext"))?;
    if code != Algorithm::ChaCha.code() {
        return Err(Error::new("unsupported", format!("body.{field}: a ciphertext of a type that this version doesn't have")));
    }
    let key = keys(key).ok_or_else(|| Error::new("unsupported", format!("body.{field}: sealed to an encryption key that isn't here")))?;
    let plain = unseal(&key, context, aad.canonical().as_bytes(), sealed).ok_or_else(|| invalid(field, "doesn't open"))?;
    let text = std::str::from_utf8(&plain).map_err(|_| invalid(field, "holds no canonical JSON"))?.trim_end_matches(' ');
    Value::parse(text).ok().filter(|value| value.canonical() == text).ok_or_else(|| invalid(field, "holds no canonical JSON"))
}

/// `sealed` is a ciphertext without its type. With the wrong key it decapsulates to another secret, and fails at the tag.
fn unseal(key: &EncryptionKey, context: &str, aad: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (encapsulated, rest) = sealed.split_at_checked(ENCAPSULATED)?;
    let shared = key.decapsulate(encapsulated)?;
    let info = [context.as_bytes(), &[0], &varint::encode(Algorithm::ChaCha.code())].concat();
    let mut cipher = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, &shared[..]).expand(&info, &mut cipher[..]).expect("short enough");
    let cipher = ChaCha20Poly1305::new(&CipherKey::from(*cipher));
    // Each key encrypts one message only, so the nonce never changes.
    cipher.decrypt(&Nonce::from([0; 12]), Payload { msg: rest, aad }).ok().map(Zeroizing::new)
}

/// 03 §5.19: the value as part of a body, of which it's the second level, and against its type.
fn check_plain(kind: &Kind, of: &Type, value: &Value, field: &str) -> Result<(), Error> {
    check_body(value, 2)?;
    kind.check_value(of, value, &format!("body.{field}"))
}

/// 06 §2.1: what was sealed is a record to this identity, of a kind for sealing. Its signature is for the client to check.
fn check_sealed(value: Value, lookup: Lookup, to: &str, field: &str) -> Result<Record, Error> {
    let record = Record::parse(value)?;
    // Not which, as whoever asked may not know what's inside (14 §3.4).
    let kind = lookup(record.kind()).ok_or_else(|| Error::new("unsupported", format!("body.{field}: no definition of a kind inside")))?;
    record.check_kind(&|_| Some(kind.clone()))?;
    if record.author() == NOBODY || kind.readers().is_none() || kind.publish() != Publish::Refuse {
        return Err(invalid(field, "holds a record of a kind that isn't for sealing"));
    }
    if !kind.may_read(Some(to), &record) {
        return Err(invalid(field, "holds a record whose readers don't include whom it's sealed to"));
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::*;

    fn value(json: &serde_json::Value) -> Value {
        Value::parse(&json.to_string()).unwrap()
    }

    #[test]
    fn opens_the_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/encryption.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let kinds = |list: &serde_json::Value| -> BTreeMap<String, Arc<Kind>> {
            list.as_array().unwrap().iter().map(|d| Arc::new(Kind::parse(&value(d)).unwrap())).map(|k| (k.id().to_owned(), k)).collect()
        };
        let all = kinds(&v["definitions"]);
        let secrets = v["decapsulationKeysHex"].as_object().unwrap();
        let key = |name: &str| Some(EncryptionKey::from_expanded(&data_encoding::HEXLOWER.decode(secrets.get(name)?.as_str()?.as_bytes()).unwrap()));
        let cases = v["cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for c in cases {
            let own = c.get("definitions").map(kinds);
            let lookup = |id: &str| own.as_ref().unwrap_or(&all).get(id).cloned();
            let opened = decrypt(value(&c["encrypted"]), &lookup, c["identity"].as_str().unwrap(), &key);
            if c["valid"] == true {
                let opened = opened.unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
                assert_eq!(Value::from(opened.fields), value(&c["fields"]), "{}", c["name"]);
                assert_eq!(serde_json::json!(opened.kinds), c["kinds"], "{}", c["name"]);
            } else {
                let code = if c["unsupported"] == true { "unsupported" } else { "invalid" };
                assert_eq!(opened.map_err(|e| e.code), Err(code), "{}", c["name"]);
            }
        }
    }
}
