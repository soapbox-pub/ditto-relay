//! A signing key as text, `ankh-key:` (01 §11), to give to an app that has no signer to ask.

use zeroize::Zeroizing;

use crate::json::Value;
use crate::key::{self, PrivateAlgorithm, PrivateKey};
use crate::kind::{SIGNING_KEY, protocol};
use crate::record::{KeyState, Record};
use crate::sign::{EncryptionKey, SigningKey};
use crate::{Error, cid, uri};

const SCHEME: &str = "ankh-key:";

/// What an `ankh-key:` has. All of it but the name and the relays is secret.
pub struct AnkhKey {
    /// The signing key's name (01 §4), at which its key record is.
    pub name: String,
    pub signing: SigningKey,
    /// Encryption keys that came with it. Only those that its owner has an `encryption-key` record for, at
    /// [`AnkhKey::encryption_name`], are theirs: the others are to be left out.
    pub encryption: Vec<EncryptionKey>,
    /// Relays that have the key record.
    pub relays: Vec<String>,
}

fn invalid(why: &str) -> Error {
    Error::invalid(format!("ankh-key: {why}"))
}

impl AnkhKey {
    /// Reads one, as someone types or pastes it. No error has any of it in its message.
    pub fn parse(typed: &str) -> Result<Self, Error> {
        let text: Zeroizing<String> = Zeroizing::new(typed.split_whitespace().collect());
        if text.starts_with("ankh-secret:") {
            return Err(invalid("this is a whole identity's secret, which no app should be given, and not a key"));
        }
        let rest = text.strip_prefix(SCHEME).ok_or_else(|| invalid("one starts with ankh-key:"))?;
        let rest = rest.split('#').next().unwrap_or_default();
        let (name, query) = rest.split_once('?').unwrap_or((rest, ""));
        if !cid::is_well_formed(name) {
            return Err(invalid("the key's name, a CID, comes first"));
        }
        let (mut signing, mut encryption, mut relays) = (Vec::new(), Vec::<EncryptionKey>::new(), Vec::new());
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if name == "relay" {
                uri::add_relay(&mut relays, value.into_owned());
                continue;
            }
            if name != "secret" {
                continue;
            }
            let value = Zeroizing::new(value.into_owned());
            match PrivateKey::parse(&value).ok_or_else(|| invalid("a secret in it isn't a whole private key"))? {
                PrivateKey::Unknown => {}
                PrivateKey::Supported { algorithm: PrivateAlgorithm::Falcon, bytes } => {
                    signing.push(SigningKey::from_bytes(&bytes).ok_or_else(|| invalid("its signing key isn't one"))?);
                }
                PrivateKey::Supported { algorithm: PrivateAlgorithm::MlKem, bytes } => {
                    let seed = Zeroizing::new(<[u8; 64]>::try_from(&bytes[..]).expect("its length was checked"));
                    let key = EncryptionKey::from_seed(&seed);
                    if encryption.iter().all(|k| k.to_seed() != seed) {
                        encryption.push(key);
                    }
                }
            }
        }
        let signing = signing.pop().filter(|_| signing.is_empty()).ok_or_else(|| invalid("it must have one signing key"))?;
        Ok(AnkhKey { name: name.to_owned(), signing, encryption, relays })
    }

    /// Writes it. Whoever has the text can sign with the key, and read what's encrypted to those that come with it.
    pub fn format(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(format!("{SCHEME}{}?secret=", self.name));
        out.push_str(&PrivateKey::format(PrivateAlgorithm::Falcon, self.signing.to_bytes()));
        for key in &self.encryption {
            out.push_str("&secret=");
            out.push_str(&PrivateKey::format(PrivateAlgorithm::MlKem, &key.to_seed()[..]));
        }
        for relay in &self.relays {
            let relay: String = url::form_urlencoded::byte_serialize(relay.as_bytes()).collect();
            out.push_str("&relay=");
            out.push_str(&relay);
        }
        out
    }

    /// Checks that a key record is the one at its name, and issues this very key (01 §11.2). Its author is whose the
    /// key is. What comes back says whether the key still signs: see [`KeyState::takes`].
    pub fn check(&self, record: &Record) -> Result<KeyState, Error> {
        if record.kind() != SIGNING_KEY || record.slot() != Some(&self.name) {
            return Err(invalid("that isn't its key record"));
        }
        let kind = record.check_kind(&|id| protocol().iter().find(|k| k.id() == id).cloned())?;
        record.verify(&kind, None)?;
        let state = KeyState::of(record).ok_or_else(|| invalid("that isn't its key record"))?;
        if state.public_key != self.signing.public_key() {
            return Err(invalid("its secret isn't of the key that its name is of"));
        }
        Ok(state)
    }

    /// The name of an encryption key of this owner's (01 §4), at which its record is if it's theirs.
    pub fn encryption_name(owner: &str, key: &EncryptionKey) -> String {
        key::name(owner, &key.public_key(), None::<&Value>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some() -> AnkhKey {
        AnkhKey {
            name: cid::of_bytes(b"a"),
            signing: SigningKey::generate(),
            encryption: vec![EncryptionKey::from_seed(&[1; 64]), EncryptionKey::from_seed(&[2; 64])],
            relays: vec!["https://relay.example.com/".into()],
        }
    }

    #[test]
    fn is_the_same_once_read() {
        let key = some();
        let text = key.format();
        assert!(text.starts_with(&format!("ankh-key:{}?secret=uriZ", key.name)));
        assert_eq!(text.matches("&secret=urS").count(), 2);
        let broken = format!(" {}\n {} ", &text[..500], &text[500..]);
        let read = AnkhKey::parse(&broken).unwrap();
        assert_eq!((&read.name, &read.relays), (&key.name, &key.relays));
        assert_eq!(read.signing.to_bytes(), key.signing.to_bytes());
        assert!(read.encryption.iter().map(EncryptionKey::to_seed).eq(key.encryption.iter().map(EncryptionKey::to_seed)));
        assert_eq!(read.format(), text);
    }

    #[test]
    fn says_nothing_of_what_it_refuses() {
        let text = some().format();
        let secret = &text[text.find("uriZ").unwrap()..][..1712];
        for bad in [text.replace(secret, &secret[..1700]), text.replacen("AQEB", "", 1), format!("ankh-secret:{secret}"), secret.to_owned(), format!("{}&secret={secret}", *text)] {
            let Err(refused) = AnkhKey::parse(&bad) else { panic!("it was taken") };
            assert_eq!(refused.code, "invalid");
            assert!(!refused.message.contains(&secret[4..12]));
        }
    }
}
