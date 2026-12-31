//! Push notifications (13): what may be registered, and the requests that carry them.

use std::collections::BTreeMap;

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Key, Nonce};
use data_encoding::BASE64URL_NOPAD;
use hkdf::Hkdf;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

use crate::json::{Object, Value};
use crate::query::{Limits, Query};
use crate::{Error, cid, uri};

/// How long the body of every push is (13 §3.2).
pub const BODY: usize = 2800;
/// The longest message that fits one (13 §3.3).
pub const MAX_MESSAGE: usize = BODY - 103;
/// How long push services keep one, in seconds.
pub const TTL: u32 = 3 * 24 * 60 * 60;

const MAX_URL: usize = 2048;

/// Where to push, and the keys to do it with (13 §2).
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub url: String,
    public: PublicKey,
    auth: [u8; 16],
    vapid: [u8; 32],
}

impl std::fmt::Debug for Target {
    /// Whoever has it all can push to the device.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Target({})", self.host())
    }
}

/// A request to register (13 §1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub name: String,
    pub target: Target,
    /// Its queries, by name.
    pub queries: BTreeMap<String, Query>,
}

fn invalid(why: &str) -> Error {
    Error::invalid(why)
}

/// The members of an object that has these and no others.
fn only<'a>(value: Option<&'a Value>, what: &str, members: &[&str]) -> Result<&'a Object, Error> {
    let object = value.and_then(Value::as_object).ok_or_else(|| Error::invalid(format!("{what} must be an object")))?;
    if object.len() == members.len() && members.iter().all(|m| object.contains_key(*m)) {
        Ok(object)
    } else {
        Err(Error::invalid(format!("{what} has {}, and nothing else", members.join(", "))))
    }
}

impl Registration {
    pub fn parse(value: &Value, limits: &Limits, max_queries: usize) -> Result<Self, Error> {
        let registration = only(Some(value), "a registration", &["name", "target", "queries"])?;
        let name = registration["name"].as_str().filter(|n| (1..=100).contains(&n.chars().count())).ok_or_else(|| invalid("name has 1 to 100 characters"))?;
        let target = Target::parse(registration.get("target"))?;
        let mut queries = BTreeMap::new();
        for (name, value) in registration["queries"].as_object().filter(|q| !q.is_empty()).ok_or_else(|| invalid("queries has one at least"))? {
            if !(1..=32).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err(invalid("a query's name is 1 to 32 letters, digits, - and _"));
            }
            if !value.as_object().is_some_and(|q| q.keys().all(|k| k == "where" || k == "accept")) {
                return Err(invalid("a query here has where, and may have accept"));
            }
            queries.insert(name.clone(), Query::parse(value, limits)?);
        }
        if queries.len() > max_queries {
            return Err(Error::new("unsupported", format!("more than {max_queries} queries")));
        }
        Ok(Registration { name: name.to_owned(), target, queries })
    }

    /// Its id, the same on every relay.
    pub fn id(&self) -> String {
        cid::of_bytes(self.target.url.as_bytes())
    }
}

impl Target {
    fn parse(value: Option<&Value>) -> Result<Self, Error> {
        let target = only(value, "target", &["url", "p256dh", "auth", "vapid"])?;
        let url = target["url"].as_str().unwrap_or_default();
        let right = uri::parse_url(url).is_some_and(|u| u.scheme() == "https" && u.username().is_empty() && u.password().is_none() && u.fragment().is_none());
        if !right || url.chars().count() > MAX_URL {
            return Err(invalid("target.url must be an https URL without user info or fragment, of at most 2,048 characters"));
        }
        let bytes = |name: &str| target[name].as_str().and_then(|s| BASE64URL_NOPAD.decode(s.as_bytes()).ok()).unwrap_or_default();
        let public = Some(bytes("p256dh")).filter(|b| b.len() == 65).and_then(|b| PublicKey::from_sec1_bytes(&b).ok());
        let public = public.ok_or_else(|| invalid("target.p256dh must be an uncompressed P-256 point"))?;
        let auth = bytes("auth").try_into().map_err(|_| invalid("target.auth must be 16 bytes"))?;
        let vapid = bytes("vapid").try_into().ok().filter(|b: &[u8; 32]| SecretKey::from_slice(b).is_ok());
        Ok(Target { url: url.to_owned(), public, auth, vapid: vapid.ok_or_else(|| invalid("target.vapid must be a P-256 scalar"))? })
    }

    /// The host of its URL, with its port if it has one, which is all of it that others see (13 §1.2).
    pub fn host(&self) -> &str {
        let rest = self.url.strip_prefix("https://").unwrap_or_default();
        rest.split(['/', '?']).next().unwrap_or_default()
    }

    /// The body of a push with this message (13 §3.2).
    pub fn encrypt(&self, message: &[u8]) -> Vec<u8> {
        let mut salt = [0; 16];
        let mut secret = [0; 32];
        loop {
            getrandom::fill(&mut salt).expect("the system has randomness");
            getrandom::fill(&mut secret).expect("the system has randomness");
            if let Ok(secret) = SecretKey::from_slice(&secret) {
                return self.encrypt_with(message, &secret, &salt);
            }
        }
    }

    /// As RFC 8291 and RFC 8188 say, in one record that padding fills.
    fn encrypt_with(&self, message: &[u8], secret: &SecretKey, salt: &[u8; 16]) -> Vec<u8> {
        assert!(message.len() <= MAX_MESSAGE, "a message over what fits");
        let (cipher, nonce) = self.cipher(secret, salt);
        let own = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        let mut plain = message.to_vec();
        plain.push(2);
        plain.resize(MAX_MESSAGE + 1, 0);
        let sealed = cipher.encrypt(&nonce, &plain[..]).expect("it's short");
        [&salt[..], &4096_u32.to_be_bytes(), &[own.len() as u8], &own, &sealed].concat()
    }

    fn cipher(&self, secret: &SecretKey, salt: &[u8; 16]) -> (Aes128Gcm, Nonce<U12>) {
        let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), self.public.as_affine());
        let own = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        let mut key = [0; 32];
        let info = [b"WebPush: info\0", self.public.to_sec1_point(false).as_bytes(), &own].concat();
        expand(&self.auth, shared.raw_secret_bytes(), &info, &mut key);
        let (mut content, mut nonce) = ([0; 16], [0; 12]);
        expand(salt, &key, b"Content-Encoding: aes128gcm\0", &mut content);
        expand(salt, &key, b"Content-Encoding: nonce\0", &mut nonce);
        (Aes128Gcm::new(&Key::<Aes128Gcm>::from(content)), Nonce::from(nonce))
    }

    /// The `Authorization` of a push (RFC 8292). `sub` is how to reach the relay, and `expires` seconds since 1970.
    pub fn authorization(&self, sub: &str, expires: i64) -> String {
        let key = SigningKey::from_slice(&self.vapid).expect("it was checked");
        let origin = format!("https://{}", self.host());
        let claims = Value::from([("aud", origin.into()), ("exp", expires.into()), ("sub", sub.into())]).canonical();
        let header = BASE64URL_NOPAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let token = format!("{header}.{}", BASE64URL_NOPAD.encode(claims.as_bytes()));
        let sig: Signature = key.sign(token.as_bytes());
        let public = key.verifying_key().to_sec1_point(false);
        format!("vapid t={token}.{}, k={}", BASE64URL_NOPAD.encode(&sig.to_bytes()), BASE64URL_NOPAD.encode(public.as_bytes()))
    }
}

fn expand(salt: &[u8], secret: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), secret).expand(info, out).expect("it's short");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn its_test_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/push.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let limits = Limits::default();
        for c in v["registrations"].as_array().unwrap() {
            let got = Registration::parse(&Value::parse(&c["registration"].to_string()).unwrap(), &limits, 10).map(|r| r.id());
            let got = got.map_err(|e| e.code);
            match c["expected"]["error"].as_str() {
                Some(code) => assert_eq!(got, Err(code), "{}", c["name"]),
                None => assert_eq!(got.as_deref(), Ok(c["expected"]["id"].as_str().unwrap()), "{}", c["name"]),
            }
        }
        let target = Target::parse(Some(&Value::parse(&v["target"].to_string()).unwrap())).unwrap();
        let hex = |v: &serde_json::Value| data_encoding::HEXLOWER.decode(v.as_str().unwrap().as_bytes()).unwrap();
        for p in v["pushes"].as_array().unwrap() {
            let secret = SecretKey::from_slice(&hex(&p["senderKeyHex"])).unwrap();
            let salt = hex(&p["saltHex"]).try_into().unwrap();
            let body = BASE64URL_NOPAD.decode(p["body"].as_str().unwrap().as_bytes()).unwrap();
            let (cipher, nonce) = target.cipher(&secret, &salt);
            let plain = cipher.decrypt(&nonce, &body[86..]).unwrap();
            let end = plain.iter().rposition(|b| *b != 0).unwrap();
            assert_eq!(plain[end], 2);
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&plain[..end]).unwrap(), p["message"], "{}", p["name"]);
            assert!(target.encrypt_with(&plain[..end], &secret, &salt) == body, "{}", p["name"]);
        }
        // Its signature may be another, as that of the vectors isn't said to be as RFC 6979 makes them.
        let a = &v["authorization"];
        let header = a["header"].as_str().unwrap();
        let ours = target.authorization(a["sub"].as_str().unwrap(), 1_785_108_800);
        let unsigned = |h: &str| h.rsplit_once('.').unwrap().0.to_owned();
        let key = |h: &str| h.rsplit_once("k=").unwrap().1.to_owned();
        assert_eq!((unsigned(&ours), key(&ours)), (unsigned(header), key(header)));
        assert_eq!(target.encrypt(b"{}").len(), BODY);
    }
}
