//! Key pairs, and signatures of CIDs (05 §4, 05 §6).

use data_encoding::BASE64URL_NOPAD;
use fn_dsa_comm::{CryptoRng, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON, RngCore, RngError, sign_key_size, signature_size, vrfy_key_size};
use fn_dsa_kgen::{KeyPairGenerator as _, KeyPairGenerator512};
use fn_dsa_sign::{SigningKey as _, SigningKey512};
use fn_dsa_vrfy::{VerifyingKey as _, VerifyingKey512};
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

use crate::cid::Cid;
use crate::key::{self, Algorithm, Key};

/// The context of records' signatures.
pub const RECORD: &str = "ankh/v1/record";

/// A public key that's ready to check signatures with, as whoever checks several by one wants it. It may be a root or a
/// signing key; its role is for whoever makes this to check.
#[derive(Clone, Debug)]
pub struct Verifier(Ready);

#[derive(Clone, Debug)]
enum Ready {
    SlhDsa(slh_dsa::VerifyingKey<Sha2_128s>),
    Falcon(Box<VerifyingKey512>),
}

impl Verifier {
    /// Reads a key, as a string. `None` if nothing is signed with one like it.
    pub fn of(key: &str) -> Option<Self> {
        let Key::Supported { algorithm, bytes } = Key::parse(key)? else { return None };
        match algorithm {
            Algorithm::SlhDsa => slh_dsa::VerifyingKey::try_from(&bytes[..]).ok().map(Ready::SlhDsa),
            Algorithm::Falcon => VerifyingKey512::decode(&bytes).map(|key| Ready::Falcon(Box::new(key))),
            Algorithm::MlKem | Algorithm::ChaCha => None,
        }
        .map(Verifier)
    }

    /// Whether `sig`, in base64url, is this key's signature of a CID.
    pub fn verify(&self, sig: &str, cid: &Cid, context: &str) -> bool {
        let Ok(sig) = BASE64URL_NOPAD.decode(sig.as_bytes()) else { return false };
        match &self.0 {
            Ready::SlhDsa(key) => slh_dsa::Signature::try_from(&sig[..]).is_ok_and(|sig| key.try_verify_with_context(cid.as_bytes(), context.as_bytes(), &sig).is_ok()),
            Ready::Falcon(key) => key.verify(&sig, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, &falcon_message(cid, context)),
        }
    }
}

/// Whether `sig`, in base64url, is this key's signature of a CID: see [`Verifier`].
pub fn verify(key: &str, sig: &str, cid: &Cid, context: &str) -> bool {
    Verifier::of(key).is_some_and(|key| key.verify(sig, cid, context))
}

/// Falcon has no context parameter, so it's in what's signed.
fn falcon_message(cid: &Cid, context: &str) -> Vec<u8> {
    [context.as_bytes(), &[0], cid.as_bytes()].concat()
}

/// A root key, which an identity is made of.
pub struct RootKey(slh_dsa::SigningKey<Sha2_128s>);

impl RootKey {
    /// The key made from SK.seed ‖ SK.prf ‖ PK.seed (FIPS 205).
    pub fn from_seed(seed: &[u8; 48]) -> Self {
        RootKey(slh_dsa::SigningKey::slh_keygen_internal(&seed[..16], &seed[16..32], &seed[32..]))
    }

    /// The public key, as a string.
    pub fn public_key(&self) -> String {
        key::format(Algorithm::SlhDsa, &AsRef::<slh_dsa::VerifyingKey<Sha2_128s>>::as_ref(&self.0).to_bytes())
    }

    /// The identity whose root this is.
    pub fn identity(&self) -> String {
        format!("did:key:{}", self.public_key())
    }

    /// Signs a CID, hedged. It takes a good part of a second.
    pub fn sign(&self, cid: &Cid, context: &str) -> Result<String, getrandom::Error> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)?;
        let sig = self.0.try_sign_with_context(cid.as_bytes(), context.as_bytes(), Some(&random)).expect("contexts are short");
        Ok(BASE64URL_NOPAD.encode(&sig.to_bytes()))
    }
}

/// A signing key.
pub struct SigningKey {
    key: Box<SigningKey512>,
    secret: Zeroizing<Vec<u8>>,
}

impl SigningKey {
    /// Makes a new key.
    pub fn generate() -> Self {
        let mut secret = Zeroizing::new(vec![0; sign_key_size(FN_DSA_LOGN_512)]);
        let mut public = [0; vrfy_key_size(FN_DSA_LOGN_512)];
        KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut SystemRandom, &mut secret, &mut public);
        Self::from_bytes(&secret).expect("a key just made")
    }

    /// Reads a private key, from here or any other implementation.
    pub fn from_bytes(secret: &[u8]) -> Option<Self> {
        let key = Box::new(SigningKey512::decode(secret)?);
        Some(SigningKey { key, secret: Zeroizing::new(secret.to_vec()) })
    }

    /// The private key, as Falcon's specification encodes it, which is how to keep it
    /// or move it to other software (05 §5.1). See [`AnkhKey`](crate::ankh_key::AnkhKey) for one as text.
    pub fn to_bytes(&self) -> &[u8] {
        &self.secret
    }

    /// The public key, as a string.
    pub fn public_key(&self) -> String {
        let mut public = [0; vrfy_key_size(FN_DSA_LOGN_512)];
        self.key.to_verifying_key(&mut public);
        key::format(Algorithm::Falcon, &public)
    }

    /// Signs a CID, with a fresh nonce and sampler seed.
    pub fn sign(&mut self, cid: &Cid, context: &str) -> String {
        let mut sig = [0; signature_size(FN_DSA_LOGN_512)];
        self.key.sign(&mut SystemRandom, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, &falcon_message(cid, context), &mut sig);
        BASE64URL_NOPAD.encode(&sig)
    }
}

/// The system's randomness, as fn-dsa takes it. Its calls can't fail, so this
/// panics if the system has none, rather than sign without.
struct SystemRandom;

impl RngCore for SystemRandom {
    fn next_u32(&mut self) -> u32 {
        getrandom::u32().expect("the system has randomness")
    }

    fn next_u64(&mut self) -> u64 {
        getrandom::u64().expect("the system has randomness")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("the system has randomness");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SystemRandom {}

/// An encryption key's pair.
pub struct EncryptionKey(ml_kem::DecapsulationKey1024);

impl EncryptionKey {
    /// The key made from d ‖ z (FIPS 203).
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        EncryptionKey(ml_kem::DecapsulationKey1024::from_seed((*seed).into()))
    }

    /// The vectors' keys, whose seeds aren't given.
    #[cfg(test)]
    #[expect(deprecated)]
    pub(crate) fn from_expanded(bytes: &[u8]) -> Self {
        use ml_kem::ExpandedKeyEncoding as _;
        EncryptionKey(ml_kem::DecapsulationKey1024::from_expanded_bytes(bytes.try_into().unwrap()).unwrap())
    }

    /// What it was made from, d ‖ z, which is how to keep it or move it (05 §5.1).
    pub fn to_seed(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.0.to_seed().expect("it was made from one").into())
    }

    /// The shared secret in what was encapsulated to it. With another key it's another secret, not an error. `None`
    /// if it isn't as long as it must be.
    pub(crate) fn decapsulate(&self, encapsulated: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        use ml_kem::Decapsulate as _;
        Some(Zeroizing::new(self.0.decapsulate(encapsulated.try_into().ok()?).into()))
    }

    /// The public key, as a string.
    pub fn public_key(&self) -> String {
        use ml_kem::KeyExport as _;
        key::format(Algorithm::MlKem, &self.0.encapsulation_key().to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cid;

    fn cid(text: &str) -> Cid {
        Cid::parse(&cid::of_bytes(text.as_bytes())).unwrap()
    }

    /// Only the right signature of the right thing with the right key is good.
    fn check(key: &str, sig: &str) {
        assert!(verify(key, sig, &cid("a"), RECORD));
        assert!(!verify(key, sig, &cid("b"), RECORD));
        assert!(!verify(key, sig, &cid("a"), "ankh/v1/other"));
        assert!(!verify(key, &sig[..sig.len() - 4], &cid("a"), RECORD));
        assert!(!verify(key, &format!("{sig}AAAA"), &cid("a"), RECORD));
        let mut bytes = BASE64URL_NOPAD.decode(sig.as_bytes()).unwrap();
        bytes[100] ^= 1;
        assert!(!verify(key, &BASE64URL_NOPAD.encode(&bytes), &cid("a"), RECORD));
    }

    #[test]
    fn root_keys_sign() {
        let root = RootKey::from_seed(&[7; 48]);
        check(&root.public_key(), &root.sign(&cid("a"), RECORD).unwrap());
    }

    #[test]
    fn signing_keys_sign_and_are_kept() {
        let mut key = SigningKey::generate();
        let sig = key.sign(&cid("a"), RECORD);
        check(&key.public_key(), &sig);
        assert_ne!(sig, key.sign(&cid("a"), RECORD));
        assert!(!verify(&SigningKey::generate().public_key(), &sig, &cid("a"), RECORD));
        assert_eq!(SigningKey::from_bytes(key.to_bytes()).unwrap().public_key(), key.public_key());
    }
}
