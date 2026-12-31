//! What an identity's seed gives (01 §10), and what signers derive from its
//! derivation key (13 §3.5, 13 §6.3).
//!
//! Signing keys don't come from it: [`SigningKey::generate`](crate::sign::SigningKey::generate)
//! makes one for each device.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::Error;
use crate::sign::{EncryptionKey, RootKey};

fn hkdf<const N: usize>(secret: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    Hkdf::<Sha256>::new(None, secret).expand(info, &mut out).expect("short enough");
    out
}

/// The identity's root key.
pub fn root_key(seed: &[u8]) -> RootKey {
    RootKey::from_seed(&hkdf(seed, b"ankh/v1/root"))
}

/// Its encryption key number `n`, from 0.
pub fn encryption_key(seed: &[u8], n: u32) -> EncryptionKey {
    EncryptionKey::from_seed(&hkdf(seed, format!("ankh/v1/encryption/{n}").as_bytes()))
}

/// Its derivation key.
pub fn derivation_key(seed: &[u8]) -> [u8; 32] {
    hkdf(seed, b"ankh/v1/derive")
}

/// An app's own secret. The namespace is from the transport, never the app.
pub fn secret(derivation_key: &[u8; 32], namespace: &str, info: &str) -> Result<[u8; 32], Error> {
    if !(1..=256).contains(&info.chars().count()) || info.contains('\0') {
        return Err(Error::invalid("info must be 1 to 256 characters, with no NUL"));
    }
    Ok(hkdf(derivation_key, format!("ankh/v1/derive\0{namespace}\0{info}").as_bytes()))
}

/// The default Nostr key's secret key.
pub fn nostr_secret_key(derivation_key: &[u8; 32]) -> [u8; 32] {
    hkdf(derivation_key, b"ankh/v1/nostr")
}
