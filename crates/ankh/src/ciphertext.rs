//! What ciphertexts are, as far as anyone can tell without opening them (06 §2).

use data_encoding::BASE64URL_NOPAD;

use crate::key::Algorithm;
use crate::varint;

/// The fewest bytes of a ciphertext of the type this version supports: its type, a salt, one byte and a tag.
const MIN: usize = 3 + 24 + 1 + 16;
/// The fewest of something sealed, with what ML-KEM-1024 encapsulated in place of the salt.
const MIN_SEALED: usize = 3 + 1568 + 1 + 16;

fn check(text: &str, min: usize) -> bool {
    let Ok(bytes) = BASE64URL_NOPAD.decode(text.as_bytes()) else { return false };
    let Some((code, rest)) = varint::decode(&bytes) else { return false };
    let of_keys = [Algorithm::SlhDsa, Algorithm::Falcon, Algorithm::MlKem].iter().any(|a| a.code() == code);
    !rest.is_empty() && !of_keys && (code != Algorithm::ChaCha.code() || bytes.len() >= min)
}

/// Whether this is a well-formed ciphertext, of any type.
pub fn is_well_formed(text: &str) -> bool {
    check(text, MIN)
}

/// Whether this can be what an `encrypted` or `sealed` field holds (03 §5.19).
pub fn is_sealed(text: &str) -> bool {
    check(text, MIN_SEALED)
}
