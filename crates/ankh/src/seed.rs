//! An identity's seed, and the text people keep it as, `ankh-secret:` (01 §10).

use data_encoding::BASE64URL_NOPAD;
use zeroize::Zeroizing;

use crate::{Error, cid};

const SCHEME: &str = "ankh-secret:";
const SEED: usize = 24;
const CHECK: usize = 3;

/// A whole identity: whoever has it is its owner, for good.
pub struct Seed(Zeroizing<[u8; SEED]>);

impl Seed {
    /// Makes a new one.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut seed = Zeroizing::new([0; SEED]);
        getrandom::fill(&mut seed[..])?;
        Ok(Seed(seed))
    }

    pub fn from_bytes(bytes: [u8; SEED]) -> Self {
        Seed(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SEED] {
        &self.0
    }

    /// Reads one as someone types or pastes it: with white space in it, or without `ankh-secret:`. No error has any
    /// of it in its message.
    pub fn parse(typed: &str) -> Result<Self, Error> {
        let bad = || Error::invalid("ankh-secret: that isn't an identity's secret, or it was mistyped");
        let text: Zeroizing<String> = Zeroizing::new(typed.split_whitespace().collect());
        let all = Zeroizing::new(BASE64URL_NOPAD.decode(text.strip_prefix(SCHEME).unwrap_or(&text).as_bytes()).map_err(|_| bad())?);
        let (seed, check) = all.split_at_checked(SEED).ok_or_else(bad)?;
        let seed = Seed(Zeroizing::new(seed.try_into().map_err(|_| bad())?));
        if check == seed.check() { Ok(seed) } else { Err(bad()) }
    }

    /// Writes it, to show its owner or save for them.
    pub fn format(&self) -> Zeroizing<String> {
        let all = Zeroizing::new([&self.0[..], &self.check()].concat());
        let mut out = Zeroizing::new(String::with_capacity(SCHEME.len() + BASE64URL_NOPAD.encode_len(all.len())));
        out.push_str(SCHEME);
        BASE64URL_NOPAD.encode_append(&all, &mut out);
        out
    }

    fn check(&self) -> [u8; CHECK] {
        let hash = cid::hash(&Zeroizing::new([b"ankh/v1/seed", &self.0[..]].concat()));
        [hash[0], hash[1], hash[2]]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_mistyped() {
        let text = Seed::from_bytes([7; SEED]).format();
        assert!(Seed::parse(&text).is_ok());
        let wrong = if text.ends_with('A') { "B" } else { "A" };
        for bad in ["", "ankh-secret:", &text[..47], &format!("{}A", *text), &format!("{}{wrong}", &text[..47]), &format!("ankh-key:{}", &text[12..])] {
            assert_eq!(Seed::parse(bad).err().map(|e| e.code), Some("invalid"), "{bad}");
        }
    }
}
