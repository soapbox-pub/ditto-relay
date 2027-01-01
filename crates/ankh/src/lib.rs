//! The [Ankh protocol](https://ankh.social), draft 0.
//!
//! References such as `05 §2` are to chapters of its specification.

pub mod ankh_key;
pub mod auth;
pub mod cid;
mod ciphertext;
pub mod derive;
pub mod files;
pub mod filter;
pub mod hashwx;
pub mod json;
pub mod key;
pub mod kind;
pub mod live;
pub mod pattern;
mod percent;
pub mod push;
pub mod query;
pub mod query_url;
pub mod record;
pub mod sealed;
pub mod seed;
pub mod sign;
pub mod signer;
pub mod sync;
pub mod text;
pub mod time;
pub mod uri;
mod varint;

use std::fmt;

/// Why something was refused: one of the protocol's codes (07 §1.6), and a
/// message for people, which is this library's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Error { code, message: message.into() }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Error::new("invalid", message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}
