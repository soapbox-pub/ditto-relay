//! Ankh, served at the same address as Nostr: see `docs/ankh.md`.

pub mod answer;
#[cfg(test)]
mod e2e;
pub mod files;
pub mod http;
pub mod internet;
pub mod keys;
pub mod live;
pub mod push;
pub mod query;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(test)]
mod tests;
