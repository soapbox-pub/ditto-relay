//! Ankh, served at the same host as Nostr: see `docs/ankh.md`.

pub mod answer;
pub mod channels;
pub mod client;
#[cfg(test)]
mod e2e;
pub mod files;
pub mod follows;
pub mod http;
pub mod internet;
pub mod keys;
pub mod listeners;
pub mod live;
pub mod push;
pub mod query;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(test)]
mod tests;

use anyhow::Context;

/// Where the relay is: Ankh's 07 §1.1 and §1.2.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    /// Its URL, an origin and `/`, which names it.
    pub url: String,
    /// Where its endpoints are after that: empty, or like `/ankh`.
    pub path: String,
}

impl Place {
    /// From the config's `public_url`, whose path is where the endpoints
    /// are.
    pub fn parse(public_url: &str) -> anyhow::Result<Place> {
        let url = url::Url::parse(public_url)
            .with_context(|| format!("public_url is no URL: {public_url}"))?;
        let path = url.path().trim_end_matches('/').to_owned();
        let origin = url.origin().ascii_serialization();
        anyhow::ensure!(
            url.as_str() == format!("{origin}{}", url.path()),
            "an Ankh relay's public_url has no user, query or fragment, unlike {public_url}"
        );
        anyhow::ensure!(
            ankh::uri::is_base_path(&path),
            "the path of an Ankh relay's public_url has only letters, digits and -._~ between its slashes, unlike {public_url}"
        );
        Ok(Place {
            url: format!("{origin}/"),
            path,
        })
    }

    pub fn origin(&self) -> &str {
        self.url.trim_end_matches('/')
    }

    /// Its base URL, which the paths of its endpoints come after.
    pub fn base(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    /// Whether it can be on Nostr too: a Nostr relay's URL, as Ankh's
    /// clients work it out, has no path (07 §5.2).
    pub fn is_on_nostr(&self) -> bool {
        self.path.is_empty()
    }
}
