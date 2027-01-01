//! The configuration file: TOML, from the path `--config` names, or else the
//! first of `$XDG_CONFIG_HOME/ditto-relay/ditto-relay.toml`
//! (`~/.config/...`) and [`SYSTEM_PATH`] that exists. A file `--config`
//! names has to exist, since naming it meant something.
//!
//! `ditto-relay.example.toml` lists every key with its default. Only `url`
//! is required.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use serde::Deserialize;

use crate::ankh::rules::{MAX_RECORD_BYTES, Rule, Rules};
use crate::event::decode_hex;
use crate::{facets, landing, search};

/// Where a system-wide relay's configuration is.
pub const SYSTEM_PATH: &str = "/etc/ditto-relay/ditto-relay.toml";
/// `data_dir` when the file doesn't say, for root.
const SYSTEM_DATA_DIR: &str = "/var/lib/ditto-relay";
/// `log` when the file doesn't say. Arti narrates its routine at info, and
/// warns of each failure of an onion service's that it retries, of which a
/// working service has dozens an hour; the relay says itself when Tor is up,
/// and when the onion has been unreachable for long.
const DEFAULT_LOG: &str =
    "info,tantivy=warn,arti_client=warn,tor_=warn,tor_hsservice=error,tor_circmgr::hspool=error";

/// The relay's configuration, resolved and validated.
#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    /// Where to serve metrics, apart from clients. None turns them off.
    pub metrics_bind: Option<String>,
    pub db_path: PathBuf,
    /// LMDB map size in bytes. This is virtual address space, not disk usage.
    pub map_size: usize,
    /// The relay's own URL, which NIP-42 authentication and NIP-62 requests
    /// to vanish name it by.
    pub url: String,
    /// Where the relay is reached over HTTP(S), which its icon and banner
    /// are linked from.
    pub public_url: String,
    pub name: String,
    pub description: String,
    /// The operator's pubkey, for NIP-11.
    pub pubkey: Option<String>,
    /// How to reach the operator, for NIP-11.
    pub contact: Option<String>,
    /// The URL of the relay software's homepage, for NIP-11.
    pub software: Option<String>,
    pub icon: Image,
    pub banner: Image,
    /// Where the relay's own key is kept, which signs the NIP-85 assertions
    /// it serves and the trends it labels. Made if it's missing.
    pub secret_key_file: PathBuf,
    /// Whether NIP-85 assertions are served.
    pub nip85: bool,
    /// How many seconds apart trends are labeled. 0 turns them off.
    pub trends_interval: u64,
    /// How many seconds a trend label is kept.
    pub trends_expiration: u32,
    pub max_message_size: usize,
    /// The most subscriptions a connection may have open, syncs it may have
    /// open, and COUNTs it may have waiting to be made, each.
    pub max_subscriptions: usize,
    pub max_filters: usize,
    pub max_subid_length: usize,
    pub default_limit: u64,
    pub max_limit: u64,
    /// The most values one field of a filter may list.
    pub max_filter_values: usize,
    /// Reject events with `created_at` further than this many seconds in the future.
    pub max_future_seconds: u64,
    /// How fast a client's allowance for REQ results refills, in bytes a
    /// second: past it, its REQs wait. 0 turns the allowance off.
    pub req_bytes_per_second: u64,
    /// How much a client may download before its REQs wait.
    pub req_burst_bytes: u64,
    /// The longest a REQ is held for its client's allowance: one that would
    /// wait longer is refused as rate-limited instead.
    pub req_max_wait_seconds: u64,
    /// Clients with no allowance: addresses, address ranges, and pubkeys
    /// once they've authenticated.
    pub req_exempt: Vec<Exempt>,
    /// Tags with longer names than a letter to index, so filter by.
    pub indexed_tags: Vec<String>,
    /// Whether replaceable and addressable events keep the versions they
    /// replace, fetchable by id or by address.
    pub history: bool,
    /// Kinds whose old versions aren't kept.
    pub history_excluded_kinds: Vec<u16>,
    /// The most versions of an address kept, current included.
    pub history_max_versions: usize,
    /// Kinds only parties to an event may read, once they've authenticated
    /// (NIP-42): its author, or a pubkey it tags. None by default.
    pub auth_kinds: Vec<u16>,
    /// Whether NIP-50 search is on.
    pub search: bool,
    pub search_path: PathBuf,
    /// Kinds whose text isn't searchable, since it isn't text. Autocomplete
    /// covers every kind.
    pub search_excluded_kinds: Vec<u16>,
    /// How often, at most, new events become searchable.
    pub search_commit_ms: u64,
    /// Hashtags that mark media as adult, for the `nsfw:` search extension.
    pub nsfw_hashtags: Vec<String>,
    /// Whether NIP-77 negentropy syncing is on.
    pub negentropy: bool,
    /// The most events one sync may cover, and a connection's open syncs
    /// together.
    pub negentropy_max_events: usize,
    /// Whom the web of trust is rooted at. None turns it off.
    pub wot_seeds: Vec<[u8; 32]>,
    /// How likely trust is to pass along a follow rather than stop.
    pub wot_damping: f64,
    /// How many people's worth of trust weighs fully.
    pub wot_full_trust: u64,
    /// The least weight counted; less is 0.
    pub wot_min_weight: f64,
    /// About how many follows to push trust along, or targets to rescore,
    /// per turn of the writer.
    pub wot_budget: usize,
    /// How many seconds it takes `sort:hot` to halve an event's worth.
    pub hot_half_life: u32,
    /// How far an engager's weight must move before what they've engaged
    /// with is rescored.
    pub rank_step: f64,
    /// A strfry write policy plugin's command, run with `sh -c`.
    pub write_policy_plugin: Option<String>,
    /// How long the plugin may take to answer before it's restarted.
    pub write_policy_timeout_seconds: u64,
    /// The header a reverse proxy puts the client's IP in, such as
    /// `x-real-ip` or `x-forwarded-for`.
    pub real_ip_header: Option<String>,
    /// What to log, as `tracing_subscriber`'s `EnvFilter` directives.
    pub log: String,
    /// Serving HTTPS itself, with a certificate it gets over ACME. None
    /// leaves TLS to a reverse proxy.
    pub tls: Option<Tls>,
    /// Serving the relay as a Tor onion service too. None turns it off.
    pub tor: Option<Tor>,
    /// Being an Ankh relay too, at the same host. None turns it off.
    pub ankh: Option<Ankh>,
}

/// A client let off the REQ allowance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exempt {
    /// Addresses whose first `prefix` bits are `net`'s.
    Net { net: IpAddr, prefix: u8 },
    /// A pubkey, once a connection has authenticated as it.
    Pubkey([u8; 32]),
}

impl Exempt {
    /// An address (`127.0.0.1`), a range (`10.0.0.0/8`, `2001:db8::/32`),
    /// or a pubkey in 64 lowercase hex.
    fn parse(text: &str) -> anyhow::Result<Self> {
        if let Some(pubkey) = decode_hex::<32>(text) {
            return Ok(Exempt::Pubkey(pubkey));
        }
        let (addr, prefix) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let net: IpAddr = addr.parse().with_context(|| {
            format!("req_exempt: {text:?} is not an address, a range, or a pubkey in hex")
        })?;
        let bits = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= bits)
                .with_context(|| format!("req_exempt: {text:?} has a bad prefix length"))?,
            None => bits,
        };
        Ok(Exempt::Net { net, prefix })
    }

    /// Whether `ip` is among the addresses. An IPv4 address mapped into
    /// IPv6 is taken as the IPv4 address it is.
    pub fn covers(&self, ip: IpAddr) -> bool {
        let Exempt::Net { net, prefix } = *self else {
            return false;
        };
        let ip = ip.to_canonical();
        let mask = |bits: u32, width: u32| match bits {
            0 => 0u128,
            bits => u128::MAX << (width - bits),
        };
        match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = mask(prefix.into(), 32) as u32;
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = mask(prefix.into(), 128);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Exempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exempt::Net { net, prefix } if *prefix == if net.is_ipv4() { 32 } else { 128 } => {
                write!(f, "{net}")
            }
            Exempt::Net { net, prefix } => write!(f, "{net}/{prefix}"),
            Exempt::Pubkey(pubkey) => write!(f, "{}", hex::encode(pubkey)),
        }
    }
}

/// An image NIP-11 links to, as the icon or the banner.
#[derive(Debug, Clone, PartialEq)]
pub enum Image {
    /// The relay's own, linked wherever the relay is reached.
    Builtin,
    Url(String),
    None,
}

impl Image {
    /// From the key `name`'s value: unset is the relay's own, and "" none.
    fn from_file(value: Option<String>, name: &str) -> anyhow::Result<Self> {
        match value {
            None => Ok(Image::Builtin),
            Some(url) if url.is_empty() => Ok(Image::None),
            Some(url) => Ok(Image::Url(http_url(url, name)?)),
        }
    }
}

/// `url`, if it's an http or https URL, as the key `name` has to be.
fn http_url(url: String, name: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        url.starts_with("http://") || url.starts_with("https://"),
        "{name} must be an http or https URL"
    );
    Ok(url)
}

/// Serving HTTPS on `bind`, with a certificate for `public_url`'s domain
/// from an ACME CA: see [`crate::tls`].
#[derive(Debug, Clone)]
pub struct Tls {
    /// The domain the certificate is for.
    pub domain: String,
    /// Where the ACME account and the certificate are kept.
    pub dir: PathBuf,
    /// An address the CA may write to about the certificate.
    pub email: Option<String>,
    /// The URL of the CA's ACME directory.
    pub directory: String,
    /// Where plain HTTP is redirected to HTTPS, and HTTP-01 challenges are
    /// answered. None turns it off, leaving only TLS-ALPN-01.
    pub http_bind: Option<String>,
}

/// Let's Encrypt's ACME directory.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Serving the relay as a Tor onion service, with Tor built in: see
/// [`crate::tor`].
#[derive(Debug, Clone)]
pub struct Tor {
    /// Where Tor keeps its state and its cache.
    pub dir: PathBuf,
    /// The onion's secret key, as C Tor keeps it. Made if it's missing.
    pub key_file: PathBuf,
    /// The port the onion answers on.
    pub port: u16,
    /// Whether the landing page, over HTTPS, names the onion in an
    /// `Onion-Location` header, which Tor Browser offers to go to.
    pub onion_location: bool,
    pub client: arti_client::config::TorClientConfig,
    pub service: arti_client::config::onion_service::OnionServiceConfig,
    /// `[tor.arti]` and `[tor.service]` as written, to show.
    pub arti_table: toml::Table,
    pub service_table: toml::Table,
}

/// Being an Ankh relay too, at `public_url`'s host: see [`crate::ankh`].
#[derive(Debug, Clone)]
pub struct Ankh {
    /// Where its records are kept, apart from Nostr's events.
    pub dir: PathBuf,
    /// Which records it takes, and what for.
    pub rules: Rules,
    /// The live queries a client may have open.
    pub max_subscriptions: usize,
    /// Where people's files are, and what it takes of them, if it does.
    pub files_dir: PathBuf,
    pub files: Option<crate::ankh::files::Settings>,
    /// How it gets what those whom its users follow publish, if it does.
    pub follows: Option<crate::ankh::follows::Settings>,
    /// How much its live channels take, if it has any.
    pub live: Option<crate::ankh::channels::Settings>,
    /// The `[[ankh.rules]]` as written, or the one there is without them,
    /// to show.
    pub rules_table: Vec<toml::Table>,
}

/// The work that `[ankh] work` asks for unless told otherwise: what a phone
/// does in a blink, and a flood of records doesn't.
const ANKH_WORK: u8 = 8;

/// The file as written. Every key is optional but `url`, and a key the
/// relay doesn't know is refused rather than ignored, since it's a typo.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    bind: Option<String>,
    metrics_bind: Option<String>,
    data_dir: Option<PathBuf>,
    map_size: Option<usize>,
    /// No longer used: the store is never flushed a commit at a time, and
    /// survives a crash of the machine by its checkpoints. Accepted, so a
    /// file that still sets it loads.
    #[serde(rename = "lmdb_sync")]
    _lmdb_sync: Option<serde::de::IgnoredAny>,
    url: Option<String>,
    public_url: Option<String>,
    name: Option<String>,
    description: Option<String>,
    pubkey: Option<String>,
    contact: Option<String>,
    software: Option<String>,
    icon: Option<String>,
    banner: Option<String>,
    secret_key_file: Option<PathBuf>,
    nip85: Option<bool>,
    trends_interval: Option<u64>,
    trends_expiration: Option<u32>,
    max_message_size: Option<usize>,
    max_subscriptions: Option<usize>,
    max_filters: Option<usize>,
    max_subid_length: Option<usize>,
    default_limit: Option<u64>,
    max_limit: Option<u64>,
    max_filter_values: Option<usize>,
    max_future_seconds: Option<u64>,
    req_bytes_per_second: Option<u64>,
    req_burst_bytes: Option<u64>,
    req_max_wait_seconds: Option<u64>,
    req_exempt: Option<Vec<String>>,
    indexed_tags: Option<Vec<String>>,
    history: Option<bool>,
    history_excluded_kinds: Option<Vec<u16>>,
    history_max_versions: Option<usize>,
    auth_kinds: Option<Vec<u16>>,
    search: Option<bool>,
    search_excluded_kinds: Option<Vec<u16>>,
    search_commit_ms: Option<u64>,
    nsfw_hashtags: Option<Vec<String>>,
    negentropy: Option<bool>,
    negentropy_max_events: Option<usize>,
    wot_seeds: Option<Vec<String>>,
    wot_damping: Option<f64>,
    wot_full_trust: Option<u64>,
    wot_min_weight: Option<f64>,
    wot_budget: Option<usize>,
    hot_half_life: Option<u32>,
    rank_step: Option<f64>,
    write_policy_plugin: Option<String>,
    write_policy_timeout_seconds: Option<u64>,
    real_ip_header: Option<String>,
    log: Option<String>,
    tls: Option<TlsFile>,
    tor: Option<TorFile>,
    ankh: Option<AnkhFile>,
}

/// The `[ankh]` table as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnkhFile {
    enabled: Option<bool>,
    dir: Option<PathBuf>,
    work: Option<u8>,
    auth_work: Option<u8>,
    max_subscriptions: Option<usize>,
    rules: Option<Vec<AnkhRuleFile>>,
    files: Option<AnkhFilesFile>,
    follows: Option<AnkhFollowsFile>,
    live: Option<AnkhLiveFile>,
}

/// The `[ankh.live]` table as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnkhLiveFile {
    enabled: Option<bool>,
    max_people: Option<usize>,
    max_bits_per_second: Option<u64>,
    max_total_bits_per_second: Option<u64>,
    max_minutes: Option<u64>,
    max_channels: Option<usize>,
    max_buffered: Option<usize>,
    authors: Option<Vec<String>>,
}

impl AnkhLiveFile {
    /// The settings, for those that the rules let in to open channels unless
    /// it says who may.
    fn resolve(
        self,
        let_in: Option<HashSet<String>>,
    ) -> anyhow::Result<crate::ankh::channels::Settings> {
        let given = crate::ankh::channels::Settings::default();
        let live = crate::ankh::channels::Settings {
            max_people: self.max_people.unwrap_or(given.max_people),
            max_bits_per_second: self
                .max_bits_per_second
                .unwrap_or(given.max_bits_per_second),
            max_total_bits_per_second: self.max_total_bits_per_second,
            lasts: self
                .max_minutes
                .map_or(given.lasts, |m| Duration::from_secs(m.saturating_mul(60))),
            max_channels: self.max_channels.unwrap_or(given.max_channels),
            max_buffered: self.max_buffered.unwrap_or(given.max_buffered),
            authors: match self.authors {
                Some(authors) => Some(identities(authors)?),
                None => let_in,
            },
            ..given
        };
        let most = crate::ankh::channels::MAX_PEOPLE;
        anyhow::ensure!(
            (2..=most).contains(&live.max_people),
            "max_people must be from 2 to {most}"
        );
        let total = live.max_total_bits_per_second;
        for (name, value, most) in [
            ("max_bits_per_second", live.max_bits_per_second, 1 << 40),
            ("max_total_bits_per_second", total.unwrap_or(1), 1 << 40),
            ("max_minutes", live.minutes(), 525_600),
            ("max_channels", live.max_channels as u64, 1_000_000),
        ] {
            anyhow::ensure!(
                (1..=most).contains(&value),
                "{name} must be from 1 to {most}"
            );
        }
        // Less would leave no room for two of the largest messages.
        anyhow::ensure!(
            live.max_buffered >= 16 << 20,
            "max_buffered must be at least {}",
            16 << 20
        );
        Ok(live)
    }
}

/// The `[ankh.follows]` table as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnkhFollowsFile {
    enabled: Option<bool>,
    users: Option<Vec<String>>,
    max: Option<usize>,
    keep: Option<Days>,
    by: Option<Vec<AnkhByFile>>,
}

/// A number of days, or `"forever"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum Days {
    Number(i64),
    Word(String),
}

/// One of `[[ankh.follows.by]]` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnkhByFile {
    from: toml::Table,
    select: String,
}

impl AnkhFollowsFile {
    /// The settings, for the users that the rules let in unless it says.
    fn resolve(
        self,
        let_in: Option<HashSet<String>>,
    ) -> anyhow::Result<crate::ankh::follows::Settings> {
        let given = crate::ankh::follows::Settings::default();
        let by = match self.by {
            None => given.by,
            Some(by) => by
                .into_iter()
                .map(|by| {
                    let text = serde_json::to_string(&by.from)?;
                    let from = match ankh::json::Value::parse(&text) {
                        Ok(ankh::json::Value::Object(from)) => from,
                        _ => bail!("by: from isn't a filter"),
                    };
                    crate::ankh::follows::By::new(from, &by.select)
                        .map_err(|e| anyhow!("by: {}", e.message))
                })
                .collect::<anyhow::Result<_>>()?,
        };
        let max = self.max.unwrap_or(given.max);
        let keep = match self.keep {
            None => given.keep,
            Some(Days::Number(days)) if (1..=36_500).contains(&days) => Some(days),
            Some(Days::Word(word)) if word == "forever" => None,
            Some(_) => bail!("keep is a number of days, or \"forever\""),
        };
        anyhow::ensure!(
            !by.is_empty(),
            "by says whom a user follows, at least one way"
        );
        anyhow::ensure!((1..=1_000_000).contains(&max), "max is at least 1");
        Ok(crate::ankh::follows::Settings {
            by,
            max,
            keep,
            users: match self.users {
                Some(users) => Some(identities(users)?),
                None => let_in,
            },
        })
    }
}

/// The `[ankh.files]` table as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnkhFilesFile {
    enabled: Option<bool>,
    dir: Option<PathBuf>,
    max_bytes: Option<u64>,
    types: Option<Vec<String>>,
    authors: Option<Vec<String>>,
    quota: Option<u64>,
    fetch: Option<bool>,
}

/// The largest file an Ankh relay takes unless told otherwise: 100 MiB.
const ANKH_FILE_BYTES: u64 = 100 << 20;

/// These, if each is an identity of Ankh's.
fn identities(authors: Vec<String>) -> anyhow::Result<HashSet<String>> {
    let is_one = |a: &str| ankh::key::Identity::parse(a).is_some_and(|i| i.is_supported());
    if let Some(bad) = authors.iter().find(|a| !is_one(a)) {
        bail!("authors: {bad:?} is not a DID");
    }
    Ok(authors.into_iter().collect())
}

/// One of `[[ankh.rules]]` as written.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnkhRuleFile {
    #[serde(rename = "where")]
    filter: Option<toml::Table>,
    work: Option<u8>,
    authors: Option<Vec<String>>,
    max_bytes: Option<usize>,
}

impl AnkhRuleFile {
    /// The rule, for which `work` is asked if it doesn't say.
    fn resolve(self, work: u8) -> anyhow::Result<(Rule, toml::Table)> {
        let filter = self.filter.unwrap_or_default();
        let text = serde_json::to_string(&filter)?;
        let given = ankh::json::Value::parse(&text).map_err(|e| anyhow!("where: {}", e.message))?;
        let mut rule = Rule::new(given).map_err(|e| anyhow!("where: {}", e.message))?;
        rule.work = i64::from(self.work.unwrap_or(work));
        rule.max_bytes = self.max_bytes.unwrap_or(MAX_RECORD_BYTES);
        let mut table = toml::Table::new();
        table.insert("where".into(), filter.into());
        table.insert("work".into(), rule.work.into());
        table.insert("max_bytes".into(), i64::try_from(rule.max_bytes)?.into());
        if let Some(authors) = self.authors {
            table.insert("authors".into(), authors.clone().into());
            rule.authors = Some(identities(authors)?);
        }
        Ok((rule, table))
    }
}

/// The `[tls]` table as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsFile {
    enabled: Option<bool>,
    dir: Option<PathBuf>,
    email: Option<String>,
    directory: Option<String>,
    http_bind: Option<String>,
}

/// The `[tor]` table as written. `arti` and `service` are Arti's own
/// settings, which it checks.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TorFile {
    enabled: Option<bool>,
    dir: Option<PathBuf>,
    key_file: Option<PathBuf>,
    port: Option<u16>,
    onion_location: Option<bool>,
    arti: Option<toml::Table>,
    service: Option<toml::Table>,
}

/// What the defaults depend on, read once so that tests can supply their own.
#[derive(Clone, Debug, Default)]
pub struct Environment {
    pub root: bool,
    pub home: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
}

impl Environment {
    pub fn current() -> Environment {
        // The XDG spec has relative values ignored, and an empty one is unset.
        let absolute = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        Environment {
            // SAFETY: geteuid has no preconditions and cannot fail.
            root: unsafe { libc::geteuid() } == 0,
            home: absolute("HOME"),
            xdg_config_home: absolute("XDG_CONFIG_HOME"),
            xdg_data_home: absolute("XDG_DATA_HOME"),
        }
    }

    /// The files looked for when `--config` names none, in the order tried.
    pub fn config_candidates(&self) -> Vec<PathBuf> {
        let user = self
            .xdg_config_home
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".config")));
        user.map(|dir| dir.join("ditto-relay/ditto-relay.toml"))
            .into_iter()
            .chain([PathBuf::from(SYSTEM_PATH)])
            .collect()
    }

    fn default_data_dir(&self) -> anyhow::Result<PathBuf> {
        if self.root {
            return Ok(PathBuf::from(SYSTEM_DATA_DIR));
        }
        match self
            .xdg_data_home
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".local/share")))
        {
            Some(dir) => Ok(dir.join("ditto-relay")),
            None => bail!(
                "neither HOME nor XDG_DATA_HOME is set, so there's no default place to keep data; set data_dir"
            ),
        }
    }
}

impl Config {
    /// Read the file `path` names, or else the first of the candidates that
    /// exists.
    pub fn load(path: Option<&Path>, env: &Environment) -> anyhow::Result<Self> {
        let source = Self::source(path, env)?;
        let text = std::fs::read_to_string(&source)
            .with_context(|| format!("couldn't read the config file {}", source.display()))?;
        let file: File = toml::from_str(&text)
            .with_context(|| format!("{} is not a valid config file", source.display()))?;
        Self::from_file(file, &source, env).with_context(|| format!("in {}", source.display()))
    }

    /// The file [`load`](Self::load) reads: the one `path` names, or else
    /// the first of the candidates that exists.
    pub fn source(path: Option<&Path>, env: &Environment) -> anyhow::Result<PathBuf> {
        Ok(match path {
            Some(path) => path.to_path_buf(),
            // One this user can't look into is there all the same: reading
            // it says so, where skipping it would quietly find another.
            None => env
                .config_candidates()
                .into_iter()
                .find(|candidate| match candidate.metadata() {
                    Ok(metadata) => metadata.is_file(),
                    Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
                })
                .ok_or_else(|| not_found(env))?,
        })
    }

    fn from_file(file: File, source: &Path, env: &Environment) -> anyhow::Result<Self> {
        // Relative paths are against the file, so they mean one place however
        // the relay was started.
        let dir = absolute(source.parent().unwrap_or(Path::new("")));
        let resolve = |path: PathBuf| absolute(&dir.join(path));

        let pubkey = file.pubkey;
        if let Some(pubkey) = &pubkey {
            decode_hex::<32>(pubkey).context("pubkey must be a pubkey in 64 lowercase hex")?;
        }
        let wot_damping = file.wot_damping.unwrap_or(0.85);
        anyhow::ensure!(
            0.0 < wot_damping && wot_damping < 1.0,
            "wot_damping must be between 0 and 1"
        );
        let wot_min_weight = file.wot_min_weight.unwrap_or(0.01);
        anyhow::ensure!(
            0.0 < wot_min_weight && wot_min_weight <= 1.0,
            "wot_min_weight must be above 0 and at most 1"
        );
        let url = file
            .url
            .context("url must be set, eg url = \"wss://relay.example.com/\"")?;
        // ws://host is served at http://host, and wss://host at https://host.
        let public_url = http_url(
            file.public_url.unwrap_or_else(|| {
                url.strip_prefix("ws")
                    .map_or(url.clone(), |rest| format!("http{rest}"))
            }),
            "public_url",
        )?;
        // An empty one leaves it out.
        let software = match file.software {
            Some(software) if software.is_empty() => None,
            Some(software) => Some(http_url(software, "software")?),
            None => Some(landing::REPOSITORY.into()),
        };
        let icon = Image::from_file(file.icon, "icon")?;
        let banner = Image::from_file(file.banner, "banner")?;
        let data_dir = match file.data_dir {
            Some(path) => resolve(path),
            None => env.default_data_dir()?,
        };
        let secret_key_file = match file.secret_key_file {
            Some(path) => resolve(path),
            None => data_dir.join("secret.key"),
        };
        // Checked when it's off too, so turning it on can't be what finds a
        // mistake.
        let tor = file.tor.unwrap_or_default();
        let tor_dir = match tor.dir {
            Some(dir) => resolve(dir),
            None => data_dir.join("tor"),
        };
        let tor_port = tor.port.unwrap_or(80);
        anyhow::ensure!(tor_port != 0, "tor.port must be a port");
        let enabled = tor.enabled.unwrap_or(false);
        let tor = Tor {
            key_file: match tor.key_file {
                Some(path) => resolve(path),
                None => tor_dir.join("hs_ed25519_secret_key"),
            },
            client: crate::tor::client_config(&tor_dir, tor.arti.clone().unwrap_or_default())?,
            service: crate::tor::service_config(tor.service.clone().unwrap_or_default())?,
            arti_table: tor.arti.unwrap_or_default(),
            service_table: tor.service.unwrap_or_default(),
            dir: tor_dir,
            port: tor_port,
            onion_location: tor.onion_location.unwrap_or(true),
        };
        let ankh = file.ankh.unwrap_or_default();
        let ankh_enabled = ankh.enabled.unwrap_or(false);
        let work = ankh.work.unwrap_or(ANKH_WORK);
        let rules = ankh
            .rules
            .unwrap_or_else(|| vec![AnkhRuleFile::default()])
            .into_iter()
            .enumerate()
            .map(|(i, rule)| {
                rule.resolve(work)
                    .with_context(|| format!("the [[ankh.rules]] numbered {}", i + 1))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let (publish, rules_table): (Vec<Rule>, _) = rules.into_iter().unzip();
        let ankh_dir = ankh.dir.map_or_else(|| data_dir.join("ankh"), resolve);
        let let_in = publish
            .iter()
            .filter_map(|rule| rule.authors.clone())
            .reduce(|mut all, more| {
                all.extend(more);
                all
            });
        let files = ankh.files.unwrap_or_default();
        let files_dir = files.dir.map_or_else(|| ankh_dir.join("files"), resolve);
        let settings = crate::ankh::files::Settings {
            dir: files_dir.clone(),
            max_bytes: files.max_bytes.unwrap_or(ANKH_FILE_BYTES),
            types: files.types,
            // Unless it's said, those whose records are taken by name.
            authors: match files.authors {
                Some(authors) => Some(identities(authors).context("[ankh.files]")?),
                None => let_in.clone(),
            },
            quota: files.quota,
            fetch: files.fetch.unwrap_or(true),
        };
        anyhow::ensure!(
            (ankh::files::MIN_LIMIT..=1 << 50).contains(&settings.max_bytes),
            "ankh.files.max_bytes must be at least {}, which the protocol promises clients",
            ankh::files::MIN_LIMIT
        );
        anyhow::ensure!(
            settings.quota.is_none_or(|quota| quota <= 1 << 50),
            "ankh.files.quota is too large"
        );
        for media_type in settings.types.iter().flatten() {
            anyhow::ensure!(
                ankh::files::is_type_listed(media_type),
                "ankh.files.types: {media_type:?} is not a media type, such as \"image/png\" or \"image/*\""
            );
        }
        let follows = ankh.follows.unwrap_or_default();
        let follows_enabled = follows.enabled.unwrap_or(false);
        let follows = follows.resolve(let_in.clone()).context("[ankh.follows]")?;
        let live = ankh.live.unwrap_or_default();
        let live_enabled = live.enabled.unwrap_or(false);
        let live = live.resolve(let_in).context("[ankh.live]")?;
        if ankh_enabled {
            crate::ankh::Place::parse(&public_url).context("[ankh]")?;
        }
        let ankh = Ankh {
            dir: ankh_dir,
            files_dir,
            files: files.enabled.unwrap_or(true).then_some(settings),
            follows: follows_enabled.then_some(follows),
            live: live_enabled.then_some(live),
            rules: Rules {
                publish,
                auth_work: ankh.auth_work.unwrap_or(0).into(),
                ..Rules::default()
            },
            max_subscriptions: ankh.max_subscriptions.unwrap_or(50),
            rules_table,
        };
        anyhow::ensure!(
            ankh.max_subscriptions >= 20,
            "ankh.max_subscriptions must be at least 20, which the protocol promises clients"
        );
        // Checked when it's off too, as [tor] is, but for the domain, which
        // only matters with it on.
        let tls = file.tls.unwrap_or_default();
        let directory = tls.directory.unwrap_or_else(|| LETS_ENCRYPT.into());
        anyhow::ensure!(
            url::Url::parse(&directory)
                .is_ok_and(|url| url.scheme() == "https" && url.host_str().is_some()),
            "tls.directory must be the https URL of an ACME directory, eg {LETS_ENCRYPT}"
        );
        if let Some(email) = &tls.email {
            anyhow::ensure!(
                email.contains('@') && !email.contains(char::is_whitespace),
                "tls.email must be an email address"
            );
        }
        let tls = match tls.enabled.unwrap_or(false) {
            false => None,
            true => Some(Tls {
                domain: tls_domain(&public_url)?,
                dir: match tls.dir {
                    Some(dir) => resolve(dir),
                    None => data_dir.join("tls"),
                },
                email: tls.email,
                directory,
                // An empty one turns it off.
                http_bind: match tls.http_bind {
                    Some(bind) => Some(bind).filter(|bind| !bind.is_empty()),
                    None => Some("[::]:80".into()),
                },
            }),
        };
        // Facing the internet, with TLS: `[::]` takes IPv4 as well on Linux
        // unless the host has turned that off.
        let bind = file.bind.unwrap_or_else(|| match tls {
            Some(_) => "[::]:443".into(),
            None => "127.0.0.1:13131".into(),
        });
        if let Some(http_bind) = tls.as_ref().and_then(|tls| tls.http_bind.as_ref()) {
            anyhow::ensure!(
                *http_bind != bind,
                "tls.http_bind and bind can't be the same address"
            );
        }
        Ok(Self {
            bind,
            // An empty one turns them off.
            metrics_bind: match file.metrics_bind {
                Some(bind) => Some(bind).filter(|bind| !bind.is_empty()),
                None => Some("127.0.0.1:13133".into()),
            },
            db_path: data_dir.join("db"),
            map_size: file.map_size.unwrap_or(1 << 40),
            url,
            public_url,
            name: file.name.unwrap_or_else(|| "Ditto Relay".into()),
            description: file.description.unwrap_or_default(),
            // The operator's own follows, unless told otherwise.
            wot_seeds: match file.wot_seeds {
                Some(seeds) => seeds
                    .iter()
                    .map(|seed| {
                        decode_hex(seed)
                            .with_context(|| format!("invalid pubkey in wot_seeds: {seed:?}"))
                    })
                    .collect::<anyhow::Result<_>>()?,
                None => pubkey.as_deref().and_then(decode_hex).into_iter().collect(),
            },
            wot_damping,
            wot_full_trust: file.wot_full_trust.unwrap_or(100_000),
            wot_min_weight,
            wot_budget: file.wot_budget.unwrap_or(10_000),
            hot_half_life: file.hot_half_life.unwrap_or(86_400),
            rank_step: file.rank_step.unwrap_or(0.05),
            write_policy_plugin: file.write_policy_plugin,
            write_policy_timeout_seconds: file.write_policy_timeout_seconds.unwrap_or(10),
            real_ip_header: file.real_ip_header,
            pubkey,
            contact: file.contact,
            software,
            icon,
            banner,
            secret_key_file,
            nip85: file.nip85.unwrap_or(true),
            trends_interval: file.trends_interval.unwrap_or(900),
            // A week of sparklines, and a day to spare.
            trends_expiration: file.trends_expiration.unwrap_or(8 * 86_400),
            max_message_size: file.max_message_size.unwrap_or(4_000_000),
            max_subscriptions: file.max_subscriptions.unwrap_or(20),
            max_filters: file.max_filters.unwrap_or(100),
            max_subid_length: file.max_subid_length.unwrap_or(100),
            default_limit: file.default_limit.unwrap_or(100),
            max_limit: file.max_limit.unwrap_or(1000),
            // Generous enough for a big follow list.
            max_filter_values: file.max_filter_values.unwrap_or(20_000),
            max_future_seconds: file.max_future_seconds.unwrap_or(900),
            // 2 Mbit/s, after 64 MiB at once: an app opening never waits,
            // and the whole store takes weeks.
            req_bytes_per_second: file.req_bytes_per_second.unwrap_or(256 * 1024),
            req_burst_bytes: file.req_burst_bytes.unwrap_or(64 * 1024 * 1024),
            req_max_wait_seconds: file.req_max_wait_seconds.unwrap_or(60),
            req_exempt: file
                .req_exempt
                .unwrap_or_default()
                .iter()
                .map(|text| Exempt::parse(text))
                .collect::<anyhow::Result<_>>()?,
            // NIP-48 proxies, NIP-89 clients, and NIP-36 content warnings.
            indexed_tags: file.indexed_tags.unwrap_or_else(|| {
                ["proxy", "client", "content-warning"]
                    .map(String::from)
                    .into()
            }),
            history: file.history.unwrap_or(true),
            // NIP-85 assertions, which change constantly.
            history_excluded_kinds: file
                .history_excluded_kinds
                .unwrap_or_else(|| vec![30382, 30383, 30384, 30385]),
            history_max_versions: file.history_max_versions.unwrap_or(20),
            auth_kinds: file.auth_kinds.unwrap_or_default(),
            search: file.search.unwrap_or(true),
            search_path: data_dir.join("search"),
            search_excluded_kinds: file
                .search_excluded_kinds
                .unwrap_or_else(|| search::EXCLUDED_KINDS.into()),
            search_commit_ms: file.search_commit_ms.unwrap_or(1000),
            nsfw_hashtags: file.nsfw_hashtags.unwrap_or_else(|| {
                facets::DEFAULT_NSFW_HASHTAGS
                    .iter()
                    .map(|t| t.to_string())
                    .collect()
            }),
            negentropy: file.negentropy.unwrap_or(true),
            negentropy_max_events: file.negentropy_max_events.unwrap_or(1_000_000),
            log: file.log.unwrap_or_else(|| DEFAULT_LOG.into()),
            tls,
            tor: enabled.then_some(tor),
            ankh: ankh_enabled.then_some(ankh),
        })
    }

    /// The settings in effect, defaults filled in, as a file would set
    /// them. Those of `[tls]`, `[tor]` and `[ankh]` are only there when they're on.
    pub fn to_toml(&self) -> String {
        use toml::Value;
        let text = |text: &str| Value::String(text.into());
        let int = |n: u64| Value::Integer(i64::try_from(n).unwrap_or(i64::MAX));
        let path = |path: &Path| text(&path.display().to_string());
        let texts = |list: &[String]| Value::Array(list.iter().map(|t| text(t)).collect());
        let kinds = |list: &[u16]| Value::Array(list.iter().map(|&k| int(k.into())).collect());
        // Unset, a key with these is the relay's own; "" is none.
        let image = |image: &Image| match image {
            Image::Builtin => None,
            Image::Url(url) => Some(text(url)),
            Image::None => Some(text("")),
        };

        let mut file = toml::Table::new();
        let mut set = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                file.insert(key.into(), value);
            }
        };
        set("url", Some(text(&self.url)));
        set("public_url", Some(text(&self.public_url)));
        set("bind", Some(text(&self.bind)));
        set(
            "metrics_bind",
            Some(text(self.metrics_bind.as_deref().unwrap_or(""))),
        );
        set("real_ip_header", self.real_ip_header.as_deref().map(text));
        set("log", Some(text(&self.log)));
        let data_dir = self.db_path.parent().unwrap_or(Path::new(""));
        set("data_dir", Some(path(data_dir)));
        set("map_size", Some(int(self.map_size as u64)));
        set("name", Some(text(&self.name)));
        set("description", Some(text(&self.description)));
        set("pubkey", self.pubkey.as_deref().map(text));
        set("contact", self.contact.as_deref().map(text));
        set(
            "software",
            Some(text(self.software.as_deref().unwrap_or(""))),
        );
        set("icon", image(&self.icon));
        set("banner", image(&self.banner));
        set("secret_key_file", Some(path(&self.secret_key_file)));
        set("nip85", Some(Value::Boolean(self.nip85)));
        set("trends_interval", Some(int(self.trends_interval)));
        set(
            "trends_expiration",
            Some(int(self.trends_expiration.into())),
        );
        set("max_message_size", Some(int(self.max_message_size as u64)));
        set(
            "max_subscriptions",
            Some(int(self.max_subscriptions as u64)),
        );
        set("max_filters", Some(int(self.max_filters as u64)));
        set("max_subid_length", Some(int(self.max_subid_length as u64)));
        set("default_limit", Some(int(self.default_limit)));
        set("max_limit", Some(int(self.max_limit)));
        set(
            "max_filter_values",
            Some(int(self.max_filter_values as u64)),
        );
        set("max_future_seconds", Some(int(self.max_future_seconds)));
        set("req_bytes_per_second", Some(int(self.req_bytes_per_second)));
        set("req_burst_bytes", Some(int(self.req_burst_bytes)));
        set("req_max_wait_seconds", Some(int(self.req_max_wait_seconds)));
        let exempt: Vec<String> = self.req_exempt.iter().map(Exempt::to_string).collect();
        set("req_exempt", Some(texts(&exempt)));
        set("auth_kinds", Some(kinds(&self.auth_kinds)));
        set("indexed_tags", Some(texts(&self.indexed_tags)));
        set("history", Some(Value::Boolean(self.history)));
        set(
            "history_excluded_kinds",
            Some(kinds(&self.history_excluded_kinds)),
        );
        set(
            "history_max_versions",
            Some(int(self.history_max_versions as u64)),
        );
        set("search", Some(Value::Boolean(self.search)));
        set(
            "search_excluded_kinds",
            Some(kinds(&self.search_excluded_kinds)),
        );
        set("search_commit_ms", Some(int(self.search_commit_ms)));
        set("nsfw_hashtags", Some(texts(&self.nsfw_hashtags)));
        set("negentropy", Some(Value::Boolean(self.negentropy)));
        set(
            "negentropy_max_events",
            Some(int(self.negentropy_max_events as u64)),
        );
        let seeds: Vec<String> = self.wot_seeds.iter().map(hex::encode).collect();
        set("wot_seeds", Some(texts(&seeds)));
        set("wot_damping", Some(Value::Float(self.wot_damping)));
        set("wot_full_trust", Some(int(self.wot_full_trust)));
        set("wot_min_weight", Some(Value::Float(self.wot_min_weight)));
        set("wot_budget", Some(int(self.wot_budget as u64)));
        set("hot_half_life", Some(int(self.hot_half_life.into())));
        set("rank_step", Some(Value::Float(self.rank_step)));
        set(
            "write_policy_plugin",
            self.write_policy_plugin.as_deref().map(text),
        );
        set(
            "write_policy_timeout_seconds",
            Some(int(self.write_policy_timeout_seconds)),
        );

        let mut tls = toml::Table::new();
        tls.insert("enabled".into(), Value::Boolean(self.tls.is_some()));
        if let Some(t) = &self.tls {
            tls.insert("dir".into(), path(&t.dir));
            if let Some(email) = &t.email {
                tls.insert("email".into(), text(email));
            }
            tls.insert("directory".into(), text(&t.directory));
            let http_bind = t.http_bind.as_deref().unwrap_or("");
            tls.insert("http_bind".into(), text(http_bind));
        }
        file.insert("tls".into(), Value::Table(tls));
        let mut tor = toml::Table::new();
        tor.insert("enabled".into(), Value::Boolean(self.tor.is_some()));
        if let Some(t) = &self.tor {
            tor.insert("dir".into(), path(&t.dir));
            tor.insert("key_file".into(), path(&t.key_file));
            tor.insert("port".into(), int(t.port.into()));
            tor.insert("onion_location".into(), Value::Boolean(t.onion_location));
            if !t.arti_table.is_empty() {
                tor.insert("arti".into(), Value::Table(t.arti_table.clone()));
            }
            if !t.service_table.is_empty() {
                tor.insert("service".into(), Value::Table(t.service_table.clone()));
            }
        }
        file.insert("tor".into(), Value::Table(tor));
        let mut ankh = toml::Table::new();
        ankh.insert("enabled".into(), Value::Boolean(self.ankh.is_some()));
        if let Some(a) = &self.ankh {
            ankh.insert("dir".into(), path(&a.dir));
            ankh.insert("auth_work".into(), Value::Integer(a.rules.auth_work));
            ankh.insert("max_subscriptions".into(), int(a.max_subscriptions as u64));
            let rules = a.rules_table.iter().cloned().map(Value::Table).collect();
            ankh.insert("rules".into(), Value::Array(rules));
            let mut files = toml::Table::new();
            files.insert("enabled".into(), Value::Boolean(a.files.is_some()));
            files.insert("dir".into(), path(&a.files_dir));
            if let Some(f) = &a.files {
                files.insert("max_bytes".into(), int(f.max_bytes));
                if let Some(types) = &f.types {
                    files.insert("types".into(), types.clone().into());
                }
                if let Some(authors) = &f.authors {
                    let mut authors: Vec<String> = authors.iter().cloned().collect();
                    authors.sort();
                    files.insert("authors".into(), authors.into());
                }
                if let Some(quota) = f.quota {
                    files.insert("quota".into(), int(quota));
                }
                files.insert("fetch".into(), Value::Boolean(f.fetch));
            }
            ankh.insert("files".into(), Value::Table(files));
            let mut follows = toml::Table::new();
            follows.insert("enabled".into(), Value::Boolean(a.follows.is_some()));
            if let Some(f) = &a.follows {
                follows.insert("max".into(), int(f.max as u64));
                let keep = f.keep.map_or("forever".into(), Value::Integer);
                follows.insert("keep".into(), keep);
                if let Some(users) = &f.users {
                    let mut users: Vec<String> = users.iter().cloned().collect();
                    users.sort();
                    follows.insert("users".into(), users.into());
                }
                let by = f.by.iter().map(|by| {
                    let from = ankh::json::Value::from(by.from().clone()).canonical();
                    let from: toml::Table =
                        serde_json::from_str(&from).expect("it was a table to begin with");
                    let mut out = toml::Table::new();
                    out.insert("from".into(), Value::Table(from));
                    out.insert("select".into(), by.select().into());
                    Value::Table(out)
                });
                follows.insert("by".into(), Value::Array(by.collect()));
            }
            ankh.insert("follows".into(), Value::Table(follows));
            let mut live = toml::Table::new();
            live.insert("enabled".into(), Value::Boolean(a.live.is_some()));
            if let Some(l) = &a.live {
                live.insert("max_people".into(), int(l.max_people as u64));
                live.insert("max_bits_per_second".into(), int(l.max_bits_per_second));
                if let Some(bits) = l.max_total_bits_per_second {
                    live.insert("max_total_bits_per_second".into(), int(bits));
                }
                live.insert("max_minutes".into(), int(l.minutes()));
                live.insert("max_channels".into(), int(l.max_channels as u64));
                live.insert("max_buffered".into(), int(l.max_buffered as u64));
                if let Some(authors) = &l.authors {
                    let mut authors: Vec<String> = authors.iter().cloned().collect();
                    authors.sort();
                    live.insert("authors".into(), authors.into());
                }
            }
            ankh.insert("live".into(), Value::Table(live));
        }
        file.insert("ankh".into(), Value::Table(ankh));
        toml::to_string(&file).expect("a table serializes")
    }
}

/// The domain `public_url` names, which a certificate can be had for if
/// it's https on the default port, and a name rather than an address.
fn tls_domain(public_url: &str) -> anyhow::Result<String> {
    let url = url::Url::parse(public_url).ok();
    url.as_ref()
        .filter(|url| url.scheme() == "https" && url.port().is_none())
        .and_then(|url| url.domain())
        .filter(|domain| domain.contains('.'))
        .map(String::from)
        .with_context(|| {
            format!(
                "[tls] needs public_url, or url, to be https:// (wss://) on the default port at a domain name, which the certificate is for, not {public_url}"
            )
        })
}

fn not_found(env: &Environment) -> anyhow::Error {
    let tried: Vec<String> = env
        .config_candidates()
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    anyhow!(
        "no config file at {}; write one with url set (ditto-relay.example.toml lists every setting), or name one with --config",
        tried.join(" or ")
    )
}

/// `path` made absolute, lexically: it needn't exist yet.
fn absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Environment {
        Environment {
            root: false,
            home: Some("/home/someone".into()),
            ..Default::default()
        }
    }

    fn config(text: &str) -> anyhow::Result<Config> {
        let file: File = toml::from_str(text)?;
        Config::from_file(file, Path::new(SYSTEM_PATH), &env())
    }

    #[test]
    fn defaults() {
        let c = config(r#"url = "wss://relay.example.com/""#).unwrap();
        assert_eq!(c.bind, "127.0.0.1:13131");
        assert_eq!(c.metrics_bind.as_deref(), Some("127.0.0.1:13133"));
        assert_eq!(c.public_url, "https://relay.example.com/");
        assert_eq!(
            c.db_path,
            Path::new("/home/someone/.local/share/ditto-relay/db")
        );
        assert_eq!(
            c.search_path,
            Path::new("/home/someone/.local/share/ditto-relay/search")
        );
        assert_eq!(
            c.secret_key_file,
            Path::new("/home/someone/.local/share/ditto-relay/secret.key")
        );
        assert!(c.nip85);
        assert!(c.wot_seeds.is_empty());
        assert_eq!(c.indexed_tags, ["proxy", "client", "content-warning"]);
        assert!(c.tor.is_none());
        assert!(c.negentropy);
        assert!(c.auth_kinds.is_empty());
        assert_eq!(c.software.as_deref(), Some(landing::REPOSITORY));
        assert_eq!((c.icon, c.banner), (Image::Builtin, Image::Builtin));
    }

    /// `lmdb_sync`, gone, is still accepted from older configs.
    #[test]
    fn loads_an_old_lmdb_sync() {
        for sync in ["true", "false"] {
            assert!(config(&format!("url = \"wss://x/\"\nlmdb_sync = {sync}")).is_ok());
        }
    }

    #[test]
    fn images_and_software_can_be_replaced_or_left_out() {
        let c = config(
            "url = \"ws://x\"\nsoftware = \"https://s.example\"\n\
             icon = \"https://i.example/i.png\"\nbanner = \"\"",
        )
        .unwrap();
        assert_eq!(c.software.as_deref(), Some("https://s.example"));
        assert_eq!(c.icon, Image::Url("https://i.example/i.png".into()));
        assert_eq!(c.banner, Image::None);
        assert!(
            config("url = \"ws://x\"\nsoftware = \"\"")
                .unwrap()
                .software
                .is_none()
        );
        assert!(config("url = \"ws://x\"\nsoftware = \"ditto-relay\"").is_err());
        assert!(config("url = \"ws://x\"\nicon = \"javascript:x\"").is_err());
    }

    #[test]
    fn tor_is_off_until_enabled() {
        let c = config("url = \"ws://x\"\n[tor]\nport = 8080").unwrap();
        assert!(c.tor.is_none());
        // Checked all the same.
        assert!(config("url = \"ws://x\"\n[tor]\nport = 0").is_err());
        assert!(config("url = \"ws://x\"\n[tor.arti]\nnope = 1").is_err());

        let c = config("url = \"ws://x\"\n[tor]\nenabled = true").unwrap();
        let tor = c.tor.unwrap();
        let dir = Path::new("/home/someone/.local/share/ditto-relay/tor");
        assert_eq!(tor.dir, dir);
        assert_eq!(tor.key_file, dir.join("hs_ed25519_secret_key"));
        assert_eq!((tor.port, tor.onion_location), (80, true));

        let c = config(
            "url = \"ws://x\"\n[tor]\nenabled = true\ndir = \"tor\"\nkey_file = \"/k\"\n\
             [tor.service]\nnum_intro_points = 5\n[tor.arti]\nvanguards.mode = \"full\"",
        )
        .unwrap();
        let tor = c.tor.unwrap();
        assert_eq!(tor.dir, Path::new("/etc/ditto-relay/tor"));
        assert_eq!(tor.key_file, Path::new("/k"));
        assert!(config("url = \"ws://x\"\n[tor]\nenabled = true\nonion = true").is_err());
    }

    #[test]
    fn ankh_is_off_until_enabled() {
        let c = config("url = \"ws://x\"\n[ankh]\nwork = 1").unwrap();
        assert!(c.ankh.is_none());
        // Checked all the same.
        for bad in [
            "max_subscriptions = 1",
            "nope = 1",
            "[[ankh.rules]]\nwhere = { \"$no\" = 1 }",
            "[[ankh.rules]]\nauthors = [\"someone\"]",
            "[ankh.files]\nmax_bytes = 1000",
            "[ankh.files]\ntypes = [\"image\"]",
            "[ankh.files]\nauthors = [\"someone\"]",
            "[ankh.follows]\nkeep = \"long\"",
            "[ankh.follows]\nkeep = 0",
            "[ankh.follows]\nusers = [\"someone\"]",
            "[ankh.follows]\nby = []",
            "[ankh.follows]\nby = [{ from = { author = \"x\" }, select = \"body.subject\" }]",
            "[ankh.live]\nmax_people = 1",
            "[ankh.live]\nmax_people = 257",
            "[ankh.live]\nmax_bits_per_second = 0",
            "[ankh.live]\nmax_total_bits_per_second = 0",
            "[ankh.live]\nmax_minutes = 0",
            "[ankh.live]\nmax_buffered = 1000",
            "[ankh.live]\nauthors = [\"someone\"]",
        ] {
            let text = format!("url = \"ws://x\"\n[ankh]\n{bad}");
            assert!(config(&text).is_err(), "{bad}");
        }

        for (url, right) in [
            ("https://example.com/ankh", true),
            ("https://example.com/a%20b", false),
            ("https://example.com/?a", false),
        ] {
            let text = format!("url = \"ws://x\"\npublic_url = \"{url}\"\n[ankh]\nenabled = true");
            assert_eq!(config(&text).is_ok(), right, "{url}");
            assert!(config(&text.replace("true", "false")).is_ok(), "{url}");
        }
        let c = config("url = \"ws://x\"\n[ankh]\nenabled = true").unwrap();
        let ankh = c.ankh.unwrap();
        assert_eq!(
            ankh.dir,
            Path::new("/home/someone/.local/share/ditto-relay/ankh")
        );
        assert_eq!(ankh.rules.publish.len(), 1);
        assert_eq!(ankh.rules.publish[0].work, i64::from(ANKH_WORK));
        let files = ankh.files.unwrap();
        assert_eq!(files.dir, ankh.dir.join("files"));
        assert_eq!((files.max_bytes, files.fetch), (100 << 20, true));
        assert!(files.authors.is_none() && files.types.is_none() && files.quota.is_none());
        let c = config("url = \"ws://x\"\n[ankh]\nenabled = true\nfiles.enabled = false").unwrap();
        let ankh = c.ankh.unwrap();
        assert!(ankh.files.is_none() && ankh.follows.is_none() && ankh.live.is_none());

        let c = config(
            "url = \"ws://x\"\n[ankh]\nenabled = true\nwork = 0\n\
             [[ankh.rules]]\nwhere = { \"body.text\" = { \"$exists\" = true } }\nwork = 12\n\
             [[ankh.rules]]\nauthors = [\"did:null:null\"]\n\
             [ankh.files]\ntypes = [\"image/*\"]\nquota = 5\n\
             [ankh.follows]\nenabled = true\nkeep = \"forever\"\n\
             [ankh.live]\nenabled = true\nmax_people = 5\nmax_minutes = 90",
        )
        .unwrap();
        let shown = c.to_toml();
        let rules = &c.ankh.as_ref().unwrap().rules.publish;
        assert_eq!((rules[0].work, rules[1].work), (12, 0));
        assert!(rules[1].authors.is_some());
        // Whose records are taken by name are who may upload.
        let files = c.ankh.as_ref().unwrap().files.as_ref().unwrap();
        assert_eq!(files.authors, rules[1].authors);
        let follows = c.ankh.as_ref().unwrap().follows.as_ref().unwrap();
        assert_eq!((follows.max, follows.keep), (2_000, None));
        assert_eq!(follows.users, rules[1].authors);
        let live = c.ankh.as_ref().unwrap().live.as_ref().unwrap();
        assert_eq!(
            (live.max_people, live.minutes(), live.max_channels),
            (5, 90, 1_000)
        );
        assert_eq!(live.authors, rules[1].authors);
        // What's shown can be put in a file.
        let again = config(&shown).unwrap();
        assert_eq!(again.to_toml(), shown);
    }

    #[test]
    fn tls_is_off_until_enabled() {
        let c = config("url = \"wss://relay.example.com/\"\n[tls]\nemail = \"a@b.c\"").unwrap();
        assert!(c.tls.is_none());
        assert_eq!(c.bind, "127.0.0.1:13131");
        // Checked all the same.
        assert!(config("url = \"ws://x\"\n[tls]\ndirectory = \"http://ca.example\"").is_err());
        assert!(config("url = \"ws://x\"\n[tls]\nemail = \"nope\"").is_err());

        let c = config("url = \"wss://Relay.Example.com/\"\n[tls]\nenabled = true").unwrap();
        let tls = c.tls.unwrap();
        assert_eq!(tls.domain, "relay.example.com");
        assert_eq!(
            tls.dir,
            Path::new("/home/someone/.local/share/ditto-relay/tls")
        );
        assert_eq!(tls.directory, LETS_ENCRYPT);
        assert_eq!(tls.http_bind.as_deref(), Some("[::]:80"));
        assert_eq!(c.bind, "[::]:443");

        let c = config(
            "url = \"ws://x\"\npublic_url = \"https://relay.example.com/\"\nbind = \"[::]:8443\"\n\
             [tls]\nenabled = true\ndir = \"certs\"\nhttp_bind = \"\"",
        )
        .unwrap();
        let tls = c.tls.unwrap();
        assert_eq!(tls.dir, Path::new("/etc/ditto-relay/certs"));
        assert!(tls.http_bind.is_none());
        assert_eq!(c.bind, "[::]:8443");

        // The certificate is for a domain, which clients reach over HTTPS.
        for url in [
            "ws://relay.example.com/",
            "wss://relay.example.com:8443/",
            "wss://203.0.113.1/",
            "wss://localhost/",
        ] {
            assert!(
                config(&format!("url = \"{url}\"\n[tls]\nenabled = true")).is_err(),
                "{url}"
            );
        }
        assert!(
            config("url = \"wss://relay.example.com/\"\nbind = \"[::]:80\"\n[tls]\nenabled = true")
                .is_err()
        );
    }

    #[test]
    fn seeds_default_to_the_operator() {
        let pubkey = "0461fcbecc4c3374439932d6b8f11269ccdb7cc973ad7a50ae362db135a474dd";
        let c = config(&format!("url = \"ws://x\"\npubkey = \"{pubkey}\"")).unwrap();
        assert_eq!(c.wot_seeds, [decode_hex::<32>(pubkey).unwrap()]);
        let c = config(&format!(
            "url = \"ws://x\"\npubkey = \"{pubkey}\"\nwot_seeds = []"
        ))
        .unwrap();
        assert!(c.wot_seeds.is_empty());
    }

    #[test]
    fn paths_are_relative_to_the_file() {
        let c = config("url = \"ws://x\"\ndata_dir = \"data\"").unwrap();
        assert_eq!(c.db_path, Path::new("/etc/ditto-relay/data/db"));
        let root = Environment {
            root: true,
            ..env()
        };
        let file: File = toml::from_str("url = \"ws://x\"").unwrap();
        let c = Config::from_file(file, Path::new("/x/ditto-relay.toml"), &root).unwrap();
        assert_eq!(c.db_path, Path::new("/var/lib/ditto-relay/db"));
    }

    #[test]
    fn the_secret_key_is_kept_with_the_data() {
        let c = config("url = \"ws://x\"\ndata_dir = \"data\"").unwrap();
        assert_eq!(
            c.secret_key_file,
            Path::new("/etc/ditto-relay/data/secret.key")
        );
        let c = config("url = \"ws://x\"\nsecret_key_file = \"k\"\nnip85 = false").unwrap();
        assert_eq!(c.secret_key_file, Path::new("/etc/ditto-relay/k"));
        assert!(!c.nip85);
    }

    #[test]
    fn refuses_mistakes() {
        assert!(config("").is_err());
        assert!(config("url = \"ws://x\"\npublic_url = \"ftp://x\"").is_err());
        assert!(config("url = \"ws://x\"\nwot_damping = 1.0").is_err());
        assert!(config("url = \"ws://x\"\nwot_seeds = [\"npub1\"]").is_err());
        assert!(config("url = \"ws://x\"\npubkey = \"x\"").is_err());
        assert!(config("url = \"ws://x\"\nmax_limit = \"1000\"").is_err());
        assert!(config("url = \"ws://x\"\nsearch_excluded_kinds = \"1,2\"").is_err());
        assert!(config("url = \"ws://x\"\nsearch_kinds = [1]").is_err());
        // Unknown keys, and the old environment variables' names.
        assert!(config("url = \"ws://x\"\nmax_limt = 1000").is_err());
        assert!(config("RELAY_URL = \"ws://x\"").is_err());
    }

    #[test]
    fn req_exempt_takes_addresses_ranges_and_pubkeys() {
        let c = config(
            "url = \"ws://x\"\nreq_exempt = [\"127.0.0.1\", \"10.0.0.0/8\", \"2001:db8::/32\", \
             \"::1\", \"0000000000000000000000000000000000000000000000000000000000000002\"]",
        )
        .unwrap();
        let covered = |ip: &str| {
            let ip: IpAddr = ip.parse().unwrap();
            c.req_exempt.iter().any(|exempt| exempt.covers(ip))
        };
        assert!(covered("127.0.0.1"));
        assert!(!covered("127.0.0.2"));
        assert!(covered("10.200.3.4"));
        assert!(!covered("11.0.0.1"));
        assert!(covered("2001:db8:1::5"));
        assert!(!covered("2001:db9::5"));
        assert!(covered("::1"));
        // An IPv4 address as an IPv6 socket sees it.
        assert!(covered("::ffff:10.1.2.3"));
        let mut pubkey = [0; 32];
        pubkey[31] = 2;
        assert_eq!(c.req_exempt[4], Exempt::Pubkey(pubkey));

        let all = config("url = \"ws://x\"\nreq_exempt = [\"0.0.0.0/0\"]").unwrap();
        assert!(all.req_exempt[0].covers("8.8.8.8".parse().unwrap()));
        for bad in ["nope", "10.0.0.0/33", "::/129", "10.0.0.0/x", "npub1x"] {
            assert!(
                config(&format!("url = \"ws://x\"\nreq_exempt = [\"{bad}\"]")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_example_is_valid() {
        let c = config(include_str!("../ditto-relay.example.toml")).unwrap();
        assert_eq!(c.url, "wss://relay.example.com/");
    }

    /// What `ditto-relay config show` prints is a file that loads as the
    /// same configuration, every setting changed from its default or not.
    #[test]
    fn shows_what_loads_as_itself() {
        // Arti's settings are compared as written: what it makes of them
        // holds sets, which print in no particular order.
        let client = crate::tor::client_config(Path::new("/"), Default::default()).unwrap();
        let service = crate::tor::service_config(Default::default()).unwrap();
        let comparable = |mut c: Config| {
            if let Some(tor) = &mut c.tor {
                (tor.client, tor.service) = (client.clone(), service.clone());
            }
            format!("{c:?}")
        };
        let same = |c: Config| {
            let shown = c.to_toml();
            let again = config(&shown).unwrap_or_else(|err| panic!("{err:#}\n{shown}"));
            assert_eq!(again.to_toml(), shown);
            assert_eq!(comparable(again), comparable(c), "{shown}");
        };
        same(config(r#"url = "ws://x""#).unwrap());
        same(config(include_str!("../ditto-relay.example.toml")).unwrap());
        same(
            config(
                r#"
                url = "wss://relay.example.com/"
                public_url = "https://example.com/relay"
                bind = "0.0.0.0:1"
                metrics_bind = ""
                real_ip_header = "x-real-ip"
                log = "debug"
                data_dir = "/data"
                map_size = 1234
                name = "n"
                description = "d"
                pubkey = "0000000000000000000000000000000000000000000000000000000000000001"
                contact = "c"
                software = ""
                icon = ""
                banner = "https://example.com/b.png"
                secret_key_file = "/k"
                nip85 = false
                trends_interval = 1
                trends_expiration = 2
                max_message_size = 3
                max_subscriptions = 4
                max_filters = 5
                max_subid_length = 6
                default_limit = 7
                max_limit = 8
                max_filter_values = 9
                max_future_seconds = 10
                req_bytes_per_second = 0
                req_burst_bytes = 17
                req_max_wait_seconds = 18
                req_exempt = ["127.0.0.1", "10.0.0.0/8", "2001:db8::/32", "0000000000000000000000000000000000000000000000000000000000000002"]
                auth_kinds = [4]
                indexed_tags = []
                history = false
                history_excluded_kinds = []
                history_max_versions = 2
                search = false
                search_excluded_kinds = [1]
                search_commit_ms = 11
                nsfw_hashtags = ["x"]
                negentropy = false
                negentropy_max_events = 12
                wot_seeds = []
                wot_damping = 0.5
                wot_full_trust = 13
                wot_min_weight = 0.5
                wot_budget = 14
                hot_half_life = 15
                rank_step = 0.5
                write_policy_plugin = "p"
                write_policy_timeout_seconds = 16
                [tls]
                enabled = true
                dir = "/tls"
                email = "a@b.c"
                http_bind = ""
                [tor]
                enabled = true
                dir = "/tor"
                key_file = "/tor/k"
                port = 8080
                onion_location = false
                [tor.service]
                num_intro_points = 5
                [tor.arti]
                vanguards.mode = "full"
                "#,
            )
            .unwrap(),
        );
    }

    #[test]
    fn finds_the_user_config_first() {
        let dir = tempfile::tempdir().unwrap();
        let env = Environment {
            xdg_config_home: Some(dir.path().into()),
            ..env()
        };
        assert_eq!(
            env.config_candidates(),
            [
                dir.path().join("ditto-relay/ditto-relay.toml"),
                PathBuf::from(SYSTEM_PATH)
            ]
        );
        std::fs::create_dir(dir.path().join("ditto-relay")).unwrap();
        std::fs::write(
            dir.path().join("ditto-relay/ditto-relay.toml"),
            "url = \"ws://mine\"\ndata_dir = \"d\"",
        )
        .unwrap();
        let c = Config::load(None, &env).unwrap();
        assert_eq!(c.url, "ws://mine");
        assert_eq!(c.db_path, dir.path().join("ditto-relay/d/db"));
    }

    #[test]
    fn a_named_file_has_to_exist() {
        let dir = tempfile::tempdir().unwrap();
        let error = Config::load(Some(&dir.path().join("missing.toml")), &env()).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("couldn't read the config file"),
            "{error}"
        );
    }
}
