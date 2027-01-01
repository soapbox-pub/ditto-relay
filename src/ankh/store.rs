//! What the relay keeps of Ankh: an LMDB environment of its own, beside
//! Nostr's, whose rules on storing records are the protocol's (04, 07 §2,
//! 01 §8.1).
//!
//! | table       | key                                     | value          |
//! | ---         | ---                                     | ---            |
//! | `records`   | `meta.seq`                              | header, record |
//! | `ids`       | id                                      | `meta.seq`     |
//! | `versions`  | address, then the current version first  | `meta.seq`     |
//! | `terms`     | order and scope, term, tail             |                |
//! | `sorted`    | scope, path, value, tail                |                |
//! | `internal`  | what the store itself looks up, tail    |                |
//! | `signed`    | key, `meta.seq`                         |                |
//! | `expires`   | when a record expires, `meta.seq`       |                |
//! | `replaced`  | when a version stopped being current, `meta.seq` |       |
//! | `kinds`     | id                                      | definition     |
//! | `paths`     | mode and path, kind                     |                |
//! | `bin`       | id                                      | header, record |
//! | `bin_index` | how it's found, id                      |                |
//! | `rollbacks` | key                                     | how far it is  |
//! | `erasures`  | identity                                | how far it is  |
//! | `files`     | see [`super::files`]                    |                |
//! | `copies`    | id                                      | its author     |
//! | `followed`  | author                                  | up to which `meta.seq`, at which home |
//! | `waiting`   | see [`super::schedule`] and [`super::push`] |     |
//!
//! `terms` has each term three times, to be read by `published`, `updated`
//! and `meta.seq`, and what's current apart from what isn't: a query of
//! what's current never comes across an old version. See [`super::keys`]
//! for what terms are, and [`super::query`] for how they're read.
//!
//! What's deleted or undone (04 §5.2) moves to `bin`, which no query reads.
//!
//! `copies` names the records that the relay got from other relays for its
//! users (13 §4.1), which it drops once they're old, or nobody follows their
//! author: see [`super::follows`].

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use ankh::json::Value;
use ankh::kind::{self, Definitions, Deleted, HOMES, Kind, SIGNING_KEY};
use ankh::record::{KeyState, Record, Text, is_ahead};
use ankh::{cid, time, uri};
use anyhow::Context;
use tokio::sync::{broadcast, oneshot};

use super::keys::{self, Hash, IdKey, TAIL, Terms, id_key, id_of, tail, time_key};
use super::listeners::{Ear, Listeners};
use super::live::Event;
use super::rules::{self, Copied, Rules};
use crate::checkpoint;
use crate::lmdb::{self, Cursor, Db, DbFlags, Env, RwTxn, Txn};

/// The last commit of the specification that changed what's in the database,
/// such as the form of a record or the CID of a kind. It says nothing of moving
/// from one draft to the next, so a database of another is refused. Later ones
/// that change neither leave this as it is: `docs/ankh.md` has the one followed.
pub const SPEC: &str = "b42e5ed";

/// Changed whenever the tables are.
const LAYOUT: u32 = 1;

/// In `meta` once a database has what draft 49cbf6d needs of it.
pub(super) const ONE_DEFINITION: &[u8] = b"one-definition";

/// How long what's deleted or undone can still come back (04 §5.2), and how
/// long a version stays after another took its place (04 §2).
pub const KEPT_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// How many records are undone in one go, others being stored in between.
const ROLLBACK_BATCH: i64 = 100;
/// How many records an erasure deletes in one go.
const ERASE_BATCH: usize = 2_000;
/// How many records that one deletes streams are told of: someone may
/// delete all they ever wrote.
const MAX_GONE: usize = 1_000;
/// Jobs done in one commit.
const MAX_BATCH: usize = 256;
/// Changes that who hears of all may be behind by before it has to look at
/// everything again.
const CHANGES: usize = 4_096;

/// Why something wasn't done.
#[derive(Debug)]
pub enum Fail {
    /// The protocol's answer (07 §1.6).
    Refused(Box<Refusal>),
    /// The relay's own failure.
    Failed(anyhow::Error),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
    pub with: With,
}

/// What an error comes with.
#[derive(Debug, Clone, PartialEq)]
pub enum With {
    Nothing,
    Key(String),
    Current(String),
    /// Bits of work by `hashwx`, for the record with this id.
    Work(String, i64),
    /// Seconds.
    RetryAfter(i64),
}

pub fn refuse(code: &'static str, message: impl Into<String>) -> Fail {
    refuse_with(code, message, With::Nothing)
}

pub fn refuse_with(code: &'static str, message: impl Into<String>, with: With) -> Fail {
    Fail::Refused(Box::new(Refusal {
        code,
        message: message.into(),
        with,
    }))
}

impl Fail {
    /// For whoever runs the relay, who isn't told of codes.
    pub fn into_error(self) -> anyhow::Error {
        match self {
            Fail::Refused(refusal) => anyhow::anyhow!(refusal.message),
            Fail::Failed(err) => err,
        }
    }
}

impl From<ankh::Error> for Fail {
    fn from(e: ankh::Error) -> Fail {
        refuse(e.code, e.message)
    }
}

impl From<lmdb::Error> for Fail {
    fn from(e: lmdb::Error) -> Fail {
        Fail::Failed(e.into())
    }
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Fail {
        Fail::Failed(e)
    }
}

pub type Result<T> = std::result::Result<T, Fail>;

/// What's read of a record without reading the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub received: i64,
    pub published: i64,
    /// `published`, of a regular record (08 §2.2).
    pub updated: i64,
    pub expires: Option<i64>,
    /// Since when it isn't its address's current version, if it isn't.
    pub replaced: Option<i64>,
    pub bytes: u32,
    /// Its bits of work by `hashwx`.
    pub work: u8,
    pub step: u16,
    pub author: [u8; 8],
    pub kind: [u8; 8],
    pub id: IdKey,
}

impl Header {
    const LEN: usize = 40 + 4 + 1 + 2 + 16 + 33;

    fn of(record: &Record, kind: &Kind, id: IdKey, received: i64) -> Header {
        Header {
            received,
            published: time::millis(record.published()),
            updated: time::millis(record.time()),
            expires: record.expires().map(time::millis),
            replaced: None,
            bytes: record.bytes() as u32,
            work: record.work("hashwx") as u8,
            step: kind.step(record) as u16,
            author: keys::short(record.author()),
            kind: keys::short(record.kind()),
            id,
        }
    }

    fn encode(&self, record: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN + record.len());
        for n in [
            self.received,
            self.published,
            self.updated,
            self.expires.unwrap_or(i64::MAX),
            self.replaced.unwrap_or(i64::MAX),
        ] {
            out.extend(n.to_be_bytes());
        }
        out.extend(self.bytes.to_be_bytes());
        out.push(self.work);
        out.extend(self.step.to_be_bytes());
        out.extend(self.author);
        out.extend(self.kind);
        out.extend(self.id);
        out.extend(record.as_bytes());
        out
    }

    pub(super) fn decode(value: &[u8]) -> lmdb::Result<(Header, &[u8])> {
        fn take<const N: usize>(at: &mut &[u8]) -> lmdb::Result<[u8; N]> {
            let (head, rest) = at.split_first_chunk().ok_or_else(lmdb::Error::corrupted)?;
            *at = rest;
            Ok(*head)
        }
        let at = &mut &value[..];
        let mut times = [0; 5];
        for t in &mut times {
            *t = i64::from_be_bytes(take(at)?);
        }
        let some = |t: i64| Some(t).filter(|t| *t != i64::MAX);
        let header = Header {
            received: times[0],
            published: times[1],
            updated: times[2],
            expires: some(times[3]),
            replaced: some(times[4]),
            bytes: u32::from_be_bytes(take(at)?),
            work: u8::from_be_bytes(take(at)?),
            step: u16::from_be_bytes(take(at)?),
            author: take(at)?,
            kind: take(at)?,
            id: take(at)?,
        };
        Ok((header, at))
    }

    pub fn is_expired(&self, now: i64) -> bool {
        self.expires.is_some_and(|at| at <= now)
    }

    /// Where it goes among its address's versions: the current one first
    /// (04 §1).
    fn place(&self, address: &Hash) -> Vec<u8> {
        let mut out = address.to_vec();
        out.extend((!self.step).to_be_bytes());
        out.extend(time_key(self.updated).map(|b| !b));
        out.extend(self.id);
        out
    }
}

/// A record held, with its kind and what the relay knows of it.
#[derive(Debug, Clone)]
pub struct Held {
    /// Its `meta.seq`, or 0 if it's only passed on (04 §4).
    pub seq: u64,
    pub header: Header,
    pub record: Arc<Record>,
    pub kind: Arc<Kind>,
}

impl Held {
    pub fn id(&self) -> &str {
        self.record.id()
    }

    /// Its address, if it's addressable.
    pub fn address(&self) -> Option<String> {
        address_of(&self.record)
    }

    pub fn is_ahead(&self, other: &Held) -> bool {
        is_ahead(&self.kind, &self.record, &other.record)
    }
}

pub fn address_of(record: &Record) -> Option<String> {
    record
        .slot()
        .map(|slot| uri::address(record.author(), record.kind(), slot))
}

fn address_key(address: &str) -> Hash {
    keys::hash(&[address.as_bytes()])
}

/// A record that a write brought (08 §10).
#[derive(Debug, Clone)]
pub struct Arrived {
    pub held: Held,
    /// Whether it's its address's current version, or a regular record.
    pub current: bool,
    /// The version that was current before it.
    pub before: Option<Held>,
    /// Whether it came back, as what a stolen key did was undone, or came
    /// late from another relay: that's no news to who is pushed what arrives.
    pub back: bool,
    pub event: Event,
}

/// A record that a write took away.
#[derive(Debug, Clone)]
pub struct Gone {
    pub held: Held,
    /// Whether it was its address's current version, or a regular record.
    pub current: bool,
    /// Whether it was deleted or undone, and not only replaced.
    pub deleted: bool,
    /// What its address has as its current version now.
    pub now: Option<Held>,
}

/// What a write changed, for streams and pushes.
#[derive(Debug, Clone, Default)]
pub struct Change {
    /// The commit it's of: whoever read a later one has seen it.
    pub commit: u64,
    pub arrived: Vec<Arrived>,
    pub gone: Vec<Gone>,
}

/// What a request to publish or schedule is answered with (07 §2).
#[derive(Debug, Clone, PartialEq)]
pub enum Taken {
    Stored {
        current: Option<String>,
    },
    /// Only passed on to who is listening.
    Passed,
    Duplicate,
    /// May be scheduled.
    Fit,
}

#[derive(Debug, Clone, Copy)]
pub struct Tables {
    pub meta: Db,
    pub records: Db,
    pub ids: Db,
    pub versions: Db,
    pub terms: Db,
    pub sorted: Db,
    pub internal: Db,
    pub signed: Db,
    pub expires: Db,
    pub replaced: Db,
    pub kinds: Db,
    pub paths: Db,
    pub bin: Db,
    pub bin_index: Db,
    pub rollbacks: Db,
    pub erasures: Db,
    pub waiting: Db,
    pub files: Db,
    pub copies: Db,
    pub followed: Db,
}

/// The order that a term's entries are read in, which starts their keys,
/// with whether they're of old versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Published = 0,
    Updated = 1,
    Seq = 2,
}

impl Order {
    pub const EACH: [Order; 3] = [Order::Published, Order::Updated, Order::Seq];

    pub fn prefix(self, old: bool, term: &Hash) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + term.len() + TAIL);
        out.push((self as u8) << 1 | u8::from(old));
        out.extend(term);
        out
    }

    /// A record's place in this order.
    pub fn tail(self, header: &Header, seq: u64) -> [u8; TAIL] {
        let ms = match self {
            Order::Published => header.published,
            Order::Updated => header.updated,
            // The number itself is the order.
            Order::Seq => return seq_tail(seq),
        };
        tail(ms, &header.id, seq)
    }
}

pub fn seq_tail(seq: u64) -> [u8; TAIL] {
    let mut out = [0; TAIL];
    out[TAIL - 8..].copy_from_slice(&seq.to_be_bytes());
    out
}

/// The kinds the relay knows: the protocol's own, and those it learned with
/// records (07 §4).
pub struct Kinds {
    protocol: HashMap<&'static str, Arc<Kind>, foldhash::fast::RandomState>,
    known: RwLock<Known>,
    texts: RwLock<Texts>,
}

/// Definitions kept in memory; those looked up seldom are read anew, as all
/// are once there are too many.
#[derive(Default)]
struct Known {
    by_id: HashMap<String, Arc<Kind>, foldhash::fast::RandomState>,
    size: usize,
}

/// Definitions of kinds the relay knows, in the forms that requests have
/// them, which each client writes its own way: by how they start, so that
/// one is found without looking for where it ends.
#[derive(Default)]
struct Texts {
    by_start: HashMap<[u8; START], Vec<Sent>, foldhash::fast::RandomState>,
    size: usize,
}

/// A definition as it was sent.
type Sent = (Box<str>, Arc<Kind>);

const START: usize = 64;
/// Those that start alike, of which the last ones are kept.
const MAX_ALIKE: usize = 8;
/// The largest that's kept as it was sent.
const MAX_TEXT: usize = 32 << 10;
/// How large the definitions of each of these are together, which in memory
/// are a few times larger.
const MAX_KINDS: usize = 8 << 20;

/// What one counts for: its text, and as much as even the smallest takes.
fn size_of(text: &str) -> usize {
    text.len() + 1_024
}

impl Texts {
    fn add(&mut self, text: &str, kind: &Arc<Kind>) {
        let Some(start) = text.as_bytes().first_chunk::<START>() else {
            return;
        };
        if text.len() > MAX_TEXT {
            return;
        }
        if self.size + size_of(text) > MAX_KINDS {
            *self = Texts::default();
        }
        let alike = self.by_start.entry(*start).or_default();
        if alike.iter().any(|(known, _)| **known == *text) {
            return;
        }
        if alike.len() == MAX_ALIKE {
            self.size -= size_of(&alike.remove(0).0);
        }
        self.size += size_of(text);
        alike.push((text.into(), kind.clone()));
    }
}

impl Kinds {
    fn new() -> Kinds {
        let protocol = kind::protocol()
            .iter()
            .chain([ankh::live::hello()])
            .map(|k| (k.id(), k.clone()))
            .collect();
        Kinds {
            protocol,
            known: RwLock::default(),
            texts: RwLock::default(),
        }
    }

    fn cached(&self, id: &str) -> Option<Arc<Kind>> {
        self.protocol.get(id).cloned().or_else(|| {
            let known = self.known.read().expect("unpoisoned");
            known.by_id.get(id).cloned()
        })
    }

    fn remember(&self, kind: Arc<Kind>) {
        let size = size_of(kind.canonical());
        let mut known = self.known.write().expect("unpoisoned");
        if known.size + size > MAX_KINDS {
            *known = Known::default();
        }
        if known.by_id.insert(kind.id().to_owned(), kind).is_none() {
            known.size += size;
        }
    }
}

/// What keys' records say of them, by the records' `meta.seq`, which is never
/// another's: those that sign much are asked for with each record. Once there
/// are too many, all are read anew.
#[derive(Default)]
struct KeyStates(RwLock<HashMap<u64, Arc<KeyState>, foldhash::fast::RandomState>>);

const MAX_KEY_STATES: usize = 4_096;
/// The largest record of a key that's kept: a key with many limits has more.
const MAX_KEY_RECORD: usize = 16 << 10;

impl KeyStates {
    fn get(&self, seq: u64) -> Option<Arc<KeyState>> {
        self.0.read().expect("unpoisoned").get(&seq).cloned()
    }

    fn put(&self, seq: u64, state: Arc<KeyState>) {
        let mut states = self.0.write().expect("unpoisoned");
        if states.len() >= MAX_KEY_STATES {
            states.clear();
        }
        states.insert(seq, state);
    }
}

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The clock, in milliseconds since 1970.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64)
    })
}

/// Something to do in a write transaction, and what to do once that's over:
/// nothing, if it failed.
type Job = Box<dyn FnOnce(&mut Write) -> Box<dyn FnOnce(bool) + Send> + Send>;

pub struct Store {
    env: Arc<Env>,
    pub t: Tables,
    dir: PathBuf,
    /// Where people's files are: see [`super::files`].
    pub files: PathBuf,
    boot_id: Option<String>,
    pub kinds: Kinds,
    key_states: KeyStates,
    pub clock: Clock,
    pub rules: Rules,
    /// How long a key's `since` stays before it may be changed again: each
    /// change is a small request, and may be much to do (01 §8.1).
    since_every: i64,
    changes: broadcast::Sender<Arc<Change>>,
    listeners: Arc<Listeners>,
    /// How often key records changed. What was checked by one before is to
    /// be checked anew.
    keys: AtomicU64,
    jobs: Mutex<Option<std::sync::mpsc::SyncSender<Job>>>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
    checkpoints: Mutex<Checkpoints>,
}

struct Checkpoints {
    last: Instant,
    finishing: Option<std::thread::JoinHandle<()>>,
}

impl Store {
    /// Open the store in `dir`, making it if need be, of a relay whose files,
    /// if it has any, are in `files`.
    pub fn open(
        dir: &Path,
        files: PathBuf,
        map_size: usize,
        rules: Rules,
        clock: Clock,
    ) -> anyhow::Result<Arc<Store>> {
        std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display()))?;
        let boot_id = checkpoint::boot_id();
        if let checkpoint::Recovered::Restored(_) =
            checkpoint::recover(dir, &checkpoint::files(dir, &[]), boot_id.as_deref())?
        {
            tracing::warn!(
                "the machine stopped while the Ankh store was open: it's as it was at its last checkpoint"
            );
        }
        let env = Env::open(dir, map_size, 32, 1024)
            .with_context(|| format!("opening {}", dir.display()))?;
        let db = |name| env.create_db(name, DbFlags::PLAIN);
        let t = Tables {
            meta: db("meta")?,
            records: db("records")?,
            ids: db("ids")?,
            versions: db("versions")?,
            terms: db("terms")?,
            sorted: db("sorted")?,
            internal: db("internal")?,
            signed: db("signed")?,
            expires: db("expires")?,
            replaced: db("replaced")?,
            kinds: db("kinds")?,
            paths: db("paths")?,
            bin: db("bin")?,
            bin_index: db("bin_index")?,
            rollbacks: db("rollbacks")?,
            erasures: db("erasures")?,
            waiting: db("waiting")?,
            files: db("files")?,
            copies: db("copies")?,
            followed: db("followed")?,
        };
        let version = format!("{SPEC} {LAYOUT}");
        let mut txn = env.write_txn()?;
        let made_by = txn
            .get(t.meta, b"version")?
            .map(|v| String::from_utf8_lossy(v).into_owned());
        match made_by {
            Some(by) if by != version => anyhow::bail!(
                "{} was made by another draft of Ankh (\"{by}\", and this relay has \"{version}\"). Drafts have no way from one to the next: move it aside to start anew",
                dir.display()
            ),
            Some(_) => drop(txn),
            None => {
                txn.put(t.meta, b"version", version.as_bytes())?;
                txn.commit()?;
            }
        }
        let since_every = 60_000;
        let store = Arc::new(Store {
            env: Arc::new(env),
            t,
            dir: dir.to_owned(),
            files,
            boot_id,
            kinds: Kinds::new(),
            key_states: KeyStates::default(),
            clock,
            rules,
            since_every,
            changes: broadcast::channel(CHANGES).0,
            listeners: Arc::default(),
            keys: AtomicU64::new(0),
            jobs: Mutex::default(),
            writer: Mutex::default(),
            checkpoints: Mutex::new(Checkpoints {
                last: Instant::now(),
                finishing: None,
            }),
        });
        store
            .write_now(|w| w.take_up_one_definition())
            .map_err(|err| anyhow::anyhow!("bringing {} up to date: {err:?}", dir.display()))?;
        Ok(store)
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn env(&self) -> &Env {
        &self.env
    }

    /// Everything written from now on.
    pub fn changes(&self) -> broadcast::Receiver<Arc<Change>> {
        self.changes.subscribe()
    }

    /// What's written from now on that someone asks for.
    pub fn listen(&self) -> Ear {
        self.listeners.listen()
    }

    /// Tell nobody who listens anything any more.
    pub fn hush(&self) {
        self.listeners.close();
    }

    /// How often key records have changed.
    pub fn keys_changed(&self) -> u64 {
        self.keys.load(Ordering::Acquire)
    }

    /// Read in one transaction. Keep it short: see [`crate::reads`].
    pub fn read<T>(&self, f: impl FnOnce(&View) -> Result<T>) -> Result<T> {
        self.reads().read(f)
    }

    /// Reads that take as long as they do.
    pub fn reads(&self) -> Reads<'_> {
        Reads {
            store: self,
            left: None,
        }
    }

    /// Answer something where it's asked, if that takes less than handing it
    /// to another thread, and else not: `None`.
    pub fn quickly<T>(&self, f: impl FnOnce(&Reads) -> Result<T>) -> Result<Option<T>> {
        let reads = Reads {
            store: self,
            left: Some(Cell::new(QUICK)),
        };
        match f(&reads) {
            Err(Fail::Failed(err)) if err.is::<Slow>() => Ok(None),
            answer => answer.map(Some),
        }
    }

    pub fn kind(&self, id: &str) -> Option<Arc<Kind>> {
        self.kinds
            .cached(id)
            .or_else(|| self.read(|view| Ok(view.kind(id))).ok().flatten())
    }

    /// Start the thread that writes.
    pub fn start(self: &Arc<Store>) -> anyhow::Result<()> {
        let (send, receive) = std::sync::mpsc::sync_channel::<Job>(MAX_BATCH * 4);
        let store = self.clone();
        let thread = std::thread::Builder::new()
            .name("ankh-writer".into())
            .spawn(move || store.run(&receive))?;
        *self.jobs.lock().expect("unpoisoned") = Some(send);
        *self.writer.lock().expect("unpoisoned") = Some(thread);
        Ok(())
    }

    /// Do what waits to be written, make it durable, and stop writing.
    pub fn stop(&self) {
        drop(self.jobs.lock().expect("unpoisoned").take());
        if let Some(writer) = self.writer.lock().expect("unpoisoned").take() {
            let _ = writer.join();
        }
        if let Err(err) = self.checkpoint() {
            tracing::error!("the Ankh store's last checkpoint failed: {err:#}");
        }
    }

    fn run(&self, jobs: &std::sync::mpsc::Receiver<Job>) {
        use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
        let mut unfinished = true;
        loop {
            // What's left of undoing or erasing goes on between jobs.
            let wait = if unfinished {
                std::time::Duration::ZERO
            } else {
                std::time::Duration::from_secs(1)
            };
            let mut batch = match jobs.recv_timeout(wait) {
                Ok(job) => vec![job],
                Err(Timeout) => Vec::new(),
                Err(Disconnected) => return,
            };
            while batch.len() < MAX_BATCH
                && let Ok(job) = jobs.try_recv()
            {
                batch.push(job);
            }
            if batch.is_empty() && !unfinished {
                self.checkpoint_if_due();
                continue;
            }
            self.commit(batch, unfinished);
            unfinished = self.read(|view| Ok(view.is_unfinished()?)).unwrap_or(false);
        }
    }

    /// Do some jobs in one transaction, then tell of them.
    fn commit(&self, jobs: Vec<Job>, unfinished: bool) {
        self.checkpoint_if_due();
        let mut after: Vec<Box<dyn FnOnce(bool) + Send>> = Vec::new();
        let done = (|| -> Result<Written> {
            let mut txn = self.env.write_txn()?;
            let mut write = Write::begin(&mut txn, self)?;
            for job in jobs {
                after.push(job(&mut write));
                if let Some(err) = write.failed.take() {
                    return Err(err);
                }
            }
            if unfinished {
                write.go_on()?;
            }
            let written = write.end()?;
            txn.commit()?;
            Ok(written)
        })();
        match done {
            Ok(Written {
                changes,
                learned,
                keys_changed,
            }) => {
                if keys_changed {
                    self.keys.fetch_add(1, Ordering::Release);
                }
                learned
                    .into_values()
                    .for_each(|kind| self.kinds.remember(kind));
                let changes: Vec<_> = changes.into_iter().map(Arc::new).collect();
                self.listeners.tell(&changes);
                for change in changes {
                    // Nobody may be listening.
                    let _ = self.changes.send(change);
                }
                after.into_iter().for_each(|f| f(true));
            }
            Err(err) => {
                tracing::error!("writing to the Ankh store failed: {err:?}");
                after.into_iter().for_each(|f| f(false));
            }
        }
    }

    /// Do something in a write transaction. Whether it's refused or not, what
    /// it wrote stays, so it must refuse before it writes.
    pub async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Write) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (send, receive) = oneshot::channel();
        let job = job(f, move |out| drop(send.send(out)));
        let jobs = self.jobs.lock().expect("unpoisoned").clone();
        let Some(jobs) = jobs else {
            return Err(Fail::Failed(anyhow::anyhow!("the store is closed")));
        };
        // Only when the disk can't keep up is there a wait here.
        if let Err(std::sync::mpsc::TrySendError::Full(job)) = jobs.try_send(job) {
            let _ = tokio::task::spawn_blocking(move || jobs.send(job)).await;
        }
        receive
            .await
            .unwrap_or_else(|_| Err(Fail::Failed(anyhow::anyhow!("the store is closed"))))
    }

    /// Do something in a write transaction now, on this thread, as tests do.
    pub fn write_now<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Write) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (send, receive) = std::sync::mpsc::channel();
        self.commit(vec![job(f, move |out| drop(send.send(out)))], false);
        receive
            .recv()
            .unwrap_or_else(|_| Err(Fail::Failed(anyhow::anyhow!("it wasn't written"))))
    }

    fn files(&self) -> Vec<PathBuf> {
        checkpoint::files(&self.dir, &[])
    }

    /// As [`crate::store::Store`]'s: make the latest commit durable, on a
    /// thread of its own, if it's time.
    fn checkpoint_if_due(&self) {
        let mut checkpoints = self.checkpoints.lock().expect("unpoisoned");
        if checkpoints.last.elapsed() < checkpoint::INTERVAL
            || checkpoints
                .finishing
                .as_ref()
                .is_some_and(|f| !f.is_finished())
        {
            return;
        }
        checkpoints.last = Instant::now();
        let metas = match checkpoint::begin(&self.env) {
            Ok(metas) => metas,
            Err(err) => {
                return tracing::error!("beginning a checkpoint of the Ankh store failed: {err:#}");
            }
        };
        let (env, dir, files, boot_id) = (
            self.env.clone(),
            self.dir.clone(),
            self.files(),
            self.boot_id.clone(),
        );
        let finish = move || {
            if let Err(err) = checkpoint::finish(&env, &dir, &files, boot_id.as_deref(), &metas) {
                tracing::error!("a checkpoint of the Ankh store failed: {err:#}");
            }
        };
        checkpoints.finishing = std::thread::Builder::new()
            .name("ankh-checkpoint".into())
            .spawn(finish)
            .ok();
    }

    fn checkpoint(&self) -> anyhow::Result<()> {
        let mut checkpoints = self.checkpoints.lock().expect("unpoisoned");
        if let Some(finishing) = checkpoints.finishing.take() {
            let _ = finishing.join();
        }
        let metas = checkpoint::begin(&self.env)?;
        checkpoint::finish(
            &self.env,
            &self.dir,
            &self.files(),
            self.boot_id.as_deref(),
            &metas,
        )
    }
}

fn job<T: Send + 'static>(
    f: impl FnOnce(&mut Write) -> Result<T> + Send + 'static,
    then: impl FnOnce(Result<T>) + Send + 'static,
) -> Job {
    Box::new(move |write| {
        let out = match f(write) {
            Err(Fail::Failed(err)) => {
                write.failed = Some(Fail::Failed(err));
                Err(Fail::Failed(anyhow::anyhow!("the relay couldn't write")))
            }
            out => out,
        };
        Box::new(move |done| {
            then(if done {
                out
            } else {
                Err(Fail::Failed(anyhow::anyhow!("the relay couldn't write")))
            })
        })
    })
}

/// What a transaction reads.
pub struct View<'a, 'e> {
    pub txn: &'a Txn<'e>,
    pub store: &'a Store,
    pub now: i64,
    /// The kinds that a write transaction learned, if it's one.
    learned: Option<&'a HashMap<String, Arc<Kind>>>,
    /// How much more may be read, if that has to be quick.
    left: Option<&'a Cell<usize>>,
}

/// What an answer is read by, in one transaction or several.
pub struct Reads<'s> {
    store: &'s Store,
    left: Option<Cell<usize>>,
}

impl Reads<'_> {
    /// Read in one transaction. Keep it short: see [`crate::reads`].
    pub fn read<T>(&self, f: impl FnOnce(&View) -> Result<T>) -> Result<T> {
        let txn = self.store.env.read_txn()?;
        f(&View {
            txn: &txn,
            store: self.store,
            now: self.store.now(),
            learned: None,
            left: self.left.as_ref(),
        })
    }
}

/// The most that a request's definition has in canonical form.
pub const MAX_DEFINITION_BYTES: usize = 65_536;

impl Definitions for View<'_, '_> {
    fn seen(&self, text: &str) -> Option<(Arc<Kind>, usize)> {
        let start = text.as_bytes().first_chunk::<START>()?;
        let texts = self.store.kinds.texts.read().expect("unpoisoned");
        let alike = texts.by_start.get(start)?;
        alike
            .iter()
            .find(|(known, _)| text.starts_with(&known[..]))
            .map(|(known, kind)| (kind.clone(), known.len()))
    }

    fn read(&self, id: &str, definition: &str) -> std::result::Result<Arc<Kind>, ankh::Error> {
        let value = Value::parse(definition)?;
        let canonical = value.canonical();
        if canonical.len() > MAX_DEFINITION_BYTES {
            return Err(ankh::Error::new(
                "too-large",
                format!(
                    "a request's definition is at most {MAX_DEFINITION_BYTES} bytes in canonical form"
                ),
            ));
        }
        if let Some(kind) = self.kind(id)
            && kind.canonical() == canonical
        {
            let mut texts = self.store.kinds.texts.write().expect("unpoisoned");
            texts.add(definition, &kind);
            return Ok(kind);
        }
        if cid::of_bytes(canonical.as_bytes()) != id {
            return Err(ankh::Error::new(
                "invalid",
                format!("the definition isn't that of {id}, the record's kind"),
            ));
        }
        Kind::parse(&value).map(Arc::new)
    }
}

/// The first key after all those that start with this.
pub fn after(prefix: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.pop() {
        if last < 0xff {
            out.push(last + 1);
            break;
        }
    }
    out
}

/// The last entry whose key is before this one.
pub fn seek_before<'t>(
    cursor: &mut Cursor<'t>,
    key: &[u8],
) -> lmdb::Result<Option<lmdb::Entry<'t>>> {
    match cursor.set_range(key)? {
        Some(_) => cursor.prev(),
        None => cursor.last(),
    }
}

/// The most that answering takes of a thread that others wait for, in about
/// as many thousand instructions: less than half a millisecond. That's a
/// page of what a few hundred people said, with who they are.
const QUICK: usize = 2_000;

/// That an answer would take more than that: see [`Store::quickly`].
#[derive(Debug)]
struct Slow;

impl std::fmt::Display for Slow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("it takes too long where it's asked")
    }
}

impl std::error::Error for Slow {}

impl From<Slow> for Fail {
    fn from(slow: Slow) -> Fail {
        Fail::Failed(slow.into())
    }
}

impl<'a> View<'a, '_> {
    pub fn t(&self) -> Tables {
        self.store.t
    }

    /// Take so many thousand instructions, about, to read what's next,
    /// unless it has to be quick and that's too much.
    pub fn spend(&self, n: usize) -> Result<()> {
        if let Some(left) = self.left {
            left.set(left.get().checked_sub(n).ok_or(Slow)?);
        }
        Ok(())
    }

    pub fn kind(&self, id: &str) -> Option<Arc<Kind>> {
        if let Some(kind) = self
            .store
            .kinds
            .cached(id)
            .or_else(|| self.learned?.get(id).cloned())
        {
            return Some(kind);
        }
        let json = self.txn.get(self.t().kinds, &id_key(id)?).ok()??;
        let kind =
            Arc::new(Kind::parse(&Value::parse(std::str::from_utf8(json).ok()?).ok()?).ok()?);
        self.store.kinds.remember(kind.clone());
        Some(kind)
    }

    /// The kinds that index a path so, that a filter needn't name to find
    /// their records, at most so many.
    pub fn kinds_with(&self, path: &str, mode: &str, most: usize) -> lmdb::Result<Vec<Arc<Kind>>> {
        let mut out: Vec<_> = kind::protocol()
            .iter()
            .filter(|k| k.is_indexed(path, mode) && !keys::is_hidden(k))
            .cloned()
            .collect();
        let prefix = keys::hash(&[mode.as_bytes(), path.as_bytes()]);
        self.each(self.t().paths, &prefix, |key, _| {
            out.extend(self.kind(&id_of(&key[16..])));
            Ok(out.len() <= most)
        })?;
        Ok(out)
    }

    /// Every entry whose key starts so, in order, until told `false`.
    pub fn each(
        &self,
        db: Db,
        prefix: &[u8],
        mut f: impl FnMut(&'a [u8], &'a [u8]) -> lmdb::Result<bool>,
    ) -> lmdb::Result<()> {
        let mut cursor = self.txn.cursor(db)?;
        // LMDB takes no empty key.
        let mut entry = if prefix.is_empty() {
            cursor.first()?
        } else {
            cursor.set_range(prefix)?
        };
        while let Some((key, value)) = entry.filter(|(key, _)| key.starts_with(prefix)) {
            if !f(key, value)? {
                break;
            }
            entry = cursor.next()?;
        }
        Ok(())
    }

    /// The first so many keys that start so.
    pub fn first(&self, db: Db, prefix: &[u8], most: usize) -> lmdb::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        self.each(db, prefix, |key, _| {
            if out.len() < most {
                out.push(key.to_vec());
            }
            Ok(out.len() < most)
        })?;
        Ok(out)
    }

    pub fn header(&self, seq: u64) -> lmdb::Result<Option<Header>> {
        self.txn
            .get(self.t().records, &seq.to_be_bytes())?
            .map(|v| Ok(Header::decode(v)?.0))
            .transpose()
    }

    pub fn load(&self, seq: u64) -> lmdb::Result<Option<Held>> {
        self.txn
            .get(self.t().records, &seq.to_be_bytes())?
            .map(|v| self.decode(seq, v))
            .transpose()
    }

    pub(super) fn decode(&self, seq: u64, value: &[u8]) -> lmdb::Result<Held> {
        let (header, json) = Header::decode(value)?;
        self.parse(seq, header, Text(json))
    }

    pub(super) fn parse(&self, seq: u64, header: Header, text: Text) -> lmdb::Result<Held> {
        let corrupted = lmdb::Error::corrupted;
        let record = std::str::from_utf8(text.0)
            .ok()
            .and_then(|json| Record::from_canonical(json).ok())
            .map(Arc::new)
            .ok_or_else(corrupted)?;
        let kind = self.kind(record.kind()).ok_or_else(corrupted)?;
        Ok(Held {
            seq,
            header,
            record,
            kind,
        })
    }

    pub fn seq_of(&self, id: &str) -> lmdb::Result<Option<u64>> {
        let Some(key) = id_key(id) else {
            return Ok(None);
        };
        Ok(self.txn.get(self.t().ids, &key)?.map(keys::seq_at_end))
    }

    /// A record by its id, though it may have expired.
    pub fn get(&self, id: &str) -> lmdb::Result<Option<Held>> {
        self.seq_of(id)?.map_or(Ok(None), |seq| self.load(seq))
    }

    /// The versions at an address, the current one first.
    pub fn versions(&self, address: &str) -> lmdb::Result<Vec<u64>> {
        let mut out = Vec::new();
        self.each(self.t().versions, &address_key(address), |_, seq| {
            out.push(keys::seq_at_end(seq));
            Ok(true)
        })?;
        Ok(out)
    }

    pub fn current_seq(&self, address: &str) -> lmdb::Result<Option<u64>> {
        let mut out = None;
        self.each(self.t().versions, &address_key(address), |_, seq| {
            out = Some(keys::seq_at_end(seq));
            Ok(false)
        })?;
        Ok(out)
    }

    /// An address's current version (04 §1), though it may have expired.
    pub fn current(&self, address: &str) -> lmdb::Result<Option<Held>> {
        self.current_seq(address)?
            .map_or(Ok(None), |seq| self.load(seq))
    }

    fn unexpired(&self, address: &str) -> lmdb::Result<Option<Held>> {
        Ok(self
            .current(address)?
            .filter(|held| !held.header.is_expired(self.now)))
    }

    /// What an author's key record says of one of their keys (01 §6).
    pub fn key_state(&self, author: &str, key: &str) -> lmdb::Result<Option<Arc<KeyState>>> {
        let Some(seq) = self.current_seq(&uri::address(author, SIGNING_KEY, key))? else {
            return Ok(None);
        };
        if let Some(state) = self.store.key_states.get(seq) {
            return Ok(Some(state));
        }
        let Some(held) = self.load(seq)? else {
            return Ok(None);
        };
        let state = KeyState::of(&held.record).map(Arc::new);
        // What a write transaction has may never be committed, and its
        // numbers then given to others.
        if let (Some(state), None) = (&state, self.learned)
            && held.record.canonical().len() <= MAX_KEY_RECORD
        {
            self.store.key_states.put(seq, state.clone());
        }
        Ok(state)
    }

    /// Whether the relay has a key record of this identity (10 §3).
    pub fn knows(&self, author: &str) -> lmdb::Result<bool> {
        self.any(&keys::author_kind(author, SIGNING_KEY))
    }

    /// Whether any current record has a term.
    fn any(&self, term: &Hash) -> lmdb::Result<bool> {
        let mut found = false;
        self.each(
            self.t().terms,
            &Order::Published.prefix(false, term),
            |_, _| {
                found = true;
                Ok(false)
            },
        )?;
        Ok(found)
    }

    /// Whether a current record that hasn't expired has a term.
    pub fn any_unexpired(&self, term: &Hash) -> lmdb::Result<bool> {
        let mut found = false;
        self.each(
            self.t().terms,
            &Order::Published.prefix(false, term),
            |key, _| {
                found = self
                    .header(keys::seq_at_end(key))?
                    .is_some_and(|h| !h.is_expired(self.now));
                Ok(!found)
            },
        )?;
        Ok(found)
    }

    /// When the latest deletion held was published, of those found so (04 §5).
    fn deletion(&self, name: &Hash) -> lmdb::Result<Option<[u8; 7]>> {
        let mut cursor = self.txn.cursor(self.t().internal)?;
        let last = seek_before(&mut cursor, &after(name))?.filter(|(key, _)| key.starts_with(name));
        Ok(last.and_then(|(key, _)| key[16..].first_chunk().copied()))
    }

    /// Whether deleting all of the records of whoever is `named` reaches this
    /// one (04 §5.1): deletions go too, as they reach only what it does.
    fn is_reached(record: &Record, kind: &Kind, named: impl Fn(&str) -> bool) -> bool {
        keys::deleters(record, kind).into_iter().any(&named)
            || (kind.can_delete() && named(record.author()))
    }

    /// How the deletions held delete a record, if they do, whether or not
    /// the relay has it (04 §5).
    fn why_deleted(&self, record: &Record, kind: &Kind) -> lmdb::Result<Option<&'static str>> {
        let at = time_key(time::millis(record.published()));
        let mut who: Vec<&str> = keys::deleters(record, kind);
        if kind.can_delete() {
            who.push(record.author());
        }
        for who in &who {
            if self
                .deletion(&keys::deletes(who))?
                .is_some_and(|deleted| at <= deleted)
            {
                return Ok(Some(
                    "the records of its author, or of someone who may delete it, were deleted after it was published",
                ));
            }
        }
        // A deletion that came first counts if its author may delete the record.
        // Of an address, it goes by when that was first published, which its
        // edits keep.
        let address = address_of(record);
        let name = address.as_deref().unwrap_or(record.id());
        for who in keys::deleters(record, kind) {
            let deleted = self.deletion(&keys::deletes_by(name, who))?;
            match (&address, deleted) {
                (None, Some(_)) => return Ok(Some("the record was deleted")),
                (Some(_), Some(deleted)) if at <= deleted => {
                    return Ok(Some("the address was deleted after it was first published"));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Whether the relay has a record that isn't expired (04 §4).
    pub fn has(&self, record: &Record) -> Result<Option<Held>> {
        match self.get(record.id())? {
            Some(held) if held.header.is_expired(self.now) => {
                Err(refuse("expired", "the record has expired"))
            }
            held => Ok(held),
        }
    }

    /// Why the relay won't take a record that it doesn't have, if it won't.
    pub fn check_gone(&self, record: &Record, kind: &Kind) -> Result<()> {
        if kind.publish() == kind::Publish::Pass {
            return Ok(());
        }
        if record
            .expires()
            .is_some_and(|at| time::millis(at) <= self.now)
        {
            return Err(refuse("expired", "the record has expired"));
        }
        match self.why_deleted(record, kind)? {
            Some(why) => Err(refuse("deleted", why)),
            None => Ok(()),
        }
    }

    /// Whether the relay has a record only as a copy (13 §4.1).
    pub fn is_copy(&self, id: &IdKey) -> lmdb::Result<bool> {
        Ok(self.txn.get(self.t().copies, id)?.is_some())
    }

    /// Of the copies after one, up to `most`, those to drop, and the last one
    /// looked at unless that was all: copies of authors that aren't
    /// `followed`, and those that came before `since`. What has an empty slot
    /// stays as long as its author is followed, and key records, homes and
    /// what deletes others always do, as do old versions as long as the
    /// current one.
    pub fn copies_to_drop(
        &self,
        after: Option<&IdKey>,
        most: usize,
        followed: &dyn Fn(&str) -> bool,
        since: i64,
    ) -> lmdb::Result<(Vec<IdKey>, Option<IdKey>)> {
        let t = self.t();
        let (mut out, mut last) = (Vec::new(), None);
        let mut cursor = self.txn.cursor(t.copies)?;
        let mut entry = match after {
            None => cursor.first()?,
            Some(id) => match cursor.set_range(id)? {
                Some((key, _)) if key == id => cursor.next()?,
                entry => entry,
            },
        };
        for _ in 0..most {
            let Some((key, author)) = entry else {
                return Ok((out, None));
            };
            let id: IdKey = key.try_into().map_err(|_| lmdb::Error::corrupted())?;
            last = Some(id);
            entry = cursor.next()?;
            let Some(seq) = self.txn.get(t.ids, &id)?.map(keys::seq_at_end) else {
                // What's hidden may come back, and is a copy still.
                if self.txn.get(t.bin, &id)?.is_none() {
                    out.push(id);
                }
                continue;
            };
            let author = std::str::from_utf8(author).map_err(|_| lmdb::Error::corrupted())?;
            let is_followed = followed(author);
            let Some(header) = self.header(seq)? else {
                continue;
            };
            if header.replaced.is_some() || (is_followed && header.received >= since) {
                continue;
            }
            let Some(held) = self.load(seq)? else {
                continue;
            };
            let stays = matches!(held.kind.id(), SIGNING_KEY | HOMES)
                || (is_followed && held.record.slot() == Some(""))
                || !held.kind.deleted(&held.record).is_empty();
            if !stays {
                out.push(id);
            }
        }
        Ok((out, last))
    }

    /// Up to which `meta.seq` authors were followed, and at which home, up to
    /// so many of those after one.
    pub fn followed(
        &self,
        after: Option<&str>,
        most: usize,
    ) -> lmdb::Result<Vec<(String, String, u64)>> {
        let mut out = Vec::new();
        let mut cursor = self.txn.cursor(self.t().followed)?;
        let mut entry = match after {
            None => cursor.first()?,
            Some(who) => match cursor.set_range(who.as_bytes())? {
                Some((key, _)) if key == who.as_bytes() => cursor.next()?,
                entry => entry,
            },
        };
        while let Some((who, value)) = entry.filter(|_| out.len() < most) {
            let (seq, home) = value
                .split_first_chunk()
                .ok_or_else(lmdb::Error::corrupted)?;
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            out.push((text(who), text(home), u64::from_be_bytes(*seq)));
            entry = cursor.next()?;
        }
        Ok(out)
    }

    /// Whether something is still to be undone or erased.
    fn is_unfinished(&self) -> lmdb::Result<bool> {
        Ok(self.txn.len(self.t().rollbacks)? > 0 || self.txn.len(self.t().erasures)? > 0)
    }
}

/// How far undoing what a key did is, since its `since` changed (01 §8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rollback {
    author: String,
    key: String,
    /// What the relay took from the key after this `meta.seq` hasn't been
    /// looked at.
    after: u64,
    /// The last `meta.seq` when this began. What came later is only what the
    /// rollback itself put back.
    upto: u64,
}

impl Rollback {
    fn encode(&self) -> Vec<u8> {
        let mut out = [self.after.to_be_bytes(), self.upto.to_be_bytes()].concat();
        out.extend(self.author.as_bytes());
        out
    }

    fn decode(key: &[u8], value: &[u8]) -> Option<Rollback> {
        let (after, rest) = value.split_first_chunk()?;
        let (upto, author) = rest.split_first_chunk()?;
        Some(Rollback {
            author: String::from_utf8(author.to_vec()).ok()?,
            key: String::from_utf8(key.to_vec()).ok()?,
            after: u64::from_be_bytes(*after),
            upto: u64::from_be_bytes(*upto),
        })
    }
}

/// How the bin finds what's in it, which starts its index's keys.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Bin {
    /// By address.
    Address = b'a',
    /// By who may delete it, or wrote it.
    Involves = b'w',
    /// By the key it's undone for, and when it was received.
    Rolled = b'r',
    /// Those that may come back.
    Marked = b'm',
    /// By when it was put there.
    At = b't',
}

impl Bin {
    fn key(self, by: &[u8]) -> Vec<u8> {
        let mut out = vec![self as u8];
        out.extend(by);
        out
    }

    fn entry(self, by: &[u8], id: &IdKey) -> Vec<u8> {
        let mut out = self.key(by);
        out.extend(id);
        out
    }
}

/// A record in the bin.
struct Binned {
    held: Held,
    at: i64,
    rolled: bool,
    marked: bool,
}

/// What's done once a write transaction is committed.
struct Written {
    changes: Vec<Change>,
    learned: HashMap<String, Arc<Kind>>,
    keys_changed: bool,
}

/// A write transaction, with the protocol's rules.
pub struct Write<'a, 'e> {
    txn: &'a mut RwTxn<'e>,
    pub store: &'a Store,
    pub now: i64,
    learned: HashMap<String, Arc<Kind>>,
    last_seq: u64,
    change: Change,
    changes: Vec<Change>,
    /// Whether a key record changed.
    keys_changed: bool,
    failed: Option<Fail>,
}

impl<'a, 'e> Write<'a, 'e> {
    fn begin(txn: &'a mut RwTxn<'e>, store: &'a Store) -> Result<Self> {
        let last_seq = txn.get(store.t.meta, b"seq")?.map_or(0, keys::seq_at_end);
        Ok(Write {
            txn,
            store,
            now: store.now(),
            learned: HashMap::new(),
            last_seq,
            change: Change::default(),
            changes: Vec::new(),
            keys_changed: false,
            failed: None,
        })
    }

    fn end(mut self) -> Result<Written> {
        self.told()?;
        self.txn
            .put(self.store.t.meta, b"seq", &self.last_seq.to_be_bytes())?;
        Ok(Written {
            changes: self.changes,
            learned: self.learned,
            keys_changed: self.keys_changed,
        })
    }

    pub fn view(&self) -> View<'_, 'e> {
        View {
            txn: self.txn,
            store: self.store,
            now: self.now,
            learned: Some(&self.learned),
            left: None,
        }
    }

    pub fn t(&self) -> Tables {
        self.store.t
    }

    pub fn put(&mut self, db: Db, key: &[u8], value: &[u8]) -> Result<()> {
        self.txn.put(db, key, value)?;
        Ok(())
    }

    pub fn delete(&mut self, db: Db, key: &[u8]) -> Result<bool> {
        Ok(self.txn.del(db, key, None)?)
    }

    /// End what one job changed.
    pub(super) fn told(&mut self) -> Result<()> {
        let mut change = std::mem::take(&mut self.change);
        change.commit = self.txn.id();
        for gone in &mut change.gone {
            if let Some(address) = gone.held.address() {
                gone.now = self.view().unexpired(&address)?;
            }
        }
        if !change.arrived.is_empty() || !change.gone.is_empty() {
            self.changes.push(change);
        }
        Ok(())
    }

    /// The next record's `meta.seq`: the time in microseconds, or one more
    /// than the last given if the clock isn't past it, so never one given
    /// before, though the store was restored from a backup (02 §4.2).
    pub(super) fn next_seq(&mut self) -> u64 {
        self.last_seq = (self.now.max(0) as u64 * 1000).max(self.last_seq + 1);
        self.last_seq
    }

    // Coming from an earlier draft.

    /// Until draft 49cbf6d, a deletion of an address was only valid by who
    /// may delete it, so it was found by the address alone, and a request had
    /// a list of `definitions`. Once, find those by their author too, and
    /// have what's scheduled as it's sent now.
    fn take_up_one_definition(&mut self) -> Result<()> {
        let t = self.t();
        if self.txn.get(t.meta, ONE_DEFINITION)?.is_some() {
            return Ok(());
        }
        let deletions = Order::Seq.prefix(false, &keys::term(None, keys::DELETES_ANY, b""));
        for key in self.view().first(t.terms, &deletions, usize::MAX)? {
            if let Some(held) = self.view().load(keys::seq_at_end(&key))? {
                self.index_internal(&held, true)?;
            }
        }
        for key in self.view().first(t.waiting, b"s", usize::MAX)? {
            let found = self.txn.get(t.waiting, &key)?;
            if let Some(now) = found.and_then(super::schedule::with_one_definition) {
                self.put(t.waiting, &key, now.as_bytes())?;
            }
        }
        self.put(t.meta, ONE_DEFINITION, b"")
    }

    /// Undo that, for the test of it: `address`, which `who` deleted, is
    /// found by itself alone, and what's scheduled has `definitions`.
    #[cfg(test)]
    pub fn forget_one_definition(&mut self, address: &str, who: &str) -> Result<()> {
        let t = self.t();
        let by = keys::deletes_by(address, who);
        let found = self.view().first(t.internal, &by, usize::MAX)?;
        assert!(!found.is_empty());
        for key in found {
            self.delete(t.internal, &key)?;
        }
        for key in self.view().first(t.waiting, b"s", usize::MAX)? {
            let held = self.txn.get(t.waiting, &key)?.unwrap_or_default();
            let Value::Object(mut held) =
                Value::parse_query(&String::from_utf8_lossy(held)).unwrap()
            else {
                panic!("it's an object");
            };
            let Some(Value::Object(request)) = held.get_mut("request") else {
                panic!("it has a request");
            };
            let own = request.remove("definition").unwrap();
            request.insert("definitions".into(), Value::Array(vec![own]));
            self.put(t.waiting, &key, Value::from(held).canonical().as_bytes())?;
        }
        self.delete(t.meta, ONE_DEFINITION).map(drop)
    }

    // Keeping records.

    fn learn(&mut self, kind: &Arc<Kind>) -> Result<()> {
        if self.view().kind(kind.id()).is_some() {
            return Ok(());
        }
        let key =
            id_key(kind.id()).ok_or_else(|| anyhow::anyhow!("a kind by an unsupported CID"))?;
        self.txn
            .put(self.t().kinds, &key, kind.canonical().as_bytes())?;
        if !keys::is_hidden(kind) {
            for (path, modes) in kind.indexes() {
                for mode in modes {
                    let mut at = keys::hash(&[mode.as_bytes(), path.as_bytes()]).to_vec();
                    at.extend(key);
                    self.txn.put(self.t().paths, &at, b"")?;
                }
            }
        }
        self.learned.insert(kind.id().to_owned(), kind.clone());
        Ok(())
    }

    fn save(&mut self, held: &Held) -> Result<()> {
        self.put(
            self.t().records,
            &held.seq.to_be_bytes(),
            &held.header.encode(held.record.canonical()),
        )
    }

    /// Put a record in the indexes that queries read, or take it out.
    fn index(&mut self, held: &Held, old: bool, put: bool) -> Result<()> {
        let terms = Terms::of(&held.record, &held.kind);
        let (t, tail) = (self.t(), Order::Published.tail(&held.header, held.seq));
        let mut write = |db, mut key: Vec<u8>, tail: &[u8]| -> Result<()> {
            key.extend(tail);
            if put {
                self.txn.put(db, &key, b"").map(drop)?
            } else {
                self.txn.del(db, &key, None).map(drop)?
            }
            Ok(())
        };
        for term in &terms.terms {
            for order in Order::EACH {
                write(
                    t.terms,
                    order.prefix(old, term),
                    &order.tail(&held.header, held.seq),
                )?;
            }
        }
        for word in &terms.words {
            write(t.terms, Order::Published.prefix(old, word), &tail)?;
        }
        for (field, value) in &terms.sorted {
            let mut key = vec![u8::from(old)];
            key.extend(field);
            key.extend(value);
            write(t.sorted, key, &tail)?;
        }
        Ok(())
    }

    /// Put a record in the indexes that the store itself reads, or take it out.
    fn index_internal(&mut self, held: &Held, put: bool) -> Result<()> {
        let t = self.t();
        let tail = Order::Published.tail(&held.header, held.seq);
        let seq = held.seq.to_be_bytes();
        let mut entries: Vec<(Db, Vec<u8>)> = keys::internal(&held.record, &held.kind)
            .iter()
            .map(|by| (t.internal, [&by[..], &tail].concat()))
            .collect();
        if let Some(key) = held.record.key() {
            entries.push((
                t.signed,
                [&keys::hash(&[key.as_bytes()])[..], &seq].concat(),
            ));
        }
        if let Some(expires) = held.header.expires {
            entries.push((t.expires, [&time_key(expires)[..], &seq].concat()));
        }
        for (db, key) in entries {
            if put {
                self.put(db, &key, b"")?
            } else {
                {
                    self.delete(db, &key)?;
                }
            }
        }
        Ok(())
    }

    /// Say whether a version is its address's current one.
    fn set_current(&mut self, held: &mut Held, current: bool) -> Result<()> {
        self.index(held, current, false)?;
        self.index(held, !current, true)?;
        held.header.replaced = (!current).then_some(self.now);
        if !current {
            self.put(
                self.t().replaced,
                &[&time_key(self.now)[..], &held.seq.to_be_bytes()].concat(),
                b"",
            )?;
        }
        self.save(held)
    }

    /// Keep a record, and give it as it's held, and whether it's current.
    fn insert(
        &mut self,
        record: Arc<Record>,
        kind: &Arc<Kind>,
        seq: u64,
        received: i64,
    ) -> Result<(Held, bool)> {
        let id =
            id_key(record.id()).ok_or_else(|| anyhow::anyhow!("a record by an unsupported CID"))?;
        let header = Header::of(&record, kind, id, received);
        let mut held = Held {
            seq,
            header,
            record,
            kind: kind.clone(),
        };
        let mut current = true;
        if let Some(address) = held.address() {
            let before = self.view().current(&address)?;
            let place = held.header.place(&address_key(&address));
            self.put(self.t().versions, &place, &seq.to_be_bytes())?;
            current = self.view().current_seq(&address)? == Some(seq);
            match before {
                Some(mut before) if current => self.set_current(&mut before, false)?,
                Some(_) => {
                    held.header.replaced = Some(self.now);
                    self.put(
                        self.t().replaced,
                        &[&time_key(self.now)[..], &seq.to_be_bytes()].concat(),
                        b"",
                    )?;
                }
                None => {}
            }
        }
        self.put(self.t().ids, &id, &seq.to_be_bytes())?;
        self.save(&held)?;
        self.index(&held, !current, true)?;
        self.index_internal(&held, true)?;
        Ok((held, current))
    }

    /// Hold a record no longer.
    fn remove(&mut self, held: &Held) -> Result<()> {
        let t = self.t();
        self.delete(t.records, &held.seq.to_be_bytes())?;
        self.delete(t.ids, &held.header.id)?;
        self.index(held, held.header.replaced.is_some(), false)?;
        self.index_internal(held, false)?;
        if let Some(at) = held.header.replaced {
            self.delete(
                t.replaced,
                &[&time_key(at)[..], &held.seq.to_be_bytes()].concat(),
            )?;
        }
        if let Some(address) = held.address() {
            self.delete(t.versions, &held.header.place(&address_key(&address)))?;
            if held.header.replaced.is_none()
                && let Some(mut next) = self.view().current(&address)?
            {
                self.delete(
                    t.replaced,
                    &[
                        &time_key(next.header.replaced.unwrap_or(0))[..],
                        &next.seq.to_be_bytes(),
                    ]
                    .concat(),
                )?;
                self.set_current(&mut next, true)?;
            }
        }
        Ok(())
    }

    // Publishing.

    /// Keep the work that a record held came with this time, where it's more
    /// than it had (02 §7).
    pub fn keep_work(&mut self, sent: &Record) -> Result<()> {
        let Some(mut held) = self.view().get(sent.id())? else {
            return Ok(());
        };
        for (algorithm, proof) in sent.proofs() {
            let bits = sent.work(algorithm);
            if bits > i64::from(held.header.work) {
                let mut record = Record::clone(&held.record);
                record.set_proof(algorithm, proof.clone());
                held.record = Arc::new(record);
                held.header.work = bits as u8;
                self.save(&held)?;
            }
        }
        Ok(())
    }

    /// Store a record that was [checked](super::rules::check), with the kinds
    /// it came with, or pass it on. What may have changed since it was
    /// checked is checked again.
    pub fn publish(&mut self, sent: &super::rules::Sent) -> Result<Taken> {
        let out = self.publish_one(sent);
        self.told()?;
        out
    }

    pub(super) fn publish_one(&mut self, sent: &super::rules::Sent) -> Result<Taken> {
        let (record, kind) = (&sent.record, &sent.kind);
        if let Some(held) = self.view().has(record)? {
            self.keep_work(record)?;
            let id = held.header.id;
            if sent.copy.is_none()
                && self.view().is_copy(&id)?
                && rules::is_admitted(&self.view(), sent)
            {
                self.delete(self.t().copies, &id)?;
            }
            return Ok(Taken::Duplicate);
        }
        self.view().check_gone(record, kind)?;
        super::rules::check_key(&self.view(), record, kind)?;
        if kind.publish() == kind::Publish::Pass {
            self.learn(&sent.kind)?;
            let id = id_key(record.id())
                .ok_or_else(|| anyhow::anyhow!("a record by an unsupported CID"))?;
            let held = Held {
                seq: 0,
                header: Header::of(record, kind, id, self.now),
                record: record.clone(),
                kind: kind.clone(),
            };
            self.change.arrived.push(Arrived {
                held,
                current: true,
                before: None,
                back: false,
                event: Event::default(),
            });
            self.waits_no_more(record, kind)?;
            return Ok(Taken::Passed);
        }
        let address = address_of(record);
        let before = match &address {
            Some(address) => self.view().unexpired(address)?,
            None => None,
        };
        if let Some(before) = &before {
            self.check_since(before, record)?;
            let ahead = is_ahead(kind, record, &before.record);
            if sent
                .replaces
                .as_ref()
                .is_some_and(|r| r.as_deref() != Some(before.id()) || !ahead)
            {
                let message =
                    "the current version isn't the one this replaces, or is dated after it";
                return Err(refuse_with(
                    "conflict",
                    message,
                    With::Current(before.id().to_owned()),
                ));
            }
        }
        self.learn(&sent.kind)?;
        let id =
            id_key(record.id()).ok_or_else(|| anyhow::anyhow!("a record by an unsupported CID"))?;
        if sent.copy.is_some() {
            self.put(self.t().copies, &id, record.author().as_bytes())?;
        } else {
            self.delete(self.t().copies, &id)?;
        }
        let late = sent.copy == Some(Copied::Late);
        let current = self.keep(record.clone(), kind, self.now, late)?;
        self.waits_no_more(record, kind)?;
        if !current {
            // Which versions an address has is for those who may read them (08 §12).
            let before = before.filter(|b| b.kind.may_read(sent.viewer.as_deref(), &b.record));
            return Ok(Taken::Stored {
                current: before.map(|b| b.id().to_owned()),
            });
        }
        if kind.id() == SIGNING_KEY {
            let since = |r: &Record| KeyState::of(r).and_then(|k| k.since);
            let key = record.slot().unwrap_or_default().to_owned();
            // Another `since`, or the first: what the key did is looked at anew.
            if since(record) != before.as_ref().and_then(|b| since(&b.record)) {
                let rollback = Rollback {
                    author: record.author().to_owned(),
                    key: key.clone(),
                    after: 0,
                    upto: self.last_seq,
                };
                self.put(self.t().rollbacks, key.as_bytes(), &rollback.encode())?;
                self.roll_back(ROLLBACK_BATCH)?;
            }
            self.keys_changed = true;
        }
        Ok(Taken::Stored { current: None })
    }

    /// A key's `since` may be changed again only after a while. A first one
    /// is always taken (01 §8.1).
    fn check_since(&self, before: &Held, record: &Record) -> Result<()> {
        let Some(old) = KeyState::of(&before.record).and_then(|k| k.since) else {
            return Ok(());
        };
        let new = KeyState::of(record).and_then(|k| k.since);
        let left = before.header.received + self.store.since_every - self.now;
        if new.as_ref() == Some(&old)
            || !is_ahead(&before.kind, record, &before.record)
            || left <= 0
        {
            return Ok(());
        }
        Err(refuse_with(
            "rate-limited",
            "the key's since was changed a moment ago",
            With::RetryAfter((left + 999) / 1000),
        ))
    }

    /// Keep a record, then delete what it deletes. Whether it's current.
    fn keep(
        &mut self,
        record: Arc<Record>,
        kind: &Arc<Kind>,
        received: i64,
        back: bool,
    ) -> Result<bool> {
        self.unbin(record.id())?;
        let before = match address_of(&record) {
            Some(address) => self.view().current(&address)?,
            None => None,
        };
        let seq = self.next_seq();
        let (held, current) = self.insert(record, kind, seq, received)?;
        let before = before.filter(|_| current);
        if let Some(before) = before.clone().filter(|b| !b.header.is_expired(self.now)) {
            self.go(before, true, false);
        }
        self.change.arrived.push(Arrived {
            held: held.clone(),
            current,
            before,
            back,
            event: Event::default(),
        });
        self.delete_named(&held)?;
        Ok(current)
    }

    fn go(&mut self, held: Held, current: bool, deleted: bool) {
        if self.change.gone.len() < MAX_GONE {
            self.change.gone.push(Gone {
                held,
                current,
                deleted,
                now: None,
            });
        }
    }

    /// Hide what a deletion names (04 §5). That it's kept is what refuses
    /// them from then on.
    fn delete_named(&mut self, by: &Held) -> Result<()> {
        for name in by.kind.clone().deleted(&by.record) {
            match name {
                Deleted::Id(id) => {
                    // An id names a regular record, which the deletion's author may delete.
                    let found = self.view().get(id)?.filter(|e| {
                        e.record.slot().is_none()
                            && e.kind.may_delete(by.record.author(), &e.record)
                    });
                    if let Some(held) = found {
                        self.depart(&held, true, false)?;
                    }
                }
                Deleted::Address(address) => {
                    let current = self.view().current_seq(address)?;
                    // The old ones first, so that none becomes current in between.
                    for seq in self.view().versions(address)?.into_iter().rev() {
                        let Some(held) = self.view().load(seq)? else {
                            continue;
                        };
                        // Who may goes by what all versions have: the author and slot.
                        if !held.kind.may_delete(by.record.author(), &held.record) {
                            break;
                        }
                        if held.header.published <= by.header.published {
                            self.depart(&held, current == Some(seq), false)?;
                        }
                    }
                }
                Deleted::Identity(who) => {
                    let mut value = by.header.published.to_be_bytes().to_vec();
                    value.extend(by.seq.to_be_bytes());
                    self.put(self.t().erasures, who.as_bytes(), &value)?;
                    self.erase(who)?;
                }
            }
        }
        Ok(())
    }

    /// Take a record away, as another deletes it, or it's undone (`rolled`).
    /// It could come back.
    fn depart(&mut self, held: &Held, current: bool, rolled: bool) -> Result<()> {
        self.remove(held)?;
        self.put_in_bin(&Binned {
            held: held.clone(),
            at: self.now,
            rolled,
            marked: false,
        })?;
        self.go(held.clone(), current, true);
        Ok(())
    }

    /// Go on erasing (04 §5.1), up to so many records: all that `who` may
    /// delete, for good, and what was only hidden.
    fn erase(&mut self, who: &str) -> Result<()> {
        let t = self.t();
        let Some(value) = self
            .txn
            .get(t.erasures, who.as_bytes())?
            .map(<[u8]>::to_vec)
        else {
            return Ok(());
        };
        let Some((until, rest)) = value.split_first_chunk::<8>() else {
            return Ok(());
        };
        let until = i64::from_be_bytes(*until);
        // Where it got to follows the erasure's own number.
        let (own, from) = rest.split_at(8.min(rest.len()));
        let own = keys::seq_at_end(own);
        let prefix = keys::involves(who);
        let mut start = [&prefix[..], from].concat();
        let mut found = Vec::new();
        let mut done = true;
        {
            let mut cursor = self.txn.cursor(t.internal)?;
            let end = [&prefix[..], &time_key(until + 1)].concat();
            let mut entry = cursor.set_range(&start)?;
            while let Some((key, _)) = entry.filter(|(key, _)| *key < &end[..]) {
                if found.len() == ERASE_BATCH {
                    start = key.to_vec();
                    done = false;
                    break;
                }
                found.push(keys::seq_at_end(key));
                entry = cursor.next()?;
            }
        }
        for seq in found {
            // One of the batch may have gone with another.
            let Some(held) = self.view().load(seq)?.filter(|h| h.seq != own) else {
                continue;
            };
            if View::is_reached(&held.record, &held.kind, |x| x == who) {
                self.remove(&held)?;
                let current = held.header.replaced.is_none();
                self.go(held, current, true);
            }
        }
        done &= !self.empty_files(who)?;
        let binned = Bin::Involves.key(&prefix);
        let mut after_id = Vec::new();
        if done {
            for key in self.view().first(t.bin_index, &binned, usize::MAX)? {
                after_id.push(key[binned.len()..].to_vec());
            }
        }
        for id in after_id {
            let Some(found) = self.binned(&id)? else {
                continue;
            };
            if found.held.header.published <= until
                && View::is_reached(&found.held.record, &found.held.kind, |x| x == who)
            {
                self.unbin(found.held.id())?;
            }
        }
        if done {
            self.delete(t.erasures, who.as_bytes())?;
        } else {
            let mut value = value[..16].to_vec();
            value.extend(&start[prefix.len()..]);
            self.put(t.erasures, who.as_bytes(), &value)?;
        }
        Ok(())
    }

    /// Keep a record whatever is asked of those published, for tests.
    #[cfg(test)]
    pub fn put_record(&mut self, sent: &super::rules::Sent) -> Result<()> {
        if self.view().has(&sent.record)?.is_none()
            && self.view().check_gone(&sent.record, &sent.kind).is_ok()
        {
            self.learn(&sent.kind)?;
            self.keep(sent.record.clone(), &sent.kind, self.now, false)?;
        }
        Ok(())
    }

    // The bin (04 §5.2).

    fn bin_entries(&self, b: &Binned) -> Vec<Vec<u8>> {
        let Held {
            header,
            record,
            kind,
            ..
        } = &b.held;
        let id = &header.id;
        let mut out = vec![Bin::At.entry(&time_key(b.at), id)];
        if let Some(address) = address_of(record) {
            out.push(Bin::Address.entry(&address_key(&address), id));
        }
        let mut who = keys::deleters(record, kind);
        who.push(record.author());
        out.extend(
            who.into_iter()
                .map(|who| Bin::Involves.entry(&keys::involves(who), id)),
        );
        if let Some(key) = record.key().filter(|_| b.rolled) {
            out.push(
                Bin::Rolled.entry(
                    &[
                        &keys::hash(&[key.as_bytes()])[..],
                        &time_key(header.received),
                    ]
                    .concat(),
                    id,
                ),
            );
        }
        if b.marked {
            out.push(Bin::Marked.entry(b"", id));
        }
        out
    }

    fn put_in_bin(&mut self, b: &Binned) -> Result<()> {
        let mut value = b.at.to_be_bytes().to_vec();
        value.push(u8::from(b.rolled) | u8::from(b.marked) << 1);
        value.extend(b.held.header.encode(b.held.record.canonical()));
        self.put(self.t().bin, &b.held.header.id, &value)?;
        for key in self.bin_entries(b) {
            self.put(self.t().bin_index, &key, b"")?;
        }
        Ok(())
    }

    fn binned(&self, id: &[u8]) -> Result<Option<Binned>> {
        let Some(value) = self.txn.get(self.t().bin, id)? else {
            return Ok(None);
        };
        let Some((at, rest)) = value.split_first_chunk() else {
            return Ok(None);
        };
        let Some((flags, rest)) = rest.split_first() else {
            return Ok(None);
        };
        let held = self.view().decode(0, rest)?;
        Ok(Some(Binned {
            held,
            at: i64::from_be_bytes(*at),
            rolled: flags & 1 > 0,
            marked: flags & 2 > 0,
        }))
    }

    /// Forget a record that's hidden.
    fn unbin(&mut self, id: &str) -> Result<()> {
        let Some(key) = id_key(id) else { return Ok(()) };
        let Some(binned) = self.binned(&key)? else {
            return Ok(());
        };
        self.delete(self.t().bin, &key)?;
        for key in self.bin_entries(&binned) {
            self.delete(self.t().bin_index, &key)?;
        }
        Ok(())
    }

    /// Say anew whether one that stays hidden is undone, or may come back.
    fn set_binned(&mut self, mut b: Binned, rolled: bool, marked: bool) -> Result<()> {
        self.unbin(b.held.id())?;
        (b.rolled, b.marked) = (rolled, marked);
        self.put_in_bin(&b)
    }

    /// Mark what's hidden by this id, or at this address, as what may come back.
    fn mark(&mut self, name: Deleted) -> Result<()> {
        let ids: Vec<Vec<u8>> = match name {
            Deleted::Id(id) => id_key(id).iter().map(|k| k.to_vec()).collect(),
            Deleted::Address(address) => {
                let prefix = Bin::Address.key(&address_key(address));
                self.view()
                    .first(self.t().bin_index, &prefix, usize::MAX)?
                    .iter()
                    .map(|k| k[prefix.len()..].to_vec())
                    .collect()
            }
            Deleted::Identity(_) => Vec::new(),
        };
        for id in ids {
            if let Some(b) = self.binned(&id)?.filter(|b| !b.marked) {
                let rolled = b.rolled;
                self.set_binned(b, rolled, true)?;
            }
        }
        Ok(())
    }

    // Undoing what a stolen key did (01 §8.1).

    /// Go on with what's left of undoing and erasing.
    fn go_on(&mut self) -> Result<()> {
        self.roll_back(ROLLBACK_BATCH)?;
        for who in self.view().first(self.t().erasures, b"", 1)? {
            self.erase(&String::from_utf8_lossy(&who))?;
        }
        self.told()
    }

    /// Undo and redo all there is to, as tests do.
    pub fn settle(&mut self) -> Result<()> {
        while self.view().is_unfinished()? {
            self.go_on()?;
        }
        Ok(())
    }

    /// Whether what the relay received at a time from the key that signed a
    /// record is undone.
    fn is_undone(&self, held: &Held) -> Result<bool> {
        let Some(key) = held
            .record
            .key()
            .filter(|_| held.kind.signer() == kind::Signer::Key)
        else {
            return Ok(false);
        };
        let since = self
            .view()
            .key_state(held.record.author(), key)?
            .and_then(|k| k.since.clone());
        Ok(since.is_some_and(|since| held.header.received > time::millis(&since)))
    }

    fn roll_back(&mut self, limit: i64) -> Result<()> {
        let mut left = limit;
        let t = self.t();
        for name in self.view().first(t.rollbacks, b"", usize::MAX)? {
            let Some(mut r) = self
                .txn
                .get(t.rollbacks, &name)?
                .and_then(|v| Rollback::decode(&name, v))
            else {
                continue;
            };
            let since = self
                .view()
                .key_state(&r.author, &r.key)?
                .and_then(|k| k.since.clone())
                .map(|s| time::millis(&s));
            let done = self.reconsider_rolled(&r, since, &mut left)?
                && self.undo_since(&mut r, since, &mut left)?
                && self.reconsider_marked(&mut left)?;
            if !done {
                // It goes on from here.
                return self.put(t.rollbacks, &name, &r.encode());
            }
            self.delete(t.rollbacks, &name)?;
        }
        Ok(())
    }

    /// Bring back what was undone, and with this `since` isn't.
    fn reconsider_rolled(
        &mut self,
        r: &Rollback,
        since: Option<i64>,
        left: &mut i64,
    ) -> Result<bool> {
        let prefix = Bin::Rolled.key(&keys::hash(&[r.key.as_bytes()]));
        loop {
            let found = self.view().first(self.t().bin_index, &prefix, 100)?;
            let end = since.map(|since| [&prefix[..], &time_key(since + 1)].concat());
            let found: Vec<_> = found
                .into_iter()
                .filter(|key| end.as_ref().is_none_or(|end| key < end))
                .collect();
            if found.is_empty() {
                return Ok(true);
            }
            for key in found {
                if *left <= 0 {
                    return Ok(false);
                }
                *left -= 1;
                self.reconsider(&key[prefix.len() + 7..])?;
            }
        }
    }

    /// Undo what the key did later than this `since`.
    fn undo_since(&mut self, r: &mut Rollback, since: Option<i64>, left: &mut i64) -> Result<bool> {
        let Some(since) = since else { return Ok(true) };
        let prefix = keys::hash(&[r.key.as_bytes()]);
        // What was received later has a higher number than any that time gives.
        r.after = r.after.max(since.max(0) as u64 * 1000);
        loop {
            let mut found = Vec::new();
            {
                let mut cursor = self.txn.cursor(self.t().signed)?;
                let mut entry =
                    cursor.set_range(&[&prefix[..], &(r.after + 1).to_be_bytes()].concat())?;
                while let Some((key, _)) = entry.filter(|(key, _)| key.starts_with(&prefix)) {
                    let seq = keys::seq_at_end(key);
                    if seq > r.upto || found.len() == 100 {
                        break;
                    }
                    found.push(seq);
                    entry = cursor.next()?;
                }
            }
            if found.is_empty() {
                return Ok(true);
            }
            for seq in found {
                if *left <= 0 {
                    return Ok(false);
                }
                *left -= 1;
                r.after = seq;
                // One that came back has a new number, but not a new time.
                if let Some(held) = self.view().load(seq)?.filter(|h| h.header.received > since) {
                    // Marking what it names is a few times less to do than undoing a record.
                    *left -= self.undo(&held)? as i64 / 5;
                }
            }
        }
    }

    /// Bring back what that had deleted, unless something else still does.
    fn reconsider_marked(&mut self, left: &mut i64) -> Result<bool> {
        loop {
            let found = self
                .view()
                .first(self.t().bin_index, &Bin::Marked.key(b""), 100)?;
            if found.is_empty() {
                return Ok(true);
            }
            for key in found {
                if *left <= 0 {
                    return Ok(false);
                }
                *left -= 1;
                self.reconsider(&key[1..])?;
            }
        }
    }

    /// Undo a record: hide it, put back what it replaced, and mark what it
    /// deleted. How many names that is.
    fn undo(&mut self, held: &Held) -> Result<usize> {
        let current = held.header.replaced.is_none();
        self.depart(held, current, true)?;
        if let Some(address) = held.address().filter(|_| current) {
            self.put_back(&address)?;
        }
        let names = held.kind.deleted(&held.record);
        let count = names.len();
        for name in names {
            self.mark(name)?;
        }
        Ok(count)
    }

    /// The version that's current at an address again arrives anew, for those
    /// who go by `meta.seq`, unless it's to be undone too.
    fn put_back(&mut self, address: &str) -> Result<()> {
        let Some(held) = self.view().current(address)? else {
            return Ok(());
        };
        if self.is_undone(&held)? {
            return Ok(());
        }
        self.remove(&held)?;
        self.restore(&held)
    }

    /// Bring back a record that's hidden, unless something still deletes it,
    /// or its key was stolen before it was received.
    fn reconsider(&mut self, id: &[u8]) -> Result<()> {
        // Another may have brought it back.
        let Some(b) = self.binned(id)? else {
            return Ok(());
        };
        let undone = self.is_undone(&b.held)?;
        if undone
            || self
                .view()
                .why_deleted(&b.held.record, &b.held.kind)?
                .is_some()
        {
            return self.set_binned(b, undone, false);
        }
        self.unbin(b.held.id())?;
        if b.held.header.is_expired(self.now) {
            Ok(())
        } else {
            self.restore(&b.held)
        }
    }

    fn restore(&mut self, held: &Held) -> Result<()> {
        self.keep(held.record.clone(), &held.kind, held.header.received, true)?;
        Ok(())
    }

    // Copies from other relays (13 §4.1).

    /// Drop some copies, unless they were published here meanwhile. An
    /// address goes with all its versions, and only if they're all copies.
    pub fn drop_copies(&mut self, ids: &[IdKey]) -> Result<()> {
        let t = self.t();
        for id in ids {
            if !self.view().is_copy(id)? {
                continue;
            }
            let Some(held) = self.view().get(&id_of(id))? else {
                if self.txn.get(t.bin, id)?.is_none() {
                    self.delete(t.copies, id)?;
                }
                continue;
            };
            let mut versions = Vec::new();
            match held.address() {
                None => versions.push(held),
                Some(address) => {
                    for seq in self.view().versions(&address)? {
                        versions.extend(self.view().load(seq)?);
                    }
                }
            }
            let mut are_copies = true;
            for held in &versions {
                are_copies &= self.view().is_copy(&held.header.id)?;
            }
            if !are_copies {
                continue;
            }
            // The old ones first, so that none becomes current in between.
            for held in versions.iter().rev() {
                self.remove(held)?;
                self.delete(t.copies, &held.header.id)?;
            }
        }
        Ok(())
    }

    /// Remember how far authors were followed, and at which home, or forget
    /// those who aren't.
    pub fn set_followed(&mut self, of: &[(String, Option<(String, u64)>)]) -> Result<()> {
        let followed = self.t().followed;
        for (who, at) in of {
            match at {
                Some((home, seq)) => {
                    let value = [&seq.to_be_bytes()[..], home.as_bytes()].concat();
                    self.put(followed, who.as_bytes(), &value)?;
                }
                None => drop(self.delete(followed, who.as_bytes())?),
            }
        }
        Ok(())
    }

    // What time brings.

    /// Drop what has expired, what's been hidden for long, versions replaced
    /// long ago, and files deleted long ago, up to so many of each. Whether there may be more.
    pub fn purge(&mut self, most: usize) -> Result<bool> {
        let t = self.t();
        let mut more = self.purge_files(most)?;
        let before = |keys: Vec<Vec<u8>>, skip: usize, ms: i64| -> Vec<Vec<u8>> {
            keys.into_iter()
                .filter(|k| k[skip..skip + 7] <= time_key(ms)[..])
                .collect()
        };
        let expired = before(self.view().first(t.expires, b"", most)?, 0, self.now);
        more |= expired.len() == most;
        for key in expired {
            match self.view().load(keys::seq_at_end(&key))? {
                Some(held) => self.remove(&held)?,
                None => drop(self.delete(t.expires, &key)?),
            }
        }
        let binned = before(
            self.view().first(t.bin_index, &Bin::At.key(b""), most)?,
            1,
            self.now - KEPT_MS,
        );
        more |= binned.len() == most;
        for key in binned {
            self.unbin(&id_of(&key[8..]))?;
        }
        let replaced = before(
            self.view().first(t.replaced, b"", most)?,
            0,
            self.now - KEPT_MS,
        );
        more |= replaced.len() == most;
        for key in replaced {
            let held = self.view().load(keys::seq_at_end(&key))?;
            match held.filter(|h| h.header.replaced.is_some_and(|at| time_key(at) == key[..7])) {
                // Deletions are what keeps what they delete away.
                Some(held) if held.kind.deleted(&held.record).is_empty() => self.remove(&held)?,
                _ => drop(self.delete(t.replaced, &key)?),
            }
        }
        Ok(more)
    }
}
