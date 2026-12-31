//! Files (14): their bytes, each in a file of its own named by its CID, who
//! they're kept for, and getting them from elsewhere.
//!
//! Who keeps which is in the store's `files`, whose keys start with what
//! they are:
//!
//! | key                       | value                    |
//! | ---                       | ---                      |
//! | `f`, CID                  | size, media type         |
//! | `k`, identity, CID        | number, when it was kept |
//! | `o`, identity, number     | CID                      |
//! | `b`, identity, CID        | when it was deleted      |
//! | `t`, when, identity, CID  |                          |
//! | `w`, CID, `k` or `b`, identity |                     |
//! | `u`, identity             | bytes                    |
//! | `x`, CID                  |                          |
//!
//! What someone deletes is in `b`, and `t` by time, for 30 days: they can
//! have it kept again, and nobody else knows it's there (14 §6). `w` has all
//! that a file is there for, in either way, and `u` counts both. What's in
//! `x` is taken from nobody.
//!
//! Files are put in place and removed only in the store's write
//! transactions, so that what one finds of them stays true while it runs. A
//! machine that stops may leave files that the store doesn't know of, which
//! are removed at the next start, or have the store name some that aren't
//! there, which are taken as missing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ankh::files::{Asked, START, said_type, source_url, takes, type_of};
use ankh::json::Value;
use ankh::{cid, time};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use ring::digest;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::answer::object;
use super::internet::Get;
use super::keys::{self, id_key, id_of, time_key};
use super::store::{self, Fail, KEPT_MS, Result, Store, View, Write, refuse, seek_before};

/// Files got from elsewhere at once, in all and for one identity.
const FETCHES: usize = 8;
const FETCHES_EACH: usize = 2;
/// Files that wait to be got, in all and for one identity: a request's.
const WAITING: usize = 20_000;
const WAITING_EACH: usize = ankh::files::MAX_KEEP;
/// How long whoever sends a file may send nothing.
pub const SILENCE: Duration = Duration::from_secs(60);
/// How long getting one from one place may take, however slowly it comes.
const LONGEST: Duration = Duration::from_secs(3600);
/// What's left free on the disk, which the relay's databases may be on too.
const LEFT_FREE: u64 = 1 << 30;
/// Files looked up, or removed, in one go.
const BATCH: usize = 1_000;

/// What files the relay takes, and where they are.
#[derive(Debug, Clone)]
pub struct Settings {
    pub dir: PathBuf,
    pub max_bytes: u64,
    /// The media types it takes, if not all.
    pub types: Option<Vec<String>>,
    /// Who may upload, if not anyone.
    pub authors: Option<HashSet<String>>,
    /// The most bytes kept for one identity.
    pub quota: Option<u64>,
    /// Whether it gets files from where a request says.
    pub fetch: bool,
}

fn key(table: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![table];
    parts.iter().for_each(|p| out.extend(*p));
    out
}

fn whose(identity: &str) -> keys::Hash {
    keys::hash(&[identity.as_bytes()])
}

fn number(value: &[u8]) -> u64 {
    value
        .first_chunk()
        .map_or(0, |bytes| u64::from_be_bytes(*bytes))
}

/// Where a file is. A CID has nothing in it that a path takes for something
/// else.
pub fn path_of(dir: &Path, cid: &str) -> PathBuf {
    dir.join(&cid[cid.len() - 2..]).join(cid)
}

/// A file the relay has.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub size: u64,
    /// What its bytes show.
    pub media_type: String,
}

/// A file that's kept for someone, as they're told of it (14 §3, §5).
fn told(cid: &str, found: &Found, at: i64) -> Value {
    object([
        ("cid", cid.into()),
        ("size", Value::Integer(found.size as i64)),
        ("type", found.media_type.clone().into()),
        ("uploaded", time::timestamp(at).into()),
    ])
    .into()
}

impl View<'_, '_> {
    /// A file that the relay has, whoever for.
    fn file(&self, cid: &[u8]) -> Result<Option<Found>> {
        let value = self.txn.get(self.t().files, &key(b'f', &[cid]))?;
        Ok(value.map(|value| Found {
            size: number(value),
            media_type: String::from_utf8_lossy(value.get(8..).unwrap_or_default()).into_owned(),
        }))
    }

    /// A file for anyone who asks: one that someone keeps.
    pub fn file_to_read(&self, cid: &str) -> Result<Option<Found>> {
        let Some(id) = id_key(cid) else {
            return Ok(None);
        };
        let kept = self.first(self.t().files, &key(b'w', &[&id, b"k"]), 1)?;
        if kept.is_empty() {
            Ok(None)
        } else {
            self.file(&id)
        }
    }

    fn kept_file(&self, who: &keys::Hash, cid: &str) -> Result<Option<Value>> {
        let Some(id) = id_key(cid) else {
            return Ok(None);
        };
        let Some(value) = self.txn.get(self.t().files, &key(b'k', &[who, &id]))? else {
            return Ok(None);
        };
        let at = number(&value[8..]) as i64;
        Ok(self.file(&id)?.map(|found| told(cid, &found, at)))
    }

    /// Whether a file is kept for an identity.
    pub fn keeps(&self, identity: &str, cid: &str) -> Result<bool> {
        Ok(self.kept_file(&whose(identity), cid)?.is_some())
    }

    fn is_file_blocked(&self, cid: &[u8]) -> Result<bool> {
        Ok(self.txn.get(self.t().files, &key(b'x', &[cid]))?.is_some())
    }

    /// The bytes of all that's kept for an identity, and of what it deleted
    /// that isn't dropped yet: whoever uploads and deletes over and over
    /// would have no limit otherwise.
    fn used(&self, who: &keys::Hash) -> Result<u64> {
        let value = self.txn.get(self.t().files, &key(b'u', &[who]))?;
        Ok(value.map_or(0, number))
    }

    /// A page of what's kept for an identity, the latest first (14 §5).
    pub fn file_list(
        &self,
        identity: &str,
        after: Option<u64>,
        most: usize,
        quota: Option<u64>,
    ) -> Result<Value> {
        let who = whose(identity);
        let prefix = key(b'o', &[&who]);
        let start = match after {
            Some(after) => key(b'o', &[&who, &after.to_be_bytes()]),
            None => store::after(&prefix),
        };
        let mut files = Vec::new();
        let mut last = 0;
        let mut out = object([("used", Value::Integer(self.used(&who)? as i64))]);
        let mut cursor = self.txn.cursor(self.t().files)?;
        let mut entry = seek_before(&mut cursor, &start)?;
        while let Some((at, cid)) = entry.filter(|(at, _)| at.starts_with(&prefix)) {
            if files.len() == most {
                out.insert("next".into(), last.to_string().into());
                break;
            }
            last = keys::seq_at_end(at);
            files.extend(self.kept_file(&who, &id_of(cid))?);
            entry = cursor.prev()?;
        }
        out.insert("files".into(), Value::Array(files));
        if let Some(quota) = quota {
            out.insert("quota".into(), Value::Integer(quota as i64));
        }
        Ok(out.into())
    }

    /// Why a file isn't taken for an identity that doesn't keep it, if it
    /// isn't. `coming` is how much more is on its way for them.
    fn why_not(
        &self,
        who: &keys::Hash,
        id: &[u8],
        size: u64,
        coming: u64,
        settings: &Settings,
    ) -> Result<Option<Fail>> {
        if self.is_file_blocked(id)? {
            return Ok(Some(refuse("blocked", "this relay won't have this file")));
        }
        if size > settings.max_bytes {
            return Ok(Some(refuse(
                "too-large",
                format!("files are at most {} bytes here", settings.max_bytes),
            )));
        }
        let Some(quota) = settings.quota else {
            return Ok(None);
        };
        // One they deleted lately counts already.
        if self
            .txn
            .get(self.t().files, &key(b'b', &[who, id]))?
            .is_some()
        {
            return Ok(None);
        }
        let all = self.used(who)?.saturating_add(coming).saturating_add(size);
        Ok((all > quota).then(|| {
            refuse(
                "too-large",
                format!("this relay keeps at most {quota} bytes for one identity"),
            )
        }))
    }

    /// As [`Self::why_not`], for a file that's about to be sent.
    pub fn refuses_file(
        &self,
        identity: &str,
        cid: &str,
        size: u64,
        coming: u64,
        settings: &Settings,
    ) -> Result<()> {
        let who = whose(identity);
        let Some(id) = id_key(cid) else {
            return Err(refuse("unsupported", "a CID of another type"));
        };
        if self.kept_file(&who, cid)?.is_some() {
            return Ok(());
        }
        self.why_not(&who, &id, size, coming, settings)?
            .map_or(Ok(()), Err)
    }
}

/// What a relay makes of a file that it's asked to keep, before it gets any.
#[derive(Debug)]
pub enum Kept {
    Yes,
    /// It hasn't got it.
    Lacks,
    No(&'static str),
}

impl Write<'_, '_> {
    fn count_used(&mut self, who: &keys::Hash, more: u64, less: u64) -> Result<()> {
        let used = self.view().used(who)?;
        let used = used.saturating_add(more).saturating_sub(less);
        let at = key(b'u', &[who]);
        if used == 0 {
            self.delete(self.t().files, &at)?;
            Ok(())
        } else {
            self.put(self.t().files, &at, &used.to_be_bytes())
        }
    }

    /// Keep a file that the relay has for an identity. False if it was
    /// already.
    fn keep_file(&mut self, who: &keys::Hash, id: &[u8], size: u64) -> Result<bool> {
        let t = self.t().files;
        let at = key(b'k', &[who, id]);
        if self.view().txn.get(t, &at)?.is_some() {
            return Ok(false);
        }
        if !self.unbin_file(who, id)? {
            self.count_used(who, size, 0)?;
        }
        let number = self.next_seq().to_be_bytes();
        self.put(t, &at, &[number, self.now.to_be_bytes()].concat())?;
        self.put(t, &key(b'o', &[who, &number]), id)?;
        self.put(t, &key(b'w', &[id, b"k", who]), b"")?;
        Ok(true)
    }

    /// Take a file out of those an identity deleted. False if it wasn't one.
    fn unbin_file(&mut self, who: &keys::Hash, id: &[u8]) -> Result<bool> {
        let t = self.t().files;
        let at = key(b'b', &[who, id]);
        let Some(when) = self.view().txn.get(t, &at)?.map(|v| number(v) as i64) else {
            return Ok(false);
        };
        self.delete(t, &at)?;
        self.delete(t, &key(b't', &[&time_key(when), who, id]))?;
        self.delete(t, &key(b'w', &[id, b"b", who]))?;
        Ok(true)
    }

    fn unkeep_file(&mut self, who: &keys::Hash, id: &[u8]) -> Result<bool> {
        let t = self.t().files;
        let at = key(b'k', &[who, id]);
        let Some(number) = self.view().txn.get(t, &at)?.map(number) else {
            return Ok(false);
        };
        self.delete(t, &at)?;
        self.delete(t, &key(b'o', &[who, &number.to_be_bytes()]))?;
        self.delete(t, &key(b'w', &[id, b"k", who]))?;
        Ok(true)
    }

    /// Put a file whose bytes were checked in its place, and keep it for
    /// those of these that may have it. What's answered is what the first is
    /// told, and whether it wasn't kept for them before.
    pub fn take_file(
        &mut self,
        got: &Received,
        by: &[(String, u64)],
        settings: &Settings,
    ) -> Result<(Value, bool)> {
        let id = id_key(&got.cid).ok_or_else(|| anyhow::anyhow!("a file by a strange CID"))?;
        let mut new = Vec::new();
        let mut refused = None;
        for (identity, coming) in by {
            let who = whose(identity);
            if self.view().kept_file(&who, &got.cid)?.is_none()
                && let Some(why) = self
                    .view()
                    .why_not(&who, &id, got.size, *coming, settings)?
            {
                refused = Some(why);
                continue;
            }
            new.push(who);
        }
        if let (true, Some(why)) = (new.is_empty(), refused) {
            return Err(why);
        }
        let path = path_of(&self.store.files, &got.cid);
        let moved = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::rename(&got.temporary.0, &path));
        // The disk is full, say, which is no failure of the store's.
        if let Err(err) = moved {
            tracing::error!("putting a file at {} failed: {err}", path.display());
            return Err(refuse("failed", "the relay couldn't write the file"));
        }
        let value = [&got.size.to_be_bytes()[..], got.media_type.as_bytes()].concat();
        self.put(self.t().files, &key(b'f', &[&id]), &value)?;
        let mut first = None;
        for who in new {
            let added = self.keep_file(&who, &id, got.size)?;
            first.get_or_insert((who, added));
        }
        let (who, added) = first.ok_or_else(|| anyhow::anyhow!("a file for nobody"))?;
        let told = self.view().kept_file(&who, &got.cid)?;
        Ok((
            told.ok_or_else(|| anyhow::anyhow!("the file isn't there"))?,
            added,
        ))
    }

    /// Keep those of these files that the relay has (14 §4). `coming` is how
    /// much is on its way for the identity, `fetching` which of these are,
    /// and `fetches` whether those it lacks will be.
    pub fn keep_files(
        &mut self,
        identity: &str,
        files: &[Asked],
        fetching: &HashSet<String>,
        mut coming: u64,
        fetches: bool,
        settings: &Settings,
    ) -> Result<Vec<Kept>> {
        let who = whose(identity);
        let mut out = Vec::with_capacity(files.len());
        for Asked { cid, size } in files {
            let Some(id) = id_key(cid) else {
                out.push(Kept::No("unsupported"));
                continue;
            };
            let view = self.view();
            let files = view.t().files;
            let kept = view.txn.get(files, &key(b'k', &[&who, &id]))?.is_some();
            // To whoever hasn't deleted it, one that nobody keeps isn't there.
            let theirs = kept || view.txn.get(files, &key(b'b', &[&who, &id]))?.is_some();
            let found = if theirs {
                view.file(&id)?
            } else {
                view.file_to_read(cid)?
            };
            let found = found.filter(|_| path_of(&self.store.files, cid).exists());
            if found.as_ref().is_some_and(|f| f.size != *size) {
                out.push(Kept::No("invalid"));
                continue;
            }
            if found.is_none() && fetching.contains(cid) {
                out.push(Kept::Lacks);
                continue;
            }
            if !kept && let Some(why) = view.why_not(&who, &id, *size, coming, settings)? {
                match why {
                    Fail::Refused(refusal) => out.push(Kept::No(refusal.code)),
                    failed => return Err(failed),
                }
                continue;
            }
            if found.is_none() {
                if fetches {
                    coming += size;
                }
                out.push(Kept::Lacks);
                continue;
            }
            self.keep_file(&who, &id, *size)?;
            out.push(Kept::Yes);
        }
        Ok(out)
    }

    /// Keep a file no longer for an identity, who can still have it back
    /// (14 §6). False if it wasn't kept.
    pub fn release_file(&mut self, identity: &str, cid: &str) -> Result<bool> {
        let who = whose(identity);
        let Some(id) = id_key(cid) else {
            return Ok(false);
        };
        if !self.unkeep_file(&who, &id)? {
            return Ok(false);
        }
        let t = self.t().files;
        self.put(t, &key(b'b', &[&who, &id]), &self.now.to_be_bytes())?;
        self.put(t, &key(b't', &[&time_key(self.now), &who, &id]), b"")?;
        self.put(t, &key(b'w', &[&id, b"b", &who]), b"")?;
        Ok(true)
    }

    /// Drop what an identity deleted, for good, and the file if it's there
    /// for nobody else.
    fn forget_file(&mut self, who: &keys::Hash, id: &[u8]) -> Result<()> {
        if !self.unbin_file(who, id)? {
            return Ok(());
        }
        let size = self.view().file(id)?.map_or(0, |f| f.size);
        self.count_used(who, 0, size)?;
        let left = self.view().first(self.t().files, &key(b'w', &[id]), 1)?;
        if left.is_empty() {
            self.drop_file(id)?;
        }
        Ok(())
    }

    fn drop_file(&mut self, id: &[u8]) -> Result<()> {
        self.delete(self.t().files, &key(b'f', &[id]))?;
        remove(&path_of(&self.store.files, &id_of(id)));
        Ok(())
    }

    /// Drop some of what an identity deleted, as an erasure asks (14 §6).
    /// Whether there may be more.
    pub fn empty_files(&mut self, identity: &str) -> Result<bool> {
        let who = whose(identity);
        let found = self
            .view()
            .first(self.t().files, &key(b'b', &[&who]), BATCH)?;
        for at in &found {
            self.forget_file(&who, &at[17..])?;
        }
        Ok(found.len() == BATCH)
    }

    /// Drop some of what was deleted 30 days ago. Whether there may be more.
    pub fn purge_files(&mut self, most: usize) -> Result<bool> {
        let before = time_key(self.now - KEPT_MS);
        let mut found = self.view().first(self.t().files, b"t", most)?;
        found.retain(|at| at[1..8] < before[..]);
        for at in &found {
            let who = at[8..24].try_into().expect("sixteen bytes");
            self.forget_file(&who, &at[24..])?;
        }
        Ok(found.len() == most)
    }

    /// Drop a file, whoever keeps it, and take it from nobody again. Whether
    /// it was there.
    pub fn block_file(&mut self, cid: &str) -> Result<bool> {
        let Some(id) = id_key(cid) else {
            return Err(refuse("unsupported", "a CID of another type"));
        };
        let t = self.t().files;
        let found = self.view().file(&id)?;
        let size = found.as_ref().map_or(0, |f| f.size);
        for at in self.view().first(t, &key(b'w', &[&id]), usize::MAX)? {
            let who = at[35..].try_into().expect("sixteen bytes");
            if !self.unkeep_file(&who, &id)? {
                self.unbin_file(&who, &id)?;
            }
            self.count_used(&who, 0, size)?;
        }
        self.put(t, &key(b'x', &[&id]), b"")?;
        self.drop_file(&id)?;
        Ok(found.is_some())
    }
}

/// Block a file, or with `undo` let it be uploaded again, for whoever runs
/// the relay. Whether that changed something: whether it was there, or was
/// blocked.
pub fn block(w: &mut Write, cid: &str, undo: bool) -> Result<bool> {
    if undo {
        let id = id_key(cid).ok_or_else(|| refuse("unsupported", "a CID of another type"))?;
        return w.delete(w.t().files, &key(b'x', &[&id]));
    }
    w.block_file(cid)
}

fn remove(path: &Path) {
    if let Err(err) = std::fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::error!("removing {} failed: {err}", path.display());
    }
}

/// How much can be written to a directory's disk, if it's known.
fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the path is a C string, and `stat` is read only if it's filled.
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return None;
        }
        stat.assume_init()
    };
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// A file that's written before it's known to be right, and removed unless
/// it's moved.
#[derive(Debug)]
pub struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        remove(&self.0);
    }
}

/// A file that came, whose CID is of the bytes that did.
#[derive(Debug)]
pub struct Received {
    temporary: Temporary,
    pub cid: String,
    pub size: u64,
    media_type: &'static str,
}

/// A file that's being got from elsewhere.
struct Fetch {
    size: u64,
    from: Arc<Vec<String>>,
    by: Vec<String>,
}

/// What's on its way for one identity.
#[derive(Default)]
struct Coming {
    bytes: u64,
    /// Files among them that are got from elsewhere.
    fetches: usize,
}

#[derive(Default)]
struct Moving {
    fetches: HashMap<String, Fetch>,
    /// Those that wait, in order, and those that don't.
    waiting: VecDeque<String>,
    running: Vec<String>,
    coming: HashMap<String, Coming>,
}

impl Moving {
    fn expect(&mut self, identity: &str, bytes: u64, fetches: usize) {
        let coming = self.coming.entry(identity.to_owned()).or_default();
        coming.bytes += bytes;
        coming.fetches += fetches;
    }

    fn came(&mut self, identity: &str, bytes: u64, fetches: usize) {
        if let Some(coming) = self.coming.get_mut(identity) {
            coming.bytes -= bytes;
            coming.fetches -= fetches;
            if coming.bytes == 0 && coming.fetches == 0 {
                self.coming.remove(identity);
            }
        }
    }

    fn is_busy(&self, identity: &str) -> bool {
        let of = |cid: &&String| {
            self.fetches
                .get(*cid)
                .is_some_and(|f| f.by.iter().any(|i| i == identity))
        };
        self.running.iter().filter(of).count() >= FETCHES_EACH
    }

    /// The next file to get, if one may be now.
    fn next(&mut self) -> Option<String> {
        if self.running.len() >= FETCHES {
            return None;
        }
        let at = self.waiting.iter().position(|cid| {
            self.fetches
                .get(cid)
                .is_some_and(|f| f.by.iter().any(|i| !self.is_busy(i)))
        })?;
        let cid = self.waiting.remove(at)?;
        self.running.push(cid.clone());
        Some(cid)
    }
}

/// Room for a file that's being sent, among what its identity may have.
pub struct Reservation {
    files: Arc<Files>,
    identity: String,
    bytes: u64,
}

impl Reservation {
    /// How much else is on its way for the identity.
    pub fn others(&self) -> u64 {
        self.files.coming(&self.identity) - self.bytes
    }

    fn grow(&mut self, to: u64) {
        let more = to.saturating_sub(self.bytes);
        if more > 0 {
            self.files.moving().expect(&self.identity, more, 0);
            self.bytes += more;
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.files.moving().came(&self.identity, self.bytes, 0);
    }
}

/// The files of a relay that stores them.
pub struct Files {
    pub settings: Settings,
    store: Arc<Store>,
    get: Get,
    moving: Mutex<Moving>,
    stop: CancellationToken,
}

impl Files {
    pub fn open(
        settings: Settings,
        store: Arc<Store>,
        get: Get,
        stop: CancellationToken,
    ) -> anyhow::Result<Arc<Files>> {
        let new = settings.dir.join("new");
        // What was being written when the relay last stopped.
        if new.exists() {
            std::fs::remove_dir_all(&new)?;
        }
        std::fs::create_dir_all(&new)?;
        Ok(Arc::new(Files {
            settings,
            store,
            get,
            moving: Mutex::default(),
            stop,
        }))
    }

    fn moving(&self) -> MutexGuard<'_, Moving> {
        self.moving.lock().expect("unpoisoned")
    }

    /// Bytes on their way for an identity.
    pub fn coming(&self, identity: &str) -> u64 {
        self.moving().coming.get(identity).map_or(0, |c| c.bytes)
    }

    /// Room for a file of this size, or one that grows.
    pub fn reserve(self: &Arc<Self>, identity: &str, bytes: u64) -> Reservation {
        self.moving().expect(identity, bytes, 0);
        Reservation {
            files: self.clone(),
            identity: identity.to_owned(),
            bytes,
        }
    }

    /// Write a file that comes, of at most so many bytes, and tell what it
    /// is.
    pub async fn receive<E>(
        &self,
        mut from: impl Stream<Item = std::result::Result<Bytes, E>> + Unpin,
        most: u64,
        mut room: Option<&mut Reservation>,
    ) -> Result<Received> {
        let expected = room.as_ref().map_or(most, |r| r.bytes);
        if free_space(&self.settings.dir).is_some_and(|free| free < expected + LEFT_FREE) {
            tracing::error!("a file wasn't taken: the disk is almost full");
            return Err(refuse("failed", "the relay has no room for the file"));
        }
        let mut name = [0; 16];
        getrandom::fill(&mut name).map_err(|err| anyhow::anyhow!("no randomness: {err}"))?;
        let temporary = Temporary(self.settings.dir.join("new").join(hex::encode(name)));
        let failed = |err: std::io::Error| {
            tracing::error!("writing a file failed: {err}");
            refuse("failed", "the relay couldn't write the file")
        };
        let mut file = tokio::fs::File::create_new(&temporary.0)
            .await
            .map_err(failed)?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut start = Vec::with_capacity(START);
        let mut size = 0u64;
        while let Some(chunk) = tokio::time::timeout(SILENCE, from.next())
            .await
            .map_err(|_| refuse("invalid", "nothing came of the file for a while"))?
        {
            let chunk = chunk.map_err(|_| refuse("invalid", "the file broke off"))?;
            size += chunk.len() as u64;
            if size > most {
                return Err(refuse(
                    "too-large",
                    format!("files are at most {most} bytes here"),
                ));
            }
            if let Some(room) = &mut room {
                room.grow(size);
            }
            hash.update(&chunk);
            start.extend(chunk.iter().take(START - start.len()));
            file.write_all(&chunk).await.map_err(failed)?;
        }
        // It has to be on the disk by the time that the store says it is.
        file.flush().await.map_err(failed)?;
        file.sync_all().await.map_err(failed)?;
        let hash = hash.finish();
        Ok(Received {
            temporary,
            cid: cid::of_hash(hash.as_ref().try_into().expect("32 bytes")),
            size,
            media_type: type_of(&start),
        })
    }

    // Getting files from elsewhere (14 §4).

    /// Whether a file is being got for an identity.
    pub fn is_fetching(&self, identity: &str, cid: &str) -> bool {
        self.moving()
            .fetches
            .get(cid)
            .is_some_and(|f| f.by.iter().any(|i| i == identity))
    }

    /// Get a file from one of these places, for an identity. False if it
    /// won't.
    pub fn fetch(self: &Arc<Self>, identity: &str, file: &Asked, from: &Arc<Vec<String>>) -> bool {
        if self.is_fetching(identity, &file.cid) {
            return true;
        }
        if from.is_empty() || !self.settings.fetch {
            return false;
        }
        {
            let mut moving = self.moving();
            let waiting = moving.coming.get(identity).map_or(0, |c| c.fetches);
            if waiting >= WAITING_EACH || moving.fetches.len() >= WAITING {
                return false;
            }
            match moving.fetches.get_mut(&file.cid) {
                // Another's may be of another size, or from where it isn't:
                // then it's missing, and can be asked for again.
                Some(fetch) if fetch.size != file.size => return false,
                Some(fetch) => fetch.by.push(identity.to_owned()),
                None => {
                    let fetch = Fetch {
                        size: file.size,
                        from: from.clone(),
                        by: vec![identity.to_owned()],
                    };
                    moving.fetches.insert(file.cid.clone(), fetch);
                    moving.waiting.push_back(file.cid.clone());
                }
            }
            moving.expect(identity, file.size, 1);
        }
        self.start_fetches();
        true
    }

    fn start_fetches(self: &Arc<Self>) {
        while !self.stop.is_cancelled() {
            let Some(cid) = self.moving().next() else {
                return;
            };
            let files = self.clone();
            tokio::spawn(async move {
                let stop = files.stop.clone();
                let _ = stop.run_until_cancelled(files.fetch_one(&cid)).await;
                {
                    let mut moving = files.moving();
                    moving.running.retain(|c| *c != cid);
                    if let Some(fetch) = moving.fetches.remove(&cid) {
                        for identity in &fetch.by {
                            moving.came(identity, fetch.size, 1);
                        }
                    }
                }
                files.start_fetches();
            });
        }
    }

    /// Get a file from the first place that has it.
    async fn fetch_one(self: &Arc<Self>, cid: &str) {
        let Some((size, from)) = self
            .moving()
            .fetches
            .get(cid)
            .map(|f| (f.size, f.from.clone()))
        else {
            return;
        };
        for url in from.iter().filter_map(|m| source_url(m, cid)) {
            let got = tokio::time::timeout(LONGEST, self.fetch_from(cid, size, url)).await;
            match got.unwrap_or(Ok(false)) {
                Ok(true) => return,
                Ok(false) => {}
                // The next may have it.
                Err(Fail::Refused(_)) => {}
                Err(Fail::Failed(err)) => tracing::debug!("getting a file failed: {err:#}"),
            }
        }
    }

    async fn fetch_from(self: &Arc<Self>, cid: &str, size: u64, url: String) -> Result<bool> {
        let remote = (self.get)(url, size).await?;
        let said = said_type(remote.content_type.as_deref());
        if self
            .settings
            .types
            .as_ref()
            .is_some_and(|t| !takes(t, &said))
        {
            return Ok(false);
        }
        let got = self.receive(remote.body, size, None).await?;
        if got.size != size || got.cid != cid {
            return Ok(false);
        }
        // Who asked for it meanwhile gets it too. What's on its way for each
        // has this file in it, which isn't to be counted twice.
        let by: Vec<(String, u64)> = {
            let moving = self.moving();
            let by = moving.fetches.get(cid).map_or(&[][..], |f| &f.by);
            let others = |i: &String| moving.coming.get(i).map_or(0, |c| c.bytes - size);
            by.iter().map(|i| (i.clone(), others(i))).collect()
        };
        let files = self.clone();
        self.store
            .write(move |w| w.take_file(&got, &by, &files.settings))
            .await?;
        Ok(true)
    }

    /// Remove files that the store doesn't know of, which a machine that
    /// stopped left.
    pub async fn sweep(self: Arc<Self>) {
        let files = self.clone();
        let strays = tokio::task::spawn_blocking(move || files.strays()).await;
        let strays = match strays {
            Ok(Ok(strays)) => strays,
            Ok(Err(err)) => return tracing::error!("looking for stray files failed: {err:?}"),
            Err(_) => return,
        };
        if strays.is_empty() {
            return;
        }
        // A new database beside the files of another, more likely.
        let knows_some = self
            .store
            .read(|view| Ok(!view.first(view.t().files, b"f", 1)?.is_empty()));
        if !knows_some.unwrap_or(false) {
            tracing::warn!(
                "{} has {} files that the Ankh database knows nothing of: they're left alone, and nobody can read them",
                self.settings.dir.display(),
                strays.len()
            );
            return;
        }
        tracing::info!("removing {} files that nobody keeps", strays.len());
        for some in strays.chunks(BATCH) {
            let some = some.to_vec();
            // One may have been uploaded meanwhile, which only a write knows.
            let removed = self.store.write(move |w| {
                for cid in some {
                    if let Some(id) = id_key(&cid)
                        && w.view().file(&id)?.is_none()
                    {
                        remove(&path_of(&w.store.files, &cid));
                    }
                }
                Ok(())
            });
            if removed.await.is_err() || self.stop.is_cancelled() {
                return;
            }
        }
    }

    fn strays(&self) -> Result<Vec<String>> {
        let list = |dir: &Path| -> std::io::Result<Vec<_>> { std::fs::read_dir(dir)?.collect() };
        let mut out = Vec::new();
        for dir in list(&self.settings.dir).map_err(anyhow::Error::from)? {
            // Those of files are the last two letters of their CIDs.
            if dir.file_name().len() != 2 || !dir.path().is_dir() {
                continue;
            }
            let names: Vec<String> = list(&dir.path())
                .map_err(anyhow::Error::from)?
                .into_iter()
                .filter_map(|f| f.file_name().into_string().ok())
                .collect();
            for some in names.chunks(BATCH) {
                self.store.read(|view| {
                    for cid in some {
                        if let Some(id) = id_key(cid)
                            && view.file(&id)?.is_none()
                        {
                            out.push(cid.clone());
                        }
                    }
                    Ok(())
                })?;
            }
        }
        Ok(out)
    }
}
