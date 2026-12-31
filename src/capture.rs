//! Asks clients ask, and what it costs, for finding what to make faster.
//!
//! It's off until `ditto-relay queries start` turns it on, for a day unless
//! told otherwise. While it's on, every REQ, COUNT, sync and Ankh query is
//! counted by its shape: which fields it has and about how many values each,
//! never the values. Those that were slow, and a few picked at random, are
//! also saved whole, to be replayed against another database.
//!
//! Asks's saved says what was asked and never by whom: no address,
//! User-Agent, subscription id or authenticated pubkey is given to this
//! module. The filters themselves can still say whose events are read, so
//! only the relay's own user may read the files, and they're removed after
//! [`KEPT`].
//!
//! A capture is a pair of files in `data_dir/queries`: `<when>.jsonl` has a
//! query a line, and `<when>.shapes.json` the [report](Report), written
//! every minute.

use std::cell::Cell;
use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use arc_swap::ArcSwapOption;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// How long what was captured is kept.
const KEPT: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Queries that may wait to be written down. Past it they're left out, and
/// counted, rather than hold up a client.
const QUEUE: usize = 16_384;
/// Different shapes counted apart. The rest are counted together.
const MAX_SHAPES: usize = 5_000;
/// The longest query saved: one of thousands of values is counted alone.
const MAX_SAVED: usize = 256 << 10;
/// How often the report is written.
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// Asks to capture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Stop after this many seconds.
    pub seconds: u64,
    /// Save whole those that take this long, in milliseconds.
    pub slow_ms: u64,
    /// Save whole one in this many of the rest, or none if 0.
    pub sample: u64,
    /// Save no more once the file has this many bytes.
    pub max_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Asks {
    Req,
    Count,
    Sync,
    AnkhQuery,
    AnkhCount,
    AnkhLive,
}

impl Asks {
    fn name(self) -> &'static str {
        match self {
            Asks::Req => "req",
            Asks::Count => "count",
            Asks::Sync => "sync",
            Asks::AnkhQuery => "ankh-query",
            Asks::AnkhCount => "ankh-count",
            Asks::AnkhLive => "ankh-live",
        }
    }
}

/// How a query ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It found this many.
    Found(usize),
    /// Its client closed it, or went away.
    Cancelled,
    /// It was refused, as too much to read say, or it failed.
    Refused,
}

/// Asks a query took.
#[derive(Debug, Clone, Copy)]
struct Cost {
    /// Until a thread had time for it.
    wait: Duration,
    took: Duration,
    /// Of that, on the processor. The rest is mostly waiting on the disk.
    cpu: Duration,
    /// Records loaded.
    examined: u64,
    /// Pages the thread itself waited on the disk for.
    faults: u64,
    outcome: Ended,
}

struct Done {
    what: Asks,
    filters: String,
    cost: Cost,
}

enum Message {
    Done(Done),
    Report(SyncSender<Report>),
    Stop(SyncSender<Report>),
}

struct Capture {
    send: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
}

static CAPTURE: ArcSwapOption<Capture> = ArcSwapOption::const_empty();
/// Where captures are kept, once [`keep_in`] says.
static DIR: OnceLock<PathBuf> = OnceLock::new();
/// Held to start or stop one.
static CHANGING: Mutex<()> = Mutex::new(());

thread_local! {
    static EXAMINED: Cell<u64> = const { Cell::new(0) };
}

/// Note that this thread loaded `n` records for the query it's answering.
pub fn examined(n: u64) {
    EXAMINED.set(EXAMINED.get().wrapping_add(n));
}

/// How many records this thread loaded for queries, ever.
pub fn examined_here() -> u64 {
    EXAMINED.get()
}

/// This thread's time on the processor, and the pages it waited on the disk
/// for.
fn usage() -> (Duration, u64) {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage fills in the struct it's given, which was zeroed, so
    // it's initialized even if the call fails.
    let usage = unsafe {
        libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr());
        usage.assume_init()
    };
    let time = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    (
        time(usage.ru_utime) + time(usage.ru_stime),
        usage.ru_majflt as u64,
    )
}

/// A query that's to be written down.
pub struct Asked {
    capture: Arc<Capture>,
    what: Asks,
    filters: String,
    at: Instant,
}

impl Asked {
    /// It's handed on now, to be answered by another thread: what it waits
    /// for that counts from here.
    pub fn again(mut self) -> Asked {
        self.at = Instant::now();
        self
    }
}

/// Note a query, if they're being captured, with what `filters` gives as its
/// JSON.
pub fn ask(what: Asks, filters: impl FnOnce() -> String) -> Option<Asked> {
    let capture = CAPTURE.load_full()?;
    Some(Asked {
        capture,
        what,
        filters: filters(),
        at: Instant::now(),
    })
}

/// Do `f`, which answers the query on this thread, and write down what it
/// took. `outcome` says how it ended, or `None` that it's not answered yet
/// and will be tried another way: then what was asked is given back.
pub fn during<T>(
    asked: Option<Asked>,
    f: impl FnOnce() -> T,
    outcome: impl FnOnce(&T) -> Option<Ended>,
) -> (T, Option<Asked>) {
    let Some(asked) = asked else {
        return (f(), None);
    };
    let wait = asked.at.elapsed();
    let (before, (cpu, faults)) = (EXAMINED.get(), usage());
    let start = Instant::now();
    let out = f();
    let took = start.elapsed();
    let Some(outcome) = outcome(&out) else {
        return (out, Some(asked));
    };
    let (cpu_after, faults_after) = usage();
    let cost = Cost {
        wait,
        took,
        cpu: cpu_after.saturating_sub(cpu),
        examined: EXAMINED.get().wrapping_sub(before),
        faults: faults_after.saturating_sub(faults),
        outcome,
    };
    let Asked {
        capture,
        what,
        filters,
        ..
    } = asked;
    let done = Message::Done(Done {
        what,
        filters,
        cost,
    });
    if capture.send.try_send(done).is_err() {
        capture.dropped.fetch_add(1, Ordering::Relaxed);
    }
    (out, None)
}

/// How a Nostr query ended.
pub fn outcome<T>(result: &anyhow::Result<T>, found: impl FnOnce(&T) -> usize) -> Ended {
    match result {
        Ok(out) => Ended::Found(found(out)),
        Err(err) if err.is::<crate::query::Cancelled>() => Ended::Cancelled,
        Err(_) => Ended::Refused,
    }
}

// Shapes.

/// About how many.
fn about(n: usize) -> &'static str {
    match n {
        0 => "0",
        1 => "1",
        2..=20 => "2-20",
        21..=200 => "21-200",
        201..=1000 => "201-1000",
        _ => "1000+",
    }
}

/// A Nostr filter's fields, with about how many values each has.
fn filter_shape(filter: &Value) -> String {
    let Value::Object(fields) = filter else {
        return "?".into();
    };
    let mut out: Vec<String> = fields
        .iter()
        .map(|(name, value)| match value {
            // Any client can name a field as it likes, and what's in it
            // isn't to get into a shape.
            _ if !matches!(
                name.as_str(),
                "ids" | "authors" | "kinds" | "since" | "until" | "limit" | "search"
            ) && !(name.starts_with('#') && name.len() == 2) =>
            {
                if name.starts_with('#') { "#…" } else { "?" }.to_owned()
            }
            Value::Array(values) => format!("{name}:{}", about(values.len())),
            Value::String(text) if name == "search" => search_shape(text),
            Value::Number(n) if name == "limit" => {
                format!("limit:{}", about(n.as_u64().unwrap_or(0) as usize))
            }
            _ => name.clone(),
        })
        .collect();
    out.sort_unstable();
    out.join(" ")
}

/// A search's extensions that say how it's read, and whether it has words.
fn search_shape(text: &str) -> String {
    let mut parts: Vec<&str> = text
        .split_whitespace()
        .map(|word| match word.split_once(':') {
            Some(("sort", "new" | "top" | "hot" | "controversial" | "rising" | "zaps")) => word,
            Some(("distinct", "author")) => word,
            Some((
                name @ ("protocol" | "language" | "sentiment" | "nsfw" | "media" | "video"
                | "domain" | "autocomplete" | "include"),
                _,
            )) => name,
            _ => "words",
        })
        .collect();
    parts.sort_unstable();
    parts.dedup();
    format!("search({})", parts.join(","))
}

/// An Ankh query's operators and paths, with about how many values each has.
/// Paths of records' bodies are their kind's to name, and stay.
fn query_shape(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut out: Vec<String> = members
                .iter()
                .map(|(name, value)| match (name.as_str(), value) {
                    ("limit", Value::Number(n)) => {
                        format!("limit:{}", about(n.as_u64().unwrap_or(0) as usize))
                    }
                    ("$select" | "versions" | "distinct" | "accept", Value::String(s)) => {
                        format!("{name}:{s}")
                    }
                    _ => format!("{name}:{}", query_shape(value)),
                })
                .collect();
            out.sort_unstable();
            format!("{{{}}}", out.join(" "))
        }
        Value::Array(values) if values.iter().any(Value::is_object) => {
            let parts: Vec<String> = values.iter().map(query_shape).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Array(values) => about(values.len()).into(),
        Value::Bool(b) => b.to_string(),
        _ => "1".into(),
    }
}

fn shape(what: Asks, filters: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(filters) else {
        return "?".into();
    };
    let mut shape = match (what, &value) {
        (Asks::Req | Asks::Count | Asks::Sync, Value::Array(filters)) => {
            let mut each: Vec<(String, usize)> = Vec::new();
            for filter in filters {
                let shape = filter_shape(filter);
                match each.iter_mut().find(|(s, _)| *s == shape) {
                    Some((_, n)) => *n += 1,
                    None => each.push((shape, 1)),
                }
            }
            each.sort_unstable();
            let each: Vec<String> = each
                .into_iter()
                .map(|(shape, n)| match n {
                    1 => shape,
                    n => format!("{shape} (×{})", about(n)),
                })
                .collect();
            each.join(" | ")
        }
        _ => query_shape(&value),
    };
    if let Some((at, _)) = shape.char_indices().nth(500) {
        shape.truncate(at);
        shape.push('…');
    }
    shape
}

// The report.

/// Durations are counted in buckets a quarter of a doubling wide.
const BUCKETS: usize = 128;

#[derive(Clone)]
struct Tally {
    queries: u64,
    slow: u64,
    cancelled: u64,
    refused: u64,
    wait: Duration,
    took: Duration,
    cpu: Duration,
    max: Duration,
    examined: u64,
    found: u64,
    faults: u64,
    buckets: [u32; BUCKETS],
}

impl Default for Tally {
    fn default() -> Tally {
        Tally {
            queries: 0,
            slow: 0,
            cancelled: 0,
            refused: 0,
            wait: Duration::ZERO,
            took: Duration::ZERO,
            cpu: Duration::ZERO,
            max: Duration::ZERO,
            examined: 0,
            found: 0,
            faults: 0,
            buckets: [0; BUCKETS],
        }
    }
}

impl Tally {
    fn add(&mut self, cost: &Cost, slow: bool) {
        self.queries += 1;
        self.slow += u64::from(slow);
        match cost.outcome {
            Ended::Found(n) => self.found += n as u64,
            Ended::Cancelled => self.cancelled += 1,
            Ended::Refused => self.refused += 1,
        }
        self.wait += cost.wait;
        self.took += cost.took;
        self.cpu += cost.cpu;
        self.max = self.max.max(cost.took);
        self.examined += cost.examined;
        self.faults += cost.faults;
        let micros = cost.took.as_micros().max(1) as f64;
        self.buckets[((micros.log2() * 4.0) as usize).min(BUCKETS - 1)] += 1;
    }

    /// Asks this share of them took no longer than, about.
    fn quantile(&self, share: f64) -> f64 {
        let rank = (self.queries as f64 * share).ceil() as u64;
        let mut below = 0;
        for (i, n) in self.buckets.iter().enumerate() {
            below += u64::from(*n);
            if below >= rank {
                let bound = 2f64.powf((i + 1) as f64 / 4.0) / 1e3;
                return bound.min(self.max.as_secs_f64() * 1e3);
            }
        }
        0.0
    }
}

/// Asks a shape of query took, in all.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Shape {
    pub what: String,
    pub shape: String,
    pub queries: u64,
    pub slow: u64,
    pub cancelled: u64,
    pub refused: u64,
    pub seconds: f64,
    pub cpu_seconds: f64,
    pub wait_seconds: f64,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub examined: u64,
    pub found: u64,
    pub faults: u64,
}

/// Asks a capture has so far.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Seconds since 1970.
    pub started: u64,
    pub seconds: u64,
    pub running: bool,
    pub settings: Settings,
    /// Where the queries saved whole are.
    pub file: PathBuf,
    pub saved: u64,
    /// Left out, as too many came at once.
    pub dropped: u64,
    /// Those that took the most time in all first.
    pub shapes: Vec<Shape>,
}

/// The thread that writes a capture down.
struct Keeper {
    settings: Settings,
    start: Instant,
    started: u64,
    path: PathBuf,
    file: std::io::BufWriter<std::fs::File>,
    bytes: u64,
    saved: u64,
    dropped: Arc<AtomicU64>,
    shapes: HashMap<(Asks, String), Tally>,
    random: u64,
}

fn private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

impl Keeper {
    fn pick(&mut self) -> bool {
        // xorshift: clients' queries come in patterns, so every nth isn't
        // a fair pick.
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.settings.sample > 0 && self.random.is_multiple_of(self.settings.sample)
    }

    fn take(&mut self, done: Done) -> std::io::Result<()> {
        let Done {
            what,
            filters,
            cost,
        } = done;
        let slow = cost.took >= Duration::from_millis(self.settings.slow_ms);
        let shape = shape(what, &filters);
        let picked = self.pick();
        if (slow || picked)
            && filters.len() <= MAX_SAVED
            && self.bytes < self.settings.max_bytes
            && let Ok(asked) = serde_json::from_str::<Value>(&filters)
        {
            let (outcome, found) = match cost.outcome {
                Ended::Found(n) => ("found", n),
                Ended::Cancelled => ("cancelled", 0),
                Ended::Refused => ("refused", 0),
            };
            let line = json!({
                "what": what.name(),
                "at": self.start.elapsed().as_secs(),
                "why": if picked { "sample" } else { "slow" },
                "us": cost.took.as_micros() as u64,
                "cpu_us": cost.cpu.as_micros() as u64,
                "wait_us": cost.wait.as_micros() as u64,
                "examined": cost.examined,
                "faults": cost.faults,
                "outcome": outcome,
                "found": found,
                "asked": asked,
            })
            .to_string();
            self.file.write_all(line.as_bytes())?;
            self.file.write_all(b"\n")?;
            self.bytes += line.len() as u64 + 1;
            self.saved += 1;
        }
        let mut key = (what, shape);
        if self.shapes.len() >= MAX_SHAPES && !self.shapes.contains_key(&key) {
            key.1 = "(other shapes)".into();
        }
        self.shapes.entry(key).or_default().add(&cost, slow);
        Ok(())
    }

    fn report(&self, running: bool) -> Report {
        let mut shapes: Vec<Shape> = self
            .shapes
            .iter()
            .map(|((what, shape), t)| Shape {
                what: what.name().into(),
                shape: shape.clone(),
                queries: t.queries,
                slow: t.slow,
                cancelled: t.cancelled,
                refused: t.refused,
                seconds: t.took.as_secs_f64(),
                cpu_seconds: t.cpu.as_secs_f64(),
                wait_seconds: t.wait.as_secs_f64(),
                p50_ms: t.quantile(0.5),
                p99_ms: t.quantile(0.99),
                max_ms: t.max.as_secs_f64() * 1e3,
                examined: t.examined,
                found: t.found,
                faults: t.faults,
            })
            .collect();
        shapes.sort_by(|a, b| b.seconds.total_cmp(&a.seconds));
        Report {
            started: self.started,
            seconds: self.start.elapsed().as_secs(),
            running,
            settings: self.settings.clone(),
            file: self.path.clone(),
            saved: self.saved,
            dropped: self.dropped.load(Ordering::Relaxed),
            shapes,
        }
    }

    fn write_report(&mut self, running: bool) -> std::io::Result<Report> {
        let report = self.report(running);
        self.file.flush()?;
        let path = self.path.with_extension("shapes.json");
        let new = self.path.with_extension("shapes.new");
        private(&new)?.write_all(&serde_json::to_vec(&report)?)?;
        std::fs::rename(new, path)?;
        Ok(report)
    }

    fn run(mut self, receive: &Receiver<Message>) {
        let end = self.start + Duration::from_secs(self.settings.seconds);
        let mut next = self.start + REPORT_EVERY;
        let mut asked = None;
        let outcome = (|| -> std::io::Result<()> {
            loop {
                let now = Instant::now();
                if now >= end {
                    return Ok(());
                }
                if now >= next {
                    self.write_report(true)?;
                    next = now + REPORT_EVERY;
                }
                match receive.recv_timeout(next.min(end).saturating_duration_since(now)) {
                    Ok(Message::Done(done)) => self.take(done)?,
                    Ok(Message::Report(send)) => drop(send.send(self.report(true))),
                    Ok(Message::Stop(send)) => {
                        asked = Some(send);
                        return Ok(());
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => return Ok(()),
                }
            }
        })();
        CAPTURE.store(None);
        if let Err(err) = outcome.and_then(|()| self.write_report(false).map(drop)) {
            tracing::error!("capturing queries stopped: {err}");
        } else {
            tracing::info!(
                "captured queries for {:.0?}, in {}",
                self.start.elapsed(),
                self.path.display()
            );
        }
        if let Some(send) = asked {
            let _ = send.send(self.report(false));
        }
    }
}

/// Keep captures in `dir`, and remove old ones from it for as long as the
/// relay runs.
pub fn keep_in(dir: PathBuf) {
    if DIR.set(dir.clone()).is_err() {
        return;
    }
    let sweep = move || {
        loop {
            remove_old(&dir, SystemTime::now());
            std::thread::sleep(Duration::from_secs(60 * 60));
        }
    };
    if let Err(err) = std::thread::Builder::new()
        .name("capture-sweep".into())
        .spawn(sweep)
    {
        tracing::warn!("couldn't start removing old captures: {err}");
    }
}

/// Remove what was last written more than [`KEPT`] before `now`.
fn remove_old(dir: &Path, now: SystemTime) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|at| now.duration_since(at).is_ok_and(|age| age > KEPT));
        if old && let Err(err) = std::fs::remove_file(entry.path()) {
            tracing::warn!("couldn't remove {}: {err}", entry.path().display());
        }
    }
}

/// Start capturing, returning where to.
pub fn start(settings: Settings) -> anyhow::Result<PathBuf> {
    let _changing = CHANGING.lock().expect("unpoisoned");
    if CAPTURE.load().is_some() {
        bail!("queries are already being captured: stop that first");
    }
    let dir = DIR.get().context("there's nowhere to keep captures")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("making {}", dir.display()))?;
    let started = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let path = dir.join(format!("{started}.jsonl"));
    let file = private(&path).with_context(|| format!("making {}", path.display()))?;
    let (send, receive) = sync_channel(QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let keeper = Keeper {
        settings,
        start: Instant::now(),
        started,
        path: path.clone(),
        file: std::io::BufWriter::with_capacity(1 << 16, file),
        bytes: 0,
        saved: 0,
        dropped: dropped.clone(),
        shapes: HashMap::new(),
        random: started | 1,
    };
    // Before its thread, which takes it away again.
    CAPTURE.store(Some(Arc::new(Capture { send, dropped })));
    let spawned = std::thread::Builder::new()
        .name("capture".into())
        .spawn(move || keeper.run(&receive));
    if let Err(err) = spawned {
        CAPTURE.store(None);
        return Err(err).context("starting to capture");
    }
    tracing::info!("capturing queries in {}", path.display());
    Ok(path)
}

fn tell(message: impl FnOnce(SyncSender<Report>) -> Message) -> anyhow::Result<Report> {
    let capture = CAPTURE
        .load_full()
        .context("queries aren't being captured")?;
    let (send, receive) = sync_channel(1);
    capture
        .send
        .send(message(send))
        .ok()
        .context("the capture just ended")?;
    receive.recv().context("the capture just ended")
}

/// Asks the capture that's running has so far.
pub fn report() -> anyhow::Result<Report> {
    tell(Message::Report)
}

/// Stop capturing.
pub fn stop() -> anyhow::Result<Report> {
    let _changing = CHANGING.lock().expect("unpoisoned");
    tell(Message::Stop)
}

impl Report {
    /// As a table, of the `most` shapes that took the most time.
    pub fn table(&self, most: usize) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let queries: u64 = self.shapes.iter().map(|s| s.queries).sum();
        let seconds: f64 = self.shapes.iter().map(|s| s.seconds).sum();
        let _ = writeln!(
            out,
            "{queries} queries in {}s, of {} shapes, took {seconds:.1}s. {} saved in {}{}{}",
            self.seconds,
            self.shapes.len(),
            self.saved,
            self.file.display(),
            match self.dropped {
                0 => String::new(),
                n => format!("; {n} left out"),
            },
            if self.running { "" } else { "; it's over" },
        );
        let _ = writeln!(
            out,
            "{:>6} {:>9} {:>9} {:>8} {:>8} {:>9} {:>5} {:>8} {:>7} {:>7}  query",
            "time%",
            "queries",
            "seconds",
            "p50 ms",
            "p99 ms",
            "max ms",
            "cpu%",
            "examined",
            "found",
            "faults"
        );
        for s in self.shapes.iter().take(most) {
            let each = |n: u64| n as f64 / s.queries.max(1) as f64;
            let _ = writeln!(
                out,
                "{:>6.1} {:>9} {:>9.1} {:>8.2} {:>8.2} {:>9.1} {:>5.0} {:>8.1} {:>7.1} {:>7.1}  {} {}",
                100.0 * s.seconds / seconds.max(1e-9),
                s.queries,
                s.seconds,
                s.p50_ms,
                s.p99_ms,
                s.max_ms,
                100.0 * s.cpu_seconds / s.seconds.max(1e-9),
                each(s.examined),
                each(s.found),
                each(s.faults),
                s.what,
                s.shape,
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_say_nothing_of_the_values() {
        let secret = "ab".repeat(32);
        let filters = json!([
            {"authors": [secret], "kinds": [1, 6], "limit": 20, "since": 5},
            {"authors": ["cd"], "kinds": [3, 7], "limit": 10, "since": 9},
            {"#p": [secret], "search": "my secret sort:hot language:en", secret.clone(): [1], "#secret": ["x"]},
        ]);
        let shape = shape(Asks::Req, &filters.to_string());
        assert_eq!(
            shape,
            "#p:1 #… ? search(language,sort:hot,words) | authors:1 kinds:2-20 limit:2-20 since (×2-20)"
        );
        let query = json!({
            "where": {"author": {"$in": {"$from": {"author": secret}, "$select": "body.subject"}}, "$text": "my secret"},
            "limit": 50,
        });
        assert_eq!(
            super::shape(Asks::AnkhQuery, &query.to_string()),
            "{limit:21-200 where:{$text:1 author:{$in:{$from:{author:1} $select:body.subject}}}}"
        );
    }

    #[test]
    fn captures_what_queries_took() {
        let dir = tempfile::tempdir().unwrap();
        keep_in(dir.path().join("queries"));
        assert!(ask(Asks::Req, || unreachable!("it's off")).is_none());
        let path = start(Settings {
            seconds: 60,
            slow_ms: 20,
            sample: 0,
            max_bytes: 1 << 20,
        })
        .unwrap();
        assert!(start(report().unwrap().settings).is_err());
        let ask = |filters: &str| {
            let filters = filters.to_owned();
            ask(Asks::Req, move || filters)
        };
        for ms in [0, 30] {
            // Tried one way that doesn't answer it, then another.
            let asked = ask(r#"[{"ids":["x"]}]"#);
            let ((), asked) = during(asked, || examined(1), |()| None);
            let (_, asked) = during(
                asked,
                || {
                    examined(7);
                    std::thread::sleep(Duration::from_millis(ms));
                },
                |()| Some(Ended::Found(3)),
            );
            assert!(asked.is_none());
        }
        // Other tests may be asking too, but not this.
        let of = |report: &Report| {
            report
                .shapes
                .iter()
                .find(|s| s.what == "req" && s.shape == "ids:1")
                .cloned()
                .unwrap()
        };
        assert_eq!(of(&report().unwrap()).queries, 2);
        let done = stop().unwrap();
        assert!(!done.running);
        let shape = of(&done);
        assert_eq!((shape.examined, shape.found, shape.slow), (14, 6, 1));
        assert!(shape.max_ms >= 30.0 && shape.p99_ms <= shape.max_ms);
        assert!(done.table(10).contains("req ids:1"));
        // The slow one was saved, for only the relay's user to read.
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains(r#""asked":[{"ids":["x"]}]"#), "{saved}");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(stop().is_err());
        // Kept for a week.
        let dir = path.parent().unwrap();
        remove_old(dir, SystemTime::now());
        assert!(path.exists());
        remove_old(dir, SystemTime::now() + KEPT + Duration::from_secs(60));
        assert!(!path.exists());
    }
}
