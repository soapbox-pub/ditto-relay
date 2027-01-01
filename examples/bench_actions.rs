//! What each thing that clients do costs a relay: Nostr's, Ankh's, and what's
//! said in live channels, side by side.
//!
//! ```sh
//! cargo build --release
//! cargo run --release --example bench_actions -- target/release/ditto-relay [NAME]
//! ```
//!
//! It starts the relay it's given with an empty database, does each of these
//! many times over real connections, or those with `NAME` in their name, and
//! says for each:
//!
//! - how many it did a second, and how long one took: half of them at most
//!   the first, and all but one in a hundred the second;
//! - `cpu`: how long the relay had a processor for one, whatever for;
//! - `instr`: how many instructions of the relay's own one took, in
//!   thousands, without the kernel's. What else the machine does hardly
//!   changes that, so it's what to compare two builds by.
//!
//! The relay gets half of the processor's cores and this the other half. What's
//! done alone waits for the last to be done, as on a relay with little to do,
//! where nothing is shared: that's when each costs the most.
//!
//! If `BENCH_WITH` names a program, such as a profiler, it runs while each is
//! done, with the relay's process id for its argument.

use std::fs::File;
use std::io::{Read, Write as _};
use std::net::SocketAddr;
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ankh::hashwx::HashWx;
use ankh::json::{Object, Value};
use ankh::kind::Kind;
use ankh::live::{self, Way};
use ankh::record::Record;
use ankh::sign::SigningKey;
use ankh::{cid, derive, query_url, signer, time};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes, BytesMut};
use ditto_relay::event::Event;
use futures_util::future::join_all;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rand::RngExt;
use secp256k1::Keypair;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Semaphore, mpsc};

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// How many do the same at once, where many do.
const CROWD: usize = 64;
/// The bits of work that records have, as the relay asks for by default.
const WORK: u32 = 8;

// What's measured.

/// What a process has used so far.
#[derive(Clone, Copy)]
struct Used {
    cpu: f64,
    instructions: u64,
    at: Instant,
}

struct Meter {
    clock: libc::clockid_t,
    /// A counter for each thread it had at first, and all that they start.
    counters: Vec<File>,
}

impl Meter {
    fn of(pid: u32) -> anyhow::Result<Meter> {
        let mut clock = 0;
        // SAFETY: it only writes to `clock`.
        let failed = unsafe { libc::clock_getcpuclockid(pid as libc::pid_t, &mut clock) };
        anyhow::ensure!(failed == 0, "no clock of process {pid}");
        let mut counters = Vec::new();
        for task in std::fs::read_dir(format!("/proc/{pid}/task"))? {
            let id = task?.file_name().to_string_lossy().parse()?;
            counters.extend(count_instructions(id));
        }
        Ok(Meter { clock, counters })
    }

    fn read(&self) -> Used {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: it only writes to `now`.
        unsafe { libc::clock_gettime(self.clock, &mut now) };
        let count = |mut counter: &File| {
            let mut n = [0; 8];
            counter
                .read_exact(&mut n)
                .map_or(0, |()| u64::from_ne_bytes(n))
        };
        Used {
            cpu: now.tv_sec as f64 + now.tv_nsec as f64 / 1e9,
            instructions: self.counters.iter().map(count).sum(),
            at: Instant::now(),
        }
    }
}

/// A counter of a thread's own instructions, if the kernel gives one.
fn count_instructions(thread: libc::pid_t) -> Option<File> {
    /// `perf_event_attr`, as it first was.
    #[repr(C)]
    #[derive(Default)]
    struct Attributes {
        kind: u32,
        size: u32,
        config: u64,
        unused: [u64; 3],
        flags: u64,
        unused_too: [u64; 2],
    }
    const INSTRUCTIONS: u64 = 1;
    const INHERIT: u64 = 1 << 1;
    const EXCLUDE_KERNEL: u64 = 1 << 5;
    const EXCLUDE_HYPERVISOR: u64 = 1 << 6;
    let attributes = Attributes {
        size: size_of::<Attributes>() as u32,
        config: INSTRUCTIONS,
        flags: INHERIT | EXCLUDE_KERNEL | EXCLUDE_HYPERVISOR,
        ..Attributes::default()
    };
    // SAFETY: it only reads the attributes, whose size they say, and the file
    // it gives is nobody else's.
    unsafe {
        let fd = libc::syscall(
            libc::SYS_perf_event_open,
            &raw const attributes,
            thread,
            -1,
            -1,
            0,
        );
        (fd >= 0).then(|| File::from_raw_fd(fd as i32))
    }
}

/// How often something was done, and how long some of those took.
#[derive(Default)]
struct Done {
    many: usize,
    took: Vec<Duration>,
}

impl Done {
    fn all(took: Vec<Duration>) -> Done {
        Done {
            many: took.len(),
            took,
        }
    }
}

impl FromIterator<Done> for Done {
    fn from_iter<I: IntoIterator<Item = Done>>(all: I) -> Done {
        all.into_iter().fold(Done::default(), |mut sum, one| {
            sum.many += one.many;
            sum.took.extend(one.took);
            sum
        })
    }
}

// The relay.

struct Relay {
    process: Child,
    meter: Meter,
    addr: SocketAddr,
    only: String,
    /// What it uses a second when there's nothing to do.
    idle: (f64, f64),
    /// Where its database is, for as long as it runs.
    _dir: tempfile::TempDir,
}

impl Drop for Relay {
    fn drop(&mut self) {
        end(&mut self.process);
    }
}

/// Have a process that we started stop by itself, and wait until it has.
fn end(process: &mut Child) {
    // SAFETY: nobody has waited for it, so that its id is still its own.
    unsafe { libc::kill(process.id() as libc::pid_t, libc::SIGTERM) };
    let _ = process.wait();
}

/// The processors, in two halves that share no core.
fn halves() -> [Vec<usize>; 2] {
    let mut cores = std::collections::BTreeMap::<String, Vec<usize>>::new();
    for cpu in 0..std::thread::available_parallelism().map_or(1, usize::from) {
        let siblings = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
        let core = std::fs::read_to_string(siblings).unwrap_or_else(|_| cpu.to_string());
        cores.entry(core).or_default().push(cpu);
    }
    let cores: Vec<_> = cores.into_values().collect();
    if cores.len() < 2 {
        return [cores.concat(), cores.concat()];
    }
    let (relays, ours) = cores.split_at(cores.len() / 2);
    [relays.concat(), ours.concat()]
}

/// Have this thread, and those it starts, run on these processors alone.
fn stay_on(cpus: &[usize]) {
    // SAFETY: the set is plain memory, of which the kernel reads its size.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        cpus.iter().for_each(|&cpu| libc::CPU_SET(cpu, &mut set));
        libc::sched_setaffinity(0, size_of_val(&set), &raw const set);
    }
}

impl Relay {
    async fn start(binary: &Path, only: String, cpus: Vec<usize>) -> anyhow::Result<Relay> {
        let dir = tempfile::tempdir()?;
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        // All that clients do here, one address does.
        let config = format!(
            "bind = \"{addr}\"\nurl = \"ws://{addr}/\"\ndata_dir = \"{}\"\nlog = \"warn\"\n\
             metrics_bind = \"\"\nreq_bytes_per_second = 0\nwot_seeds = []\n[ankh]\nenabled = true\nmax_subscriptions = 10000\n\
             [ankh.files]\nenabled = false\n",
            dir.path().display()
        );
        let path = dir.path().join("relay.toml");
        // An earlier build has no live channels, which are left out then.
        let live = "[ankh.live]\nenabled = true\nmax_people = 64\n";
        for config in [config.clone() + live, config] {
            std::fs::write(&path, config)?;
            let mut command = Command::new(binary);
            command.arg("--config").arg(&path).stdout(Stdio::null());
            let cpus = cpus.clone();
            // SAFETY: what it calls is safe to between a fork and an exec.
            unsafe {
                command.pre_exec(move || {
                    stay_on(&cpus);
                    Ok(())
                });
            }
            let mut process = command.spawn()?;
            while process.try_wait()?.is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if TcpStream::connect(addr).await.is_err() {
                    continue;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                let meter = Meter::of(process.id())?;
                let before = meter.read();
                tokio::time::sleep(Duration::from_secs(2)).await;
                let after = meter.read();
                let passed = (after.at - before.at).as_secs_f64();
                let idle = (
                    (after.cpu - before.cpu) / passed,
                    (after.instructions - before.instructions) as f64 / passed,
                );
                return Ok(Relay {
                    process,
                    meter,
                    addr,
                    only,
                    idle,
                    _dir: dir,
                });
            }
        }
        anyhow::bail!("{} doesn't run", binary.display())
    }

    fn wants(&self, name: &str) -> bool {
        name.contains(&self.only)
    }

    /// Whether any is wanted of those whose names start so.
    fn wants_any(&self, sort: &str) -> bool {
        let sorts = ["nostr: ", "ankh: ", "live: ", "memory: "];
        let named = sorts
            .iter()
            .find(|s| self.only.starts_with(s.trim_end_matches(": ")));
        named.is_none_or(|named| *named == sort)
    }

    /// What it takes to do something, and all that the relay does after it.
    async fn time(&self, name: &str, what: impl Future<Output = Done>) {
        let with = std::env::var_os("BENCH_WITH").map(|program| {
            let id = self.process.id().to_string();
            Command::new(program).arg(id).spawn().expect("it runs")
        });
        let before = self.meter.read();
        let mut done = what.await;
        let passed = before.at.elapsed();
        if let Some(mut with) = with {
            end(&mut with);
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        let after = self.meter.read();
        let (n, whole) = (done.many as f64, (after.at - before.at).as_secs_f64());
        let cpu = after.cpu - before.cpu - self.idle.0 * whole;
        let own = (after.instructions - before.instructions) as f64 - self.idle.1 * whole;
        done.took.sort_unstable();
        let took = |share: f64| {
            let at = (done.took.len() as f64 * share).ceil() as usize;
            let took = done.took.get(at.saturating_sub(1)).copied();
            took.unwrap_or_default().as_secs_f64() * 1e6
        };
        println!(
            "{name:<46} {:>8} {:>9.0} {:>8.0} {:>8.0} {:>8.1} {:>8.1}",
            done.many,
            n / passed.as_secs_f64(),
            took(0.5),
            took(0.99),
            cpu / n * 1e6,
            own / n / 1e3,
        );
    }

    /// What the process has in memory, in bytes.
    fn memory(&self) -> f64 {
        let path = format!("/proc/{}/statm", self.process.id());
        let sizes = std::fs::read_to_string(path).unwrap_or_default();
        let pages = sizes.split(' ').nth(1).and_then(|n| n.parse::<f64>().ok());
        pages.unwrap_or_default() * 4096.0
    }
}

// Clients, no more of them than it takes.

/// A WebSocket.
struct Socket {
    ear: Ear,
    mouth: OwnedWriteHalf,
}

struct Ear {
    tcp: OwnedReadHalf,
    read: BytesMut,
}

async fn dial(addr: SocketAddr) -> TcpStream {
    let tcp = TcpStream::connect(addr).await.expect("the relay is there");
    tcp.set_nodelay(true).expect("it's open");
    tcp
}

fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    match payload.len() {
        len @ 0..=125 => out.push(0x80 | len as u8),
        len @ 126..=0xffff => {
            out.push(0x80 | 126);
            out.extend((len as u16).to_be_bytes());
        }
        len => {
            out.push(0x80 | 127);
            out.extend((len as u64).to_be_bytes());
        }
    }
    let mask = [1, 2, 3, 4];
    out.extend(mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

const TEXT: u8 = 1;
const BINARY: u8 = 2;
const PING: u8 = 9;

impl Socket {
    async fn open(addr: SocketAddr, path: &str) -> Socket {
        let mut tcp = dial(addr).await;
        let ask = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        tcp.write_all(ask.as_bytes()).await.expect("it's open");
        let mut read = BytesMut::with_capacity(16 << 10);
        let end = loop {
            assert_ne!(tcp.read_buf(&mut read).await.expect("an answer"), 0);
            if let Some(end) = memchr::memmem::find(&read, b"\r\n\r\n") {
                break end;
            }
        };
        assert!(
            read.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&read)
        );
        read.advance(end + 4);
        let (tcp, mouth) = tcp.into_split();
        Socket {
            ear: Ear { tcp, read },
            mouth,
        }
    }

    async fn send(&mut self, opcode: u8, payload: &[u8]) {
        self.mouth
            .write_all(&frame(opcode, payload))
            .await
            .expect("it's open");
    }

    async fn next(&mut self) -> BytesMut {
        self.ear.next().await.expect("more")
    }

    /// Skip what comes before a message that starts so.
    async fn until(&mut self, start: &str) -> BytesMut {
        loop {
            let message = self.next().await;
            if message.starts_with(start.as_bytes()) {
                return message;
            }
        }
    }
}

impl Ear {
    /// The next message, unless it's closed.
    async fn next(&mut self) -> Option<BytesMut> {
        loop {
            if let [first, short, rest @ ..] = &self.read[..] {
                let head = match (short, rest) {
                    (127, [a, b, c, d, e, f, g, h, ..]) => Some((
                        10,
                        u64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h]) as usize,
                    )),
                    (126, [a, b, ..]) => Some((4, u16::from_be_bytes([*a, *b]).into())),
                    (0..126, _) => Some((2, usize::from(*short))),
                    _ => None,
                };
                let opcode = first & 15;
                if let Some((at, len)) = head.filter(|(at, len)| self.read.len() >= at + len) {
                    self.read.advance(at);
                    let payload = self.read.split_to(len);
                    if opcode == TEXT || opcode == BINARY {
                        return Some(payload);
                    }
                    assert_eq!(opcode, PING, "{}", String::from_utf8_lossy(&payload));
                    continue;
                }
            }
            self.read.reserve(16 << 10);
            if self.tcp.read_buf(&mut self.read).await.ok()? == 0 {
                return None;
            }
        }
    }
}

/// An HTTP/1.1 connection, for one request after another.
struct Http {
    tcp: TcpStream,
    addr: SocketAddr,
    read: BytesMut,
}

impl Http {
    async fn open(addr: SocketAddr) -> Http {
        Http {
            tcp: dial(addr).await,
            addr,
            read: BytesMut::new(),
        }
    }

    fn request(&self, method: &str, target: &str, headers: &str, body: &str) -> String {
        let length = match body.len() {
            0 => String::new(),
            n => format!("content-type: application/json\r\ncontent-length: {n}\r\n"),
        };
        format!(
            "{method} {target} HTTP/1.1\r\nhost: {}\r\n{headers}{length}\r\n{body}",
            self.addr
        )
    }

    async fn more(&mut self) {
        let read = self.tcp.read_buf(&mut self.read).await;
        assert_ne!(read.expect("an answer"), 0);
    }

    /// The next chunk of a body that comes in chunks.
    async fn chunk(&mut self) -> BytesMut {
        loop {
            if let Some(end) = memchr::memmem::find(&self.read, b"\r\n") {
                let size = std::str::from_utf8(&self.read[..end]).expect("text");
                let size = usize::from_str_radix(size, 16).expect("a size");
                assert_ne!(size, 0, "it goes on");
                while self.read.len() < end + size + 4 {
                    self.more().await;
                }
                self.read.advance(end + 2);
                let chunk = self.read.split_to(size);
                self.read.advance(2);
                return chunk;
            }
            self.more().await;
        }
    }

    /// The status, and the body.
    async fn ask(&mut self, request: &str) -> (u16, BytesMut) {
        self.tcp
            .write_all(request.as_bytes())
            .await
            .expect("it's open");
        loop {
            let Some(end) = memchr::memmem::find(&self.read, b"\r\n\r\n") else {
                self.more().await;
                continue;
            };
            let head = std::str::from_utf8(&self.read[..end])
                .expect("text")
                .to_ascii_lowercase();
            let status = head[9..12].parse().expect("a status");
            let length = head.split("content-length: ").nth(1).expect("its length");
            let length: usize = length
                .lines()
                .next()
                .unwrap_or("")
                .parse()
                .expect("a number");
            while self.read.len() < end + 4 + length {
                self.more().await;
            }
            self.read.advance(end + 4);
            return (status, self.read.split_to(length));
        }
    }
}

/// An event stream, over a connection of its own.
struct Events {
    http: Http,
    unpack: Unpack,
}

/// What a stream said, as it was before it was compressed.
enum Unpack {
    Plain(Vec<u8>),
    Gzip(flate2::write::GzDecoder<Vec<u8>>),
    Zstd(zstd::stream::write::Decoder<'static, Vec<u8>>),
}

impl Events {
    /// Open one, and read until it's live.
    async fn open(addr: SocketAddr, target: &str, headers: &str) -> Events {
        let mut http = Http::open(addr).await;
        let headers = format!("accept: text/event-stream\r\n{headers}");
        let ask = http.request("GET", target, &headers, "");
        http.tcp.write_all(ask.as_bytes()).await.expect("it's open");
        let end = loop {
            if let Some(end) = memchr::memmem::find(&http.read, b"\r\n\r\n") {
                break end + 4;
            }
            http.more().await;
        };
        let head = http.read.split_to(end).to_ascii_lowercase();
        let head = String::from_utf8(head).expect("text");
        assert!(head.starts_with("http/1.1 200"), "{head}");
        let has = |encoding: &str| head.contains(&format!("content-encoding: {encoding}"));
        let unpack = if has("gzip") {
            Unpack::Gzip(flate2::write::GzDecoder::new(Vec::new()))
        } else if has("zstd") {
            let decoder = zstd::stream::write::Decoder::new(Vec::new());
            Unpack::Zstd(decoder.expect("it starts"))
        } else {
            Unpack::Plain(Vec::new())
        };
        let mut out = Events { http, unpack };
        out.hear("live").await;
        out
    }

    /// Read on to the end of the next event of that name.
    async fn hear(&mut self, name: &str) {
        let start = format!("event: {name}\n");
        loop {
            let text = match &mut self.unpack {
                Unpack::Plain(text) => text,
                Unpack::Gzip(gzip) => gzip.get_mut(),
                Unpack::Zstd(zstd) => zstd.get_mut(),
            };
            if let Some(at) = memchr::memmem::find(text, start.as_bytes())
                && let Some(end) = memchr::memmem::find(&text[at..], b"\n\n")
            {
                text.drain(..at + end + 2);
                return;
            }
            let chunk = self.http.chunk().await;
            let unpacked = match &mut self.unpack {
                Unpack::Plain(text) => {
                    text.extend(chunk);
                    Ok(())
                }
                Unpack::Gzip(gzip) => gzip.write_all(&chunk).and_then(|()| gzip.flush()),
                Unpack::Zstd(zstd) => zstd.write_all(&chunk).and_then(|()| zstd.flush()),
            };
            unpacked.expect("it's compressed right");
        }
    }
}

/// Do what there is in `all` over so many connections, each the next once it's
/// done with one.
async fn share<T, C>(all: &[T], connections: Vec<C>, each: impl AsyncFn(&mut C, &T)) -> Done {
    let many = connections.len();
    let works = connections
        .into_iter()
        .enumerate()
        .map(|(n, mut connection)| {
            let each = &each;
            async move {
                let mut took = Vec::new();
                for one in all.iter().skip(n).step_by(many) {
                    let began = Instant::now();
                    each(&mut connection, one).await;
                    took.push(began.elapsed());
                }
                Done::all(took)
            }
        });
    join_all(works).await.into_iter().collect()
}

/// What `make` makes of each number, with all processors.
fn many<T: Send>(n: usize, make: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let mut all: Vec<(usize, T)> = std::thread::scope(|scope| {
        let make = &make;
        let works: Vec<_> = (0..threads)
            .map(|t| scope.spawn(move || (t..n).step_by(threads).map(|i| (i, make(i))).collect()))
            .collect();
        let each = works
            .into_iter()
            .flat_map(|w| -> Vec<_> { w.join().expect("it works") });
        each.collect()
    });
    all.sort_unstable_by_key(|(i, _)| *i);
    all.into_iter().map(|(_, made)| made).collect()
}

const WORDS: [&str; 12] = [
    "ankh", "nostr", "relay", "quantum", "garden", "coffee", "music", "river", "papyrus", "stone",
    "bread", "query",
];

fn words(n: usize, from: usize) -> String {
    let word = |i: usize| WORDS[(from * 7 + i * (from % 5 + 1)) % WORDS.len()];
    (0..n).map(word).collect::<Vec<_>>().join(" ")
}

// Nostr.

const NOSTR_AUTHORS: usize = 50;
/// How many people someone follows, most of whom say little: they're asked
/// for with the rest, and have nothing.
const FOLLOWED: usize = 200;

fn keypair(n: usize) -> Keypair {
    Keypair::from_secret_bytes([n as u8 + 1; 32]).expect("a key")
}

fn pubkey(n: usize) -> String {
    Event::sign(&keypair(n), 1, 1, vec![], String::new()).pubkey
}

/// Notes as people write them, each a message to publish it.
fn notes(from: usize, n: usize) -> Vec<String> {
    let now = ditto_relay::event::now() as usize;
    many(n, |i| {
        let i = from + i;
        let tags = vec![
            vec!["t".into(), WORDS[i % WORDS.len()].into()],
            vec!["p".into(), format!("{:064x}", i % 1000 + 1)],
        ];
        let note = Event::sign(
            &keypair(i % NOSTR_AUTHORS),
            (now - 1_000_000 + i % 1_000_000) as u64,
            1,
            tags,
            format!("{} {i}", words(24, i)),
        );
        format!(
            r#"["EVENT",{}]"#,
            serde_json::to_string(&note).expect("JSON")
        )
    })
}

async fn sockets(relay: &Relay, n: usize, path: &str) -> Vec<Socket> {
    let mut all = Vec::new();
    for _ in 0..n {
        all.push(Socket::open(relay.addr, path).await);
    }
    all
}

async fn nostr(relay: &Relay) {
    let publish = async |socket: &mut Socket, note: &String| {
        socket.send(TEXT, note.as_bytes()).await;
        let answer = socket.until("[\"OK\"").await;
        assert!(
            memchr::memmem::find(&answer, b",true,").is_some(),
            "{answer:?}"
        );
    };
    // What's asked for below is there whatever was chosen.
    share(&notes(0, 20_000), sockets(relay, CROWD, "/").await, publish).await;
    for (name, many, connections) in [
        ("nostr: store a note", 3_000, 1),
        ("nostr: store notes, 64 at once", 30_000, CROWD),
    ] {
        if relay.wants(name) {
            let notes = notes(100_000 * connections, many);
            let sockets = sockets(relay, connections, "/").await;
            relay.time(name, share(&notes, sockets, publish)).await;
        }
    }

    let ask = async |socket: &mut Socket, filter: &String| {
        socket
            .send(TEXT, format!(r#"["REQ","a",{filter}]"#).as_bytes())
            .await;
        socket.until("[\"EOSE\"").await;
        socket.send(TEXT, br#"["CLOSE","a"]"#).await;
    };
    let latest: Vec<String> = (0..NOSTR_AUTHORS)
        .map(|n| json!({"kinds": [1], "authors": [pubkey(n)], "limit": 20}).to_string())
        .collect();
    let one: Vec<String> = (0..NOSTR_AUTHORS)
        .map(|n| json!({"kinds": [1], "authors": [pubkey(n)], "limit": 1}).to_string())
        .collect();
    let quiet = (NOSTR_AUTHORS..FOLLOWED).map(|n| format!("{n:064x}"));
    let followed: Vec<String> = (0..NOSTR_AUTHORS).map(pubkey).chain(quiet).collect();
    let feed = vec![json!({"kinds": [1], "authors": followed, "limit": 20}).to_string()];
    for (name, filters, many, connections) in [
        ("nostr: ask for a note", &one, 4_000, 1),
        ("nostr: ask for 20 notes", &latest, 4_000, 1),
        ("nostr: ask for 20 notes of 200 people", &feed, 4_000, 1),
        (
            "nostr: ask for 20 notes, 64 at once",
            &latest,
            40_000,
            CROWD,
        ),
    ] {
        if relay.wants(name) {
            let filters: Vec<_> = filters.iter().cycle().take(many).cloned().collect();
            let sockets = sockets(relay, connections, "/").await;
            relay.time(name, share(&filters, sockets, ask)).await;
        }
    }

    let name = "nostr: send a note to one of 100 who ask";
    if relay.wants(name) {
        let mut readers = sockets(relay, 100, "/").await;
        for reader in &mut readers {
            let filter = json!({"kinds": [1], "authors": [pubkey(1)], "limit": 0});
            reader
                .send(TEXT, format!(r#"["REQ","a",{filter}]"#).as_bytes())
                .await;
            reader.until("[\"EOSE\"").await;
        }
        let writer = Socket::open(relay.addr, "/").await;
        let notes: Vec<String> = notes(900_000, 400 * NOSTR_AUTHORS)
            .into_iter()
            .skip(1)
            .step_by(NOSTR_AUTHORS)
            .collect();
        let ears = readers.iter_mut().map(|r| &mut r.ear).collect();
        relay
            .time(name, spread(ears, notes, writer, publish, b"[\"EVENT\""))
            .await;
    }

    let name = "nostr: store a note, as 500 ask for others";
    if relay.wants(name) {
        let mut others = sockets(relay, 500, "/").await;
        for (n, other) in others.iter_mut().enumerate() {
            let filter = json!({"kinds": [1], "authors": [format!("{n:064x}")], "limit": 0});
            other
                .send(TEXT, format!(r#"["REQ","a",{filter}]"#).as_bytes())
                .await;
            other.until("[\"EOSE\"").await;
        }
        let notes = notes(95_000_000, 3_000);
        let sockets = sockets(relay, 1, "/").await;
        relay.time(name, share(&notes, sockets, publish)).await;
    }
}

/// Publish one after another, each once all have got the last. What's counted
/// is each that someone got.
async fn spread<C>(
    ears: Vec<&mut Ear>,
    notes: Vec<String>,
    mut writer: C,
    publish: impl AsyncFn(&mut C, &String),
    start: &[u8],
) -> Done {
    let (readers, began, got) = (ears.len(), Instant::now(), Arc::new(Semaphore::new(0)));
    let sent: Vec<_> = notes
        .iter()
        .map(|_| std::sync::atomic::AtomicU64::new(0))
        .collect();
    let hear = ears.into_iter().map(|ear| {
        let (got, sent) = (got.clone(), &sent);
        async move {
            let mut took = Vec::new();
            for sent in sent {
                while !ear.next().await.expect("more").starts_with(start) {}
                let sent = Duration::from_nanos(sent.load(std::sync::atomic::Ordering::Relaxed));
                took.push(began.elapsed() - sent);
                got.add_permits(1);
            }
            Done::all(took)
        }
    });
    let say = async {
        for (note, sent) in notes.iter().zip(&sent) {
            let now = began.elapsed().as_nanos() as u64;
            sent.store(now, std::sync::atomic::Ordering::Relaxed);
            publish(&mut writer, note).await;
            got.acquire_many(readers as u32)
                .await
                .expect("open")
                .forget();
        }
    };
    tokio::join!(join_all(hear), say).0.into_iter().collect()
}

// Ankh.

/// The definition of one of the specification's kinds.
fn definition(name: &str) -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/crates/ankh/vectors/kinds.json"
    );
    let file = std::fs::read_to_string(path).expect("the vectors are there");
    let file: serde_json::Value = serde_json::from_str(&file).expect("they're JSON");
    let all = file["valid"].as_array().expect("an array").iter();
    let found = all
        .map(|k| &k["definition"])
        .find(|d| d["name"] == name)
        .expect("it's there");
    Value::parse(&found.to_string()).expect("Ankh's JSON")
}

/// Someone whom nobody here knows.
fn stranger(like: &str, n: usize) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let (mut out, at) = (like.to_owned(), like.len() / 2);
    let own: String = (0..3)
        .map(|i| char::from(LETTERS[n / LETTERS.len().pow(i) % LETTERS.len()]))
        .collect();
    out.replace_range(at..at + own.len(), &own);
    out
}

struct Person {
    key: std::sync::Mutex<SigningKey>,
    record: Record,
}

fn now() -> i64 {
    std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .expect("after 1970")
        .as_millis() as i64
}

impl Person {
    fn new(n: usize) -> Person {
        let (root, key) = (derive::root_key(&[n as u8 + 1; 24]), SigningKey::generate());
        let until = now() + 86_400_000;
        let record = signer::issue(&root, &key.public_key(), now() - 200_000_000, until);
        Person {
            record: record.expect("a record"),
            key: key.into(),
        }
    }

    fn sign(&self, definition: &Value, at: i64, body: Value, more: &[(&str, Value)]) -> Record {
        let mut fields = Object::from([
            ("kind".to_owned(), cid::of(definition).into()),
            ("published".to_owned(), time::timestamp(at).into()),
            ("body".to_owned(), body),
        ]);
        fields.extend(
            more.iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone())),
        );
        let mut key = self.key.lock().expect("unpoisoned");
        signer::sign(fields.into(), definition, &mut key, &self.record, now()).expect("signed")
    }

    fn token(&self, url: &str) -> String {
        let definition = ankh::kind::protocol()
            .iter()
            .find(|k| k.id() == ankh::kind::AUTH);
        let definition = Value::parse(definition.expect("a kind").canonical()).expect("JSON");
        let body = Object::from([("url".to_owned(), url.into())]).into();
        let expires = ("expires", time::timestamp(now() + 500_000).into());
        let token = self.sign(&definition, now(), body, &[expires]);
        format!("Ankh {}", BASE64_URL_SAFE_NO_PAD.encode(token.canonical()))
    }
}

/// A request to publish a record, with the work that the relay asks for.
fn to_publish(mut record: Record, definition: &Value) -> String {
    let id = cid::Cid::parse(record.id()).expect("an id");
    let nonce = (0..).find_map(|block: u64| {
        // 02 §7
        const NONCES: u64 = 65_536;
        let seed = cid::hash(&[id.as_bytes(), &block.to_le_bytes()[..]].concat());
        let (hash, first) = (HashWx::new(&seed), block * NONCES);
        (first..first + NONCES).find(|nonce| hash.hash(*nonce).leading_zeros() >= WORK)
    });
    record.set_proof("hashwx", Value::Integer(nonce.expect("one") as i64));
    assert!(record.work("hashwx") >= WORK.into());
    let request = [
        ("record".to_owned(), record.into_object().into()),
        ("definition".to_owned(), definition.clone()),
    ];
    Value::from(Object::from(request)).canonical()
}

const PEOPLE: usize = 8;

async fn https(relay: &Relay, n: usize) -> Vec<Http> {
    let mut all = Vec::new();
    for _ in 0..n {
        all.push(Http::open(relay.addr).await);
    }
    all
}

async fn publish(http: &mut Http, body: &str) {
    let request = http.request("POST", "/records", "", body);
    let (status, answer) = http.ask(&request).await;
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&answer));
}

async fn ankh_relay(relay: &Relay, people: &[Person]) {
    let publish = async |http: &mut Http, body: &String| publish(http, body).await;
    let post = definition("post");
    let kind = cid::of(&post);
    let posts = |from: usize, n: usize| {
        many(n, |i| {
            let i = from + i;
            let topics = Value::Array(vec![WORDS[i % WORDS.len()].into()]);
            let body = Object::from([
                ("content".to_owned(), format!("{} {i}", words(24, i)).into()),
                ("topics".to_owned(), topics),
            ]);
            let at = now() - 100_000_000 + i as i64;
            let more = [
                ("slot", format!("s{i}").into()),
                ("updated", time::timestamp(at).into()),
            ];
            let record = people[i % people.len()].sign(&post, at, body.into(), &more);
            to_publish(record, &post)
        })
    };
    share(&posts(0, 4_000), https(relay, CROWD).await, publish).await;
    for (name, many, connections) in [
        ("ankh: store a post", 2_000, 1),
        ("ankh: store posts, 64 at once", 8_000, CROWD),
    ] {
        if relay.wants(name) {
            let (posts, https) = (
                posts(100_000 * connections, many),
                https(relay, connections).await,
            );
            relay.time(name, share(&posts, https, publish)).await;
        }
    }

    let author = |n: usize| people[n % people.len()].record.author().to_owned();
    let query = |path: &str, n: usize, more: serde_json::Value| {
        let mut query = json!({"where": {"kind": kind, "author": author(n)}});
        query
            .as_object_mut()
            .expect("one")
            .extend(more.as_object().cloned().expect("one"));
        let query = Value::parse_query(&query.to_string()).expect("a query");
        query_url::target(path, &query, None)
    };
    let of_each = |path: &str, more: serde_json::Value| -> Vec<String> {
        (0..people.len())
            .map(|n| query(path, n, more.clone()))
            .collect()
    };
    let token = format!(
        "authorization: {}\r\n",
        people[0].token(&format!("http://{}/", relay.addr))
    );
    // As Cloudflare asks, and as browsers do.
    let gzip = "accept-encoding: gzip, br\r\n";
    let zstd = "accept-encoding: gzip, deflate, br, zstd\r\n";
    let (one, twenty) = (
        of_each("/query", json!({"limit": 1})),
        of_each("/query", json!({"limit": 20})),
    );
    let count = of_each("/count", json!({}));
    for (name, targets, headers, many, connections) in [
        ("ankh: ask for a post", &one, "", 4_000, 1),
        (
            "ankh: ask for a post, signed in",
            &one,
            &token[..],
            4_000,
            1,
        ),
        ("ankh: ask for 20 posts", &twenty, "", 4_000, 1),
        ("ankh: ask for 20 posts, in gzip", &twenty, gzip, 4_000, 1),
        ("ankh: ask for 20 posts, in zstd", &twenty, zstd, 4_000, 1),
        (
            "ankh: ask for 20 posts, 64 at once",
            &twenty,
            "",
            40_000,
            CROWD,
        ),
        ("ankh: count an author's posts", &count, "", 4_000, 1),
    ] {
        if relay.wants(name) {
            let https = https(relay, connections).await;
            let asks: Vec<String> = targets
                .iter()
                .map(|target| https[0].request("GET", target, headers, ""))
                .collect();
            let asks: Vec<&String> = asks.iter().cycle().take(many).collect();
            let ask = async |http: &mut Http, request: &&String| {
                let (status, answer) = http.ask(request).await;
                assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
            };
            relay.time(name, share(&asks, https, ask)).await;
        }
    }

    // The first follows the others, and many who say nothing.
    let feeds = [
        "ankh: ask for 20 posts of 200 people",
        "ankh: ask for a feed, with who wrote each",
    ];
    if feeds.iter().any(|name| relay.wants(name)) {
        let (follow, profile) = (definition("follow"), definition("profile"));
        let (follows, profiles) = (cid::of(&follow), cid::of(&profile));
        let strangers = (people.len()..FOLLOWED).map(|n| stranger(&author(0), n));
        let followed: Vec<String> = (0..people.len()).map(author).chain(strangers).collect();
        let at = now() - 50_000_000;
        let slotted = |slot: String| {
            [
                ("slot", slot.into()),
                ("updated", time::timestamp(at).into()),
            ]
        };
        let slots = Kind::parse(&follow).expect("a kind");
        let mut records = many(followed.len(), |n| {
            let body = Object::from([("subject".to_owned(), followed[n][..].into())]);
            let unsigned = Object::from([("body".to_owned(), body.clone().into())]);
            let slot = slotted(slots.slot_of(&Record::trusted(unsigned)));
            to_publish(people[0].sign(&follow, at, body.into(), &slot), &follow)
        });
        records.extend(many(people.len(), |n| {
            let body = Object::from([
                ("name".to_owned(), format!("Person {n}").into()),
                ("content".to_owned(), words(12, n).into()),
            ]);
            let slot = slotted(String::new());
            to_publish(people[n].sign(&profile, at, body.into(), &slot), &profile)
        }));
        share(&records, https(relay, CROWD).await, publish).await;
        let mine =
            json!({"$from": {"kind": follows, "author": author(0)}, "$select": "body.subject"});
        let include = json!([{"where": {
            "kind": profiles, "slot": "", "author": {"$in": {"$select": "author"}},
        }}]);
        let queries = [
            json!({"where": {"kind": kind, "author": {"$in": followed}}, "limit": 20}),
            json!({"where": {"kind": kind, "author": {"$in": mine}}, "limit": 20, "include": include}),
        ];
        for (name, query) in feeds.iter().zip(queries) {
            if relay.wants(name) {
                let http = Http::open(relay.addr).await;
                let query = http.request("POST", "/query", "", &query.to_string());
                let ask = async |http: &mut Http, _: &()| {
                    let (status, answer) = http.ask(&query).await;
                    let found = memchr::memmem::find_iter(&answer, b"\"sig\"").count();
                    assert!(status == 200 && found >= 20, "{status} {found}");
                };
                relay.time(name, share(&[(); 2_000], vec![http], ask)).await;
            }
        }
    }

    // As what's in front of a relay asks: many at once over one connection.
    let name = "ankh: ask for 20 posts, 64 at once over HTTP/2";
    if relay.wants(name) {
        let handshake = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(dial(relay.addr).await),
        );
        let (sender, connection) = handshake.await.expect("HTTP/2");
        tokio::spawn(connection);
        let asks: Vec<&String> = twenty.iter().cycle().take(40_000).collect();
        let ask = async |sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
                         target: &&String| {
            let request = Request::get(format!("http://{}{target}", relay.addr));
            let request = request.body(Full::default()).expect("a request");
            let answer = sender.send_request(request).await.expect("an answer");
            assert_eq!(answer.status(), 200);
            answer.into_body().collect().await.expect("all of it");
        };
        relay
            .time(name, share(&asks, vec![sender; CROWD], ask))
            .await;
    }

    let asked = query("/query", 1, json!({"limit": 0}));
    for (name, headers) in [
        ("ankh: send a post to one of 100 who ask", ""),
        ("ankh: send a post, in gzip, to one of 100", zstd),
    ] {
        if relay.wants(name) {
            let mut readers = Vec::new();
            for _ in 0..100 {
                readers.push(Events::open(relay.addr, &asked, headers).await);
            }
            let from = 3_000_001 + 1_000_000 * headers.len();
            let posts: Vec<String> = posts(from, 400 * people.len())
                .into_iter()
                .step_by(people.len())
                .collect();
            relay
                .time(name, stream(readers, posts, Http::open(relay.addr).await))
                .await;
        }
    }

    let name = "ankh: store a post, as 500 ask for others";
    if relay.wants(name) {
        let mut others = Vec::new();
        for n in 0..500 {
            let query = json!({
                "where": {"kind": kind, "author": stranger(&author(0), n)}, "limit": 0,
            });
            let query = Value::parse_query(&query.to_string()).expect("a query");
            let target = query_url::target("/query", &query, None);
            others.push(Events::open(relay.addr, &target, "").await);
        }
        let (posts, https) = (posts(90_000_000, 2_000), https(relay, 1).await);
        relay.time(name, share(&posts, https, publish)).await;
    }

    // Last, as they stay.
    let name = "ankh: store a post, as 500 are pushed others";
    if relay.wants(name) {
        let others: Vec<String> = (0..500).map(|n| stranger(&author(0), n)).collect();
        for (n, others) in others.chunks(PUSHED_EACH).enumerate() {
            register(relay, n, &kind, others).await;
        }
        let (posts, https) = (posts(91_000_000, 2_000), https(relay, 1).await);
        relay.time(name, share(&posts, https, publish)).await;
    }
}

/// As many as one may have registered.
const PUSHED_EACH: usize = 20;

/// Have someone's phones pushed what each of some others posts.
async fn register(relay: &Relay, n: usize, kind: &str, others: &[String]) {
    let (whose, mut http) = (Person::new(100 + n), Http::open(relay.addr).await);
    publish(&mut http, &to_publish(whose.record.clone(), &keys())).await;
    let token = whose.token(&format!("http://{}/", relay.addr));
    let headers = format!("authorization: {token}\r\n");
    for (i, author) in others.iter().enumerate() {
        // The keys are RFC 8291's example.
        let registration = json!({
            "name": "phone",
            "target": {
                "url": format!("https://push.invalid/{n}/{i}"),
                "p256dh": "BKLToWS6z2C08EeiTt9ClKolKNZykFM0wLuOZLhis7dRQAbVLwted9tJrNLtwqM0XIL1kOqWDAXVaxXV71rST6g",
                "auth": "RIj7a9FQLNpBj2Rdyfl8yQ",
                "vapid": "f39GcVqiak0BuURcP70dpaW4MGQsa2GQvDQYZ0THbsY",
            },
            "queries": {"posts": {"where": {"kind": kind, "author": author}}},
        });
        let request = http.request("POST", "/push", &headers, &registration.to_string());
        let (status, answer) = http.ask(&request).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    }
}

/// The kind of key records.
fn keys() -> Value {
    let mut kinds = ankh::kind::protocol().iter();
    let found = kinds.find(|k| k.id() == ankh::kind::SIGNING_KEY);
    Value::parse(found.expect("a kind").canonical()).expect("JSON")
}

/// As [`spread`], to event streams.
async fn stream(readers: Vec<Events>, posts: Vec<String>, mut writer: Http) -> Done {
    let (began, got) = (Instant::now(), Arc::new(Semaphore::new(0)));
    let sent: Arc<Vec<_>> = Arc::new(
        posts
            .iter()
            .map(|_| std::sync::atomic::AtomicU64::new(0))
            .collect(),
    );
    let many = readers.len();
    let hear: Vec<_> = readers
        .into_iter()
        .map(|mut events| {
            let (got, sent) = (got.clone(), sent.clone());
            tokio::spawn(async move {
                let mut took = Vec::new();
                for sent in sent.iter() {
                    events.hear("record").await;
                    let sent = sent.load(std::sync::atomic::Ordering::Relaxed);
                    took.push(began.elapsed() - Duration::from_nanos(sent));
                    got.add_permits(1);
                }
                Done::all(took)
            })
        })
        .collect();
    for (post, sent) in posts.iter().zip(sent.iter()) {
        sent.store(
            began.elapsed().as_nanos() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        publish(&mut writer, post).await;
        got.acquire_many(many as u32).await.expect("open").forget();
    }
    join_all(hear)
        .await
        .into_iter()
        .map(|done| done.expect("it works"))
        .collect()
}

// Live channels.

/// A channel with so many people in it.
async fn channel(relay: &Relay, token: &str, n: usize, people: usize) -> Vec<Socket> {
    let mut locator = [0; 32];
    locator[..8].copy_from_slice(&(n as u64).to_be_bytes());
    let mut all = Vec::new();
    for _ in 0..people {
        let mut socket = Socket::open(relay.addr, "/live").await;
        socket.send(BINARY, &live::join(&locator, token)).await;
        let answer = socket.next().await;
        assert_eq!(answer[0], 1, "{}", String::from_utf8_lossy(&answer));
        all.push(socket);
    }
    all
}

/// The first byte of what someone may miss, as the relay passes it on.
const LOSSY: u8 = 3;

/// What people say for a while, so many times a second each, and how long it
/// took to get to each of the others.
async fn talk(channels: Vec<Vec<Socket>>, bytes: usize, hertz: f64, lasts: Duration) -> Done {
    let start = Instant::now();
    let (finish, mut finished) = mpsc::channel::<Done>(1);
    for socket in channels.into_iter().flatten() {
        let Socket { mut ear, mut mouth } = socket;
        let finish = finish.clone();
        let phase = rand::rng().random_range(0.0..1.0 / hertz);
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval_at(
                (start + Duration::from_secs_f64(phase)).into(),
                Duration::from_secs_f64(1.0 / hertz),
            );
            while start.elapsed() < lasts {
                ticks.tick().await;
                let mut sealed = vec![7; bytes];
                sealed[..8].copy_from_slice(&(start.elapsed().as_nanos() as u64).to_be_bytes());
                let way = Way::Lossy { priority: 3 };
                let message = live::send(way, &[], &sealed).expect("a message");
                mouth
                    .write_all(&frame(BINARY, &message))
                    .await
                    .expect("it's open");
            }
            // For the others to get the last of it.
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(mouth);
        });
        tokio::spawn(async move {
            let mut done = Done::default();
            while let Some(message) = ear.next().await {
                if message[0] != LOSSY {
                    continue;
                }
                let sent = u64::from_be_bytes(message[3..11].try_into().expect("8 bytes"));
                done.many += 1;
                done.took
                    .push(start.elapsed().saturating_sub(Duration::from_nanos(sent)));
            }
            let _ = finish.send(done).await;
        });
    }
    drop(finish);
    let mut all = Done::default();
    while let Some(done) = finished.recv().await {
        all = [all, done].into_iter().collect();
    }
    all
}

async fn live_channels(relay: &Relay, people: &[Person]) {
    let token = people[0].token(&format!("http://{}/", relay.addr));
    // The same message to each, once all have had the last.
    for (name, people, many) in [
        ("live: one says a word to another", 2, 10_000),
        ("live: one of 32 says a word to one", 32, 3_000),
    ] {
        if !relay.wants(name) {
            continue;
        }
        let mut all = channel(relay, &token, 1, people).await;
        let writer = all.pop().expect("someone");
        let message = live::send(Way::Lossy { priority: 3 }, &[], &[7; 100]).expect("a message");
        let message = frame(BINARY, &message);
        let say = async |writer: &mut Socket, _: &String| {
            writer.mouth.write_all(&message).await.expect("it's open");
        };
        let ears = all.iter_mut().map(|s| &mut s.ear).collect();
        relay
            .time(
                name,
                spread(ears, vec![String::new(); many], writer, say, &[LOSSY]),
            )
            .await;
        drop(all);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let lasts = Duration::from_secs(4);
    for (name, channels, people, bytes, hertz) in [
        (
            "live: a game of 32, 60 moves a second each",
            1,
            32,
            100,
            60.0,
        ),
        (
            "live: 10 games of 8, 60 moves a second each",
            10,
            8,
            100,
            60.0,
        ),
        (
            "live: 200 calls of 4, 50 sounds a second each",
            200,
            4,
            120,
            50.0,
        ),
        ("live: video of 8, 3 Mbit/s each", 1, 8, 1_200, 312.5),
    ] {
        if relay.wants(name) {
            let mut all = Vec::new();
            for n in 0..channels {
                all.push(channel(relay, &token, 1_000 + n, people).await);
            }
            relay.time(name, talk(all, bytes, hertz, lasts)).await;
        }
    }
    let name = "live: join a channel of 8 and leave";
    if relay.wants(name) {
        let _others = channel(relay, &token, 2, 7).await;
        let comes = async |_: &mut (), _: &()| drop(channel(relay, "", 2, 1).await);
        relay.time(name, share(&[(); 1_000], vec![()], comes)).await;
    }
}

/// What the relay keeps in memory for each connection that's quiet.
async fn memory(relay: &Relay, people: &[Person]) {
    let token = people[0].token(&format!("http://{}/", relay.addr));
    const MANY: usize = 2_000;
    // They all stay open to the end, as what one took is given back only a
    // while after it's closed.
    let (mut sockets_open, mut https_open, mut streams_open) = (vec![], vec![], vec![]);
    let said = async |what: &str, before: f64, many: usize| {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let each = (relay.memory() - before) / many as f64 / 1e3;
        println!("{what:<46} {each:.1} KB");
    };
    let what = "memory: a Nostr connection that asks";
    if relay.wants(what) {
        let before = relay.memory();
        let mut all = sockets(relay, MANY, "/").await;
        for socket in &mut all {
            let filter = json!({"kinds": [1], "authors": [pubkey(1)], "limit": 1});
            socket
                .send(TEXT, format!(r#"["REQ","a",{filter}]"#).as_bytes())
                .await;
            socket.until("[\"EOSE\"").await;
        }
        said(what, before, MANY).await;
        sockets_open.extend(all);
    }
    let what = "memory: an HTTP connection that asked";
    if relay.wants(what) {
        let before = relay.memory();
        for _ in 0..MANY {
            let mut http = Http::open(relay.addr).await;
            let ask = http.request("GET", ankh::uri::INFO_PATH, "", "");
            assert_eq!(http.ask(&ask).await.0, 200);
            https_open.push(http);
        }
        said(what, before, MANY).await;
    }
    let what = "memory: an Ankh stream";
    if relay.wants(what) {
        let before = relay.memory();
        let query = json!({
            "where": {"kind": cid::of(&definition("post")), "author": people[1].record.author()},
            "limit": 1,
        });
        let query = Value::parse_query(&query.to_string()).expect("a query");
        let target = query_url::target("/query", &query, None);
        for _ in 0..MANY {
            streams_open.push(Events::open(relay.addr, &target, "").await);
        }
        said(what, before, MANY).await;
    }
    let what = "memory: someone in a live channel";
    if relay.wants(what) {
        let before = relay.memory();
        let mut all = Vec::new();
        for n in 0..MANY / 8 {
            all.extend(channel(relay, &token, 5_000 + n, 8).await);
        }
        said(what, before, all.len()).await;
    }
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let binary = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: bench_actions RELAY [NAME]"))?;
    let (binary, only) = (PathBuf::from(binary), args.next().unwrap_or_default());
    // SAFETY: a limit of this process's own, which it and the relay inherit.
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
        limit.rlim_cur = limit.rlim_max;
        libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
    }
    let [relays, ours] = halves();
    stay_on(&ours);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let relay = Relay::start(&binary, only, relays).await?;
        println!(
            "{:<46} {:>8} {:>9} {:>8} {:>8} {:>8} {:>8}",
            "", "done", "a second", "p50 µs", "p99 µs", "cpu µs", "instr k"
        );
        println!(
            "{:<46} {:>53.0} {:>8.0}",
            "nothing, for a second",
            relay.idle.0 * 1e6,
            relay.idle.1 / 1e3
        );
        let people = many(PEOPLE, Person::new);
        let mut http = Http::open(relay.addr).await;
        for person in &people {
            publish(&mut http, &to_publish(person.record.clone(), &keys())).await;
        }
        // First, as the others leave some of it behind.
        if relay.wants_any("memory: ") {
            memory(&relay, &people).await;
        }
        if relay.wants_any("nostr: ") {
            nostr(&relay).await;
        }
        if relay.wants_any("ankh: ") {
            ankh_relay(&relay, &people).await;
        }
        if relay.wants_any("live: ") {
            live_channels(&relay, &people).await;
        }
        Ok(())
    })
}
