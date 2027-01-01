//! Live channels (15), the relay's side: it passes messages on among those in
//! a channel, keeps nothing but who's there, and can read none of what they
//! say.
//!
//! Each channel is a task of its own, which has the sockets of all who are in
//! it: see [`channel`]. Here's the way in, and what they all share. The tasks
//! are on a few threads that do nothing else, so that what's live neither
//! waits for the rest of what the relay does nor holds it up, and so that what
//! one channel does wakes no other thread.

mod channel;
#[cfg(test)]
mod tests;
mod wire;

use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ankh::json::Value;
use ankh::live::{self, Locator, MAX_MESSAGE, MAX_NUMBER, MAX_STEP};
use bytes::Bytes;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use super::answer::{self, object};
use super::store::{Fail, Result, refuse};
use crate::relay::throttle::Client;
use crate::relay::ws::{self, Socket, Stream};
use channel::{Bells, Channel, DOOR, Left, Rate, STOPPING, closing, hang_up};
use wire::{End, Heard, Incoming, MAX_WAITING};

/// The most that can be in a channel, whatever it's set to.
pub const MAX_PEOPLE: usize = 256;

/// How long someone may take to say which channel they join.
const JOIN_WITHIN: Duration = Duration::from_secs(10);
/// How often they may try.
const TRIES: usize = 4;
/// How many seconds' worth of what someone may send they may send at once.
const BURST: f64 = 2.0;
/// How much more than someone may send is read of what they do. What's past
/// what they may is dropped, but takes time to read all the same.
const READ: f64 = 4.0;

/// How much channels take, and whose (15 §2).
#[derive(Debug, Clone)]
pub struct Settings {
    /// The most in one.
    pub max_people: usize,
    /// What each may send.
    pub max_bits_per_second: u64,
    /// What may be passed on in all channels together, if that's limited.
    pub max_total_bits_per_second: Option<u64>,
    /// How long one may last.
    pub lasts: Duration,
    pub max_channels: usize,
    /// The most bytes that all connections hold together: what waits for those
    /// who can't keep up, and messages that haven't all come.
    pub max_buffered: usize,
    /// Who may open one, if it's not anyone.
    pub authors: Option<HashSet<String>>,
    /// How often all are pinged. Someone not heard from in between has gone.
    pub heartbeat: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            max_people: 32,
            max_bits_per_second: 4_000_000,
            max_total_bits_per_second: None,
            lasts: Duration::from_secs(240 * 60),
            max_channels: 1_000,
            max_buffered: 256 << 20,
            authors: None,
            heartbeat: Duration::from_secs(20),
        }
    }
}

impl Settings {
    pub fn minutes(&self) -> u64 {
        self.lasts.as_secs() / 60
    }
}

/// What connections hold, all together.
struct Held {
    bytes: AtomicUsize,
    most: usize,
}

impl Held {
    /// The most that one may hold now: a quarter of what's left for all, so that
    /// however many can't keep up, there's some for whoever can't next.
    fn for_one(&self) -> usize {
        let left = self.most.saturating_sub(self.bytes.load(Ordering::Relaxed));
        (left / 4).min(MAX_WAITING)
    }

    fn change(&self, from: usize, to: usize) {
        if to > from {
            self.bytes.fetch_add(to - from, Ordering::Relaxed);
        } else {
            self.bytes.fetch_sub(from - to, Ordering::Relaxed);
        }
    }
}

/// A socket on its way from the runtime that it came by to a channel's.
enum Moving {
    Tcp(std::net::TcpStream),
    Other(Box<dyn Stream>),
}

impl Moving {
    fn of(socket: Socket) -> io::Result<Moving> {
        Ok(match socket {
            Socket::Tcp(tcp) => Moving::Tcp(tcp.into_std()?),
            // What's between has no other way than to stay where it is.
            Socket::Other(other) => Moving::Other(other),
        })
    }

    /// On the runtime it's to be read and written on.
    fn attach(self) -> io::Result<Socket> {
        Ok(match self {
            Moving::Tcp(tcp) => {
                keep_little_unsent(&tcp);
                Socket::Tcp(TcpStream::from_std(tcp)?)
            }
            Moving::Other(other) => Socket::Other(other),
        })
    }
}

/// Have the kernel say that a socket is full once this much waits to be sent
/// for the first time, rather than take megabytes: what waits here can be left
/// out when something newer comes, and what waits there can't.
fn keep_little_unsent(tcp: &std::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let unsent: libc::c_int = 16 << 10;
    // SAFETY: an option of a socket that's open, with a value of its size.
    let set = unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            (&raw const unsent).cast(),
            size_of_val(&unsent) as libc::socklen_t,
        )
    };
    if set != 0 {
        tracing::debug!(
            "couldn't set TCP_NOTSENT_LOWAT: {}",
            io::Error::last_os_error()
        );
    }
}

/// Someone at a channel's door, with the number they were given.
struct Arrival {
    socket: Moving,
    incoming: Incoming,
    number: u16,
}

/// A channel that's open, as its door has it.
struct Open {
    bells: Arc<Bells>,
    opener: Client,
    /// Those that the channel hasn't taken in yet.
    arriving: Vec<Arrival>,
    /// How many are in it, and arriving.
    people: usize,
    /// The last number given.
    given: u16,
}

/// What channels share.
struct Shared {
    settings: Settings,
    may_send: Rate,
    may_read: Rate,
    /// What may be passed on in all channels together, and what's left of it.
    may_pass: Option<(Rate, Mutex<Left>)>,
    open: Mutex<HashMap<Locator, Open>>,
    held: Held,
    stop: CancellationToken,
    /// Channels, and connections being ended.
    tasks: TaskTracker,
}

impl Shared {
    fn open(&self) -> MutexGuard<'_, HashMap<Locator, Open>> {
        self.open.lock().expect("unpoisoned")
    }

    /// Count what a channel passed on of what someone sent, and say how long
    /// they have to wait, if they do: until all channels together may pass on
    /// more, or this one has some of its share left, whichever is first. So one
    /// that takes less than its share isn't slowed by those that take more.
    fn passed(&self, bytes: u64, share: &mut Left, now: Instant) -> Option<Duration> {
        let (rate, left) = self.may_pass.as_ref().filter(|_| bytes > 0)?;
        let bytes = bytes as usize;
        let mut left = left.lock().expect("unpoisoned");
        // What it takes while there's enough for all isn't of its share.
        let all = left.overdraw(bytes, *rate, now)?;
        drop(left);
        let channels = self.open().len().max(1) as f64;
        let each = Rate {
            a_second: rate.a_second / channels,
            at_once: rate.at_once / channels,
        };
        share.overdraw(bytes, each, now).map(|own| own.min(all))
    }

    /// Those at a channel's door, to take in.
    fn arrivals(&self, locator: &Locator) -> Vec<Arrival> {
        let mut open = self.open();
        let channel = open.get_mut(locator);
        channel.map_or(Vec::new(), |c| std::mem::take(&mut c.arriving))
    }

    /// Someone has left.
    fn left(&self, locator: &Locator) {
        if let Some(channel) = self.open().get_mut(locator) {
            channel.people -= 1;
        }
    }

    /// Close a channel if nobody is there, nor at the door.
    fn close_if_empty(&self, locator: &Locator) -> bool {
        let mut open = self.open();
        let is_empty = open.get(locator).is_none_or(|c| c.people == 0);
        if is_empty {
            open.remove(locator);
        }
        is_empty
    }

    /// Close a channel, if it's the one with these bells: another may have been
    /// opened since.
    fn forget(&self, locator: &Locator, bells: &Arc<Bells>) {
        let mut open = self.open();
        if open
            .get(locator)
            .is_some_and(|c| Arc::ptr_eq(&c.bells, bells))
        {
            open.remove(locator);
        }
    }
}

/// A thread that runs channels.
struct Thread {
    runtime: Handle,
    /// Held by each channel on it.
    channels: Arc<()>,
}

/// What came of trying to join.
enum Joined {
    Yes,
    /// Nobody's there, so that it has to be opened.
    NobodyThere(Visitor),
    No(Visitor, Fail),
}

/// Someone who hasn't joined yet.
struct Visitor {
    socket: Socket,
    incoming: Incoming,
}

pub struct Channels {
    shared: Arc<Shared>,
    threads: Vec<Thread>,
    _stop: DropGuard,
}

impl Channels {
    /// Until `stop`, or it's dropped.
    pub fn start(settings: Settings, stop: &CancellationToken) -> io::Result<Channels> {
        let a_second = settings.max_bits_per_second as f64 / 8.0;
        // However little one may send, the largest message can be sent once in
        // a while (15 §6.1).
        let at_once = (a_second * BURST).max(MAX_MESSAGE as f64);
        let may_pass = settings.max_total_bits_per_second.map(|bits| {
            let a_second = bits as f64 / 8.0;
            let at_once = a_second;
            let left = Mutex::new(Left::full(Instant::now()));
            (Rate { a_second, at_once }, left)
        });
        let stop = stop.child_token();
        let guard = stop.clone().drop_guard();
        let shared = Arc::new(Shared {
            may_send: Rate { a_second, at_once },
            may_read: Rate {
                a_second: a_second * READ,
                at_once: at_once * READ,
            },
            may_pass,
            open: Mutex::default(),
            held: Held {
                bytes: AtomicUsize::new(0),
                most: settings.max_buffered,
            },
            stop: stop.clone(),
            tasks: TaskTracker::new(),
            settings,
        });
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let threads = (0..(cores / 4).clamp(1, 4))
            .map(|i| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let thread = Thread {
                    runtime: runtime.handle().clone(),
                    channels: Arc::default(),
                };
                let (stop, tasks) = (stop.clone(), shared.tasks.clone());
                std::thread::Builder::new()
                    .name(format!("channels-{i}"))
                    .spawn(move || {
                        runtime.block_on(async {
                            stop.cancelled().await;
                            tasks.close();
                            tasks.wait().await;
                        });
                    })?;
                Ok(thread)
            })
            .collect::<io::Result<_>>()?;
        Ok(Channels {
            shared,
            threads,
            _stop: guard,
        })
    }

    /// Once all have closed, after it's told to stop.
    pub async fn stopped(&self) {
        self.shared.stop.cancelled().await;
        self.shared.tasks.close();
        self.shared.tasks.wait().await;
    }

    /// What the relay says of them (15 §2).
    pub fn info(settings: &Settings) -> Value {
        object([
            ("maxPeople", Value::Integer(settings.max_people as i64)),
            (
                "maxBitsPerSecond",
                Value::Integer(settings.max_bits_per_second as i64),
            ),
            ("maxMinutes", Value::Integer(settings.minutes() as i64)),
        ])
        .into()
    }

    /// See a connection into the channel that it joins (15 §3), or end it.
    /// `may_open` says whether whoever a token is of may open one.
    pub(crate) async fn welcome(
        &self,
        socket: Socket,
        read: Bytes,
        client: Client,
        may_open: impl Fn(&[u8]) -> Result<()>,
    ) {
        let _until_done = self.shared.tasks.token();
        let mut visitor = Visitor {
            socket,
            incoming: Incoming::new(read, MAX_STEP),
        };
        let mut tries = 0;
        let end = loop {
            let asked = tokio::time::timeout(JOIN_WITHIN, visitor.asks());
            let asked = self.shared.stop.run_until_cancelled(asked).await;
            let (locator, token) = match asked {
                Some(Ok(Ok(join))) => join,
                Some(Ok(Err(end))) => break end,
                Some(Err(_)) => break End::Told(1008, "it joined nothing"),
                None => break STOPPING,
            };
            let mut joined = self.join(&locator, visitor, None);
            if let Joined::NobodyThere(they) = joined {
                joined = match may_open(&token) {
                    Ok(()) => self.join(&locator, they, Some(client)),
                    Err(fail) => Joined::No(they, fail),
                };
            }
            let (they, fail) = match joined {
                Joined::Yes => return,
                // It was let open one, so it's never so again.
                Joined::NobodyThere(they) => (they, refuse("auth-required", "")),
                Joined::No(they, fail) => (they, fail),
            };
            visitor = they;
            if let Fail::Failed(err) = &fail {
                tracing::error!("opening an Ankh channel failed: {err:#}");
            }
            let body = answer::refusal(&answer::told(&fail)).canonical();
            if visitor
                .tell(ws::BINARY, &live::refused(&body))
                .await
                .is_err()
            {
                break End::Gone;
            }
            tries += 1;
            if tries == TRIES {
                break End::Told(1008, "it can't join");
            }
        };
        if let End::Told(code, why) = end {
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                let Visitor { mut socket, .. } = visitor;
                socket.write_all(&closing(code, why)).await.ok()?;
                hang_up(socket).await
            })
            .await;
        }
    }

    /// Let someone into a channel, which `opener` opens if nobody is there.
    fn join(&self, locator: &Locator, visitor: Visitor, opener: Option<Client>) -> Joined {
        let settings = &self.shared.settings;
        let full = |why| refuse("rate-limited", why);
        let mut open = self.shared.open();
        let opener = match open.get(locator) {
            Some(c) if c.people >= settings.max_people || c.given == MAX_NUMBER => {
                return Joined::No(visitor, full("the channel is full"));
            }
            Some(_) => None,
            None if opener.is_none() => return Joined::NobodyThere(visitor),
            None => opener,
        };
        if let Some(opener) = opener {
            let most = settings.max_channels;
            if open.len() >= most {
                return Joined::No(visitor, full("the relay has as many channels as it takes"));
            }
            // So that nobody has them all: once half are open, whoever opened
            // an eighth of them opens no more.
            let theirs = || open.values().filter(|c| c.opener == opener).count();
            if open.len() * 2 >= most && theirs() * 8 >= most {
                return Joined::No(visitor, full("you've opened as many channels as one may"));
            }
        }
        let Visitor { socket, incoming } = visitor;
        // One that can't be moved is broken, and nobody's there to be told.
        let Ok(socket) = Moving::of(socket) else {
            return Joined::Yes;
        };
        if let Some(opener) = opener {
            let bells = Arc::<Bells>::default();
            self.run(*locator, bells.clone());
            let channel = Open {
                bells,
                opener,
                arriving: Vec::new(),
                people: 0,
                given: 0,
            };
            open.insert(*locator, channel);
        }
        let channel = open.get_mut(locator).expect("it's open");
        channel.given += 1;
        channel.people += 1;
        channel.arriving.push(Arrival {
            socket,
            incoming,
            number: channel.given,
        });
        channel.bells.ring(DOOR);
        Joined::Yes
    }

    /// Run a channel on the thread with the fewest.
    fn run(&self, locator: Locator, bells: Arc<Bells>) {
        let threads = self.threads.iter();
        let thread = threads
            .min_by_key(|t| Arc::strong_count(&t.channels))
            .expect("there's at least one");
        let (shared, on) = (self.shared.clone(), thread.channels.clone());
        let run = async move {
            // It sees to its turns itself.
            tokio::task::unconstrained(Channel::new(shared, locator, bells, on)).await;
        };
        self.shared.tasks.spawn_on(run, &thread.runtime);
    }
}

impl Visitor {
    /// Their next message, which has to be one that joins: which channel, and
    /// with what token.
    async fn asks(&mut self) -> std::result::Result<(Locator, Vec<u8>), End> {
        let mut space = [0; 4096];
        // What was read already may have it.
        let mut is_read = true;
        loop {
            let (mut message, mut pings) = (None, Vec::new());
            let hear = &mut |heard: Heard<'_>| {
                match heard {
                    Heard::Message(bytes) => message = Some(bytes.to_vec()),
                    Heard::Ping(payload) => pings.push(payload.to_vec()),
                }
                Ok(false)
            };
            let Visitor { socket, incoming } = self;
            if is_read {
                incoming.hear_kept(hear)?;
            } else {
                poll_fn(|cx| incoming.poll_read(socket, cx, &mut space, hear)).await?;
            }
            for payload in &pings {
                self.tell(ws::PONG, payload).await?;
            }
            // Each is heard alone, and more may be read.
            is_read = !pings.is_empty();
            if let Some(message) = message {
                let Some(join) = live::read_join(&message) else {
                    return Err(End::Told(1008, "not a message of a live channel"));
                };
                return Ok((*join.locator, join.token.to_vec()));
            }
        }
    }

    async fn tell(&mut self, opcode: u8, message: &[u8]) -> io::Result<()> {
        let mut frame = Vec::with_capacity(message.len() + 10);
        ws::header(&mut frame, opcode, message.len());
        frame.extend_from_slice(message);
        let write = async {
            self.socket.write_all(&frame).await?;
            self.socket.flush().await
        };
        tokio::time::timeout(JOIN_WITHIN, write)
            .await
            .unwrap_or_else(|late| Err(late.into()))
    }
}
