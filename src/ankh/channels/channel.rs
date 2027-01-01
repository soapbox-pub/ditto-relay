//! One channel: a task with the sockets of all who are in it, and nothing
//! between them.
//!
//! Each socket has a bell, which rings when there's something to read, or room
//! to write. That wakes the task, which reads what those whose bells rang have
//! sent, frames each message once, and writes it to each of those it's for,
//! before it sleeps again. What several sent by then goes to each in one
//! write: the more there's to do, the less each message takes.
//!
//! What a socket doesn't take waits for it, within limits: see [`Outgoing`].

use std::cell::RefCell;
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use ankh::live::{self, Locator, MAX_MESSAGE, Way};
use bytes::Bytes;
use futures_util::task::AtomicWaker;
use smallvec::SmallVec;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Sleep;
use tokio_util::sync::WaitForCancellationFutureOwned;

use super::wire::{End, Heard, Incoming, MAX_SLICES, Outgoing, TOO_SLOW, poll_write};
use super::{Arrival, MAX_PEOPLE, Shared};
use crate::metrics::METRICS;
use crate::relay::ws::{self, Socket};

/// How much is framed, if there's more to read, before it's sent.
const ENOUGH: usize = 256 << 10;
/// How much a channel sends before the others of its thread have a turn.
const A_TURN: u64 = 2 << 20;
/// The largest buffer that's kept for the next turn.
const KEPT: usize = 1 << 20;
/// How long someone has to hear why their connection ends.
const PARTING: Duration = Duration::from_secs(1);

const NOT_ONE: End = End::Told(1008, "not a message of a live channel");
const TOO_MUCH: End = End::Told(1008, "too much at once");
const TIME_UP: End = End::Told(1001, "the channel has been open as long as it may be");
pub(super) const STOPPING: End = End::Told(1001, "the relay is stopping");

const WORDS: usize = MAX_PEOPLE.div_ceil(64);

/// Places in a channel, each a bit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Places([u64; WORDS]);

impl Places {
    fn only(place: usize) -> Places {
        let mut places = Places::default();
        places.add(place);
        places
    }

    fn add(&mut self, place: usize) {
        self.0[place / 64] |= 1 << (place % 64);
    }

    fn without(mut self, place: usize) -> Places {
        self.0[place / 64] &= !(1 << (place % 64));
        self
    }

    fn has(&self, place: usize) -> bool {
        self.0[place / 64] & (1 << (place % 64)) != 0
    }

    fn of_both(mut self, others: Places) -> Places {
        self.0.iter_mut().zip(others.0).for_each(|(a, b)| *a &= b);
        self
    }

    fn of_either(mut self, others: Places) -> Places {
        self.0.iter_mut().zip(others.0).for_each(|(a, b)| *a |= b);
        self
    }

    fn is_empty(&self) -> bool {
        self.0 == [0; WORDS]
    }

    fn len(&self) -> u64 {
        self.0.iter().map(|w| u64::from(w.count_ones())).sum()
    }

    /// The lowest that isn't one of them.
    fn free(&self) -> Option<usize> {
        let full = self.0.iter().take_while(|w| **w == u64::MAX).count();
        let word = self.0.get(full)?;
        Some(full * 64 + word.trailing_ones() as usize)
    }

    fn iter(self) -> impl Iterator<Item = usize> {
        self.0.into_iter().enumerate().flat_map(|(i, mut word)| {
            std::iter::from_fn(move || {
                let bit = (word != 0).then(|| word.trailing_zeros() as usize)?;
                word &= word - 1;
                Some(i * 64 + bit)
            })
        })
    }

    /// From this one on, and then those before it.
    fn iter_from(self, first: usize) -> impl Iterator<Item = usize> {
        let after = self.iter().filter(move |place| *place >= first);
        after.chain(self.iter().filter(move |place| *place < first))
    }
}

// Bells that aren't of a place.
/// Someone is at the door.
pub(super) const DOOR: usize = WORDS * 64;
/// It's time for what goes by the clock.
const CLOCK: usize = DOOR + 1;
/// The relay is stopping.
const STOP: usize = DOOR + 2;

/// What wakes a channel, and says what for.
#[derive(Default)]
pub(super) struct Bells {
    rung: [AtomicU64; WORDS + 1],
    task: AtomicWaker,
}

impl Bells {
    pub fn ring(&self, which: usize) {
        let bit = 1 << (which % 64);
        // Whoever rang it before woke the task, which has yet to look.
        if self.rung[which / 64].fetch_or(bit, Ordering::AcqRel) & bit == 0 {
            self.task.wake();
        }
    }

    /// Those that rang since this was last asked: places, and the rest.
    fn rung(&self) -> (Places, u64) {
        // Most are quiet, and looking costs less than taking.
        let take = |word: &AtomicU64| match word.load(Ordering::Acquire) {
            0 => 0,
            _ => word.swap(0, Ordering::AcqRel),
        };
        let (places, rest) = self.rung.split_at(WORDS);
        (
            Places(std::array::from_fn(|i| take(&places[i]))),
            take(&rest[0]),
        )
    }

    /// The waker that rings one.
    fn bell(self: &Arc<Self>, which: usize) -> Waker {
        let bells = self.clone();
        Arc::new(Bell { bells, which }).into()
    }
}

struct Bell {
    bells: Arc<Bells>,
    which: usize,
}

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.bells.ring(self.which);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.bells.ring(self.which);
    }
}

/// A frame of a [`Batch`].
struct Framed {
    start: usize,
    end: usize,
    to: Places,
    /// If it may be lost.
    priority: Option<u8>,
    /// Made once someone has to wait for it, and shared by all who do.
    copy: Option<Bytes>,
}

/// Frames to send, in the order they're sent in.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    frames: Vec<Framed>,
    /// Whom they're to, all together.
    to: Places,
}

impl Batch {
    fn push(&mut self, opcode: u8, parts: [&[u8]; 2], to: Places, priority: Option<u8>) {
        let start = self.bytes.len();
        ws::header(&mut self.bytes, opcode, parts[0].len() + parts[1].len());
        self.bytes.extend_from_slice(parts[0]);
        self.bytes.extend_from_slice(parts[1]);
        let (end, copy) = (self.bytes.len(), None);
        self.frames.push(Framed {
            start,
            end,
            to,
            priority,
            copy,
        });
        self.to = self.to.of_either(to);
    }

    /// What the relay itself says.
    fn say(&mut self, message: &[u8], to: Places) {
        self.push(ws::BINARY, [message, &[]], to, None);
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.frames.clear();
        self.to = Places::default();
    }

    /// What there is for a place from a frame on, of which so much is sent: as
    /// few pieces as it can be, as what follows each other is one.
    fn slices(&self, place: usize, (next, sent): (usize, usize)) -> SmallVec<[IoSlice<'_>; 8]> {
        let mut pieces: SmallVec<[(usize, usize); 8]> = SmallVec::new();
        let mut skip = sent;
        for frame in &self.frames[next..] {
            if !frame.to.has(place) {
                continue;
            }
            let start = frame.start + std::mem::take(&mut skip);
            let is_full = pieces.len() == MAX_SLICES;
            match pieces.last_mut() {
                Some((_, end)) if *end == start => *end = frame.end,
                _ if is_full => break,
                _ => pieces.push((start, frame.end)),
            }
        }
        pieces
            .into_iter()
            .map(|(start, end)| IoSlice::new(&self.bytes[start..end]))
            .collect()
    }

    /// Where a place is once it's taken `n` bytes more.
    fn after(
        &self,
        place: usize,
        (mut next, mut sent): (usize, usize),
        mut n: usize,
    ) -> (usize, usize) {
        while n > 0 {
            let frame = &self.frames[next];
            if frame.to.has(place) {
                let left = frame.end - frame.start - sent;
                if n < left {
                    return (next, sent + n);
                }
                n -= left;
                sent = 0;
            }
            next += 1;
        }
        (next, sent)
    }

    /// A frame by itself, for those who have to wait for it.
    fn copy(&mut self, n: usize) -> &Bytes {
        let frame = &mut self.frames[n];
        let bytes = &self.bytes[frame.start..frame.end];
        frame
            .copy
            .get_or_insert_with(|| Bytes::copy_from_slice(bytes))
    }
}

/// What a thread's channels read into and send from, one after another: none
/// holds any of its own while it's quiet.
struct Space {
    read: Box<[u8]>,
    batch: Batch,
}

thread_local! {
    static SPACE: RefCell<Space> = RefCell::new(Space {
        read: vec![0; 64 << 10].into(),
        batch: Batch::default(),
    });
}

/// What was done in a turn, for [`METRICS`].
#[derive(Default)]
struct Tally {
    passed: u64,
    bytes: u64,
    dropped: u64,
}

impl Tally {
    fn report(&self) {
        for (counter, n) in [
            (&METRICS.ankh_live_passed, self.passed),
            (&METRICS.ankh_live_bytes, self.bytes),
            (&METRICS.ankh_live_dropped, self.dropped),
        ] {
            if n > 0 {
                counter.add(n);
            }
        }
    }
}

/// So many bytes a second, and so many at once.
#[derive(Debug, Clone, Copy)]
pub(super) struct Rate {
    pub a_second: f64,
    pub at_once: f64,
}

/// What's left to someone of a [`Rate`], and when that was so.
pub(super) struct Left {
    bytes: f64,
    at: Instant,
}

impl Left {
    /// As many as there may be at once.
    pub fn full(at: Instant) -> Left {
        let bytes = f64::INFINITY;
        Left { bytes, at }
    }

    fn refill(&mut self, rate: Rate, now: Instant) {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.bytes = (self.bytes + passed * rate.a_second).min(rate.at_once);
        // Of what channels share, another may have been here since.
        self.at = self.at.max(now);
    }

    /// Takes so many, if there are.
    fn take(&mut self, bytes: usize, rate: Rate, now: Instant) -> bool {
        self.refill(rate, now);
        let enough = bytes as f64 <= self.bytes;
        if enough {
            self.bytes -= bytes as f64;
        }
        enough
    }

    /// Takes so many, and if that's more than there are, says how long it is
    /// until there are any.
    pub fn overdraw(&mut self, bytes: usize, rate: Rate, now: Instant) -> Option<Duration> {
        self.refill(rate, now);
        self.bytes -= bytes as f64;
        (self.bytes < 0.0).then(|| Duration::from_secs_f64(-self.bytes / rate.a_second))
    }
}

/// Who's in a channel.
#[derive(Default)]
struct Roster {
    there: Places,
    /// Each one's number and place, in the order of their numbers.
    numbers: Vec<(u16, usize)>,
}

impl Roster {
    fn index(&self, number: u16) -> Option<usize> {
        self.numbers.binary_search_by_key(&number, |n| n.0).ok()
    }

    fn add(&mut self, number: u16, place: usize) {
        self.there.add(place);
        // Numbers only go up.
        self.numbers.push((number, place));
    }

    fn remove(&mut self, number: u16) {
        if let Some(i) = self.index(number) {
            let (_, place) = self.numbers.remove(i);
            self.there = self.there.without(place);
        }
    }
}

/// What's being done, for those whose bells rang.
struct Round<'a> {
    now: Instant,
    batch: &'a mut Batch,
    tally: &'a mut Tally,
}

/// Someone in a channel.
struct Member {
    place: usize,
    number: u16,
    socket: Socket,
    bell: Waker,
    incoming: Incoming,
    outgoing: Outgoing,
    /// What they may still send.
    may_send: Left,
    /// What's still read of them, whether they may send it or not.
    may_read: Left,
    /// Until when nothing more is read.
    paused: Option<Instant>,
    /// Whether anything came since the last ping.
    heard: bool,
    /// What they hold of what all connections may, as it was last counted.
    holds: usize,
}

impl Member {
    /// Read what they sent, and frame what's to be passed on of it.
    fn listen(
        &mut self,
        space: &mut [u8],
        roster: &Roster,
        round: &mut Round<'_>,
        shared: &Shared,
    ) -> Result<(), End> {
        let (from, now) = ((self.place, self.number), round.now);
        let may_send = &mut self.may_send;
        let mut hear = |heard: Heard<'_>| hear(heard, from, may_send, roster, round, shared);
        // What they sent right after joining was read with that.
        self.incoming.hear_kept(&mut hear)?;
        let cx = &mut Context::from_waker(&self.bell);
        // Until there's nothing more, or its bell wouldn't ring for that.
        for _ in 0..4 {
            let read = self
                .incoming
                .poll_read(&mut self.socket, cx, space, &mut hear);
            let Poll::Ready(n) = read? else {
                return Ok(());
            };
            self.heard = true;
            if self.incoming.len() > shared.held.for_one() {
                return Err(End::Told(1013, "the relay has no room for more"));
            }
            if let Some(wait) = self.may_read.overdraw(n, shared.may_read, now) {
                self.paused = Some(now + wait);
                return Ok(());
            }
        }
        // Others first.
        self.bell.wake_by_ref();
        Ok(())
    }

    /// Send what there is for them in a batch, as much as their socket takes,
    /// unless something waits for it already. The rest waits.
    fn send(&mut self, round: &mut Round<'_>, most: usize) -> Result<(), End> {
        let Round { now, batch, tally } = round;
        let mut at = (0, 0);
        if self.outgoing.is_empty() {
            let cx = &mut Context::from_waker(&self.bell);
            loop {
                let slices = batch.slices(self.place, at);
                if slices.is_empty() {
                    let flushed = self.outgoing.poll_flush(&mut self.socket, cx);
                    return flushed.map_pending(Ok(()));
                }
                let Poll::Ready(n) = poll_write(&mut self.socket, cx, &slices)? else {
                    break;
                };
                at = batch.after(self.place, at, n);
            }
        }
        let (mut next, sent) = at;
        if sent > 0 {
            self.outgoing.begun(batch.copy(next).clone(), sent);
            next += 1;
        }
        for n in next..batch.frames.len() {
            let Framed {
                start,
                end,
                to,
                priority,
                ..
            } = batch.frames[n];
            if to.has(self.place) && !self.outgoing.push(batch.copy(n), priority, *now, most)? {
                tally.dropped += 1;
                tally.passed -= 1;
                tally.bytes -= (end - start) as u64;
            }
        }
        Ok(())
    }

    /// Whether they were there since this was last asked: something came of
    /// them, or they took some of what waits. The ping is after that, and may
    /// take longer to get to them than they have to answer it.
    fn was_there(&mut self) -> bool {
        std::mem::take(&mut self.heard) | std::mem::take(&mut self.outgoing.moves)
    }

    /// Count what they hold anew.
    fn count(&mut self, shared: &Shared) {
        let holds = self.incoming.len() + self.outgoing.len();
        if holds != self.holds {
            shared.held.change(self.holds, holds);
            self.holds = holds;
        }
    }

    /// Tell them how it ends, once what has to arrive has gone, and hang up.
    fn part(self, end: End, shared: &Shared) {
        shared.held.change(self.holds, 0);
        METRICS.ankh_live_people.dec();
        let Member {
            mut socket,
            mut outgoing,
            ..
        } = self;
        let End::Told(code, why) = end else { return };
        outgoing.end_with(closing(code, why), end == TOO_SLOW);
        shared
            .tasks
            .spawn(tokio::time::timeout(PARTING, async move {
                let now = Instant::now();
                std::future::poll_fn(|cx| outgoing.poll_send(&mut socket, cx, now, &mut 0))
                    .await
                    .ok()?;
                hang_up(socket).await
            }));
    }
}

/// The frame that closes a connection.
pub(super) fn closing(code: u16, why: &str) -> Bytes {
    let mut frame = Vec::new();
    ws::header(&mut frame, ws::CLOSE, 2 + why.len());
    frame.extend_from_slice(&code.to_be_bytes());
    frame.extend_from_slice(why.as_bytes());
    frame.into()
}

/// Close a connection once the other side does. To close it with anything of
/// theirs unread would take back what's still on its way to them.
pub(super) async fn hang_up(mut socket: Socket) -> Option<()> {
    socket.shutdown().await.ok()?;
    let mut more = [0; 2048];
    while socket.read(&mut more).await.ok()? > 0 {}
    Some(())
}

/// Frame what someone asks to be passed on, for those it's to (15 §6.1).
fn hear(
    heard: Heard<'_>,
    (place, number): (usize, u16),
    may_send: &mut Left,
    roster: &Roster,
    round: &mut Round<'_>,
    shared: &Shared,
) -> Result<bool, End> {
    let Round { now, batch, tally } = round;
    let message = match heard {
        Heard::Message(message) => message,
        Heard::Ping(payload) if may_send.take(2 + payload.len(), shared.may_send, *now) => {
            batch.push(ws::PONG, [payload, &[]], Places::only(place), None);
            return Ok(true);
        }
        Heard::Ping(_) => return Err(TOO_MUCH),
    };
    let Some(sent) = live::read_sent(message) else {
        return Err(NOT_ONE);
    };
    let priority = match sent.way {
        Way::Lossy { priority } => Some(priority),
        Way::Reliable { .. } => None,
    };
    if !may_send.take(message.len(), shared.may_send, *now) {
        tally.dropped += 1;
        // What may be lost is. All else is too much.
        return priority.map_or(Err(TOO_MUCH), |_| Ok(true));
    }
    let to = if sent.is_to_all() {
        roster.there
    } else {
        let mut to = Places::default();
        // Whoever it names may have just gone.
        for i in sent.named().filter_map(|number| roster.index(number)) {
            to.add(roster.numbers[i].1);
        }
        to
    };
    let to = to.without(place);
    if !to.is_empty() {
        let head = live::passed(sent.way, number);
        let before = batch.bytes.len();
        batch.push(ws::BINARY, [&head, sent.sealed], to, priority);
        tally.passed += to.len();
        tally.bytes += to.len() * (batch.bytes.len() - before) as u64;
    }
    Ok(true)
}

pub(super) struct Channel {
    shared: Arc<Shared>,
    locator: Locator,
    bells: Arc<Bells>,
    /// By place. Those who have gone leave theirs to whoever comes next.
    members: Vec<Option<Member>>,
    roster: Roster,
    /// Whose turn is first.
    first: usize,
    /// Those of whom nothing is read for a while.
    paused: Places,
    /// What's left of its share of what all channels may pass on.
    share: Left,
    /// When all are pinged next.
    beat: Instant,
    /// When it's over, whoever is there.
    ends: Instant,
    /// Rings for both, and when someone isn't paused any more.
    clock: Pin<Box<Sleep>>,
    stop: Pin<Box<WaitForCancellationFutureOwned>>,
    /// Held for as long as it's on its thread: see [`super::Thread`].
    _on: Arc<()>,
}

impl Drop for Channel {
    /// However it ends, nobody is sent to it any more.
    fn drop(&mut self) {
        self.shared.forget(&self.locator, &self.bells);
        for member in self.members.drain(..).flatten() {
            member.part(End::Gone, &self.shared);
        }
        METRICS.ankh_live_channels.dec();
    }
}

impl Future for Channel {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let channel = self.get_mut();
        // First, so that none rings unheard between the last look and sleep.
        channel.bells.task.register(cx.waker());
        SPACE.with_borrow_mut(|space| channel.turn(space))
    }
}

impl Channel {
    /// For whoever is at the door. Made on the runtime that it's to run on.
    pub fn new(shared: Arc<Shared>, locator: Locator, bells: Arc<Bells>, on: Arc<()>) -> Channel {
        METRICS.ankh_live_channels.inc();
        let now = Instant::now();
        // These look at what they're for, and are set to ring for it.
        for bell in [DOOR, CLOCK, STOP] {
            bells.ring(bell);
        }
        Channel {
            beat: now + shared.settings.heartbeat,
            ends: now + shared.settings.lasts,
            clock: Box::pin(tokio::time::sleep(Duration::ZERO)),
            stop: Box::pin(shared.stop.clone().cancelled_owned()),
            shared,
            locator,
            bells,
            members: Vec::new(),
            roster: Roster::default(),
            first: 0,
            paused: Places::default(),
            share: Left::full(now),
            _on: on,
        }
    }

    /// Do what there is to do, or as much as others can wait for. A bell that
    /// rings meanwhile has the task woken again.
    fn turn(&mut self, space: &mut Space) -> Poll<()> {
        let Space { read, batch } = space;
        // Whatever became of the last turn, what it framed is for nobody here.
        batch.clear();
        let (places, rest) = self.bells.rung();
        let rang = |which: usize| rest & (1 << (which % 64)) != 0;
        let (now, tally) = (Instant::now(), &mut Tally::default());
        let round = &mut Round { now, batch, tally };
        if rang(DOOR) {
            self.let_in(round);
        }
        let mut later = Places::default();
        for place in places.iter_from(self.first) {
            if round.tally.bytes >= A_TURN {
                later.add(place);
                continue;
            }
            self.tend(place, read, round);
            if round.batch.bytes.len() >= ENOUGH {
                self.send(round);
            }
            self.first = place + 1;
        }
        later.iter().for_each(|place| self.bells.ring(place));
        if rang(CLOCK) {
            self.look_at_the_clock(round);
        }
        self.send(round);
        round.tally.report();
        if round.batch.bytes.capacity() > KEPT {
            *round.batch = Batch::default();
        }
        let is_over = if rang(STOP) && self.is_stopping() {
            self.end(STOPPING);
            true
        } else if now >= self.ends {
            self.end(TIME_UP);
            true
        } else {
            self.roster.there.is_empty() && self.shared.close_if_empty(&self.locator)
        };
        if is_over {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Take in those at the door, and tell everyone.
    fn let_in(&mut self, round: &mut Round<'_>) {
        for Arrival {
            socket,
            mut incoming,
            number,
        } in self.shared.arrivals(&self.locator)
        {
            let (Ok(socket), Some(place)) = (socket.attach(), self.roster.there.free()) else {
                self.shared.left(&self.locator);
                continue;
            };
            let others = self.roster.numbers.iter().map(|(number, _)| *number);
            let batch = &mut *round.batch;
            batch.say(&live::welcome(number, others), Places::only(place));
            batch.say(&live::joined(number), self.roster.there);
            self.roster.add(number, place);
            incoming.max = MAX_MESSAGE;
            let member = Member {
                place,
                number,
                socket,
                bell: self.bells.bell(place),
                incoming,
                outgoing: Outgoing::default(),
                may_send: Left::full(round.now),
                may_read: Left::full(round.now),
                paused: None,
                heard: true,
                holds: 0,
            };
            if self.members.len() <= place {
                self.members.resize_with(place + 1, || None);
            }
            self.members[place] = Some(member);
            METRICS.ankh_live_people.inc();
            self.bells.ring(place);
        }
    }

    /// See to someone whose bell rang: there's something of theirs to read, or
    /// room to send them what waits.
    fn tend(&mut self, place: usize, space: &mut [u8], round: &mut Round<'_>) {
        // Unless they've gone since.
        let Some(member) = self.members.get_mut(place).and_then(Option::as_mut) else {
            return;
        };
        let mut done = Ok(());
        if !member.outgoing.is_empty() {
            let cx = &mut Context::from_waker(&member.bell);
            let (socket, dropped) = (&mut member.socket, &mut round.tally.dropped);
            let sent = member.outgoing.poll_send(socket, cx, round.now, dropped);
            done = sent.map_pending(Ok(()));
        }
        if done.is_ok() && member.paused.is_none() {
            let before = round.tally.bytes;
            done = member.listen(space, &self.roster, round, &self.shared);
            // That slows down whoever sends, and loses nothing.
            let passed = round.tally.bytes - before;
            let wait = self.shared.passed(passed, &mut self.share, round.now);
            member.paused = member.paused.max(wait.map(|wait| round.now + wait));
            if member.paused.is_some() {
                self.paused.add(place);
                self.bells.ring(CLOCK);
            }
        }
        member.count(&self.shared);
        if let Err(end) = done {
            self.dismiss(place, end, round.batch);
        }
    }

    /// Send what's framed to all that it's for. Whoever can't be sent it has
    /// gone, which the others are told.
    fn send(&mut self, round: &mut Round<'_>) {
        while !round.batch.frames.is_empty() {
            let mut gone: SmallVec<[(usize, End); 4]> = SmallVec::new();
            let most = self.shared.held.for_one();
            for place in round.batch.to.of_both(self.roster.there).iter() {
                let Some(member) = self.members[place].as_mut() else {
                    continue;
                };
                if let Err(end) = member.send(round, most) {
                    gone.push((place, end));
                }
                member.count(&self.shared);
            }
            round.batch.clear();
            for (place, end) in gone {
                self.dismiss(place, end, round.batch);
            }
        }
    }

    /// Someone goes, which the others are told.
    fn dismiss(&mut self, place: usize, end: End, batch: &mut Batch) {
        let Some(member) = self.members[place].take() else {
            return;
        };
        self.paused = self.paused.without(place);
        self.roster.remove(member.number);
        self.shared.left(&self.locator);
        batch.say(&live::left(member.number), self.roster.there);
        member.part(end, &self.shared);
    }

    /// Ping everyone, if it's time to, and read those again who were paused.
    fn look_at_the_clock(&mut self, round: &mut Round<'_>) {
        let now = round.now;
        if now >= self.beat {
            self.beat = now + self.shared.settings.heartbeat;
            for place in self.roster.there.iter() {
                let member = self.members[place].as_mut();
                // Of those who are paused, nothing could be heard.
                let member = member.filter(|m| m.paused.is_none());
                if member.is_some_and(|m| !m.was_there()) {
                    self.dismiss(place, End::Gone, round.batch);
                }
            }
            let there = self.roster.there;
            round.batch.push(ws::PING, [&[], &[]], there, None);
        }
        let mut next = self.beat.min(self.ends);
        for place in self.paused.iter() {
            let Some(member) = self.members[place].as_mut() else {
                continue;
            };
            match member.paused {
                Some(until) if until > now => next = next.min(until),
                _ => {
                    member.paused = None;
                    member.bell.wake_by_ref();
                    self.paused = self.paused.without(place);
                }
            }
        }
        self.clock.as_mut().reset(next.into());
        let bell = self.bells.bell(CLOCK);
        if self
            .clock
            .as_mut()
            .poll(&mut Context::from_waker(&bell))
            .is_ready()
        {
            bell.wake();
        }
    }

    fn is_stopping(&mut self) -> bool {
        let bell = self.bells.bell(STOP);
        let stopping = self.stop.as_mut().poll(&mut Context::from_waker(&bell));
        stopping.is_ready()
    }

    /// Everyone goes.
    fn end(&mut self, end: End) {
        self.shared.forget(&self.locator, &self.bells);
        for member in self.members.drain(..).flatten() {
            member.part(end, &self.shared);
        }
        self.roster = Roster::default();
    }
}

/// What to go by while something isn't done yet.
trait MapPending<T> {
    fn map_pending(self, value: T) -> T;
}

impl<T> MapPending<T> for Poll<T> {
    fn map_pending(self, value: T) -> T {
        match self {
            Poll::Ready(done) => done,
            Poll::Pending => value,
        }
    }
}
