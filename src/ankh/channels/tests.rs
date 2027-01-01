//! Channels by themselves, given connections. What's before that, over HTTP,
//! is in Ankh's own tests of the whole relay.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use ankh::live::{FromRelay, Way, read_from_relay};
use bytes::{Buf, BytesMut};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::io::{AsyncReadExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpSocket};

use super::*;

const WAIT: Duration = Duration::from_secs(20);
const ROOM: Locator = [1; 32];
const ELSEWHERE: Locator = [2; 32];
const SHOT: Way = Way::Reliable { lane: 2 };
/// What may be lost, and matters least.
const LOOK: Way = Way::Lossy { priority: 0 };
const MOVE: Way = Way::Lossy { priority: 7 };

/// What someone gets.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
    Welcome(u16, Vec<u16>),
    Said(u16, Option<u8>, Vec<u8>),
    Joined(u16),
    Left(u16),
    /// With the error's code.
    Refused(String),
    Ping,
    Pong(Vec<u8>),
    Closed(u16, String),
    Gone,
}
use Got::*;

/// A frame as a client sends it.
fn frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ws::header(&mut out, 0, payload.len());
    out[0] = first;
    out[1] |= 0x80;
    let mask = [1, 2, 3, 4];
    out.extend(mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

const BINARY: u8 = 0x80 | ws::BINARY;

struct Ear {
    socket: ReadHalf<Box<dyn Stream>>,
    read: BytesMut,
}

impl Ear {
    async fn hears(&mut self) -> Got {
        tokio::time::timeout(WAIT, self.next())
            .await
            .expect("something to hear")
    }

    async fn next(&mut self) -> Got {
        loop {
            if let Some(got) = self.take() {
                return got;
            }
            match self.socket.read_buf(&mut self.read).await {
                Ok(n) if n > 0 => {}
                _ => return Gone,
            }
        }
    }

    fn take(&mut self) -> Option<Got> {
        let (&[first, short], rest) = self.read.split_first_chunk()?;
        let (at, len) = match short {
            127 => (10, u64::from_be_bytes(*rest.first_chunk()?) as usize),
            126 => (4, u16::from_be_bytes(*rest.first_chunk()?).into()),
            _ => (2, short.into()),
        };
        if self.read.len() < at + len {
            return None;
        }
        self.read.advance(at);
        let payload = self.read.split_to(len);
        Some(match first & 0x0f {
            ws::PING => Ping,
            ws::PONG => Pong(payload.to_vec()),
            ws::CLOSE => Closed(
                u16::from_be_bytes([payload[0], payload[1]]),
                String::from_utf8(payload[2..].to_vec()).unwrap(),
            ),
            _ => match read_from_relay(&payload).expect("what a relay says") {
                FromRelay::Welcome { you, others } => Welcome(you, others),
                FromRelay::Passed { from, lane, sealed } => Said(from, lane, sealed.to_vec()),
                FromRelay::Joined(who) => Joined(who),
                FromRelay::Left(who) => Left(who),
                FromRelay::Refused(body) => {
                    let body: serde_json::Value = serde_json::from_slice(body).unwrap();
                    assert!(
                        body["error"]["message"]
                            .as_str()
                            .is_some_and(|m| !m.is_empty())
                    );
                    Refused(body["error"]["code"].as_str().unwrap().into())
                }
            },
        })
    }
}

struct Friend {
    mouth: WriteHalf<Box<dyn Stream>>,
    ear: Ear,
}

impl Friend {
    fn of(socket: impl Stream + 'static) -> Friend {
        let (read, mouth) = tokio::io::split(Box::new(socket) as Box<dyn Stream>);
        let ear = Ear {
            socket: read,
            read: BytesMut::new(),
        };
        Friend { mouth, ear }
    }

    async fn sends(&mut self, bytes: &[u8]) {
        self.mouth.write_all(bytes).await.unwrap();
        self.mouth.flush().await.unwrap();
    }

    async fn says(&mut self, way: Way, to: &[u16], sealed: &[u8]) {
        let message = live::send(way, to, sealed).unwrap();
        self.sends(&frame(BINARY, &message)).await;
    }

    async fn joins(&mut self, channel: Locator, token: &str) -> Got {
        self.sends(&frame(BINARY, &live::join(&channel, token)))
            .await;
        self.hears().await
    }

    async fn hears(&mut self) -> Got {
        self.ear.hears().await
    }
}

struct Hall {
    channels: Arc<Channels>,
    stop: CancellationToken,
    listener: TcpListener,
}

impl Hall {
    async fn open(change: impl FnOnce(&mut Settings)) -> Hall {
        let (mut settings, stop) = (Settings::default(), CancellationToken::new());
        change(&mut settings);
        Hall {
            channels: Arc::new(Channels::start(settings, &stop).unwrap()),
            stop,
            listener: TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
        }
    }

    fn take(&self, socket: Socket, client: u64) {
        let (channels, client) = (self.channels.clone(), Client::Tor(client));
        tokio::spawn(async move {
            let may_open = |token: &[u8]| match token {
                b"yes" => Ok(()),
                b"" => Err(refuse("auth-required", "who are you?")),
                _ => Err(refuse("restricted", "not you")),
            };
            channels
                .welcome(socket, Bytes::new(), client, may_open)
                .await;
        });
    }

    /// Someone who hasn't joined, over TCP.
    async fn visit_as(&self, client: u64) -> Friend {
        let socket = TcpSocket::new_v4().unwrap();
        // So little that writes to it are often cut short.
        socket.set_recv_buffer_size(4096).unwrap();
        let to = self.listener.local_addr().unwrap();
        let (here, there) = tokio::join!(socket.connect(to), self.listener.accept());
        let there = there.unwrap().0;
        there.set_nodelay(true).unwrap();
        self.take(Socket::Tcp(there), client);
        let here = here.unwrap();
        here.set_nodelay(true).unwrap();
        Friend::of(here)
    }

    async fn visit(&self) -> Friend {
        self.visit_as(0).await
    }

    /// Someone who hasn't joined, over what isn't TCP and holds so many bytes.
    fn visit_through(&self, holds: usize) -> Friend {
        let (here, there) = tokio::io::duplex(holds);
        self.take(Socket::Other(Box::new(there)), 0);
        Friend::of(here)
    }

    async fn join(&self, channel: Locator) -> Friend {
        let mut friend = self.visit().await;
        assert!(matches!(friend.joins(channel, "yes").await, Welcome(..)));
        friend
    }

    /// Until there are this many channels.
    async fn until_open(&self, channels: usize) {
        let so = async {
            while self.channels.shared.open().len() != channels {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(WAIT, so)
            .await
            .expect("channels to open or close");
    }

    /// That connections hold nothing any more.
    async fn is_light(&self) {
        let so = async {
            while self.channels.shared.held.bytes.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(WAIT, so)
            .await
            .expect("nothing to be held");
    }
}

fn said(from: u16, sealed: &[u8]) -> Got {
    Said(from, Some(2), sealed.to_vec())
}

#[tokio::test]
async fn what_is_said_goes_to_those_its_for() {
    let hall = Hall::open(|_| ()).await;
    let mut a = hall.visit().await;
    assert_eq!(a.joins(ROOM, "yes").await, Welcome(1, vec![]));
    let mut b = hall.visit().await;
    assert_eq!(b.joins(ROOM, "").await, Welcome(2, vec![1]));
    let mut c = hall.visit_through(100);
    assert_eq!(c.joins(ROOM, "").await, Welcome(3, vec![1, 2]));
    for news in [Joined(2), Joined(3)] {
        assert_eq!(a.hears().await, news);
    }
    assert_eq!(b.hears().await, Joined(3));
    let mut stranger = hall.join(ELSEWHERE).await;

    a.says(SHOT, &[], b"to all").await;
    assert_eq!(
        [b.hears().await, c.hears().await],
        [said(1, b"to all"), said(1, b"to all")]
    );
    // To those it names, each once, but not to who says it or isn't there.
    b.says(MOVE, &[3, 2, 3, 9], b"hers").await;
    assert_eq!(c.hears().await, Said(2, None, b"hers".into()));
    // Nobody heard what wasn't for them before this.
    b.says(SHOT, &[], &[]).await;
    assert_eq!(
        [a.hears().await, c.hears().await],
        [said(2, b""), said(2, b"")]
    );
    c.says(SHOT, &[2], &[7; 70_000]).await;
    assert_eq!(b.hears().await, said(3, &[7; 70_000]));

    drop(b);
    assert_eq!([a.hears().await, c.hears().await], [Left(2), Left(2)]);
    let mut d = hall.visit().await;
    assert_eq!(
        d.joins(ROOM, "").await,
        Welcome(4, vec![1, 3]),
        "no number is given twice"
    );
    assert_eq!(a.hears().await, Joined(4));
    d.sends(&frame(
        BINARY | 0x80,
        &live::send(SHOT, &[1], b"x").unwrap(),
    ))
    .await;
    assert_eq!(a.hears().await, said(4, b"x"));
    stranger.sends(&frame(0x80 | ws::PING, b"still")).await;
    assert_eq!(
        stranger.hears().await,
        Pong(b"still".into()),
        "and of this they heard nothing"
    );

    drop((a, c, d));
    hall.until_open(1).await;
    drop(stranger);
    hall.until_open(0).await;
    hall.is_light().await;
}

#[tokio::test]
async fn opening_one_takes_leave_and_joining_only_knowing_it() {
    let hall = Hall::open(|s| (s.max_people, s.max_channels) = (2, 1)).await;
    let refused = |code: &str| Refused(code.into());
    let mut a = hall.visit().await;
    assert_eq!(a.joins(ROOM, "").await, refused("auth-required"));
    assert_eq!(a.joins(ROOM, "no").await, refused("restricted"));
    assert_eq!(a.joins(ROOM, "yes").await, Welcome(1, vec![]));
    let (mut b, mut c) = (hall.visit().await, hall.visit().await);
    assert_eq!(b.joins(ROOM, "").await, Welcome(2, vec![1]));
    assert_eq!(
        c.joins(ROOM, "").await,
        refused("rate-limited"),
        "it's full"
    );
    assert_eq!(
        c.joins(ELSEWHERE, "yes").await,
        refused("rate-limited"),
        "there's one"
    );
    assert_eq!(c.joins(ELSEWHERE, "").await, refused("auth-required"));
    assert_eq!(c.joins(ELSEWHERE, "").await, refused("auth-required"));
    assert_eq!(c.hears().await, Closed(1008, "it can't join".into()));
    assert_eq!(c.hears().await, Gone);

    // Once it's closed, another can be opened, and it begins anew.
    drop((a, b));
    hall.until_open(0).await;
    let mut d = hall.visit().await;
    assert_eq!(d.joins(ELSEWHERE, "yes").await, Welcome(1, vec![]));
}

#[tokio::test]
async fn nobody_opens_all_of_them() {
    let hall = Hall::open(|s| s.max_channels = 16).await;
    let mut open = Vec::new();
    for n in 0..8 {
        let mut friend = hall.visit_as(1).await;
        assert_eq!(friend.joins([n; 32], "yes").await, Welcome(1, vec![]));
        open.push(friend);
    }
    let mut more = hall.visit_as(1).await;
    assert_eq!(
        more.joins([20; 32], "yes").await,
        Refused("rate-limited".into())
    );
    for n in 8..16 {
        let mut friend = hall.visit_as(u64::from(n) / 2).await;
        assert_eq!(
            friend.joins([n; 32], "yes").await,
            Welcome(1, vec![]),
            "{n}"
        );
        open.push(friend);
    }
    let mut last = hall.visit_as(9).await;
    assert_eq!(
        last.joins([20; 32], "yes").await,
        Refused("rate-limited".into())
    );
    assert!(
        matches!(more.joins([3; 32], "").await, Welcome(2, _)),
        "but join others'"
    );
}

#[tokio::test]
async fn as_many_fit_in_as_may() {
    let hall = Hall::open(|s| s.max_people = MAX_PEOPLE).await;
    let mut all = Vec::new();
    for n in 1..=MAX_PEOPLE as u16 {
        let mut friend = hall.visit_through(64 << 10);
        assert_eq!(
            friend.joins(ROOM, "yes").await,
            Welcome(n, (1..n).collect())
        );
        all.push(friend);
    }
    let mut more = hall.visit().await;
    assert_eq!(more.joins(ROOM, "").await, Refused("rate-limited".into()));
    let last = all.len() - 1;
    all[last].says(SHOT, &[], b"hello").await;
    all[last].says(SHOT, &[65, 256, 128], b"you").await;
    for (i, friend) in all.iter_mut().enumerate() {
        for n in i + 2..=MAX_PEOPLE {
            assert_eq!(friend.hears().await, Joined(n as u16));
        }
        if i != last {
            assert_eq!(friend.hears().await, said(MAX_PEOPLE as u16, b"hello"));
        }
        if i == 64 || i == 127 {
            assert_eq!(friend.hears().await, said(MAX_PEOPLE as u16, b"you"));
        }
    }
}

#[tokio::test]
async fn whoever_breaks_the_rules_is_out() {
    let hall = Hall::open(|_| ()).await;
    let mut a = hall.join(ROOM).await;
    let message = |bytes: &[u8]| frame(BINARY, bytes);
    let keys = [&[2, 0, 0], &[0; MAX_STEP][..]].concat();
    let not_one = "not a message of a live channel";
    let bad: [(Vec<u8>, u16, &str); 12] = [
        (message(&[]), 1008, not_one),
        (message(&[99]), 1008, not_one),
        (message(&[2, 65, 0]), 1008, not_one),
        (message(&[3, 1, 1, 0]), 1008, not_one),
        (message(&keys), 1008, not_one),
        (message(&live::join(&ROOM, "")), 1008, not_one),
        (frame(0x80 | ws::TEXT, b"hi"), 1003, ""),
        (frame(BINARY | 0x40, &[2, 1, 0]), 1002, ""),
        (frame(0x80, &[2, 1, 0]), 1002, ""),
        (vec![BINARY, 3, 2, 1, 0], 1002, ""),
        // Its length alone is enough.
        (vec![BINARY, 0xff, 0, 0, 0, 0, 0, 0x10, 0, 1], 1009, ""),
        (frame(0x80 | ws::CLOSE, &1000u16.to_be_bytes()), 1000, ""),
    ];
    for (n, (bytes, code, why)) in bad.into_iter().enumerate() {
        let number = n as u16 + 2;
        let mut b = hall.join(ROOM).await;
        assert_eq!(a.hears().await, Joined(number));
        // What came before still counts.
        b.says(SHOT, &[], b"before").await;
        b.sends(&bytes).await;
        assert_eq!(b.hears().await, Closed(code, why.into()), "{n}");
        assert_eq!(b.hears().await, Gone);
        assert_eq!(
            [a.hears().await, a.hears().await],
            [said(number, b"before"), Left(number)]
        );
    }

    // Nor is anything else taken before one has joined.
    let mut early = hall.visit().await;
    early.says(SHOT, &[], b"hi").await;
    assert_eq!(early.hears().await, Closed(1008, not_one.into()));
    let mut long = hall.visit().await;
    long.sends(&message(&[1; MAX_STEP + 1])).await;
    assert_eq!(long.hears().await, Closed(1009, String::new()));
}

#[tokio::test]
async fn messages_in_pieces_are_put_together() {
    let hall = Hall::open(|s| s.max_bits_per_second = 80_000_000).await;
    let mut a = hall.join(ROOM).await;
    let mut b = hall.visit().await;
    let join = live::join(&ROOM, "");
    let pieces = [
        frame(ws::BINARY, &join[..4]),
        frame(0x80 | ws::PING, b"ping"),
        frame(0, &[]),
        frame(0x80 | ws::PONG, b""),
        frame(0x80, &join[4..]),
        // And right after it, what's for those in the channel.
        frame(ws::BINARY, &[2, 2, 0]),
        frame(0x80 | ws::PING, b"again"),
        frame(0x80, b"first"),
    ];
    for byte in pieces.concat() {
        b.sends(&[byte]).await;
    }
    assert_eq!(b.hears().await, Pong(b"ping".into()));
    assert_eq!(b.hears().await, Welcome(2, vec![1]));
    assert_eq!(b.hears().await, Pong(b"again".into()));
    assert_eq!(
        [a.hears().await, a.hears().await],
        [Joined(2), said(2, b"first")]
    );

    // All in one, as large as can be.
    let long = live::send(SHOT, &[], &vec![7; MAX_MESSAGE - 3]).unwrap();
    let (start, end) = long.split_at(500_000);
    b.sends(
        &[
            frame(ws::BINARY, start),
            frame(0x80, end),
            frame(BINARY, &[2, 2, 0]),
        ]
        .concat(),
    )
    .await;
    assert_eq!(a.hears().await, said(2, &long[3..]));
    assert_eq!(a.hears().await, said(2, b""));
    // But no larger.
    b.sends(
        &[
            frame(ws::BINARY, start),
            frame(0x80, end),
            frame(0x80, b"x"),
        ]
        .concat(),
    )
    .await;
    assert_eq!(a.hears().await, said(2, &long[3..]));
    assert_eq!(b.hears().await, Closed(1002, String::new()));
    hall.is_light().await;
}

#[tokio::test]
async fn nobody_sends_more_than_they_may() {
    // 1,000 bytes a second, and one of the largest at once.
    let hall = Hall::open(|s| s.max_bits_per_second = 8_000).await;
    let (mut a, mut b) = (hall.join(ROOM).await, hall.join(ROOM).await);
    assert_eq!(a.hears().await, Joined(2));
    let large = vec![1; MAX_MESSAGE - 3];
    a.says(SHOT, &[], &large).await;
    assert_eq!(b.hears().await, said(1, &large));
    a.says(MOVE, &[], &[2; 30_000]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.says(MOVE, &[], b"small").await;
    assert_eq!(
        b.hears().await,
        Said(1, None, b"small".into()),
        "the one before is left out"
    );
    a.says(SHOT, &[], &[2; 30_000]).await;
    assert_eq!(a.hears().await, Closed(1008, "too much at once".into()));
    assert_eq!(b.hears().await, Left(1));
    // Whoever sends still more isn't even read.
    let mut c = hall.join(ROOM).await;
    assert_eq!(b.hears().await, Joined(3));
    let flood = frame(BINARY, &live::send(LOOK, &[], &large).unwrap()).repeat(60);
    let sent = tokio::time::timeout(Duration::from_millis(500), c.sends(&flood)).await;
    assert!(sent.is_err(), "it was all read");
    assert_eq!(b.hears().await, Said(3, None, large));
}

/// Past what all may send together, nothing is lost, but it takes longer.
#[tokio::test]
async fn all_together_send_no_more_than_they_may() {
    let hall = Hall::open(|s| {
        s.max_bits_per_second = 8_000_000_000;
        // 1 MB a second, and as much at once.
        s.max_total_bits_per_second = Some(8_000_000);
    })
    .await;
    let mut a = hall.join(ROOM).await;
    let (mut b, mut c) = (hall.join(ROOM).await, hall.join(ROOM).await);
    let start = Instant::now();
    let says = async {
        for i in 0..30 {
            a.says(SHOT, &[], &[i; 50_000]).await;
        }
    };
    let hears = async |friend: &mut Friend| {
        let mut heard = 0;
        while heard < 30 {
            match friend.hears().await {
                Joined(3) => {}
                other => {
                    assert_eq!(other, said(1, &[heard; 50_000]));
                    heard += 1;
                }
            }
        }
    };
    tokio::join!(says, hears(&mut b), hears(&mut c));
    // 3 MB. One could be sent at once, and one more as the channel's share, and
    // the last half may have been read before it was counted.
    assert!(start.elapsed() > Duration::from_millis(400));
}

/// The same by a clock of the test's own. Of 100 channels, 96 take nothing, and
/// one less than its share. In the others one, four and eight people say all
/// they can.
#[test]
fn what_all_may_send_is_shared() {
    let settings = Settings {
        // 1,000 bytes a millisecond.
        max_total_bits_per_second: Some(8_000_000),
        ..Settings::default()
    };
    let channels = Channels::start(settings, &CancellationToken::new()).unwrap();
    let (shared, start) = (&channels.shared, Instant::now());
    for channel in 0..100 {
        let open = Open {
            bells: Arc::default(),
            opener: Client::Tor(0),
            arriving: Vec::new(),
            people: 1,
            given: 1,
        };
        shared.open().insert([channel; 32], open);
    }
    let mut shares = [(); 4].map(|()| channel::Left::full(start));
    // Whose channel it is, and until when they wait.
    let mut people = [0, 1, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3].map(|c| (c, start));
    let mut passed = [0; 4];
    for ms in 0..60_000 {
        // At first the one is alone, and takes nearly all there is.
        let alone = ms < 10_000;
        if ms == 10_000 {
            passed = [0; 4];
        }
        let now = start + Duration::from_millis(ms);
        for (channel, waits) in &mut people {
            let says = match (*channel, alone) {
                (0, true) => 900,
                (0, false) => 8,
                (_, true) => continue,
                (_, false) => 50_000,
            };
            if *waits > now {
                continue;
            }
            passed[*channel] += says;
            if let Some(wait) = shared.passed(says, &mut shares[*channel], now) {
                assert_ne!(*channel, 0, "it waits after {ms} ms");
                *waits = now + wait;
            }
        }
    }
    // All there is in 50 seconds, and what may be sent at once: a second's worth,
    // as much in shares, and once what everyone says.
    let all = passed.iter().sum::<u64>();
    assert!((50_000_000..52_700_000).contains(&all), "{passed:?}");
    // Of what the one leaves, whoever says all they can gets as much as any.
    for (channel, people) in [(1, 1), (2, 4), (3, 8)] {
        assert!(passed[channel] > people * 3_800_000, "{passed:?}");
    }
}

/// However much is said elsewhere, it doesn't slow a channel that takes less
/// than its share.
#[tokio::test]
async fn what_others_take_slows_only_them() {
    let hall = Hall::open(|s| {
        s.max_bits_per_second = 8_000_000_000;
        s.max_total_bits_per_second = Some(8_000_000);
    })
    .await;
    let mut crowd = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let Friend { mut mouth, mut ear } = hall.join(ROOM).await;
        let shout = frame(BINARY, &live::send(SHOT, &[], &[0; 60_000]).unwrap());
        crowd.spawn(async move { while mouth.write_all(&shout).await.is_ok() {} });
        crowd.spawn(async move { while ear.hears().await != Gone {} });
    }
    let (mut a, mut b) = (hall.join(ELSEWHERE).await, hall.join(ELSEWHERE).await);
    assert_eq!(a.hears().await, Joined(2));
    // By now they wait for seconds, as what each says goes to seven.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = Instant::now();
    for i in 0..50 {
        a.says(SHOT, &[], &[i; 100]).await;
        assert_eq!(b.hears().await, said(1, &[i; 100]));
    }
    assert!(start.elapsed() < Duration::from_secs(1));
}

/// Someone isn't taken for gone while nothing of them is read, as they sent far
/// more than they may.
#[tokio::test]
async fn whoever_isnt_read_hasnt_gone() {
    let hall = Hall::open(|s| {
        // 4 MB are read at once, and then 4,000 bytes a second.
        s.max_bits_per_second = 8_000;
        s.heartbeat = Duration::from_millis(200);
    })
    .await;
    let Friend { mut mouth, mut ear } = hall.join(ROOM).await;
    let talk = frame(BINARY, &live::send(LOOK, &[], &[0; 50_000]).unwrap());
    let talks = async {
        loop {
            mouth.write_all(&talk).await.unwrap();
        }
    };
    let hears = async {
        for _ in 0..8 {
            assert_eq!(ear.hears().await, Ping);
        }
    };
    tokio::select! {
        () = talks => {}
        () = hears => {}
    }
}

/// Nor while they take what waits for them, however slowly, and say nothing:
/// what they'd answer comes after it.
#[tokio::test]
async fn whoever_takes_what_waits_hasnt_gone() {
    let hall = Hall::open(|s| s.heartbeat = Duration::from_millis(250)).await;
    let (mut a, mut b) = (hall.join(ROOM).await, hall.join(ROOM).await);
    let says = async {
        for i in 0..6 {
            a.says(SHOT, &[], &[i; 50_000]).await;
        }
        loop {
            if a.hears().await == Ping {
                a.sends(&frame(0x80 | ws::PONG, b"")).await;
            }
        }
    };
    let hears = async {
        let mut heard = 0;
        while heard < 6 {
            match b.ear.take() {
                Some(Ping) => {}
                Some(got) => {
                    assert_eq!(got, said(1, &[heard; 50_000]));
                    heard += 1;
                }
                None => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let n = b.ear.socket.read_buf(&mut b.ear.read).await.unwrap();
                    assert!(n > 0, "it's closed after {heard}");
                }
            }
        }
    };
    tokio::select! {
        () = says => {}
        () = hears => {}
    }
}

/// Someone who reads nothing for a while gets, once they do, all that has to
/// arrive, and what matters more of the rest.
#[tokio::test]
async fn who_cant_keep_up_misses_what_matters_least() {
    let hall = Hall::open(|s| s.max_bits_per_second = 8_000_000_000).await;
    let (mut a, mut slow) = (hall.join(ROOM).await, hall.visit_through(10_000));
    assert_eq!(slow.joins(ROOM, "").await, Welcome(2, vec![1]));
    assert_eq!(a.hears().await, Joined(2));
    for i in 0..100 {
        a.says(LOOK, &[], &[i; 30_000]).await;
        a.says(MOVE, &[], &[i]).await;
        a.says(SHOT, &[], &[i]).await;
    }
    a.sends(&frame(0x80 | ws::PING, b"")).await;
    assert_eq!(a.hears().await, Pong(vec![]), "all of it is taken");
    assert!(hall.channels.shared.held.bytes.load(Ordering::Relaxed) > 60_000);
    let (mut looks, mut moves, mut shots) = (0, 0, 0);
    while shots < 100 {
        match slow.hears().await {
            Said(1, None, look) if look.len() > 1 => looks += 1,
            Said(1, None, which) => {
                assert_eq!(which, [moves]);
                moves += 1;
            }
            other => {
                assert_eq!(other, said(1, &[shots]));
                shots += 1;
            }
        }
    }
    assert_eq!(moves, 100);
    assert!((1..10).contains(&looks), "{looks} of what matters least");
    // And then it goes on.
    a.says(LOOK, &[], b"now").await;
    assert_eq!(slow.hears().await, Said(1, None, b"now".into()));
    hall.is_light().await;

    // What may be lost isn't sent once it's old.
    for (way, text) in [(SHOT, &[0; 20_000][..]), (LOOK, b"old"), (SHOT, b"has to")] {
        a.says(way, &[], text).await;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(slow.hears().await, said(1, &[0; 20_000]));
    assert_eq!(slow.hears().await, said(1, b"has to"));

    // Too far behind for what has to arrive.
    for _ in 0..6 {
        a.says(SHOT, &[], &vec![1; 1_000_000]).await;
    }
    assert_eq!(a.hears().await, Left(2));
    assert_eq!(
        slow.hears().await,
        said(1, &vec![1; 1_000_000]),
        "the one that was begun"
    );
    assert_eq!(
        slow.hears().await,
        Closed(1013, "too slow to keep up".into())
    );
    hall.is_light().await;
}

#[tokio::test]
async fn whoever_is_silent_has_gone() {
    let hall = Hall::open(|s| s.heartbeat = Duration::from_millis(200)).await;
    let (mut a, _silent) = (hall.join(ROOM).await, hall.join(ROOM).await);
    assert_eq!(a.hears().await, Joined(2));
    let (mut pings, mut left) = (0, false);
    while pings < 5 || !left {
        match a.hears().await {
            Ping => {
                a.sends(&frame(0x80 | ws::PONG, b"")).await;
                pings += 1;
            }
            other => {
                assert_eq!(other, Left(2));
                left = true;
            }
        }
    }
}

#[tokio::test]
async fn a_channel_ends_and_so_does_the_relay() {
    let hall = Hall::open(|s| s.lasts = Duration::from_millis(300)).await;
    let (mut a, mut b) = (hall.join(ROOM).await, hall.join(ROOM).await);
    assert_eq!(a.hears().await, Joined(2));
    let over = Closed(
        1001,
        "the channel has been open as long as it may be".into(),
    );
    assert_eq!([a.hears().await, b.hears().await], [over.clone(), over]);
    hall.until_open(0).await;

    let (mut c, mut waiting) = (hall.join(ROOM).await, hall.visit().await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    hall.stop.cancel();
    let stopping = Closed(1001, "the relay is stopping".into());
    assert_eq!(
        [c.hears().await, waiting.hears().await],
        [stopping.clone(), stopping]
    );
    drop((a, b, c, waiting));
    tokio::time::timeout(WAIT, hall.channels.stopped())
        .await
        .expect("it stops");
}

/// People who say much at random, and read as fast as they can or not. Each
/// hears all that had to arrive, in the order of its lane, and nothing that
/// wasn't said, whatever the connections are like.
#[tokio::test(flavor = "multi_thread")]
async fn all_is_heard_in_its_order() {
    const PEOPLE: usize = 9;
    // Of which nobody can have too many waiting.
    const MESSAGES: u32 = 300;
    let seed = u64::from(rand::random::<u32>());
    println!("seed {seed}");
    let hall = Hall::open(|s| s.max_bits_per_second = 80_000_000_000).await;
    let mut friends = Vec::new();
    for n in 0..PEOPLE {
        let mut friend = match n % 3 {
            0 => hall.visit_through(1_000),
            1 => hall.visit_through(100_000),
            _ => hall.visit().await,
        };
        assert!(matches!(friend.joins(ROOM, "yes").await, Welcome(..)));
        friends.push(friend);
    }
    let fill = |seq: u32, len: usize| -> Vec<u8> {
        let bytes = seq.to_be_bytes();
        bytes
            .iter()
            .copied()
            .chain((0..len).map(|i| (i as u32 ^ seq) as u8))
            .collect()
    };
    let mut all = Vec::new();
    for (n, Friend { mut mouth, mut ear }) in friends.into_iter().enumerate() {
        let mut rng = StdRng::seed_from_u64(seed + n as u64);
        let talks = tokio::spawn(async move {
            let mut next = [0; 4];
            for _ in 0..MESSAGES {
                let len = match rng.random_range(0..100) {
                    0 => 30_000,
                    n => [0, 20, 300, 3_000][n % 4],
                };
                let lane = rng.random_range(0..4);
                let (way, seq) = match lane {
                    0 => (MOVE, rng.random()),
                    lane => (Way::Reliable { lane }, next[usize::from(lane)]),
                };
                next[usize::from(lane)] += 1;
                let message = live::send(way, &[], &fill(seq, len)).unwrap();
                let bytes = frame(BINARY, &message);
                // In pieces, wherever they end.
                let (one, two) = bytes.split_at(rng.random_range(0..bytes.len()));
                mouth.write_all(one).await.unwrap();
                if rng.random_ratio(1, 20) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                mouth.write_all(two).await.unwrap();
            }
            for (lane, next) in (1..4).zip(&next[1..]) {
                let last = [&u32::MAX.to_be_bytes(), &next.to_be_bytes()[..]].concat();
                let message = live::send(Way::Reliable { lane }, &[], &last).unwrap();
                mouth.write_all(&frame(BINARY, &message)).await.unwrap();
            }
            mouth
        });
        let mut rng = StdRng::seed_from_u64(seed ^ n as u64);
        let listens = tokio::spawn(async move {
            let mut next = HashMap::<(u16, u8), u32>::new();
            let mut over = 0;
            while over < (PEOPLE - 1) * 3 {
                let (from, lane, bytes) = match ear.hears().await {
                    Said(from, lane, bytes) => (from, lane, bytes),
                    Joined(_) | Ping => continue,
                    other => panic!("{n} got {other:?}"),
                };
                let (seq, rest) = bytes.split_first_chunk().unwrap();
                let seq = u32::from_be_bytes(*seq);
                let Some(lane) = lane else {
                    assert_eq!(bytes, fill(seq, rest.len()));
                    continue;
                };
                let next = next.entry((from, lane)).or_default();
                if seq == u32::MAX {
                    assert_eq!(rest, next.to_be_bytes(), "{n} missed some of {from}'s");
                    over += 1;
                    continue;
                }
                assert_eq!(
                    (seq, &bytes),
                    (*next, &fill(seq, rest.len())),
                    "{n} of {from}"
                );
                *next += 1;
                if rng.random_ratio(1, 200) {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
            ear
        });
        all.push((talks, listens));
    }
    // Everyone stays until all have heard everything.
    let mut done = Vec::new();
    for (talks, listens) in all {
        done.push((talks.await.unwrap(), listens.await.unwrap()));
    }
    hall.is_light().await;
    drop(done);
    hall.until_open(0).await;
}
