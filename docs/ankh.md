# Ankh

Ditto Relay can be a relay for [Ankh](https://ankh.social) as well as Nostr, at the
same host. It's off by default, and experimental: Ankh is a draft.

```toml
[ankh]
enabled = true
```

`https://relay.example.com/` is then the Ankh relay, and `wss://relay.example.com/` the
Nostr relay it was. `GET /.well-known/ankh/relay.json` says what the Ankh relay is and
takes, with `nostr` in it, and the NIP-11 document has `ankh`, so clients of either can
find the other. The
two are otherwise apart: no event becomes a record, or the other way round, and
Nostr's web of trust, search and write policy plugin have no say in Ankh.

The relay follows the specification at commit `49cbf6d`, and for live channels, which
aren't in it yet, the branch `live-channels` at `cdcbee2`.

## What it does

- Publishing, with kinds learned from the records that come with them
- Queries, with joins, includes, full text and history; counts, and counts by range
  with fingerprints for syncing; live queries, as server-sent events
- Private records, served to their readers alone
- Scheduled records, and push notifications to phones and browsers
- Undoing what a stolen key did, deletion and erasure
- [Files](#files): pictures, videos and whatever else records name
- [Following](#following) those whom its users follow, if it's turned on
- [Live channels](#live-channels), for games, voice and video, if they're turned on

## What it leaves out

- **The onion.** With [Tor](../README.md#tor) on, only Nostr is served there.
- Rules that keep records for a time (`keep`), and challenges by a web page (`url`).
- WebTransport for live channels, which go over WebSockets alone.
- Queries that take reading more than 50,000 records at once, such as what matches best of
  a word that most records have, and searches for more than 1,000 words. Their answer is
  `unsupported`.

## Settings

`work` is how many bits of proof of work a record needs, 8 unless set. Each bit doubles
what it costs the sender, so that a flood of records costs something. `auth_work` asks
the same of those who sign in, and is 0. `dir` is where the records are,
`data_dir/ankh` unless set, and `max_subscriptions` how many live queries a client may
have open, 50.

By default the relay takes anyone's records. `[[ankh.rules]]` says which it takes: each
record goes by the first rule that matches it, and is refused if none does.

```toml
# Anyone's short records of one kind, for more work.
[[ankh.rules]]
where = { kind = "bafkrei…" }
max_bytes = 4096
work = 12

# Everything else, from two people.
[[ankh.rules]]
authors = ["did:key:u…", "did:key:u…"]
```

`where` is a filter on one record, written as in Ankh's queries but with fewer
operators, and none that this version doesn't know. Whatever the rules, the
relay takes deletions, erasures, lists of homes and revoked keys from those whose keys
it has, as the protocol asks.

Downloads of records count toward the same allowance as Nostr's `REQ`s
(`req_bytes_per_second`), and `real_ip_header` applies to both.

## Files

The relay keeps the files that people's records name, up to 100 MiB each, and gives them
to anyone who has their CID, at `/files/<cid>`. What type each is served as goes by its
first bytes, and not by what its uploader said. Who may upload is who the rules name in `authors`, or
**anyone, if they name nobody**, so on a relay that others can reach, consider this:

```toml
[ankh.files]
authors = ["did:key:u…"]            # only these upload
quota = 1073741824                  # at most 1 GiB each
types = ["image/*", "video/*"]      # nothing else
max_bytes = 20971520                # 20 MiB
```

Identities cost next to nothing to make, so `quota` alone doesn't keep a disk from
filling up. The relay stops taking files once 1 GiB is left on it, as its databases may
be there too. `enabled = false` turns files off.

- **Deleting** a file takes it from everyone but whoever deleted it, unless someone else
  keeps it too. They can have it back for 30 days, during which it counts toward their
  quota, and then its bytes are dropped. An erasure drops them at once.
- **Fetching:** when people move to the relay, it can get their files from where they
  were. It asks only over HTTPS, and never at a private address. `fetch = false` turns
  that off.
- **Blocking:** `ditto-relay block-file <cid>` deletes a file, whoever keeps it, and
  refuses it from then on. `--undo` lets it be uploaded again.
- Downloads of files don't count toward `req_bytes_per_second`, as one video would use
  up what a client may have of records. They never change and can be cached for good, so
  a CDN or a caching proxy in front takes most of them.

## Following

A relay's users are those whose list of homes names it. It can follow whom they follow:
get what those people publish from their own homes, so that a user's feed is all here.
That's off unless you turn it on:

```toml
[ankh.follows]
enabled = true
```

**Anyone can name your relay as a home**, and follow up to `max` people, whose records
then fill your disk. On a relay that others can reach, name its users. Those that the
rules name in `authors` are, unless you say otherwise:

```toml
[ankh.follows]
enabled = true
users = ["did:key:u…"]    # only for these
max = 500                 # at most so many people for each
keep = 90                 # days, or "forever"
```

- **What it gets** is what anyone may read and the rules take, whoever may publish here
  and with whatever work: from now on, and what was published in the last 30 days, or in
  `keep` days if that's fewer. Profiles and the like, of which there's one, come however
  old. Files don't.
- **Each author is followed at one of their homes**, picked at random. If it stops
  answering, another is used. Once a day the relay compares with another of their homes, for what
  the first left out.
- **These are copies.** They're dropped `keep` days after they came, 30 unless set, or
  once no user follows their author, but for key records, lists of homes and deletions.
  One that's published here too is kept like any other. Turning `[ankh.follows]` off
  drops them all when the relay next starts.
- It asks only over HTTPS, and never at a private address. It takes records in turns with what
  its own clients ask.

A user follows the subjects of their `follow` records. If you use other kinds for that,
`by` says how to find whom, as subqueries on one record of the user's:

```toml
[[ankh.follows.by]]
from = { kind = "bafkrei…" }
select = "body.subject"
```

## Live channels

A live channel carries what's worth something only now, among a few people: a game's moves,
voice, video. The relay passes each message on as it comes, keeps none of it, and can't read
it. It's an experiment of Ankh's, which may still change or go, and off unless you turn it on:

```toml
[ankh.live]
enabled = true
```

Apps connect with a WebSocket, at `/live`. Whoever opens a channel signs in, and the others
need only know where it is.

**What someone sends, the relay sends to everyone else there**, so a channel of 32 who each
send all they may, 4 Mbit/s, takes 4 Gbit/s of the relay's. Anyone can open one, unless the
rules name people in `authors`. On a relay that others can reach, say how much of your
connection they may take, and perhaps who may open one:

```toml
[ankh.live]
enabled = true
max_total_bits_per_second = 300000000    # for all channels together
authors = ["did:key:u…"]                 # only these open channels, and anyone they ask joins
```

Past that total, channels that take more than their share of it, which is as much for each,
slow down: whoever sends there isn't read until there's room again, so nothing is lost. The
others don't notice. `max_people`, `max_bits_per_second`, for each of them, and `max_channels`
limit it further.

- **Each message takes little**: no signature is checked, nothing is written, and what several
  people say at once goes out in one piece. The relay gives channels up to four threads of their
  own, so that they and the rest of what it does don't wait for each other.
- **Someone who can't keep up** misses what may be lost, the least important first: what the
  next message replaces, such as a position. If they're too far behind for what has to arrive
  too, their connection ends. All that waits is in memory, at most `max_buffered` bytes.
- **Someone who sends too much** has what may be lost left out, and otherwise their connection
  ends.
- A channel ends when its last person leaves, or after `max_minutes`. Restarting the relay ends
  them all.
- It doesn't count toward `req_bytes_per_second`.

## Behind a reverse proxy

The relay's URL is the origin of `public_url`, which the tokens that people sign in with
name: it must be the one that clients use. The proxy has to:

- pass every path on, not only `/`, or see [below](#beside-a-website);
- not buffer answers of type `text/event-stream`, which the relay asks of nginx with
  `X-Accel-Buffering`;
- take request lines and headers of 16 KB: in nginx, `large_client_header_buffers 4 32k`;
- take request bodies as large as `max_bytes`, and pass them on as they come: in nginx,
  `client_max_body_size 100m` and `proxy_request_buffering off`;
- pass WebSockets on at `/live`, if there are [live channels](#live-channels), as it does at
  `/` for Nostr;
- offer clients HTTP/2, as they send many requests at once.

With `[tls]` on, the relay does all that itself.

### Beside a website

If `public_url` has a path, such as `https://example.com/ankh`, the Ankh relay is
`https://example.com/` still, and its information document says that its endpoints are
under `/ankh`. The rest of the host can then be a website's. The proxy has to pass on to
the relay everything under `/ankh`, with or without that part, and
`/.well-known/ankh/relay.json`, as it is, but nothing else in that folder. Choose the
path once: the URLs of files in people's records have it.

Such a relay doesn't say that it's on Nostr too, nor its NIP-11 document that it's on
Ankh. Clients take the two to be at the same host with no path, where the website is.

## Its database

Records are kept in an LMDB environment of their own, `data_dir/ankh`, and Nostr's is
untouched by turning Ankh on or off. Files are beside it, in `data_dir/ankh/files` unless
`dir` in `[ankh.files]` says, each named by its CID. Back both up together, with the relay
stopped: the database says whose each file is, and files it doesn't know of are deleted
when the relay starts, unless it knows of none at all.

Drafts of Ankh have no way from one to the next. If a new version of the relay follows
a later draft, it refuses to open a database of an older one, and says so: move the
directory aside to start anew.

But for `block-file`, `ditto-relay`'s commands, such as `delete` and `export`, are for
Nostr's events only.

## Metrics

`ditto_relay_ankh_records_total`, `ditto_relay_ankh_pages_total`,
`ditto_relay_ankh_counts_total` and `ditto_relay_ankh_files_total` say how many records
were taken, how many pages of queries and counts were answered, and how many files were
uploaded, each with a `…_seconds_total` of how long they took.
`ditto_relay_ankh_streams` is how many live queries are open, and
`ditto_relay_ankh_failed_total` how many requests failed on the relay's side.
`ditto_relay_ankh_followed` is how many authors the relay follows for its users, and
`ditto_relay_ankh_copies_total` how many of their records it got.

`ditto_relay_ankh_live_channels` and `ditto_relay_ankh_live_people` are how many live channels
there are, and how many connections are in them. `ditto_relay_ankh_live_passed_total` and
`ditto_relay_ankh_live_bytes_total` count what was passed on, once for each who got it, and
`ditto_relay_ankh_live_dropped_total` what was left out.
