# Ankh

Ditto Relay can be a relay for [Ankh](https://ankh.social) as well as Nostr, at the
same URL. It's off by default, and experimental: Ankh is a draft.

```toml
[ankh]
enabled = true
```

`https://relay.example.com` is then the Ankh relay, and `wss://relay.example.com` the
Nostr relay it was. `GET /info` says what the Ankh relay is and takes, with `nostr` in
it, and the NIP-11 document has `ankh`, so clients of either can find the other. The
two are otherwise apart: no event becomes a record, or the other way round, and
Nostr's web of trust, search and write policy plugin have no say in Ankh.

The relay follows the specification at commit `effaeee`.

## What it does

- Publishing, with kinds learned from the records that come with them
- Queries, with joins, includes, full text and history; counts, and counts by range
  with fingerprints for syncing; live queries, as server-sent events
- Private records, served to their readers alone
- Scheduled records, and push notifications to phones and browsers
- Undoing what a stolen key did, deletion and erasure

## What it leaves out

- **Files.** `/files` only has the definitions of kinds. People who post pictures need
  another relay, or a file host, for them.
- **Live channels.** `/live` answers `unsupported`.
- **The onion.** With [Tor](../README.md#tor) on, only Nostr is served there.
- Rules that keep records for a time (`keep`), and challenges by a web page (`url`).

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

`where` is a filter as in Ankh's queries, on the record alone. Whatever the rules, the
relay takes deletions, erasures, lists of homes and revoked keys from those whose keys
it has, as the protocol asks.

Downloads count toward the same allowance as Nostr's `REQ`s
(`req_bytes_per_second`), and `real_ip_header` applies to both.

## Behind a reverse proxy

The base URL is `public_url`, which the tokens that people sign in with name: it must
be the URL that clients use. The proxy has to:

- pass every path on, not only `/`;
- not buffer answers of type `text/event-stream`, which the relay asks of nginx with
  `X-Accel-Buffering`;
- take request lines and headers of 16 KB: in nginx, `large_client_header_buffers 4 32k`;
- offer clients HTTP/2, as they send many requests at once.

With `[tls]` on, the relay does all that itself.

## Its database

Records are kept in an LMDB environment of their own, `data_dir/ankh`, and Nostr's is
untouched by turning Ankh on or off. Back it up as you do Nostr's, with the relay
stopped.

Drafts of Ankh have no way from one to the next. If a new version of the relay follows
a later draft, it refuses to open a database of an older one, and says so: move the
directory aside to start anew.

`ditto-relay`'s commands, such as `delete` and `export`, are for Nostr's events only.

## Metrics

`ditto_relay_ankh_records_total`, `ditto_relay_ankh_pages_total` and
`ditto_relay_ankh_counts_total` say how many records were taken, and how many pages of
queries and counts were answered, each with a `…_seconds_total` of how long they took.
`ditto_relay_ankh_streams` is how many live queries are open, and
`ditto_relay_ankh_failed_total` how many requests failed on the relay's side.
