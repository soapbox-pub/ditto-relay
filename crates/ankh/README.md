# Ankh in Rust

The [Ankh protocol](https://github.com/ankh-protocol/ankh) in Rust, written from its
specification and checked against its test vectors.

> **A draft, of a draft.** Ankh isn't released, and anything in it can change.
> So can everything here, and it isn't on crates.io.

It's developed here, in Ditto Relay's repository, for now. It came from `ankh-rs` at
commit `7a7c678`, and changes are to be ported there later: it's laid out as it is
there, knows nothing of the relay, and has its own license.

## What's here

The vectors are of the commit in [`vectors/COMMIT`](vectors/COMMIT).

| Vectors | |
| --- | --- |
| `encoding.json` | All of it |
| `signers.json` | All but the Nostr public key |
| `kinds.json`, `keys.json`, `auth.json`, `push.json` | All of them, but for the steps that take a service that keeps keys |
| `records.json` | All but the facets |
| `queries.json` | Which queries and requests are refused. What they find takes a store |
| `files.json` | All of them |
| `encryption.json` | What a signer opens. Files, rooms and connections are later |

| Module | |
| --- | --- |
| `json` | Strict JSON, and its canonical form |
| `cid` | Hashes and CIDs |
| `key` | Keys and identities as strings |
| `sign` | Making keys, signing and verifying |
| `ankh_key` | A signing key as text, to give to an app |
| `seed` | An identity's secret as text |
| `derive` | What an identity's seed gives |
| `signer` | Signing clients' templates, and the records of an identity's keys |
| `sealed` | Opening sealed and encrypted fields |
| `uri` | URIs of records and addresses, links, and relays' URLs |
| `query_url` | Queries as URLs |
| `sync` | Fingerprints, and finding what another relay has that you lack |
| `time` | Timestamps |
| `kind` | Definitions of kinds, and checking records against them |
| `pattern` | I-Regexps, in linear time |
| `record` | Records, their proofs of work and signatures, and requests to publish |
| `hashwx` | The hash that proofs of work are made with |
| `filter`, `query`, `text` | Filters, queries and searches: reading, checking and matching them |
| `auth` | Who a request is from |
| `push` | Registering for push notifications, and sending them |
| `files` | Telling the types of files, and requests to keep them |
| `live` | What goes over the wire of a live channel, which is an experiment of Ankh's: its keys are later |

## Falcon

Ankh signs with round 3 Falcon-512. No library on crates.io still maintains one that
does all this needs, so [`vendor/`](vendor/README.md) has Thomas Pornin's, unchanged.

Signing keys are random, one for each device, and never made from an identity's seed:
implementations make different keys from the same one. A private key is the same
everywhere, so keys can be moved from and to other software as `SigningKey::to_bytes`
gives them, or as the text of an `AnkhKey`.

None of the cryptography this relies on has been audited here.

## Working on it

```sh
cargo test -p ankh-protocol
cargo test -p ankh-protocol --features no_avx2
cargo clippy -p ankh-protocol --all-targets -- -D warnings
crates/ankh/scripts/update-vectors.sh <the specification's checkout>
```

The relay's tests read the vectors too, and `SPEC` in `src/ankh/store.rs` is their
commit: change it with them.

Read the specification, not the reference implementation's code, before writing
a rule. Where the specification doesn't say, that's a bug in it to report.
Messages of errors are this library's own; only their codes are the protocol's.

## License

Public domain, under the [Unlicense](LICENSE).
