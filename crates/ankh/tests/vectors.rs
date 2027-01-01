//! The specification's test vectors, from the commit in `vectors/COMMIT`.

use std::collections::BTreeMap;
use std::sync::Arc;

use ankh::cid::{self, Cid};
use ankh::ankh_key::AnkhKey;
use ankh::filter::Filter;
use ankh::json::Value;
use ankh::key::{self, Algorithm, Identity, Key};
use ankh::auth::{self, Request, Token};
use ankh::kind::{self, Kind};
use ankh::pattern::Pattern;
use ankh::query::{Limits, Query};
use ankh::record::{KeyState, Publish, Record, is_ahead};
use ankh::uri::{self, Address, Link, RecordUri};
use ankh::seed::Seed;
use ankh::{derive, query_url, sign, sync, time};
use serde_json::Value as Json;

fn read(name: &str) -> Json {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The vectors under this name. There must be some, or a test of them is of nothing.
fn cases<'a>(file: &'a Json, name: &str) -> &'a [Json] {
    let cases = file[name].as_array().unwrap();
    assert!(!cases.is_empty(), "{name}");
    cases
}

fn text<'a>(case: &'a Json, name: &str) -> &'a str {
    case[name].as_str().unwrap_or_else(|| panic!("{name} of {case}"))
}

fn option(case: &Json, name: &str) -> Option<String> {
    case[name].as_str().map(str::to_owned)
}

fn flag(case: &Json, name: &str) -> bool {
    case[name].as_bool().unwrap_or_else(|| panic!("{name} of {case}"))
}

fn hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

#[test]
fn canonical_json_and_cids() {
    let v = read("encoding.json");
    for c in cases(&v, "canonical") {
        let value = Value::parse(&c["input"].to_string()).unwrap();
        assert_eq!(value.canonical(), text(c, "canonical"));
        assert_eq!(cid::of(&value), text(c, "cid"));
    }
    for c in cases(&v, "cids") {
        let parsed = Cid::parse(text(c, "cid"));
        assert_eq!(parsed.is_some(), flag(c, "wellFormed"), "{c}");
        assert_eq!(parsed.as_ref().is_some_and(Cid::is_supported), flag(c, "supported"), "{c}");
        assert_eq!(parsed.and_then(|p| p.type_name()), option(c, "type"), "{c}");
    }
}

#[test]
fn timestamps() {
    for c in cases(&read("encoding.json"), "timestamps") {
        assert_eq!(time::is_timestamp(text(c, "input")), flag(c, "valid"), "{c}");
    }
}

#[test]
fn keys_and_identities() {
    let v = read("encoding.json");
    for c in cases(&v, "keys") {
        let parsed = Key::parse(text(c, "key"));
        assert_eq!(parsed.is_some(), flag(c, "wellFormed"), "{c}");
        assert_eq!(parsed.and_then(|k| k.type_name()), c["type"].as_str(), "{c}");
    }
    for c in cases(&v, "identities") {
        let parsed = Identity::parse(text(c, "identity"));
        assert_eq!(parsed.is_some(), flag(c, "wellFormed"), "{c}");
        assert_eq!(parsed.is_some_and(|i| i.is_supported()), flag(c, "supported"), "{c}");
        assert_eq!(parsed.map(|i| i.method), c["method"].as_str(), "{c}");
    }
    assert!(Identity::parse(key::NOBODY).unwrap().is_supported());
    let root = Identity::parse(text(&v["identity"], "identity")).unwrap().root().unwrap();
    assert_eq!(hex(&Key::bytes_of(root, Algorithm::SlhDsa).unwrap()), text(&v["identity"], "publicKeyHex"));
    assert!(Key::bytes_of(text(&v["kem"], "key"), Algorithm::MlKem).is_some());
}

#[test]
fn signatures() {
    let v = read("encoding.json");
    let author = text(&v["identity"], "identity");
    assert!(cases(&v, "signatures").iter().any(|c| c["secretKeyHex"].is_string()));
    for c in cases(&v, "signatures") {
        let signed = Cid::parse(text(c, "cid")).unwrap();
        let (key, sig, context) = (text(c, "key"), text(c, "deterministicSig"), text(c, "context"));
        assert!(sign::verify(key, sig, &signed, context), "{}", c["alg"]);
        assert!(!sign::verify(key, sig, &signed, "ankh/v1/other"), "{}", c["alg"]);
        // A private key that another implementation made is the same key here.
        if let Some(secret) = option(c, "secretKeyHex") {
            let secret = data_encoding::HEXLOWER.decode(secret.as_bytes()).unwrap();
            let mut kept = sign::SigningKey::from_bytes(&secret).unwrap();
            assert_eq!(kept.public_key(), key);
            assert_eq!(kept.to_bytes(), secret);
            assert!(sign::verify(key, &kept.sign(&signed, context), &signed, context));
        }
        if let Some(slot) = option(c, "slot") {
            assert_eq!(key::name(author, key, None), slot);
        }
    }
}

#[test]
fn uris() {
    let v = read("encoding.json");
    for c in cases(&v, "addresses") {
        let parsed = Address::parse(text(c, "uri"));
        assert_eq!(parsed.is_some(), flag(c, "valid"), "{c}");
        let Some(parsed) = parsed else { continue };
        let address = Address { author: text(c, "author").into(), kind: text(c, "kind").into(), slot: text(c, "slot").into() };
        assert_eq!(address.format(), text(c, "uri"));
        assert_eq!(parsed, address, "{c}");
        assert_eq!(RecordUri::parse(text(c, "uri")), None, "{c}");
    }
    for c in cases(&v, "recordUris") {
        let parsed = RecordUri::parse(text(c, "uri"));
        assert_eq!(parsed.is_some(), flag(c, "valid"), "{c}");
        let Some(parsed) = parsed else { continue };
        assert_eq!(parsed, RecordUri { author: text(c, "author").into(), id: text(c, "id").into() }, "{c}");
        assert_eq!(parsed.format(), text(c, "uri"));
        assert_eq!(Address::parse(text(c, "uri")), None, "{c}");
    }
}

#[test]
fn links() {
    for c in cases(&read("encoding.json"), "links") {
        let parsed = Link::parse(text(c, "link"));
        assert_eq!(parsed.is_some(), flag(c, "valid"), "{c}");
        let Some(parsed) = parsed else { continue };
        let relays = c["relays"].as_array().unwrap().iter().map(|r| r.as_str().unwrap().to_owned()).collect();
        let parameters: BTreeMap<_, _> = c["parameters"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned())).collect();
        assert_eq!(parsed, Link { uri: text(c, "uri").into(), relays, parameters }, "{c}");
        assert_eq!(Link::parse(&parsed.format()), Some(parsed), "{c}");
    }
}

#[test]
fn query_urls() {
    let v = read("encoding.json");
    for c in cases(&v, "queryUrls") {
        if !flag(c, "valid") {
            assert_eq!(query_url::parse(text(c, "search")).unwrap_err().code, "invalid", "{c}");
            continue;
        }
        let query = Value::parse_query(&c["query"].to_string()).unwrap();
        let after = option(c, "after");
        let target = query_url::target("/query", &query, after.as_deref());
        assert_eq!(target, text(c, "target"));
        assert_eq!(query_url::parse(target.strip_prefix("/query?").unwrap()), Ok(query_url::Parsed { query, after }), "{c}");
    }
    for c in cases(&v, "queryBodies") {
        let query = Value::parse_query(text(c, "body"));
        assert_eq!(query.is_ok(), flag(c, "valid"), "{c}");
        if let Ok(query) = query {
            assert_eq!(query_url::target("/query", &query, None), text(c, "target"), "{c}");
        }
    }
}

#[test]
fn relays_on_nostr() {
    for c in cases(&read("encoding.json")["nostrRelays"], "fromInfo") {
        assert!(uri::is_base_path(text(&c["info"], "path")), "{c}");
        let url = c["info"]["nostr"].is_object().then(|| uri::nostr_url(text(c, "relay"))).flatten();
        assert_eq!(url, option(c, "url"), "{c}");
    }
    for c in cases(&read("encoding.json")["nostrRelays"], "fromNip11") {
        let relay = c["nip11"]["ankh"].is_object().then(|| uri::ankh_url(text(c, "url"))).flatten();
        assert_eq!(relay, option(c, "relay"), "{c}");
    }
}

#[test]
fn fingerprints() {
    for c in cases(&read("encoding.json"), "fingerprints") {
        let ids: Vec<_> = c["ids"].as_array().unwrap().iter().map(|id| id.as_str().unwrap()).collect();
        assert_eq!(sync::fingerprint(&ids), text(c, "fingerprint"), "{c}");
    }
}

fn value(json: &Json) -> Value {
    Value::parse(&json.to_string()).unwrap()
}

/// The valid kinds of `kinds.json`, by id.
fn kinds() -> BTreeMap<String, Arc<Kind>> {
    cases(&read("kinds.json"), "valid").iter().map(|c| {
        let kind = Kind::parse(&value(&c["definition"])).unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
        (kind.id().to_owned(), Arc::new(kind))
    }).collect()
}

#[test]
fn definitions() {
    let v = read("kinds.json");
    let kinds = kinds();
    for c in cases(&v, "valid") {
        let kind = kinds.get(text(c, "id")).unwrap_or_else(|| panic!("{}", c["name"]));
        assert_eq!(serde_json::to_value(kind.indexes()).unwrap(), c["indexes"], "{}", c["name"]);
    }
    let taken: Vec<_> = cases(&v, "invalid").iter().filter(|c| Value::parse(&c["definition"].to_string()).is_ok_and(|d| Kind::parse(&d).is_ok())).map(|c| c["name"].to_string() + ": " + text(c, "reason")).collect();
    assert!(taken.is_empty(), "{taken:#?}");
    for kind in kind::protocol() {
        assert_eq!(kinds[kind.id()].canonical(), kind.canonical());
    }
    for id in [kind::SIGNING_KEY, kind::ENCRYPTION_KEY, kind::DELETION, kind::ERASURE, kind::AUTH, kind::HOMES] {
        assert!(kind::protocol().iter().any(|k| k.id() == id));
    }
}

#[test]
fn patterns() {
    for c in cases(&read("kinds.json"), "patterns") {
        let pattern = Pattern::parse(text(c, "pattern"));
        assert_eq!(pattern.is_ok(), flag(c, "valid"), "{c}");
        let Ok(pattern) = pattern else { continue };
        assert_eq!(pattern.atoms() as u64, c["atoms"].as_u64().unwrap(), "{c}");
        for m in cases(c, "matches") {
            assert_eq!(pattern.matches(text(m, "string")), flag(m, "match"), "{} {m}", c["pattern"]);
        }
    }
}

/// The current version of each key record that's valid, by author and slot.
fn key_records() -> BTreeMap<(String, String), Record> {
    let kinds = kinds();
    let signing = &kinds[kind::SIGNING_KEY];
    let mut current: BTreeMap<(String, String), Record> = BTreeMap::new();
    for json in cases(&read("keys.json"), "keyRecords") {
        let record = Record::parse(value(json)).unwrap();
        record.check_kind(&|id| kinds.get(id).cloned()).unwrap();
        record.verify(signing, None).unwrap();
        let at = (record.author().to_owned(), record.slot().unwrap().to_owned());
        if current.get(&at).is_none_or(|old| is_ahead(signing, &record, old)) {
            current.insert(at, record);
        }
    }
    current
}

fn keys() -> BTreeMap<(String, String), KeyState> {
    key_records().into_iter().map(|(at, record)| (at, KeyState::of(&record).unwrap())).collect()
}

/// Signing keys as text (01 §11).
#[test]
fn ankh_keys() {
    let records = key_records();
    let v = read("keys.json");
    for c in cases(&v, "ankhKeys") {
        let opened = AnkhKey::parse(text(c, "text")).and_then(|key| {
            let record = records.values().find(|r| r.slot() == Some(&key.name)).unwrap();
            key.check(record).map(|state| (key, record, state))
        });
        assert_eq!(opened.is_ok(), flag(c, "valid"), "{}", c["name"]);
        let Ok((key, record, state)) = opened else { continue };
        assert_eq!((&key.name[..], record.author(), record.id()), (text(c, "key"), text(c, "identity"), text(c, "keyRecord")));
        assert_eq!((key.signing.public_key(), &state.public_key[..]), (text(c, "signing").to_owned(), text(c, "signing")));
        let encryption: Vec<_> = key.encryption.iter().map(|k| serde_json::json!({ "name": AnkhKey::encryption_name(record.author(), k), "publicKey": k.public_key() })).collect();
        assert_eq!(Json::from(encryption), c["encryption"], "{}", c["name"]);
        assert_eq!(serde_json::json!(key.relays), c["relays"], "{}", c["name"]);
        assert_eq!(AnkhKey::parse(&key.format()).unwrap().format(), key.format());
    }
}

#[test]
fn key_states() {
    let v = read("keys.json");
    let keys = keys();
    for c in cases(&v, "resolved") {
        let key = &keys[&(text(&v, "identity").to_owned(), text(c, "id").to_owned())];
        assert_eq!(key.public_key, text(c, "key"));
        assert_eq!(key.compromised, c["revoked"].is_string(), "{c}");
        assert_eq!(key.until, option(c, "until"), "{c}");
        let allow = c["allow"].is_object().then(|| Filter::parse_alone(&value(&c["allow"])).unwrap());
        assert_eq!(key.allow, allow, "{c}");
    }
}

#[test]
fn records() {
    let v = read("records.json");
    let all = kinds();
    let keys = keys();
    let known: Vec<&str> = v["kinds"].as_object().unwrap().values().map(|k| k.as_str().unwrap()).collect();
    let lookup = |id: &str| if known.contains(&id) || kind::protocol().iter().any(|k| k.id() == id) { all.get(id).cloned() } else { None };
    let mut wrong = Vec::new();
    for c in cases(&v, "cases") {
        let result = Value::parse(&c["record"].to_string()).and_then(Record::parse).and_then(|record| {
            let kind = record.check_kind(&lookup)?;
            let at = (record.author().to_owned(), record.key().unwrap_or_default().to_owned());
            record.verify(&kind, keys.get(&at))
        });
        let got = match &result {
            Ok(()) => "valid",
            Err(e) => e.code,
        };
        let expected = &c["expected"];
        let right = if expected["valid"] == true { got == "valid" } else { got != "valid" };
        if !right || c["name"].is_null() {
            wrong.push(format!("{} expected {expected}, got {result:?}", c["name"]));
        }
        let code = expected["code"].as_str().or(expected["error"].as_str()).or(expected["reason"].as_str());
        if let Some(code) = code.filter(|_| right) && got != code {
            wrong.push(format!("{} expected {expected}, got {result:?}", c["name"]));
        }
    }
    assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
}

#[test]
fn queries() {
    let v = read("queries.json");
    let kinds = kinds();
    let lookup = |id: &str| kinds.get(id).cloned();
    let check = |query: &Json| Query::parse(&Value::parse_query(&query.to_string())?, &Limits::default()).and_then(|q| q.check_kinds(&lookup).map(|()| q));
    for name in ["queries", "answers", "pages"] {
        for c in cases(&v, name) {
            check(&c["query"]).unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
        }
    }
    for name in ["counts", "countsBy", "splits"] {
        for c in cases(&v, name) {
            let (query, _) = Query::parse_count(&value(&c["query"]), &Limits::default()).unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
            query.check_kinds(&lookup).unwrap();
        }
    }
    for c in cases(&v, "refused") {
        let got = check(&c["query"]).map(|q| q.names_readers(&lookup)).map_err(|e| e.code.to_string());
        let code = text(c, "error");
        assert_eq!(got, if code == "auth-required" { Ok(true) } else { Err(code.to_owned()) }, "{}", c["name"]);
    }
}

#[test]
fn requests_to_publish() {
    for c in cases(&read("queries.json"), "requests") {
        let result = Value::parse(&c["body"].to_string()).and_then(|body| Publish::parse(body, &|_| None));
        match c["expected"]["body"]["error"]["code"].as_str() {
            Some(code @ ("invalid" | "unsupported")) => assert_eq!(result.map(|_| ()).map_err(|e| e.code.to_string()), Err(code.to_owned()), "{c}"),
            // What else there is to say of one takes a store.
            _ => assert!(result.is_ok(), "{} {result:?}", c["name"]),
        }
    }
}

#[test]
fn authentication() {
    let v = read("auth.json");
    let keys = keys();
    let now = time::millis(text(&v, "now"));
    for c in cases(&v, "operations") {
        assert_eq!(auth::operation(text(c, "name")), text(c, "kind"), "{c}");
    }
    for c in cases(&v, "tokens") {
        let token = Token::parse(&format!("Ankh {}", text(c, "token"))).unwrap();
        assert_eq!(token.record(), &Record::parse(value(&c["record"])).unwrap());
    }
    for c in cases(&v, "requests") {
        let request = Request { method: text(c, "method"), target: text(c, "target"), operation: c["operation"].as_str() };
        let got = Token::parse(text(c, "authorization")).and_then(|token| {
            let at = (token.record().author().to_owned(), token.record().key().unwrap_or_default().to_owned());
            token.check(text(&v, "url"), request, keys.get(&at), now)?;
            if !token.is_of_body(c["body"].as_str().unwrap_or_default().as_bytes()) {
                return Err(ankh::Error::new("auth-required", "another body"));
            }
            Ok(token.record().author().to_owned())
        });
        match c["expected"]["error"].as_str() {
            Some(code) => assert_eq!(got.map_err(|e| e.code.to_string()), Err(code.to_owned()), "{}", c["name"]),
            None => assert_eq!(got.as_deref(), Ok(text(&c["expected"], "author")), "{}", c["name"]),
        }
    }
}

/// Signing keys aren't among it: each device makes its own (01 §10).
#[test]
fn what_a_seed_gives() {
    for c in cases(&read("signers.json"), "identities") {
        let seed = data_encoding::HEXLOWER.decode(text(c, "seedHex").as_bytes()).unwrap();
        assert_eq!(*Seed::parse(text(c, "secret")).unwrap().as_bytes(), *seed);
        assert_eq!(*Seed::from_bytes(seed.clone().try_into().unwrap()).format(), text(c, "secret"));
        assert_eq!(derive::root_key(&seed).identity(), text(&c["keys"], "identity"));
        for (n, key) in cases(&c["keys"], "encryption").iter().enumerate() {
            assert_eq!(derive::encryption_key(&seed, n as u32).public_key(), key.as_str().unwrap());
        }
        let derivation = derive::derivation_key(&seed);
        assert_eq!(hex(&derivation), text(c, "derivationKeyHex"));
        for d in cases(c, "derived") {
            assert_eq!(hex(&derive::secret(&derivation, text(d, "namespace"), text(d, "info")).unwrap()), text(d, "secretHex"), "{d}");
        }
        assert_eq!(hex(&derive::nostr_secret_key(&derivation)), text(&c["nostr"], "secretKeyHex"));
    }
}
