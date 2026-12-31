//! Files, for relays that store them (14): how they're named and read, and requests to keep them.

use std::collections::HashSet;
use std::sync::LazyLock;

use crate::cid::{self, Cid};
use crate::json::Value;
use crate::pattern::Pattern;
use crate::Error;

/// The most files that one request to keep them names (14 §4).
pub const MAX_KEEP: usize = 1000;
/// The least that the largest file a relay takes may be, and what it is if it doesn't say (14 §7).
pub const MIN_LIMIT: u64 = 16 * 1024 * 1024;
/// How many of a file's first bytes [`type_of`] looks at.
pub const START: usize = 64;
/// The type of what nothing better is known of.
pub const UNKNOWN: &str = "application/octet-stream";

/// What extensions stand for (14 §2.1). For a type with several, the first is the one to use.
const EXTENSIONS: [(&str, &str); 24] = [
    ("avif", "image/avif"),
    ("gif", "image/gif"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("jxl", "image/jxl"),
    ("png", "image/png"),
    ("webp", "image/webp"),
    ("mov", "video/quicktime"),
    ("mp4", "video/mp4"),
    ("webm", "video/webm"),
    ("flac", "audio/flac"),
    ("m4a", "audio/mp4"),
    ("mp3", "audio/mpeg"),
    ("ogg", "audio/ogg"),
    ("opus", "audio/ogg"),
    ("wav", "audio/wav"),
    ("apk", "application/vnd.android.package-archive"),
    ("bin", UNKNOWN),
    ("flatpak", "application/vnd.flatpak"),
    ("json", "application/json"),
    ("pdf", "application/pdf"),
    ("txt", "text/plain"),
    ("vtt", "text/vtt"),
    ("zip", "application/zip"),
];

/// Where a file may be, with a hash to put in: as a site's `mirrors`.
static MIRROR: LazyLock<Pattern> = LazyLock::new(|| Pattern::parse(r"https://[a-z0-9.\-]+(:[0-9]+)?/[!$-z|~]*\{(cid|sha256)\}[!$-z|~]*").expect("it's one"));

fn invalid(why: impl Into<String>) -> Error {
    Error::invalid(why)
}

/// Where the relay at a base URL has a file (14 §1), with the extension of its type if that's given and has one.
pub fn url_at(base: &str, cid: &str, media_type: Option<&str>) -> String {
    let extension = EXTENSIONS.iter().find(|(_, t)| Some(*t) == media_type).map_or(String::new(), |(x, _)| format!(".{x}"));
    format!("{base}/files/{cid}{extension}")
}

/// Checks the CID that names a file: `unsupported` if it's only well-formed (14 §1).
pub fn check_cid(cid: &str) -> Result<(), Error> {
    match Cid::parse(cid) {
        None => Err(invalid("a file is named by its CID")),
        Some(c) if !c.is_supported() => Err(Error::new("unsupported", "a file is named by a CID of raw and sha2-256")),
        Some(_) => Ok(()),
    }
}

/// Reads what a `GET` has after `/files/`: a CID, and maybe an extension, with the type that stands for if it's listed (14 §2.1).
pub fn read_name(name: &str) -> Result<(&str, Option<&'static str>), Error> {
    let (cid, extension) = name.split_once('.').map_or((name, None), |(cid, x)| (cid, Some(x)));
    if extension.is_some_and(|x| !(1..=8).contains(&x.len()) || !x.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())) {
        return Err(invalid("a file's URL ends with its CID, or with an extension after it, of 1 to 8 of a-z and 0-9"));
    }
    check_cid(cid)?;
    Ok((cid, EXTENSIONS.iter().find(|(x, _)| Some(*x) == extension).map(|(_, t)| *t)))
}

/// The type that a file is read as without an extension, by its first [`START`] bytes (14 §2).
pub fn type_of(start: &[u8]) -> &'static str {
    let b = &start[..start.len().min(START)];
    let at = |i: usize, s: &[u8]| b.get(i..).is_some_and(|b| b.starts_with(s));
    let brand = b.get(8..12).filter(|_| at(4, b"ftyp"));
    let is_webm = || (4..b.len()).any(|i| at(i, b"\x42\x82") && at(i + 3, b"webm"));
    let vtt = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b).strip_prefix(b"WEBVTT").and_then(|b| b.first());
    match brand {
        Some(b"avif" | b"avis") => "image/avif",
        Some(b"qt  ") => "video/quicktime",
        Some([b'i', b's', b'o', b'm' | b'2'..=b'9'] | b"mp41" | b"mp42" | b"avc1" | b"dash" | b"M4V ") => "video/mp4",
        Some(b"M4A ") => "audio/mp4",
        _ if at(0, b"GIF87a") || at(0, b"GIF89a") => "image/gif",
        _ if at(0, b"\xff\xd8\xff") => "image/jpeg",
        _ if at(0, b"\0\0\0\x0cJXL \r\n\x87\n") => "image/jxl",
        _ if at(0, b"\x89PNG\r\n\x1a\n") => "image/png",
        _ if at(0, b"RIFF") && at(8, b"WEBP") => "image/webp",
        _ if at(0, b"\x1a\x45\xdf\xa3") && is_webm() => "video/webm",
        _ if at(0, b"fLaC") => "audio/flac",
        _ if at(0, b"ID3") => "audio/mpeg",
        _ if at(0, b"OggS") && (at(28, b"OpusHead") || at(28, b"\x01vorbis")) => "audio/ogg",
        _ if at(0, b"RIFF") && at(8, b"WAVE") => "audio/wav",
        _ if at(0, b"%PDF-") => "application/pdf",
        _ if matches!(vtt, Some(b' ' | b'\t' | b'\r' | b'\n')) => "text/vtt",
        _ if at(0, b"PK\x03\x04") => "application/zip",
        _ => UNKNOWN,
    }
}

fn is_half(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$&^_.+-".contains(&b))
}

/// Whether this is a media type, or all of one top-level type, as `types` in `/info` lists them (14 §7).
pub fn is_type_listed(s: &str) -> bool {
    s.split_once('/').is_some_and(|(top, sub)| is_half(top) && (sub == "*" || is_half(sub)))
}

/// The type that a `Content-Type` says, without its parameters: only for whether the file is taken (14 §7).
pub fn said_type(header: Option<&str>) -> String {
    let said = header.and_then(|h| h.split(';').next()).unwrap_or_default().trim().to_ascii_lowercase();
    if said.len() <= 255 && is_type_listed(&said) && !said.ends_with("/*") { said } else { UNKNOWN.to_owned() }
}

/// Whether a relay with these `types` takes files of a type (14 §7).
pub fn takes(types: &[String], media_type: &str) -> bool {
    types.iter().any(|t| t == media_type || t.strip_suffix('*').is_some_and(|top| top.ends_with('/') && media_type.starts_with(top)))
}

/// A file that a relay is asked to keep. Its CID may be of a type that isn't supported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub cid: String,
    pub size: u64,
}

/// A request to keep files without sending them (14 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keep {
    pub files: Vec<Asked>,
    /// Where the relay may get those it lacks: see [`mirror_url`].
    pub from: Vec<String>,
}

impl Keep {
    pub fn parse(value: &Value) -> Result<Self, Error> {
        let request = value.as_object().ok_or_else(|| invalid("a request to keep files is an object with files"))?;
        if request.keys().any(|k| k != "files" && k != "from") {
            return Err(invalid("a request to keep files has files and from, and nothing else"));
        }
        let files = request.get("files").and_then(Value::as_array).filter(|f| (1..=MAX_KEEP).contains(&f.len()));
        let files = files.ok_or_else(|| invalid(format!("files is an array of 1 to {MAX_KEEP}")))?;
        let (mut seen, mut asked) = (HashSet::new(), Vec::with_capacity(files.len()));
        for (i, file) in files.iter().enumerate() {
            let cid = file.get("cid").and_then(Value::as_str).filter(|c| cid::is_well_formed(c));
            let size = file.get("size").and_then(Value::as_integer).and_then(|n| u64::try_from(n).ok());
            let (Some(cid), Some(size), Some(2)) = (cid, size, file.as_object().map(|f| f.len())) else {
                return Err(invalid(format!("files[{i}] has a cid and a size, and nothing else")));
            };
            if !seen.insert(cid) {
                return Err(invalid(format!("files[{i}] is there twice")));
            }
            asked.push(Asked { cid: cid.to_owned(), size });
        }
        let mut from = Vec::new();
        if let Some(given) = request.get("from") {
            for url in given.as_array().filter(|f| (1..=8).contains(&f.len())).ok_or_else(|| invalid("from is an array of 1 to 8 URLs"))? {
                let url = url.as_str().filter(|u| u.len() <= 2048 && MIRROR.matches(u)).ok_or_else(|| invalid("from: each is an https URL with one {sha256} or {cid}"))?;
                if from.iter().any(|u| u == url) {
                    return Err(invalid("from: each is there once"));
                }
                from.push(url.to_owned());
            }
        }
        Ok(Keep { files: asked, from })
    }
}

/// Where one of [`Keep::from`] has the file with this CID.
pub fn mirror_url(mirror: &str, cid: &str) -> Option<String> {
    let parsed = Cid::parse(cid).filter(Cid::is_supported)?;
    Some(mirror.replace("{sha256}", &data_encoding::HEXLOWER.encode(parsed.digest())).replace("{cid}", cid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn its_test_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/files.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = |name: &str| v[name].as_array().filter(|c| !c.is_empty()).unwrap().clone();
        for c in cases("files") {
            assert_eq!(url_at(c["base"].as_str().unwrap(), c["cid"].as_str().unwrap(), c["type"].as_str()), c["url"].as_str().unwrap());
        }
        for c in cases("names") {
            let got = read_name(c["text"].as_str().unwrap()).map_err(|e| e.code);
            let want = if c["valid"] == true { Ok((c["cid"].as_str().unwrap(), c["type"].as_str())) } else { Err(c["error"].as_str().unwrap()) };
            assert_eq!(got, want, "{}", c["name"]);
        }
        for c in cases("requests") {
            let got = Value::parse(&c["request"].to_string()).and_then(|r| Keep::parse(&r)).map_err(|e| e.code);
            assert_eq!(got.err(), c["error"].as_str(), "{}", c["name"]);
        }
        for c in cases("types") {
            let types: Vec<String> = c["types"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().to_owned()).collect();
            assert!(types.iter().all(|t| is_type_listed(t)));
            assert_eq!(takes(&types, c["type"].as_str().unwrap()), c["taken"] == true, "{c}");
        }
    }

    #[test]
    fn tells_types_by_their_bytes() {
        for (start, media_type) in [
            (&b"\0\0\0\x20ftypavif"[..], "image/avif"),
            (b"\0\0\0\x20ftypiso5\0\0", "video/mp4"),
            (b"\0\0\0\x20ftypisox\0\0", UNKNOWN),
            (b"\0\0\0\x20ftypM4A ", "audio/mp4"),
            (b"RIFF\x01\x02\x03\x04WEBP", "image/webp"),
            (b"RIFF\x01\x02\x03\x04WAVE", "audio/wav"),
            (b"\x1a\x45\xdf\xa3\x9f\x42\x82\x84webm", "video/webm"),
            (b"\x1a\x45\xdf\xa3\x9f\x42\x82\x88matroska", UNKNOWN),
            (b"OggS000000000000000000000000OpusHead", "audio/ogg"),
            (b"\xef\xbb\xbfWEBVTT\n", "text/vtt"),
            (b"WEBVTTX", UNKNOWN),
            (b"<html>", UNKNOWN),
            (b"", UNKNOWN),
        ] {
            assert_eq!(type_of(start), media_type, "{start:?}");
        }
        assert_eq!(said_type(Some("Image/PNG; a=b")), "image/png");
        for said in [None, Some(""), Some("image/*"), Some("a b/c"), Some("png")] {
            assert_eq!(said_type(said), UNKNOWN, "{said:?}");
        }
    }

    #[test]
    fn puts_the_hash_in_a_mirror() {
        let cid = cid::of_bytes(b"");
        let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(mirror_url("https://a.example/{sha256}.x", &cid).unwrap(), format!("https://a.example/{digest}.x"));
        assert_eq!(mirror_url("https://a.example/files/{cid}", &cid).unwrap(), format!("https://a.example/files/{cid}"));
    }
}
