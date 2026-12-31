//! Requests of the relay's own, to where someone else says: only over HTTPS,
//! and only to addresses on the internet, never on its own network (13 §6,
//! 14 §4, 11 §6).

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::{Request, header};
use hyper_util::rt::TokioIo;

use super::push::{Deliver, Delivered};

/// How long a push service has to answer.
const TIMEOUT: Duration = Duration::from_secs(15);
/// How long who has a file has to begin sending it.
const ANSWER: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 3;
/// How long a relay has to begin its answer: a query may take it a while.
const RELAY_ANSWER: Duration = Duration::from_secs(60);
/// How long a connection to a relay is kept for the next request, and to how
/// many.
const KEPT: Duration = Duration::from_secs(30);
const MAX_KEPT: usize = 64;
/// The most that one chunk of an answer may come to, decompressed.
const MAX_INFLATED: usize = 32 << 20;

/// A file somewhere else.
pub struct Remote {
    pub content_type: Option<String>,
    pub body: BoxStream<'static, anyhow::Result<Bytes>>,
}

/// Gets what's at a URL, if it may have so many bytes.
pub type Get = Arc<dyn Fn(String, u64) -> BoxFuture<'static, anyhow::Result<Remote>> + Send + Sync>;

/// A request of another relay.
#[derive(Debug, Clone)]
pub struct Ask {
    pub url: String,
    pub accept: &'static str,
    /// JSON to post, if it's not a GET.
    pub post: Option<String>,
}

/// What a relay answers, decompressed.
pub struct Told {
    pub status: u16,
    /// Seconds, if it says when to ask again.
    pub retry_after: Option<i64>,
    pub body: BoxStream<'static, anyhow::Result<Bytes>>,
}

/// Asks another relay.
pub type Talk = Arc<dyn Fn(Ask) -> BoxFuture<'static, anyhow::Result<Told>> + Send + Sync>;

/// How the relay reaches others.
#[derive(Clone)]
pub struct Outside {
    pub deliver: Deliver,
    pub get: Get,
    pub talk: Talk,
}

/// Whether an address is on the internet, and not on the relay's own network
/// (13 §6).
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0 | 10 | 127 | 224.., ..)
                    | (100, 64..128, _)
                    | (169, 254, _)
                    | (172, 16..32, _)
                    | (192, 0, 0)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
            )
        }
        // Only what's assigned for the internet, but for what holds an IPv4
        // address: Teredo and 6to4.
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            a & 0xe000 == 0x2000 && (a, b) != (0x2001, 0) && a != 0x2002
        }
    }
}

/// Hangs up when it's dropped.
struct Connection {
    sender: SendRequest<Full<Bytes>>,
    task: tokio::task::JoinHandle<hyper::Result<()>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Why nothing is sent somewhere, now or later.
#[derive(Debug)]
struct NotThere(&'static str);

impl std::fmt::Display for NotThere {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for NotThere {}

async fn connect(tls: &tokio_rustls::TlsConnector, url: &url::Url) -> anyhow::Result<Connection> {
    ensure!(url.scheme() == "https", NotThere("it isn't https"));
    let host = url.host_str().ok_or(NotThere("it has no host"))?;
    let port = url.port_or_known_default().unwrap_or(443);
    // What's checked is what's connected to.
    let named = host.trim_start_matches('[').trim_end_matches(']');
    let found: Vec<SocketAddr> = tokio::net::lookup_host((named, port)).await?.collect();
    ensure!(
        found.iter().all(|a| is_public(a.ip())),
        NotThere("it isn't on the internet")
    );
    let tcp = tokio::net::TcpStream::connect(&found[..]).await?;
    let name = rustls::pki_types::ServerName::try_from(named.to_owned())?;
    let stream = tls.connect(name, tcp).await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    Ok(Connection {
        sender,
        task: tokio::spawn(connection),
    })
}

fn request(method: &str, url: &url::Url) -> hyper::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(&url[url::Position::BeforePath..url::Position::AfterQuery])
        .header(
            header::HOST,
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
}

/// Reaches others over HTTPS, at addresses on the internet alone.
pub fn over_https() -> anyhow::Result<Outside> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    let (for_files, for_relays) = (tls.clone(), tls.clone());
    let idle = Idle::default();
    Ok(Outside {
        deliver: Arc::new(move |url, authorization, body| {
            let tls = tls.clone();
            Box::pin(async move {
                let sent = post(&tls, &url, &authorization, body);
                match tokio::time::timeout(TIMEOUT, sent).await {
                    Ok(Ok(delivered)) => delivered,
                    Ok(Err(err)) if err.is::<NotThere>() => Delivered {
                        status: 400,
                        retry_after: None,
                    },
                    Ok(Err(_)) | Err(_) => Delivered {
                        status: 0,
                        retry_after: None,
                    },
                }
            })
        }),
        get: Arc::new(move |url, size| {
            let tls = for_files.clone();
            Box::pin(async move {
                tokio::time::timeout(ANSWER, get(&tls, &url, size))
                    .await
                    .context("it took too long to answer")?
            })
        }),
        talk: Arc::new(move |ask| {
            let (tls, idle) = (for_relays.clone(), idle.clone());
            Box::pin(async move {
                tokio::time::timeout(RELAY_ANSWER, talk(&tls, idle, ask))
                    .await
                    .context("it took too long to answer")?
            })
        }),
    })
}

/// Connections that wait for the next request, by host and port, each since
/// when.
type Idle = Arc<Mutex<HashMap<String, (Connection, Instant)>>>;

/// Ask a relay, over the connection to it that's kept if there's one. It's
/// never redirected, as no other host can speak for it (07 §1.2).
async fn talk(tls: &tokio_rustls::TlsConnector, idle: Idle, ask: Ask) -> anyhow::Result<Told> {
    let url = url::Url::parse(&ask.url)?;
    let method = if ask.post.is_some() { "POST" } else { "GET" };
    let build = || {
        let mut request = request(method, &url)
            .header(header::ACCEPT, ask.accept)
            .header(header::ACCEPT_ENCODING, "zstd, gzip");
        if ask.post.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        request.body(Full::new(Bytes::from(ask.post.clone().unwrap_or_default())))
    };
    let at = url[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let kept = idle.lock().expect("unpoisoned").remove(&at);
    let mut answered = None;
    if let Some((mut connection, since)) = kept
        && since.elapsed() < KEPT
        && let Ok(answer) = connection.sender.send_request(build()?).await
    {
        answered = Some((connection, answer));
    }
    let (connection, answer) = match answered {
        Some(answered) => answered,
        None => {
            let mut connection = connect(tls, &url).await?;
            let answer = connection.sender.send_request(build()?).await?;
            (connection, answer)
        }
    };
    let said = |name| answer.headers().get(name).and_then(|v| v.to_str().ok());
    let status = answer.status().as_u16();
    ensure!(!(300..400).contains(&status), "it answered {status}");
    let retry_after = said(header::RETRY_AFTER).and_then(|v| v.trim().parse::<i64>().ok());
    let inflate = Inflate::new(said(header::CONTENT_ENCODING))?;
    let reading = Reading {
        body: answer.into_body(),
        inflate,
        connection: Some(connection),
        idle,
        at,
    };
    let body = futures_util::stream::try_unfold(reading, |mut reading| async move {
        Ok(reading.next().await?.map(|chunk| (chunk, reading)))
    });
    Ok(Told {
        status,
        retry_after: retry_after.map(|s| s.max(0)),
        body: body.boxed(),
    })
}

/// An answer being read. Its connection is kept for the next, if it's read to
/// its end.
struct Reading {
    body: Incoming,
    inflate: Inflate,
    connection: Option<Connection>,
    idle: Idle,
    at: String,
}

impl Reading {
    async fn next(&mut self) -> anyhow::Result<Option<Bytes>> {
        while let Some(frame) = self.body.frame().await {
            if let Ok(chunk) = frame?.into_data() {
                let chunk = self.inflate.next(chunk)?;
                if !chunk.is_empty() {
                    return Ok(Some(chunk));
                }
            }
        }
        if let Some(mut connection) = self.connection.take()
            && connection.sender.ready().await.is_ok()
        {
            let mut idle = self.idle.lock().expect("unpoisoned");
            idle.retain(|_, (_, since)| since.elapsed() < KEPT);
            if idle.len() < MAX_KEPT {
                idle.insert(self.at.clone(), (connection, Instant::now()));
            }
        }
        Ok(None)
    }
}

/// What was decompressed and isn't read yet, no more than is safe to hold.
#[derive(Default)]
struct Inflated(Vec<u8>);

impl Write for Inflated {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + bytes.len() > MAX_INFLATED {
            return Err(std::io::Error::other("it decompresses to too much"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decompresses an answer as it comes, so that a stream's messages are read
/// as they're sent.
enum Inflate {
    Plain,
    Gzip(Box<flate2::write::MultiGzDecoder<Inflated>>),
    Zstd(Box<zstd::stream::write::Decoder<'static, Inflated>>),
}

impl Inflate {
    fn new(encoding: Option<&str>) -> anyhow::Result<Inflate> {
        Ok(match encoding.map(str::trim) {
            None | Some("" | "identity") => Inflate::Plain,
            Some("gzip") => Inflate::Gzip(Box::new(flate2::write::MultiGzDecoder::new(
                Inflated::default(),
            ))),
            Some("zstd") => {
                let mut decoder = zstd::stream::write::Decoder::new(Inflated::default())?;
                // What HTTP lets a server use (RFC 9659).
                decoder.window_log_max(23)?;
                Inflate::Zstd(Box::new(decoder))
            }
            Some(other) => bail!("it's compressed as {other}"),
        })
    }

    fn next(&mut self, chunk: Bytes) -> std::io::Result<Bytes> {
        let out = match self {
            Inflate::Plain => return Ok(chunk),
            Inflate::Gzip(decoder) => {
                decoder.write_all(&chunk)?;
                decoder.flush()?;
                decoder.get_mut()
            }
            Inflate::Zstd(decoder) => {
                decoder.write_all(&chunk)?;
                decoder.flush()?;
                decoder.get_mut()
            }
        };
        Ok(std::mem::take(&mut out.0).into())
    }
}

/// Post a push. It's refused if its address isn't on the internet.
async fn post(
    tls: &tokio_rustls::TlsConnector,
    url: &str,
    authorization: &str,
    body: Vec<u8>,
) -> anyhow::Result<Delivered> {
    let url = url::Url::parse(url)?;
    let mut connection = connect(tls, &url).await?;
    let request = request("POST", &url)
        .header(header::AUTHORIZATION, authorization)
        .header(header::CONTENT_ENCODING, "aes128gcm")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("ttl", ankh::push::TTL)
        .header("urgency", "high")
        .body(Full::new(Bytes::from(body)))?;
    // Its body says nothing the relay acts on, and may be endless.
    let answer = connection.sender.send_request(request).await?;
    let seconds = answer
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()?.trim().parse::<i64>().ok());
    Ok(Delivered {
        status: answer.status().as_u16(),
        retry_after: seconds.map(|s| s.clamp(0, 86_400) * 1000),
    })
}

/// Ask for a file, after any redirects, each of which has to be on the
/// internet too.
async fn get(tls: &tokio_rustls::TlsConnector, url: &str, size: u64) -> anyhow::Result<Remote> {
    let mut url = url::Url::parse(url)?;
    for _ in 0..=MAX_REDIRECTS {
        let mut connection = connect(tls, &url).await?;
        let request = request("GET", &url)
            .header(header::ACCEPT_ENCODING, "identity")
            .body(Full::default())?;
        let answer = connection.sender.send_request(request).await?;
        let said = |name| answer.headers().get(name).and_then(|v| v.to_str().ok());
        let status = answer.status().as_u16();
        if status == 200 {
            ensure!(said(header::CONTENT_ENCODING).is_none(), "it's compressed");
            let length = said(header::CONTENT_LENGTH).map(str::parse);
            ensure!(length.is_none_or(|n| n == Ok(size)), "it's of another size");
            let content_type = said(header::CONTENT_TYPE).map(str::to_owned);
            let body = answer.into_body().into_data_stream().map(move |chunk| {
                // As long as it's read, there's a connection.
                let _ = &connection;
                chunk.map_err(anyhow::Error::from)
            });
            return Ok(Remote {
                content_type,
                body: body.boxed(),
            });
        }
        let next = said(header::LOCATION).filter(|_| matches!(status, 301 | 302 | 303 | 307 | 308));
        url = match next {
            Some(next) => url.join(next)?,
            None => bail!("it answered {status}"),
        };
    }
    bail!("too many redirects")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asks_only_relays_on_the_internet() {
        let talk = over_https().unwrap().talk;
        for url in [
            "http://1.1.1.1/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://192.168.1.1/",
        ] {
            let ask = Ask {
                url: url.into(),
                accept: "application/json",
                post: None,
            };
            let err = talk(ask).await.err().expect(url);
            assert!(err.is::<NotThere>(), "{url}: {err}");
        }
    }

    #[test]
    fn reads_compressed_answers_as_they_come() {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut zstd = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        let mut from_gzip = Inflate::new(Some("gzip")).unwrap();
        let mut from_zstd = Inflate::new(Some("zstd")).unwrap();
        for text in ["event: live\n\n", "event: record\n\n"] {
            gzip.write_all(text.as_bytes()).unwrap();
            gzip.flush().unwrap();
            let chunk = std::mem::take(gzip.get_mut()).into();
            assert_eq!(from_gzip.next(chunk).unwrap(), text);
            zstd.write_all(text.as_bytes()).unwrap();
            zstd.flush().unwrap();
            let chunk = std::mem::take(zstd.get_mut()).into();
            assert_eq!(from_zstd.next(chunk).unwrap(), text);
        }
        assert!(Inflate::new(Some("br")).is_err());

        // A little that comes to a lot.
        let bomb = zstd::bulk::compress(&vec![0; MAX_INFLATED + 1], 3).unwrap();
        let mut inflate = Inflate::new(Some("zstd")).unwrap();
        assert!(bomb.len() < 10_000 && inflate.next(bomb.into()).is_err());
    }

    #[test]
    fn tells_the_internet_from_its_own_network() {
        for ip in [
            "1.1.1.1",
            "2606:4700::1111",
            "172.32.0.1",
            "100.128.0.1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "ff02::1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
