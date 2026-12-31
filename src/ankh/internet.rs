//! Requests of the relay's own, to where someone else says: only over HTTPS,
//! and only to addresses on the internet, never on its own network (13 §6,
//! 14 §4).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use bytes::Bytes;
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper::{Request, header};
use hyper_util::rt::TokioIo;

use super::push::{Deliver, Delivered};

/// How long a push service has to answer.
const TIMEOUT: Duration = Duration::from_secs(15);
/// How long who has a file has to begin sending it.
const ANSWER: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 3;

/// A file somewhere else.
pub struct Remote {
    pub content_type: Option<String>,
    pub body: BoxStream<'static, anyhow::Result<Bytes>>,
}

/// Gets what's at a URL, if it may have so many bytes.
pub type Get = Arc<dyn Fn(String, u64) -> BoxFuture<'static, anyhow::Result<Remote>> + Send + Sync>;

/// How the relay reaches others.
#[derive(Clone)]
pub struct Outside {
    pub deliver: Deliver,
    pub get: Get,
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
    let for_files = tls.clone();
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
    })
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
