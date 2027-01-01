//! Serving HTTP/1.1 and HTTP/2 on one port, for the Ankh relay: as
//! `axum::serve` does, but with room for the headers that its requests may
//! have, which `axum::serve` has no way to give.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tower_service::Service;

/// The largest list of headers in HTTP/2, the request's path among them. An
/// Ankh relay takes paths of 8,000 bytes, and as much of headers: a token is
/// a record, with the request in it.
const MAX_HEADERS: u32 = 64 * 1024;

/// How long a client that stopped answering is waited for, over HTTP/2.
const KEEP_ALIVE: Duration = Duration::from_secs(30);

/// How long what's sent to a client may wait for it to take it, before it's
/// taken to have stopped reading, or to be gone, and its connection ends.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Have what's written to a client go out as it's ready, and its connection
/// end if it doesn't take it.
pub fn settle(tcp: &TcpStream) {
    // Nagle's algorithm would hold the last of a REQ's events, and its EOSE,
    // back until the client acknowledged the rest, which with delayed ACKs
    // is some 40 ms.
    if let Err(err) = tcp.set_nodelay(true) {
        tracing::debug!("couldn't set TCP_NODELAY: {err}");
    }
    if let Err(err) = give_up_after(tcp, WRITE_TIMEOUT) {
        tracing::debug!("couldn't set TCP_USER_TIMEOUT: {err}");
    }
}

/// End a connection once what was written to it has waited this long. The
/// body of an answer isn't asked for more while its client takes nothing, so
/// it couldn't see to that itself.
#[cfg(target_os = "linux")]
fn give_up_after(tcp: &TcpStream, time: Duration) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let ms = time.as_millis() as libc::c_uint;
    // SAFETY: the socket is open, and this option is an unsigned int.
    let set = unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&raw const ms).cast(),
            size_of_val(&ms) as libc::socklen_t,
        )
    };
    match set {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Only Linux has a way to say so.
#[cfg(not(target_os = "linux"))]
fn give_up_after(_: &TcpStream, _: Duration) -> std::io::Result<()> {
    Ok(())
}

/// Serve `router` on `listener` until `stop`, then let the requests under way
/// finish.
pub async fn serve<L>(mut listener: L, router: Router, stop: impl Future<Output = ()>)
where
    L: Listener<Addr = SocketAddr>,
{
    let mut builder = Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new());
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADERS)
        .keep_alive_interval(KEEP_ALIVE);
    let stopping = tokio_util::sync::CancellationToken::new();
    // Held by each connection: when the last is dropped, all are over.
    let (open, mut over) = mpsc::channel::<()>(1);
    tokio::pin!(stop);
    loop {
        let (io, peer) = tokio::select! {
            accepted = listener.accept() => accepted,
            () = &mut stop => break,
        };
        let (router, builder) = (router.clone(), builder.clone());
        let (stopping, open) = (stopping.clone(), open.clone());
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let mut request = request.map(Body::new);
                request.extensions_mut().insert(ConnectInfo(peer));
                router.clone().call(request)
            });
            let connection = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
            tokio::pin!(connection);
            let mut told = false;
            loop {
                tokio::select! {
                    // Clients hang up all the time.
                    _ = connection.as_mut() => break,
                    () = stopping.cancelled(), if !told => {
                        told = true;
                        connection.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(open);
        });
    }
    drop(listener);
    stopping.cancel();
    drop(open);
    over.recv().await;
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::convert::Infallible;

    use axum::routing::get;
    use axum::serve::ListenerExt;
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[tokio::test]
    async fn lets_go_of_a_client_that_stops_reading() {
        let over = CancellationToken::new();
        let gone = over.clone();
        let endless = move || {
            let held = gone.clone().drop_guard();
            let more = move || {
                let _ = &held;
                Ok::<_, Infallible>(Bytes::from_static(&[7; 32 << 10]))
            };
            async { Body::from_stream(futures_util::stream::repeat_with(more)) }
        };
        let router = Router::new().route("/", get(endless));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = listener.tap_io(|tcp| {
            settle(tcp);
            give_up_after(tcp, Duration::from_secs(1)).unwrap();
        });
        tokio::spawn(serve(listener, router, std::future::pending()));
        let mut client = TcpStream::connect(addr).await.unwrap();
        let request = b"GET / HTTP/1.1\r\nhost: relay.test\r\n\r\n";
        client.write_all(request).await.unwrap();

        // It goes on for one that reads, even if it takes its time.
        let mut some = vec![0; 2 << 20];
        for _ in 0..6 {
            client.read_exact(&mut some).await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert!(!over.is_cancelled());

        let wait = Duration::from_secs(30);
        let over = tokio::time::timeout(wait, over.cancelled()).await;
        over.expect("it isn't waited for any longer");
    }
}
