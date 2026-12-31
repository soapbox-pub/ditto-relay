//! Serving HTTP/1.1 and HTTP/2 on one port, for the Ankh relay: as
//! `axum::serve` does, but with room for the headers that its requests may
//! have, which `axum::serve` has no way to give.

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::serve::Listener;
use hyper::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::sync::mpsc;
use tower_service::Service;

/// The largest list of headers in HTTP/2, the request's path among them. An
/// Ankh relay takes paths of 8,000 bytes, and as much of headers: a token is
/// a record, with the request in it.
const MAX_HEADERS: u32 = 64 * 1024;

/// How long a client that stopped answering is waited for, over HTTP/2.
const KEEP_ALIVE: std::time::Duration = std::time::Duration::from_secs(30);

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
