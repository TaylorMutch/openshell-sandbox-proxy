//! TLS passthrough: discovery credentials never enter application streams.

mod cache;
mod discovery;

use std::io::{self, Cursor};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

use axum::{Router, extract::State, http::StatusCode, routing::get};
use clap::Parser as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENT_HELLO: usize = 64 * 1024;

#[derive(Default)]
pub struct Health {
    discovery_ready: AtomicBool,
    accepted: AtomicU64,
    rejected: AtomicU64,
    active: AtomicU64,
}

#[cfg(test)]
fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_millis(),
    )
    .expect("bounded timestamp")
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// rustls owns `ClientHello` parsing. No cryptographic handshake or TLS termination
/// happens here; every received byte is forwarded unchanged after SNI selection.
async fn client_hello(stream: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut hello = Vec::new();
    loop {
        let mut bytes = [0; 4096];
        let count = stream.read(&mut bytes).await?;
        if count == 0 {
            return Err(denied("incomplete ClientHello"));
        }
        if hello.len() + count > MAX_CLIENT_HELLO {
            return Err(denied("ClientHello too large"));
        }
        hello.extend_from_slice(&bytes[..count]);
        acceptor.read_tls(&mut Cursor::new(&bytes[..count]))?;
        if let Some(accepted) = acceptor
            .accept()
            .map_err(|_| denied("invalid ClientHello"))?
        {
            let hostname = accepted
                .client_hello()
                .server_name()
                .filter(|name| cache::valid_hostname(name))
                .ok_or_else(|| denied("service SNI required"))?
                .to_string();
            return Ok((hostname, hello));
        }
    }
}

async fn connection(
    mut incoming: TcpStream,
    mut updates: watch::Receiver<cache::Routes>,
) -> io::Result<()> {
    openshell_core::net::set_tcp_nodelay_best_effort(&incoming);
    let (host, hello) = tokio::time::timeout(SETUP_TIMEOUT, client_hello(&mut incoming))
        .await
        .map_err(|_| denied("ClientHello timeout"))??;
    let route = updates
        .borrow()
        .get(&host)
        .filter(|route| route.deadline > Instant::now())
        .cloned()
        .ok_or_else(|| denied("unknown or expired service"))?;
    let _permit = route
        .connections
        .clone()
        .try_acquire_owned()
        .map_err(|_| denied("service connection limit"))?;
    let mut outgoing = tokio::time::timeout(
        SETUP_TIMEOUT,
        openshell_core::net::connect_tcp_nodelay_best_effort(route.endpoint),
    )
    .await
    .map_err(|_| denied("backend connect timeout"))??;
    let current = updates
        .borrow()
        .get(&host)
        .filter(|current| {
            current.version == route.version
                && Arc::ptr_eq(&current.lease_epoch, &route.lease_epoch)
                && current.endpoint == route.endpoint
                && current.deadline > Instant::now()
        })
        .cloned()
        .ok_or_else(|| denied("installation changed during setup"))?;
    tokio::time::timeout_at(
        current.deadline.min(Instant::now() + SETUP_TIMEOUT),
        outgoing.write_all(&hello),
    )
    .await
    .map_err(|_| denied("backend setup timeout"))??;
    let transfer = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing);
    tokio::pin!(transfer);
    loop {
        let current = updates.borrow_and_update().get(&host).cloned();
        let Some(current) = current.filter(|current| {
            current.version == route.version
                && Arc::ptr_eq(&current.lease_epoch, &route.lease_epoch)
                && current.endpoint == route.endpoint
                && current.deadline > Instant::now()
        }) else {
            return Ok(());
        };
        let deadline = current.deadline;
        tokio::select! {
            result = &mut transfer => return result.map(|_| ()),
            // A renewal can be queued alongside the old timer. Recheck the
            // current lease; the epoch fences renewals received after a lapse.
            () = tokio::time::sleep_until(deadline) => {},
            result = updates.changed() => { if result.is_err() { return Ok(()); } }
        }
    }
}

async fn serve(
    listener: TcpListener,
    routes: cache::RouteCache,
    health: Arc<Health>,
) -> io::Result<()> {
    let capacity = Arc::new(Semaphore::new(1024));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    health.rejected.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let updates = routes.subscribe();
                let health = health.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    health.accepted.fetch_add(1, Ordering::Relaxed);
                    health.active.fetch_add(1, Ordering::Relaxed);
                    let result = connection(stream, updates).await;
                    health.active.fetch_sub(1, Ordering::Relaxed);
                    if result.is_err() { health.rejected.fetch_add(1, Ordering::Relaxed); }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn readiness(State(health): State<Arc<Health>>) -> StatusCode {
    if health.discovery_ready.load(Ordering::Acquire) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn metrics(State(health): State<Arc<Health>>) -> String {
    format!(
        "# TYPE openshell_proxy_connections_total counter\nopenshell_proxy_connections_total {}\n# TYPE openshell_proxy_rejected_total counter\nopenshell_proxy_rejected_total {}\n# TYPE openshell_proxy_active gauge\nopenshell_proxy_active {}\n",
        health.accepted.load(Ordering::Relaxed),
        health.rejected.load(Ordering::Relaxed),
        health.active.load(Ordering::Relaxed)
    )
}

async fn shutdown() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = discovery::Args::parse();
    args.validate()?;
    let listener = TcpListener::bind(args.listen_address).await?;
    let health_listener = TcpListener::bind(args.health_address).await?;
    let health = Arc::new(Health::default());
    let (routes, _) = watch::channel(cache::Routes::new());
    let discovery = tokio::spawn(discovery::run(args, routes.clone(), health.clone()));
    let diagnostics = Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(readiness))
        .route("/metrics", get(metrics))
        .with_state(health.clone());
    tokio::select! {
        result = serve(listener, routes, health) => result?,
        result = axum::serve(health_listener, diagnostics) => result?,
        result = shutdown() => result?,
    }
    discovery.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(host: &str) -> Vec<u8> {
        let config = openshell_crypto::tls::client_builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut client =
            rustls::ClientConnection::new(Arc::new(config), host.to_owned().try_into().unwrap())
                .unwrap();
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        bytes
    }

    #[tokio::test]
    async fn passthrough_preserves_bytes_and_revokes_replaced_installations() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = frontend.local_addr().unwrap();
        let (routes, _) = watch::channel(cache::Routes::from([(
            "demo.example.com".into(),
            cache::Route {
                endpoint: backend.local_addr().unwrap(),
                version: "owner-1".into(),
                deadline: Instant::now() + Duration::from_secs(10),
                lease_epoch: Arc::new(()),
                connections: Arc::new(Semaphore::new(64)),
            },
        )]));
        let updates = routes.subscribe();
        let server = tokio::spawn(async move {
            let (stream, _) = frontend.accept().await.unwrap();
            connection(stream, updates).await.unwrap();
        });
        let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        let bytes = hello("demo.example.com");
        client.write_all(&bytes).await.unwrap();
        let (mut peer, _) = backend.accept().await.unwrap();
        let mut received = vec![0; bytes.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, bytes);
        peer.write_all(b"tls-stream").await.unwrap();
        let mut response = [0; 10];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"tls-stream");
        routes.send_modify(|view| {
            view.get_mut("demo.example.com").unwrap().deadline =
                Instant::now() + Duration::from_secs(14);
        });
        peer.write_all(b"renewed").await.unwrap();
        let mut renewed = [0; 7];
        client.read_exact(&mut renewed).await.unwrap();
        assert_eq!(&renewed, b"renewed");
        routes.send_modify(|view| {
            view.get_mut("demo.example.com").unwrap().version = "owner-2".into();
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client.read(&mut response))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unknown_sni_never_dials() {
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = frontend.local_addr().unwrap();
        let (routes, _) = watch::channel(cache::Routes::new());
        let server = tokio::spawn(async move {
            let (stream, _) = frontend.accept().await.unwrap();
            connection(stream, routes.subscribe()).await.unwrap_err()
        });
        let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        client
            .write_all(&hello("unknown.example.com"))
            .await
            .unwrap();
        assert_eq!(
            server.await.unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    #[tokio::test]
    async fn incomplete_hello_has_a_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client =
            openshell_core::net::connect_tcp_nodelay_best_effort(listener.local_addr().unwrap())
                .await
                .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (routes, _) = watch::channel(cache::Routes::new());
        tokio::time::pause();
        let result = tokio::time::timeout(
            SETUP_TIMEOUT + Duration::from_secs(1),
            connection(stream, routes.subscribe()),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
    #[tokio::test]
    async fn cached_lease_expiry_closes_a_live_backend_stream() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = frontend.local_addr().unwrap();
        let (routes, _) = watch::channel(cache::Routes::from([(
            "demo.example.com".into(),
            cache::Route {
                endpoint: backend.local_addr().unwrap(),
                version: "owner-1".into(),
                deadline: Instant::now() + Duration::from_secs(10),
                lease_epoch: Arc::new(()),
                connections: Arc::new(Semaphore::new(64)),
            },
        )]));
        let updates = routes.subscribe();
        let server = tokio::spawn(async move {
            let (stream, _) = frontend.accept().await.unwrap();
            connection(stream, updates).await.unwrap();
        });
        let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(address)
            .await
            .unwrap();
        let bytes = hello("demo.example.com");
        client.write_all(&bytes).await.unwrap();
        let (mut peer, _) = backend.accept().await.unwrap();
        let mut received = vec![0; bytes.len()];
        peer.read_exact(&mut received).await.unwrap();
        routes.send_modify(|view| {
            view.get_mut("demo.example.com").unwrap().deadline =
                Instant::now() + Duration::from_millis(100);
        });
        let mut buffer = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        server.await.unwrap();
        drop(peer);
    }
    #[tokio::test]
    async fn queued_renewal_keeps_stream_open_but_late_renewal_cannot_revive_it() {
        use openshell_core::proto::{
            DiscoveredServiceRoute, ServiceRouteEndpoint, ServiceRouteSnapshot,
        };
        for late in [false, true] {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = backend.local_addr().unwrap();
            let frontend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = openshell_core::net::connect_tcp_nodelay_best_effort(
                frontend.local_addr().unwrap(),
            )
            .await
            .unwrap();
            let (stream, _) = frontend.accept().await.unwrap();
            let (routes, updates) = watch::channel(cache::Routes::from([(
                "demo.example.com".into(),
                cache::Route {
                    endpoint,
                    version: "owner-1".into(),
                    deadline: Instant::now() + Duration::from_secs(10),
                    lease_epoch: Arc::new(()),
                    connections: Arc::new(Semaphore::new(64)),
                },
            )]));
            let relay = connection(stream, updates);
            tokio::pin!(relay);
            let bytes = hello("demo.example.com");
            let setup = async {
                client.write_all(&bytes).await.unwrap();
                let (mut peer, _) = backend.accept().await.unwrap();
                let mut received = vec![0; bytes.len()];
                peer.read_exact(&mut received).await.unwrap();
                assert_eq!(received, bytes);
                peer
            };
            let _peer = tokio::select! {
                result = &mut relay => panic!("relay closed during setup: {result:?}"),
                peer = setup => peer,
            };
            let pending =
                std::future::poll_fn(|cx| std::task::Poll::Ready(relay.as_mut().poll(cx))).await;
            assert!(pending.is_pending());
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(if late { 11 } else { 5 })).await;
            cache::replace_selected(
                &routes,
                ServiceRouteSnapshot {
                    revision: "renewed".into(),
                    routes: vec![DiscoveredServiceRoute {
                        workspace: "default".into(),
                        sandbox: "demo".into(),
                        name: "web".into(),
                        hostname: "demo.example.com".into(),
                        installation_version: "owner-1".into(),
                        endpoint: Some(ServiceRouteEndpoint {
                            host: endpoint.ip().to_string(),
                            port: u32::from(endpoint.port()),
                        }),
                        expires_at: openshell_core::time::timestamp_from_millis(now_ms() + 15_000)
                            .ok(),
                        ..Default::default()
                    }],
                },
                &["default".into()],
                false,
            )
            .unwrap();
            // Do not poll the relay until both its old timer and update are ready.
            tokio::time::advance(Duration::from_secs(6)).await;
            assert!(routes.borrow()["demo.example.com"].deadline > Instant::now());
            let result =
                std::future::poll_fn(|cx| std::task::Poll::Ready(relay.as_mut().poll(cx))).await;
            if late {
                assert!(
                    matches!(result, std::task::Poll::Ready(Ok(()))),
                    "late renewal revived an expired stream: {result:?}"
                );
            } else {
                assert!(
                    result.is_pending(),
                    "timely renewal closed a live stream: {result:?}"
                );
                tokio::time::advance(Duration::from_secs(10)).await;
                assert!(matches!(
                    std::future::poll_fn(|cx| std::task::Poll::Ready(relay.as_mut().poll(cx)))
                        .await,
                    std::task::Poll::Ready(Ok(()))
                ));
            }
            tokio::time::resume();
        }
    }
}
