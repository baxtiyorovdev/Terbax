//! Integration tests for Phase 10 SSH features: local / remote / SOCKS5 port forwarding,
//! port-conflict detection, ProxyJump chains (with per-hop host key verification and
//! per-hop errors), cancellation, and connection options (compression, terminal type).
//!
//! Every server runs in-process on `127.0.0.1` using `russh`'s server API.

use crypto::SecretBytes;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::getrandom::SysRng;
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, HashAlg};
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use ssh_core::{
    AuthCredentials, CompressionPreference, ConnectionConfig, ConnectionState, ForwardKind,
    ForwardSpec, ForwardState, HostKeyDecision, HostKeyPromptHandler, HostKeySecurityWarning,
    HostKeyVerificationRequest, HostKeyVerifier, JumpHost, PtyConfig, SharedRuntime, ShellEvent,
    SshConnectionManager, SshError, format_host_pattern,
};
use ssh_keys::generate_ed25519_keypair;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use storage::{InMemoryKnownHostsRepository, KnownHostRecord, KnownHostsRepository};
use terminal_core::TerminalSize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// In-process SSH server supporting direct-tcpip and tcpip-forward
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Telemetry {
    direct_tcpip_targets: Vec<(String, u32)>,
    remote_forward_requests: Vec<(String, u32)>,
    cancelled_remote_forwards: Vec<(String, u32)>,
    pty_terms: Vec<String>,
    env_vars: Vec<(String, String)>,
    active_connections: usize,
}

#[derive(Clone)]
struct ServerState {
    passwords: HashMap<String, String>,
    telemetry: Arc<StdMutex<Telemetry>>,
    listeners: Arc<StdMutex<HashMap<u32, JoinHandle<()>>>>,
}

struct Handler {
    state: ServerState,
    user: Option<String>,
}

impl russh::server::Server for ServerState {
    type Handler = Handler;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Handler {
        self.telemetry.lock().unwrap().active_connections += 1;
        Handler {
            state: self.clone(),
            user: None,
        }
    }

    fn handle_session_error(&mut self, _error: russh::Error) {}
}

impl Drop for Handler {
    fn drop(&mut self) {
        let mut t = self.state.telemetry.lock().unwrap();
        t.active_connections = t.active_connections.saturating_sub(1);
    }
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self
            .state
            .passwords
            .get(user)
            .is_some_and(|p| p == password)
        {
            self.user = Some(user.to_owned());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state
            .telemetry
            .lock()
            .unwrap()
            .direct_tcpip_targets
            .push((host_to_connect.to_owned(), port_to_connect));
        let Ok(port) = u16::try_from(port_to_connect) else {
            return Ok(());
        };
        // Connect synchronously so unreachable targets are refused like OpenSSH does.
        let Ok(Ok(mut tcp)) = timeout(
            IO_TIMEOUT,
            TcpStream::connect((host_to_connect.to_owned(), port)),
        )
        .await
        else {
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = copy_bidirectional(&mut stream, &mut tcp).await;
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.state
            .telemetry
            .lock()
            .unwrap()
            .remote_forward_requests
            .push((address.to_owned(), *port));
        let Ok(requested) = u16::try_from(*port) else {
            return Ok(false);
        };
        let Ok(listener) = TcpListener::bind(("127.0.0.1", requested)).await else {
            return Ok(false);
        };
        let bound = u32::from(listener.local_addr().unwrap().port());
        *port = bound;
        let handle = session.handle();
        let address = address.to_owned();
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, peer)) = listener.accept().await {
                let handle = handle.clone();
                let address = address.clone();
                tokio::spawn(async move {
                    if let Ok(channel) = handle
                        .channel_open_forwarded_tcpip(
                            address,
                            bound,
                            peer.ip().to_string(),
                            u32::from(peer.port()),
                        )
                        .await
                    {
                        let mut stream = channel.into_stream();
                        let _ = copy_bidirectional(&mut stream, &mut tcp).await;
                    }
                });
            }
        });
        self.state.listeners.lock().unwrap().insert(bound, task);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.state
            .telemetry
            .lock()
            .unwrap()
            .cancelled_remote_forwards
            .push((address.to_owned(), port));
        if let Some(task) = self.state.listeners.lock().unwrap().remove(&port) {
            task.abort();
        }
        Ok(true)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state
            .telemetry
            .lock()
            .unwrap()
            .pty_terms
            .push(term.to_owned());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        _channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state
            .telemetry
            .lock()
            .unwrap()
            .env_vars
            .push((variable_name.to_owned(), variable_value.to_owned()));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, &b"ready\n"[..])?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_owned();
        session.channel_success(channel)?;
        let out = if cmd == "whoami" {
            format!("{}\n", self.user.as_deref().unwrap_or("unknown"))
        } else if let Some(rest) = cmd.strip_prefix("echo ") {
            format!("{rest}\n")
        } else {
            format!("unknown: {cmd}\n")
        };
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

struct TestServer {
    addr: SocketAddr,
    fingerprint: String,
    telemetry: Arc<StdMutex<Telemetry>>,
    shutdown: Option<russh::server::RunningServerHandle>,
    task: Option<JoinHandle<()>>,
}

impl TestServer {
    async fn start(users: &[(&str, &str)]) -> Self {
        let generated = generate_ed25519_keypair("test-server", None).unwrap();
        let key: PrivateKey =
            russh::keys::decode_secret_key(generated.stored_pem.as_str().unwrap(), None).unwrap();
        Self::start_with_keys(users, vec![key]).await
    }

    /// `fingerprint` is that of the first key.
    async fn start_with_keys(users: &[(&str, &str)], keys: Vec<PrivateKey>) -> Self {
        Self::start_with(users, keys, russh::Preferred::default()).await
    }

    async fn start_with(
        users: &[(&str, &str)],
        keys: Vec<PrivateKey>,
        preferred: russh::Preferred,
    ) -> Self {
        let key = &keys[0];
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let state = ServerState {
            passwords: users
                .iter()
                .map(|(u, p)| ((*u).to_owned(), (*p).to_owned()))
                .collect(),
            telemetry: Arc::new(StdMutex::new(Telemetry::default())),
            listeners: Arc::new(StdMutex::new(HashMap::new())),
        };
        let telemetry = Arc::clone(&state.telemetry);
        let config = Arc::new(russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            methods: MethodSet::from(&[MethodKind::Password][..]),
            keys,
            preferred,
            ..russh::server::Config::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = state;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let running = server.run_on_socket(config, &listener);
            let _ = tx.send(running.handle());
            let _ = running.await;
        });
        let shutdown = rx.await.unwrap();
        Self {
            addr,
            fingerprint,
            telemetry,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn active_connections(&self) -> usize {
        self.telemetry.lock().unwrap().active_connections
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(h) = self.shutdown.take() {
            h.shutdown("test done".to_owned());
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Plain TCP echo server standing in for a service behind the tunnel.
async fn start_echo_server() -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, task)
}

async fn roundtrip(stream: &mut TcpStream, payload: &[u8]) -> Vec<u8> {
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("echo reply in time")
        .expect("read echo reply");
    buf
}

/// Prompt handler that counts prompts and trusts (or hangs, for cancellation tests).
struct CountingPrompt {
    prompts: AtomicUsize,
    hang: bool,
    delay: Duration,
    seen_hosts: StdMutex<Vec<String>>,
}

impl CountingPrompt {
    fn trusting() -> Arc<Self> {
        Arc::new(Self {
            prompts: AtomicUsize::new(0),
            hang: false,
            delay: Duration::ZERO,
            seen_hosts: StdMutex::new(Vec::new()),
        })
    }

    /// Trusts the key after `delay`, like a user comparing the fingerprint.
    fn slow(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            prompts: AtomicUsize::new(0),
            hang: false,
            delay,
            seen_hosts: StdMutex::new(Vec::new()),
        })
    }

    fn hanging() -> Arc<Self> {
        Arc::new(Self {
            prompts: AtomicUsize::new(0),
            hang: true,
            delay: Duration::ZERO,
            seen_hosts: StdMutex::new(Vec::new()),
        })
    }

    fn count(&self) -> usize {
        self.prompts.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for CountingPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingPrompt").finish_non_exhaustive()
    }
}

impl HostKeyPromptHandler for CountingPrompt {
    fn verify_unknown_host(
        &self,
        request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        self.prompts.fetch_add(1, Ordering::SeqCst);
        self.seen_hosts.lock().unwrap().push(format!("{request:?}"));
        let hang = self.hang;
        let delay = self.delay;
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(delay).await;
            HostKeyDecision::TrustAndRemember
        })
    }

    fn notify_changed_host_key(&self, _warning: HostKeySecurityWarning) {}
}

fn manager_with(
    prompt: Arc<CountingPrompt>,
) -> (SshConnectionManager, Arc<InMemoryKnownHostsRepository>) {
    let known = Arc::new(InMemoryKnownHostsRepository::new());
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().unwrap(),
        Arc::new(HostKeyVerifier::new(
            Arc::clone(&known) as Arc<dyn KnownHostsRepository>,
            prompt,
        )),
        None,
    );
    (manager, known)
}

fn password(p: &str) -> AuthCredentials {
    AuthCredentials::Password(SecretBytes::from_string(p.to_owned()))
}

async fn connect_direct(
    manager: &SshConnectionManager,
    server: &TestServer,
) -> Arc<ssh_core::SshSession> {
    manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", server.port(), "alice"),
            password("pw-alice"),
        )
        .await
        .expect("connect")
}

// ---------------------------------------------------------------------------
// Port forwarding
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_forward_tunnels_tcp_and_releases_port_on_stop() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (echo_port, _echo) = start_echo_server().await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let session = connect_direct(&manager, &server).await;

    let status = session
        .start_forward(ForwardSpec::local(0, "127.0.0.1", echo_port))
        .await
        .expect("start local forward");
    assert_eq!(status.state, ForwardState::Active);
    assert_eq!(status.spec.kind, ForwardKind::Local);
    assert_ne!(status.bound_port, 0, "ephemeral port resolved");
    let port = status.bound_port;

    // Two concurrent tunnelled connections.
    let mut a = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut b = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(roundtrip(&mut a, b"hello-a").await, b"hello-a");
    assert_eq!(roundtrip(&mut b, b"hello-b").await, b"hello-b");
    assert!(
        server
            .telemetry
            .lock()
            .unwrap()
            .direct_tcpip_targets
            .contains(&("127.0.0.1".to_owned(), u32::from(echo_port)))
    );
    let live = session.forward_status(&status.id).unwrap();
    assert_eq!(live.total_connections, 2);
    assert_eq!(live.active_connections, 2);
    assert_eq!(session.info().active_forwards, 1);
    drop(a);
    drop(b);

    // Stop releases the listener immediately; active tunnels are torn down.
    let stopped = session.stop_forward(&status.id).await.unwrap();
    assert_eq!(stopped.state, ForwardState::Stopped);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());

    // The same port can be reused right away.
    let restarted = session
        .start_forward(ForwardSpec::local(port, "127.0.0.1", echo_port))
        .await
        .expect("port reusable after stop");
    assert_eq!(restarted.bound_port, port);
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(roundtrip(&mut c, b"again").await, b"again");

    // Disconnect stops every forward.
    manager.disconnect_session(session.id()).await.unwrap();
    assert!(session.list_forwards().iter().all(|f| !f.state.is_active()));
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_forward_reports_unreachable_target_per_connection() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let session = connect_direct(&manager, &server).await;

    // Grab a port that nothing listens on.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let status = session
        .start_forward(ForwardSpec::local(0, "127.0.0.1", closed_port))
        .await
        .unwrap();
    let mut conn = TcpStream::connect(("127.0.0.1", status.bound_port))
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    let read = timeout(IO_TIMEOUT, conn.read(&mut buf)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "tunnel closed: {read:?}");

    // The listener itself stays up; the failure is recorded on the status.
    let mut status_after = session.forward_status(&status.id).unwrap();
    for _ in 0..50 {
        if status_after.rejected_connections > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        status_after = session.forward_status(&status.id).unwrap();
    }
    assert_eq!(status_after.state, ForwardState::Active);
    assert_eq!(status_after.rejected_connections, 1);
    assert!(status_after.last_error.unwrap().contains("tunnel"));
    manager.disconnect_session(session.id()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_forward_tunnels_back_to_local_target_and_cancels_on_stop() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (echo_port, _echo) = start_echo_server().await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let session = connect_direct(&manager, &server).await;

    let status = session
        .start_forward(ForwardSpec::remote(0, "127.0.0.1", echo_port))
        .await
        .expect("remote forward accepted");
    assert_eq!(status.spec.kind, ForwardKind::Remote);
    assert_ne!(status.bound_port, 0, "server-assigned port reported");
    {
        let t = server.telemetry.lock().unwrap();
        assert_eq!(
            t.remote_forward_requests,
            vec![("127.0.0.1".to_owned(), 0)],
            "loopback bind requested by default"
        );
    }

    // A client on the "server side" connects to the server's listener.
    let mut conn = TcpStream::connect(("127.0.0.1", status.bound_port))
        .await
        .unwrap();
    assert_eq!(roundtrip(&mut conn, b"reverse!").await, b"reverse!");
    drop(conn);

    let stopped = session.stop_forward(&status.id).await.unwrap();
    assert_eq!(stopped.state, ForwardState::Stopped);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        server.telemetry.lock().unwrap().cancelled_remote_forwards,
        vec![("127.0.0.1".to_owned(), u32::from(status.bound_port))]
    );
    assert!(
        TcpStream::connect(("127.0.0.1", status.bound_port))
            .await
            .is_err()
    );
    manager.disconnect_session(session.id()).await.unwrap();
}

async fn socks5_connect(proxy_port: u16, request_addr: &[u8], port: u16) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut greet = [0u8; 2];
    timeout(IO_TIMEOUT, s.read_exact(&mut greet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greet, [5, 0]);
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(request_addr);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    timeout(IO_TIMEOUT, s.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[0], 5);
    (s, reply[1])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dynamic_socks5_forward_connects_by_domain_and_ip() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (echo_port, _echo) = start_echo_server().await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let session = connect_direct(&manager, &server).await;

    let status = session
        .start_forward(ForwardSpec::dynamic(0))
        .await
        .expect("start socks");
    assert_eq!(status.spec.kind, ForwardKind::Dynamic);
    let proxy = status.bound_port;

    // Domain name destination.
    let mut domain = vec![3, 9];
    domain.extend_from_slice(b"localhost");
    let (mut s1, code) = socks5_connect(proxy, &domain, echo_port).await;
    assert_eq!(code, 0, "SOCKS CONNECT succeeded");
    assert_eq!(roundtrip(&mut s1, b"via-domain").await, b"via-domain");

    // IPv4 destination.
    let (mut s2, code) = socks5_connect(proxy, &[1, 127, 0, 0, 1], echo_port).await;
    assert_eq!(code, 0);
    assert_eq!(roundtrip(&mut s2, b"via-ipv4").await, b"via-ipv4");

    {
        let t = server.telemetry.lock().unwrap();
        assert!(
            t.direct_tcpip_targets
                .contains(&("localhost".to_owned(), u32::from(echo_port)))
        );
        assert!(
            t.direct_tcpip_targets
                .contains(&("127.0.0.1".to_owned(), u32::from(echo_port)))
        );
    }

    // Unreachable destination → SOCKS "connection refused" reply, listener survives.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let (_s3, code) = socks5_connect(proxy, &[1, 127, 0, 0, 1], closed_port).await;
    assert_eq!(code, 0x05);

    // Invalid SOCKS version is rejected without killing the proxy.
    let mut bad = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    bad.write_all(&[4, 1, 0, 80, 127, 0, 0, 1, 0])
        .await
        .unwrap();
    let mut buf = [0u8; 4];
    let read = timeout(IO_TIMEOUT, bad.read(&mut buf)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));

    let status = session.forward_status(&status.id).unwrap();
    assert_eq!(status.state, ForwardState::Active);
    assert!(status.rejected_connections >= 2);
    manager.disconnect_session(session.id()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_conflicts_and_exposure_policy_are_enforced() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (echo_port, _echo) = start_echo_server().await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let session = connect_direct(&manager, &server).await;
    let other = connect_direct(&manager, &server).await;

    let first = session
        .start_forward(ForwardSpec::local(0, "127.0.0.1", echo_port))
        .await
        .unwrap();

    // Same port from another session of the same manager → detected before binding.
    let err = other
        .start_forward(ForwardSpec::dynamic(first.bound_port))
        .await
        .unwrap_err();
    match &err {
        SshError::PortConflict { port, reason, .. } => {
            assert_eq!(*port, first.bound_port);
            assert!(reason.contains(&first.id.0), "{reason}");
        }
        other => panic!("expected PortConflict, got {other:?}"),
    }

    // Port held by an unrelated program → OS-level conflict.
    let foreign = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let foreign_port = foreign.local_addr().unwrap().port();
    let err = session
        .start_forward(ForwardSpec::local(foreign_port, "127.0.0.1", echo_port))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::PortConflict { .. }), "{err:?}");

    // Remote: server refuses to bind a port that is already taken.
    let err = session
        .start_forward(ForwardSpec::remote(foreign_port, "127.0.0.1", echo_port))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::PortConflict { .. }), "{err:?}");

    // Remote duplicate on the same session is caught locally.
    let remote = session
        .start_forward(ForwardSpec::remote(0, "127.0.0.1", echo_port))
        .await
        .unwrap();
    let err = session
        .start_forward(ForwardSpec::remote(
            remote.bound_port,
            "127.0.0.1",
            echo_port,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::PortConflict { .. }), "{err:?}");

    // Public interfaces are refused unless explicitly allowed.
    let err = session
        .start_forward(ForwardSpec::dynamic(0).with_bind_address("0.0.0.0"))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::InvalidForward(_)), "{err:?}");
    let err = session
        .start_forward(ForwardSpec::local(0, "127.0.0.1", 0))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::InvalidForward(_)), "{err:?}");

    // Stopping the first forward frees its registry slot for the other session.
    session.stop_forward(&first.id).await.unwrap();
    let moved = other
        .start_forward(ForwardSpec::dynamic(first.bound_port))
        .await
        .expect("port free after stop");
    assert_eq!(moved.bound_port, first.bound_port);

    // Forwards require a connected session.
    manager.disconnect_session(session.id()).await.unwrap();
    let err = session
        .start_forward(ForwardSpec::dynamic(0))
        .await
        .unwrap_err();
    assert_eq!(err, SshError::NotConnected);
    let err = session
        .stop_forward(&ssh_core::ForwardId("fwd-missing".to_owned()))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::ForwardNotFound(_)));
    manager.disconnect_session(other.id()).await.unwrap();
}

// ---------------------------------------------------------------------------
// Jump hosts
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connects_through_single_and_double_jump_hosts_verifying_every_hop() {
    let bastion = TestServer::start(&[("ops", "pw-bastion")]).await;
    let middle = TestServer::start(&[("relay", "pw-middle")]).await;
    let target = TestServer::start(&[("bob", "pw-target")]).await;
    let prompt = CountingPrompt::trusting();
    let (manager, known) = manager_with(Arc::clone(&prompt));

    // Single jump: client → bastion → target.
    let config = ConnectionConfig::new("127.0.0.1", target.port(), "bob")
        .with_jump_hosts(vec![JumpHost::new("127.0.0.1", bastion.port(), "ops")]);
    let session = manager
        .connect_with_jump_credentials(config, password("pw-target"), vec![password("pw-bastion")])
        .await
        .expect("connect via bastion");
    assert_eq!(session.state(), ConnectionState::Connected);
    assert_eq!(session.jump_hosts().len(), 1);
    assert_eq!(session.info().jump_hosts.len(), 1);
    let out = session
        .exec_command("whoami", Some(IO_TIMEOUT))
        .await
        .unwrap();
    assert_eq!(out.stdout_lossy(), "bob\n");
    // Both host keys were verified (prompted once each) and stored separately.
    assert_eq!(prompt.count(), 2);
    let records: HashMap<String, String> = known
        .list_known_hosts()
        .unwrap()
        .into_iter()
        .map(|r| (r.host_pattern, r.fingerprint))
        .collect();
    assert_eq!(
        records.get(&format_host_pattern("127.0.0.1", bastion.port())),
        Some(&bastion.fingerprint)
    );
    assert_eq!(
        records.get(&format_host_pattern("127.0.0.1", target.port())),
        Some(&target.fingerprint)
    );
    // The target is the verified key reported for the session.
    assert_eq!(
        session.server_host_key().unwrap().fingerprint,
        target.fingerprint
    );
    assert_eq!(
        bastion.telemetry.lock().unwrap().direct_tcpip_targets,
        vec![("127.0.0.1".to_owned(), u32::from(target.port()))]
    );

    // Forwarding works over a jumped session too.
    let (echo_port, _echo) = start_echo_server().await;
    let fwd = session
        .start_forward(ForwardSpec::local(0, "127.0.0.1", echo_port))
        .await
        .unwrap();
    let mut conn = TcpStream::connect(("127.0.0.1", fwd.bound_port))
        .await
        .unwrap();
    assert_eq!(roundtrip(&mut conn, b"jumped").await, b"jumped");
    drop(conn);

    // Disconnect tears down the bastion transport as well.
    manager.disconnect_session(session.id()).await.unwrap();
    for _ in 0..100 {
        if bastion.active_connections() == 0 && target.active_connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(bastion.active_connections(), 0);
    assert_eq!(target.active_connections(), 0);

    // Double jump: client → bastion → middle → target. Known hops are not re-prompted.
    let config = ConnectionConfig::new("127.0.0.1", target.port(), "bob").with_jump_hosts(vec![
        JumpHost::new("127.0.0.1", bastion.port(), "ops"),
        JumpHost::new("127.0.0.1", middle.port(), "relay"),
    ]);
    let session = manager
        .connect_with_jump_credentials(
            config,
            password("pw-target"),
            vec![password("pw-bastion"), password("pw-middle")],
        )
        .await
        .expect("connect via two jumps");
    assert_eq!(prompt.count(), 3, "only the new middle hop prompts");
    assert_eq!(
        middle.telemetry.lock().unwrap().direct_tcpip_targets,
        vec![("127.0.0.1".to_owned(), u32::from(target.port()))]
    );
    let out = session
        .exec_command("whoami", Some(IO_TIMEOUT))
        .await
        .unwrap();
    assert_eq!(out.stdout_lossy(), "bob\n");

    // Reconnect re-establishes the whole chain.
    session.reconnect().await.expect("reconnect via jumps");
    let out = session
        .exec_command("echo still-here", Some(IO_TIMEOUT))
        .await
        .unwrap();
    assert_eq!(out.stdout_lossy(), "still-here\n");
    manager.disconnect_session(session.id()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jump_host_errors_identify_the_failing_hop() {
    let bastion = TestServer::start(&[("ops", "pw-bastion")]).await;
    let target = TestServer::start(&[("bob", "pw-target")]).await;
    let (manager, known) = manager_with(CountingPrompt::trusting());
    let via = |hops: Vec<JumpHost>| {
        ConnectionConfig::new("127.0.0.1", target.port(), "bob").with_jump_hosts(hops)
    };
    let bastion_hop = || JumpHost::new("127.0.0.1", bastion.port(), "ops");

    // Wrong password on the jump host → hop 0.
    let err = manager
        .connect_with_jump_credentials(
            via(vec![bastion_hop()]),
            password("pw-target"),
            vec![password("wrong")],
        )
        .await
        .unwrap_err();
    match &err {
        SshError::HopFailed {
            hop,
            hop_label,
            port,
            cause,
            ..
        } => {
            assert_eq!(*hop, 0);
            assert_eq!(hop_label, "jump host 1 of 1");
            assert_eq!(*port, bastion.port());
            assert!(matches!(**cause, SshError::AuthenticationFailed(_)));
        }
        other => panic!("expected HopFailed, got {other:?}"),
    }
    assert!(err.to_string().contains("jump host 1 of 1"));

    // Wrong password on the target → target hop.
    let err = manager
        .connect_with_jump_credentials(
            via(vec![bastion_hop()]),
            password("wrong"),
            vec![password("pw-bastion")],
        )
        .await
        .unwrap_err();
    match &err {
        SshError::HopFailed { hop, hop_label, .. } => {
            assert_eq!(*hop, 1);
            assert_eq!(hop_label, "target");
        }
        other => panic!("expected HopFailed, got {other:?}"),
    }
    assert!(matches!(
        err.root_cause(),
        SshError::AuthenticationFailed(_)
    ));

    // Next hop unreachable from the bastion → attributed to the bastion.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let err = manager
        .connect_with_jump_credentials(
            ConnectionConfig::new("127.0.0.1", closed_port, "bob")
                .with_jump_hosts(vec![bastion_hop()]),
            password("pw-target"),
            vec![password("pw-bastion")],
        )
        .await
        .unwrap_err();
    match &err {
        SshError::HopFailed { hop, cause, .. } => {
            assert_eq!(*hop, 0);
            assert!(
                matches!(&**cause, SshError::ChannelFailed(m) if m.contains("could not open tunnel")),
                "{cause:?}"
            );
        }
        other => panic!("expected HopFailed, got {other:?}"),
    }

    // Jump host unreachable at TCP level → hop 0 connection refused.
    let err = manager
        .connect_with_jump_credentials(
            via(vec![JumpHost::new("127.0.0.1", closed_port, "ops")]),
            password("pw-target"),
            vec![password("pw-bastion")],
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err.root_cause(),
        SshError::ConnectionRefused { .. }
    ));

    // Changed host key on the bastion is never accepted, even mid-chain.
    let tunnels_before = bastion.telemetry.lock().unwrap().direct_tcpip_targets.len();
    known
        .remove_host(&format_host_pattern("127.0.0.1", bastion.port()))
        .unwrap();
    known
        .trust_host(KnownHostRecord {
            host_pattern: format_host_pattern("127.0.0.1", bastion.port()),
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: "SHA256:not-the-real-bastion-key".to_owned(),
        })
        .unwrap();
    let err = manager
        .connect_with_jump_credentials(
            via(vec![bastion_hop()]),
            password("pw-target"),
            vec![password("pw-bastion")],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err.root_cause(), SshError::HostKeyChanged { .. }),
        "{err:?}"
    );
    assert!(matches!(err, SshError::HopFailed { hop: 0, .. }));
    // No tunnel is ever opened through the untrusted bastion.
    assert_eq!(
        bastion.telemetry.lock().unwrap().direct_tcpip_targets.len(),
        tunnels_before
    );

    // Credential count must match the hop count.
    let err = manager
        .create_session_with_jump_credentials(
            via(vec![bastion_hop()]),
            password("pw-target"),
            Vec::new(),
        )
        .unwrap_err();
    assert!(matches!(err, SshError::InvalidTarget(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_aborts_jump_chain_during_host_key_prompt() {
    let bastion = TestServer::start(&[("ops", "pw-bastion")]).await;
    let target = TestServer::start(&[("bob", "pw-target")]).await;
    let prompt = CountingPrompt::hanging();
    let (manager, _) = manager_with(Arc::clone(&prompt));

    let session = manager
        .create_session_with_jump_credentials(
            ConnectionConfig::new("127.0.0.1", target.port(), "bob")
                .with_jump_hosts(vec![JumpHost::new("127.0.0.1", bastion.port(), "ops")]),
            password("pw-target"),
            vec![password("pw-bastion")],
        )
        .unwrap();
    let bg = Arc::clone(&session);
    let task = tokio::spawn(async move { bg.connect().await });

    // Wait until the bastion's host key prompt is pending.
    for _ in 0..200 {
        if prompt.count() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(prompt.count(), 1);
    assert!(matches!(
        session.state(),
        ConnectionState::VerifyingHostKey(_)
    ));

    manager.cancel_session(session.id()).unwrap();
    let result = timeout(IO_TIMEOUT, task)
        .await
        .expect("cancel is prompt")
        .unwrap();
    assert_eq!(result.unwrap_err(), SshError::Cancelled);
    assert!(target.telemetry.lock().unwrap().active_connections == 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn additional_host_key_does_not_look_like_a_changed_one() {
    let key = |algorithm| PrivateKey::random(&mut UnwrapErr(SysRng), algorithm).unwrap();
    let ecdsa = key(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    });
    // Ed25519 is preferred by default, but only the ECDSA key is trusted so far.
    let keys = vec![ecdsa, key(Algorithm::Ed25519)];
    let server = TestServer::start_with_keys(&[("alice", "pw-alice")], keys).await;
    let prompt = CountingPrompt::trusting();
    let (manager, known) = manager_with(Arc::clone(&prompt));
    known
        .trust_host(KnownHostRecord {
            host_pattern: format!("[127.0.0.1]:{}", server.port()),
            algorithm: "ecdsa-sha2-nistp256".to_owned(),
            fingerprint: server.fingerprint.clone(),
        })
        .unwrap();

    connect_direct(&manager, &server).await;
    assert_eq!(prompt.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_key_prompt_does_not_use_up_the_connection_timeout() {
    let bastion = TestServer::start(&[("ops", "pw-bastion")]).await;
    let target = TestServer::start(&[("bob", "pw-target")]).await;
    let prompt = CountingPrompt::slow(Duration::from_millis(2500));
    let (manager, _) = manager_with(Arc::clone(&prompt));

    let session = manager
        .create_session_with_jump_credentials(
            ConnectionConfig::new("127.0.0.1", target.port(), "bob")
                .with_connect_timeout(Duration::from_secs(2))
                .with_jump_hosts(vec![JumpHost::new("127.0.0.1", bastion.port(), "ops")]),
            password("pw-target"),
            vec![password("pw-bastion")],
        )
        .unwrap();
    session.connect().await.expect("both answers came in time");
    assert_eq!(prompt.count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_a_forward_cancels_in_flight_tunnels() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (echo_port, _echo) = start_echo_server().await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let session = connect_direct(&manager, &server).await;

    let status = session
        .start_forward(ForwardSpec::local(0, "127.0.0.1", echo_port))
        .await
        .unwrap();
    let mut conn = TcpStream::connect(("127.0.0.1", status.bound_port))
        .await
        .unwrap();
    assert_eq!(roundtrip(&mut conn, b"x").await, b"x");
    session.stop_forward(&status.id).await.unwrap();

    let mut buf = [0u8; 4];
    let read = timeout(IO_TIMEOUT, conn.read(&mut buf)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "in-flight tunnel closed");
    session.clear_inactive_forwards();
    assert!(session.list_forwards().is_empty());
    manager.disconnect_session(session.id()).await.unwrap();
}

// ---------------------------------------------------------------------------
// Connection options
// ---------------------------------------------------------------------------

/// `russh` compiles most algorithms in only on request (see the workspace `Cargo.toml`) and
/// no longer offers HMAC-SHA1 by default, so an upgrade can lock out older servers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servers_with_only_older_algorithms_stay_reachable() {
    use russh::{cipher, kex, mac};
    for (kex, cipher, mac) in [
        (kex::DH_G14_SHA256, cipher::AES_128_CTR, mac::HMAC_SHA1),
        (kex::DH_G16_SHA512, cipher::AES_256_CTR, mac::HMAC_SHA1_ETM),
        (kex::CURVE25519, cipher::AES_256_GCM, mac::HMAC_SHA256),
    ] {
        let key = PrivateKey::random(
            &mut UnwrapErr(SysRng),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let preferred = russh::Preferred {
            kex: vec![kex].into(),
            cipher: vec![cipher].into(),
            mac: vec![mac].into(),
            ..russh::Preferred::default()
        };
        let server = TestServer::start_with(&[("alice", "pw-alice")], vec![key], preferred).await;
        let (manager, _) = manager_with(CountingPrompt::trusting());
        connect_direct(&manager, &server).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compression_terminal_type_and_environment_are_applied() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let (manager, _) = manager_with(CountingPrompt::trusting());
    let config = ConnectionConfig::new("127.0.0.1", server.port(), "alice")
        .with_compression(CompressionPreference::Enabled)
        .with_terminal_type("vt100")
        .with_environment(vec![("LANG".to_owned(), "C.UTF-8".to_owned())]);
    let session = manager
        .connect_with_credentials(config.clone(), password("pw-alice"))
        .await
        .expect("connect with compression enabled");
    let out = session
        .exec_command("echo compressed", Some(IO_TIMEOUT))
        .await
        .unwrap();
    assert_eq!(out.stdout_lossy(), "compressed\n");

    let pty = PtyConfig::for_connection(session.config(), TerminalSize::new(100, 30).unwrap());
    let mut shell = session.open_interactive_shell(pty).await.unwrap();
    let first = timeout(IO_TIMEOUT, shell.recv()).await.unwrap();
    assert_eq!(first, Some(ShellEvent::Stdout(b"ready\n".to_vec())));
    {
        let t = server.telemetry.lock().unwrap();
        assert_eq!(t.pty_terms, vec!["vt100".to_owned()]);
        assert_eq!(t.env_vars, vec![("LANG".to_owned(), "C.UTF-8".to_owned())]);
    }

    // Invalid options are rejected before any network activity.
    let bad_term = config.clone().with_terminal_type("xterm; rm -rf /");
    assert!(matches!(
        manager
            .connect_with_credentials(bad_term, password("pw-alice"))
            .await,
        Err(SshError::InvalidTarget(_))
    ));
    let bad_env = config.with_environment(vec![("1BAD".to_owned(), "x".to_owned())]);
    assert!(matches!(
        manager
            .connect_with_credentials(bad_env, password("pw-alice"))
            .await,
        Err(SshError::InvalidTarget(_))
    ));
    manager.disconnect_session(session.id()).await.unwrap();
}
