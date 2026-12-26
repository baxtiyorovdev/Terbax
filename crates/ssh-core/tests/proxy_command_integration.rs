//! End-to-end integration tests for OpenSSH-style `ProxyCommand` transports in `ssh-core`.
//!
//! This test binary doubles as a tiny, cross-platform TCP-to-stdio relay when invoked
//! with `--relay <host> <port>` (or `--fail <message>` for stderr error-reporting tests),
//! so `ProxyCommand` executes through the real OS shell (`cmd.exe` on Windows, `/bin/sh`
//! on Unix) with zero external tool dependencies.

use crypto::SecretBytes;
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use ssh_core::{
    AuthCredentials, ConnectionConfig, ConnectionState, HostKeyDecision, HostKeyPromptHandler,
    HostKeySecurityWarning, HostKeyVerificationRequest, HostKeyVerifier, JumpHost, SharedRuntime,
    SshConnectionManager, SshError,
};
use ssh_keys::generate_ed25519_keypair;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use storage::{InMemoryKnownHostsRepository, KnownHostsRepository};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const IO_TIMEOUT: Duration = Duration::from_secs(10);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--relay") {
        let host = args.get(2).expect("relay host");
        let port: u16 = args.get(3).expect("relay port").parse().expect("port u16");
        run_tcp_stdio_relay(host, port);
        return;
    }
    if args.get(1).map(String::as_str) == Some("--fail") {
        let msg = args
            .get(2)
            .map(String::as_str)
            .unwrap_or("simulated proxy failure");
        eprintln!("{msg}");
        std::process::exit(42);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async {
        test_direct_ssh_and_subsystem_over_proxy_command().await;
        test_proxy_command_failure_reports_stderr().await;
        test_jump_host_first_hop_uses_proxy_command().await;
        test_proxy_command_and_jump_hosts_rejected_together().await;
    });
    println!("proxy_command_integration: all 4 tests passed");
}

/// Simple synchronous TCP <-> stdin/stdout relay mimicking `nc <host> <port>`.
fn run_tcp_stdio_relay(host: &str, port: u16) {
    let stream = match StdTcpStream::connect((host, port)) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("relay connect failed for {host}:{port}: {err}");
            std::process::exit(1);
        }
    };
    let _ = stream.set_nodelay(true);
    let mut reader = stream.try_clone().expect("clone tcp");
    let mut writer = stream;

    let t1 = std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let mut buf = [0u8; 8192];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            }
        }
        let _ = writer.shutdown(std::net::Shutdown::Write);
    });

    let mut stdout = io::stdout().lock();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = stdout.flush();
            }
        }
    }
    drop(stdout);
    let _ = t1.join();
}

fn current_exe_quoted() -> String {
    let exe = std::env::current_exe().expect("current_exe");
    format!("\"{}\"", exe.display())
}

// ---------------------------------------------------------------------------
// In-process SSH test server with exec, direct-tcpip, and echo subsystem
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ServerState {
    passwords: HashMap<String, String>,
    direct_tcpip_targets: Arc<StdMutex<Vec<(String, u32)>>>,
}

struct Handler {
    state: ServerState,
    user: Option<String>,
    subsystem_channels: HashMap<ChannelId, bool>,
}

impl russh::server::Server for ServerState {
    type Handler = Handler;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Handler {
        Handler {
            state: self.clone(),
            user: None,
            subsystem_channels: HashMap::new(),
        }
    }

    fn handle_session_error(&mut self, _error: russh::Error) {}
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
            .direct_tcpip_targets
            .lock()
            .unwrap()
            .push((host_to_connect.to_owned(), port_to_connect));
        let Ok(port) = u16::try_from(port_to_connect) else {
            return Ok(());
        };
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

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_owned();
        session.channel_success(channel)?;
        let out = format!(
            "user={}:cmd={cmd}\n",
            self.user.as_deref().unwrap_or("unknown")
        );
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            self.subsystem_channels.insert(channel, true);
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.subsystem_channels.contains_key(&channel) {
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }
}

struct TestServer {
    addr: SocketAddr,
    direct_tcpip_targets: Arc<StdMutex<Vec<(String, u32)>>>,
    shutdown: Option<russh::server::RunningServerHandle>,
    task: Option<JoinHandle<()>>,
}

impl TestServer {
    async fn start(users: &[(&str, &str)]) -> Self {
        let generated = generate_ed25519_keypair("proxy-test-server", None).unwrap();
        let key: PrivateKey =
            russh::keys::decode_secret_key(generated.stored_pem.as_str().unwrap(), None).unwrap();
        let state = ServerState {
            passwords: users
                .iter()
                .map(|(u, p)| ((*u).to_owned(), (*p).to_owned()))
                .collect(),
            direct_tcpip_targets: Arc::new(StdMutex::new(Vec::new())),
        };
        let direct_tcpip_targets = Arc::clone(&state.direct_tcpip_targets);
        let config = Arc::new(russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            methods: MethodSet::from(&[MethodKind::Password][..]),
            keys: vec![key],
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
            direct_tcpip_targets,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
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

#[derive(Default)]
struct RecordingPrompt {
    seen: StdMutex<Vec<(String, u16)>>,
}

impl fmt::Debug for RecordingPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingPrompt").finish_non_exhaustive()
    }
}

impl HostKeyPromptHandler for RecordingPrompt {
    fn verify_unknown_host(
        &self,
        request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        self.seen
            .lock()
            .unwrap()
            .push((request.host_info.hostname.clone(), request.host_info.port));
        Box::pin(async { HostKeyDecision::TrustAndRemember })
    }

    fn notify_changed_host_key(&self, _warning: HostKeySecurityWarning) {}
}

fn build_manager(
    prompt: Arc<RecordingPrompt>,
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

async fn test_direct_ssh_and_subsystem_over_proxy_command() {
    let server = TestServer::start(&[("alice", "pw-alice")]).await;
    let prompt = Arc::new(RecordingPrompt::default());
    let (manager, _known) = build_manager(Arc::clone(&prompt));

    // Exercise token expansion (%h, %p, %r, %%) with quoted executable path.
    let proxy_cmd = format!("{} --relay %h %p", current_exe_quoted());
    let config = ConnectionConfig::new("127.0.0.1", server.port(), "alice")
        .with_connect_timeout(IO_TIMEOUT)
        .with_proxy_command(Some(proxy_cmd.clone()));

    let session = manager
        .connect_with_credentials(config, password("pw-alice"))
        .await
        .expect("SSH connect over ProxyCommand succeeds");

    assert_eq!(session.state(), ConnectionState::Connected);
    assert_eq!(
        session.info().proxy_command.as_deref(),
        Some(proxy_cmd.as_str())
    );
    assert_eq!(
        *prompt.seen.lock().unwrap(),
        vec![("127.0.0.1".to_owned(), server.port())]
    );

    // Run exec command over the ProxyCommand-backed SSH session.
    let out = session
        .exec_command("ping", Some(IO_TIMEOUT))
        .await
        .expect("exec over proxy command");
    assert_eq!(out.stdout_lossy(), "user=alice:cmd=ping\n");
    assert_eq!(out.exit_status, Some(0));

    // Open an `sftp` subsystem stream multiplexed over the same ProxyCommand-backed SSH session.
    let mut sftp_stream = session
        .open_subsystem_stream("sftp", Some(IO_TIMEOUT))
        .await
        .expect("open sftp subsystem over ProxyCommand session");
    sftp_stream.write_all(b"sftp-over-proxy").await.unwrap();
    let mut reply = [0u8; 15];
    timeout(IO_TIMEOUT, sftp_stream.read_exact(&mut reply))
        .await
        .expect("subsystem read timeout")
        .expect("subsystem read");
    assert_eq!(&reply, b"sftp-over-proxy");
    drop(sftp_stream);

    // Also prove traffic genuinely goes through ProxyCommand (not direct TCP) by using a
    // non-routable logical hostname while ProxyCommand routes directly to our local test server.
    let proxy_redirect = format!(
        "{} --relay 127.0.0.1 {}",
        current_exe_quoted(),
        server.port()
    );
    let redirected = manager
        .connect_with_credentials(
            ConnectionConfig::new("nonexistent.invalid", 2222, "alice")
                .with_connect_timeout(IO_TIMEOUT)
                .with_proxy_command(Some(proxy_redirect)),
            password("pw-alice"),
        )
        .await
        .expect("logical hostname routed exclusively through ProxyCommand");
    assert_eq!(redirected.state(), ConnectionState::Connected);
    assert!(
        prompt
            .seen
            .lock()
            .unwrap()
            .contains(&("nonexistent.invalid".to_owned(), 2222))
    );

    manager.disconnect_session(session.id()).await.unwrap();
    manager.disconnect_session(redirected.id()).await.unwrap();
}

async fn test_proxy_command_failure_reports_stderr() {
    let prompt = Arc::new(RecordingPrompt::default());
    let (manager, _) = build_manager(prompt);

    let fail_cmd = format!("{} --fail proxy-auth-denied", current_exe_quoted());
    let err = manager
        .connect_with_credentials(
            ConnectionConfig::new("example.invalid", 22, "alice")
                .with_connect_timeout(IO_TIMEOUT)
                .with_proxy_command(Some(fail_cmd)),
            password("pw"),
        )
        .await
        .expect_err("failing ProxyCommand must fail connection");

    match &err {
        SshError::ProxyCommandFailed(msg) => {
            assert!(
                msg.contains("proxy-auth-denied"),
                "expected stderr snippet in error, got: {msg}"
            );
        }
        other => panic!("expected SshError::ProxyCommandFailed, got {other:?}"),
    }
}

async fn test_jump_host_first_hop_uses_proxy_command() {
    let bastion = TestServer::start(&[("ops", "pw-bastion")]).await;
    let target = TestServer::start(&[("bob", "pw-target")]).await;
    let prompt = Arc::new(RecordingPrompt::default());
    let (manager, _) = build_manager(Arc::clone(&prompt));

    let bastion_proxy = format!(
        "{} --relay 127.0.0.1 {}",
        current_exe_quoted(),
        bastion.port()
    );
    let config = ConnectionConfig::new("127.0.0.1", target.port(), "bob")
        .with_connect_timeout(IO_TIMEOUT)
        .with_jump_hosts(vec![
            JumpHost::new("bastion.invalid", 2222, "ops").with_proxy_command(Some(bastion_proxy)),
        ]);

    let session = manager
        .connect_with_jump_credentials(config, password("pw-target"), vec![password("pw-bastion")])
        .await
        .expect("ProxyJump through ProxyCommand-backed bastion succeeds");

    let out = session
        .exec_command("hello", Some(IO_TIMEOUT))
        .await
        .expect("exec on target");
    assert_eq!(out.stdout_lossy(), "user=bob:cmd=hello\n");
    assert_eq!(
        *bastion.direct_tcpip_targets.lock().unwrap(),
        vec![("127.0.0.1".to_owned(), u32::from(target.port()))]
    );

    manager.disconnect_session(session.id()).await.unwrap();
}

async fn test_proxy_command_and_jump_hosts_rejected_together() {
    let prompt = Arc::new(RecordingPrompt::default());
    let (manager, _) = build_manager(prompt);

    let config = ConnectionConfig::new("target.internal", 22, "bob")
        .with_proxy_command(Some("nc %h %p".to_owned()))
        .with_jump_hosts(vec![JumpHost::new("bastion.internal", 22, "ops")]);

    let err = manager
        .connect_with_jump_credentials(config, password("pw"), vec![password("pw")])
        .await
        .expect_err("combining proxy_command and jump_hosts on the same host must fail");
    assert!(matches!(err, SshError::InvalidTarget(_)), "{err:?}");
}
