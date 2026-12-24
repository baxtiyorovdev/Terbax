//! End-to-end integration tests for interactive SSH terminal sessions across
//! `app-core` (`TerminalSessionManager`, `InteractiveTerminalSession`), `ssh-core` (`russh`),
//! and `terminal-core` (`VtTerminal`).
//!
//! Verifies:
//! - Interactive PTY allocation (`xterm-256color`) & full-duplex keyboard/output roundtrip
//! - ANSI escape sequences, colors, and OSC title updates over live SSH channels
//! - Remote PTY resize (`window-change`) propagation
//! - Large streaming output batching and bounded scrollback enforcement
//! - Abrupt disconnect during active output without panics or data corruption + clean reconnect
//! - Automatic reconnection after a lost connection, and its limits

use app_core::{
    AppController, AppServices, InteractiveTerminalSession, MobileLifecycleCoordinator,
    TerminalNotifyFn, TerminalSessionId, TerminalSessionManager, TerminalSessionStatus,
};
use crypto::SecretBytes;
use platform::{
    AppDirectories, InMemorySecretStore, NetworkConnectivity, NetworkTransport, PlatformContext,
    PlatformKind,
};
use russh::keys::PrivateKey;
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec, Disconnect, MethodKind, MethodSet, Pty};
use ssh_core::{
    AuthCredentials, HostKeyDecision, HostKeyPromptHandler, HostKeyVerificationRequest,
};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use storage::SqliteStorage;
use terminal_core::{
    KeyModifiers, MouseAction, MouseButton, MouseEvent, TerminalKey, TerminalKeyAction,
    TerminalSize,
};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

// ---------------------------------------------------------------------------
// In-process interactive PTY SSH test server
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct TerminalServerTelemetry {
    pty_requests: Vec<(String, u32, u32)>,
    window_changes: Vec<(u32, u32)>,
    received_bytes: Vec<u8>,
    shell_count: usize,
}

#[derive(Clone)]
struct TerminalTestServer {
    passwords: HashMap<String, String>,
    telemetry: Arc<StdMutex<TerminalServerTelemetry>>,
    disconnect_mid_stream: Arc<AtomicBool>,
    /// How many of the next connections break when they ask for a shell.
    drops_before_shell: Arc<AtomicUsize>,
}

struct TerminalTestHandler {
    state: TerminalTestServer,
    line_buf: Vec<u8>,
}

impl russh::server::Server for TerminalTestServer {
    type Handler = TerminalTestHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TerminalTestHandler {
            state: self.clone(),
            line_buf: Vec::new(),
        }
    }

    fn handle_session_error(&mut self, _error: <Self::Handler as russh::server::Handler>::Error) {}
}

impl russh::server::Handler for TerminalTestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self
            .state
            .passwords
            .get(user)
            .is_some_and(|expected| expected == password)
        {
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
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let drops = &self.state.drops_before_shell;
        if drops.load(Ordering::Acquire) > 0 {
            drops.fetch_sub(1, Ordering::AcqRel);
            return Err(russh::Error::Disconnect);
        }
        Ok(true)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut t) = self.state.telemetry.lock() {
            t.pty_requests
                .push((term.to_owned(), col_width, row_height));
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut t) = self.state.telemetry.lock() {
            t.window_changes.push((col_width, row_height));
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let shell_num = {
            let mut t = self.state.telemetry.lock().unwrap();
            t.shell_count += 1;
            t.shell_count
        };
        session.channel_success(channel)?;
        // Send OSC 2 title + ANSI colored greeting prompt
        let banner =
            format!("\x1b]2;terbax-test-shell-{shell_num}\x07\x1b[1;32mterbax@test\x1b[0m:~$ ");
        session.data(channel, CryptoVec::from_slice(banner.as_bytes()))?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut t) = self.state.telemetry.lock() {
            t.received_bytes.extend_from_slice(data);
        }

        for &b in data {
            match b {
                0x03 => {
                    // Ctrl+C -> echo ^C and fresh prompt
                    self.line_buf.clear();
                    session.data(channel, CryptoVec::from_slice(b"^C\r\nterbax@test:~$ "))?;
                }
                b'\r' | b'\n' => {
                    let cmd = String::from_utf8_lossy(&self.line_buf).trim().to_owned();
                    self.line_buf.clear();
                    session.data(channel, CryptoVec::from_slice(b"\r\n"))?;

                    match cmd.as_str() {
                        "flood" => {
                            // Stream 1,500 ANSI-colored lines in small chunks
                            for i in 0..1_500u32 {
                                let line = format!(
                                    "\x1b[38;2;56;189;248mstream-line-{i:04}\x1b[0m payload\r\n"
                                );
                                session.data(channel, CryptoVec::from_slice(line.as_bytes()))?;
                                if i == 400
                                    && self
                                        .state
                                        .disconnect_mid_stream
                                        .swap(false, Ordering::AcqRel)
                                {
                                    // Abruptly disconnect in the middle of streaming output!
                                    session.disconnect(
                                        Disconnect::ConnectionLost,
                                        "simulated mid-stream network drop",
                                        "en",
                                    )?;
                                    return Ok(());
                                }
                            }
                            session.data(
                                channel,
                                CryptoVec::from_slice(b"FLOOD-DONE\r\nterbax@test:~$ "),
                            )?;
                        }
                        "drop" => {
                            session.disconnect(Disconnect::ConnectionLost, "network drop", "en")?;
                            return Ok(());
                        }
                        "mouse" => {
                            session.data(
                                channel,
                                CryptoVec::from_slice(b"\x1b[?1049h\x1b[?1000;1006hMOUSE-ON"),
                            )?;
                        }
                        "exit" => {
                            session.exit_status_request(channel, 0)?;
                            session.eof(channel)?;
                            session.close(channel)?;
                        }
                        other => {
                            let reply = format!("\x1b[33mran:\x1b[0m {other}\r\nterbax@test:~$ ");
                            session.data(channel, CryptoVec::from_slice(reply.as_bytes()))?;
                        }
                    }
                }
                _ => {
                    self.line_buf.push(b);
                }
            }
        }
        Ok(())
    }
}

struct RunningServer {
    addr: SocketAddr,
    telemetry: Arc<StdMutex<TerminalServerTelemetry>>,
    disconnect_mid_stream: Arc<AtomicBool>,
    config: Arc<russh::server::Config>,
    server: TerminalTestServer,
    task: JoinHandle<()>,
}

impl RunningServer {
    /// Refuses new connections. The open ones stay.
    async fn stop_listening(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }

    async fn listen_again(&mut self) {
        let listener = TcpListener::bind(self.addr).await.expect("bind again");
        self.task = serve(listener, Arc::clone(&self.config), self.server.clone());
    }
}

fn serve(
    listener: TcpListener,
    config: Arc<russh::server::Config>,
    mut server: TerminalTestServer,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((socket, peer_addr)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&config);
            let handler = server.new_client(Some(peer_addr));
            tokio::spawn(async move {
                let _ = russh::server::run_stream(cfg, socket, handler).await;
            });
        }
    })
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_terminal_server(password: &str) -> RunningServer {
    let server_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        russh::keys::ssh_key::Algorithm::Ed25519,
    )
    .expect("generate server host key");

    let mut config = russh::server::Config::default();
    config.keys.push(server_key);
    config.auth_rejection_time = Duration::from_millis(20);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback ssh test listener");
    let addr = listener.local_addr().expect("local addr");

    let telemetry = Arc::new(StdMutex::new(TerminalServerTelemetry::default()));
    let disconnect_mid_stream = Arc::new(AtomicBool::new(false));
    let mut passwords = HashMap::new();
    passwords.insert("dev".to_owned(), password.to_owned());

    let server = TerminalTestServer {
        passwords,
        telemetry: Arc::clone(&telemetry),
        disconnect_mid_stream: Arc::clone(&disconnect_mid_stream),
        drops_before_shell: Arc::default(),
    };

    let task = serve(listener, Arc::clone(&config), server.clone());

    RunningServer {
        addr,
        telemetry,
        disconnect_mid_stream,
        config,
        server,
        task,
    }
}

#[derive(Debug)]
struct AutoTrustHostKeyHandler;

impl HostKeyPromptHandler for AutoTrustHostKeyHandler {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        Box::pin(async { HostKeyDecision::TrustAndRemember })
    }
}

fn build_test_controller() -> AppController {
    let platform = PlatformContext::new(
        PlatformKind::DesktopWindows,
        AppDirectories {
            config_dir: PathBuf::from("/tmp/terbax-term-test/config"),
            data_dir: PathBuf::from("/tmp/terbax-term-test/data"),
            cache_dir: PathBuf::from("/tmp/terbax-term-test/cache"),
        },
    );
    let db = Arc::new(SqliteStorage::open_in_memory().expect("in-memory sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let services = AppServices::with_sqlite_and_keys(platform, db, secret_store, None)
        .with_host_key_prompt_handler(Arc::new(AutoTrustHostKeyHandler));
    AppController::new(services)
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, condition: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        sleep(Duration::from_millis(15)).await;
    }
    condition()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_ssh_pty_input_resize_large_output_and_disconnect_recovery() {
    let server = start_terminal_server("terbax-secret-pass").await;
    let controller = build_test_controller();

    let notify_count = Arc::new(AtomicUsize::new(0));
    let notify_counter = Arc::clone(&notify_count);
    let notify: TerminalNotifyFn = Arc::new(move |_id: &TerminalSessionId| {
        notify_counter.fetch_add(1, Ordering::AcqRel);
    });

    let mut manager = TerminalSessionManager::new(500);
    let initial_size = TerminalSize::new(80, 24).unwrap();
    let session = controller
        .open_endpoint_terminal_tab(
            &mut manager,
            "Test SSH Node".to_owned(),
            server.addr.ip().to_string(),
            server.addr.port(),
            "dev".to_owned(),
            AuthCredentials::Password(SecretBytes::from_string("terbax-secret-pass".to_owned())),
            initial_size,
            Some(notify),
        )
        .expect("open interactive SSH terminal tab");

    // 1. Wait for SSH handshake + PTY allocation + greeting banner + OSC title
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.status() == TerminalSessionStatus::Connected
                && session.visible_text().contains("terbax@test:~$")
        })
        .await,
        "terminal did not connect or render greeting; status={:?}, text={:?}",
        session.status(),
        session.visible_text()
    );

    assert_eq!(session.summary().title, "terbax-test-shell-1");
    {
        let t = server.telemetry.lock().unwrap();
        assert_eq!(t.pty_requests, vec![("xterm-256color".to_owned(), 80, 24)]);
    }

    // 2. Interactive keyboard input: command + Ctrl+C
    assert!(session.send_bytes(b"uname -a\r".to_vec()));
    assert!(
        wait_until(Duration::from_secs(3), || {
            session.visible_text().contains("ran: uname -a")
        })
        .await,
        "interactive command output did not appear: {}",
        session.visible_text()
    );

    if let TerminalKeyAction::SendBytes(ctrl_c) = session.encode_key(
        TerminalKey::Char('c'),
        KeyModifiers {
            ctrl: true,
            ..KeyModifiers::NONE
        },
    ) {
        assert_eq!(ctrl_c, vec![0x03]);
        assert!(session.send_bytes(ctrl_c));
    } else {
        panic!("Ctrl+C must encode to SendBytes([0x03])");
    }
    assert!(
        wait_until(Duration::from_secs(3), || session
            .visible_text()
            .contains("^C"))
        .await,
        "Ctrl+C echo did not appear"
    );

    // 3. Terminal resize propagates to both VtTerminal and remote SSH PTY window-change
    let resized = TerminalSize::new(110, 32).unwrap();
    session.resize(resized);
    assert_eq!(session.summary().size, resized);
    assert!(
        wait_until(Duration::from_secs(3), || {
            server
                .telemetry
                .lock()
                .unwrap()
                .window_changes
                .contains(&(110, 32))
        })
        .await,
        "remote PTY did not receive window_change_request"
    );

    // 4. Large streaming output: verify batching coalesces wakeups & scrollback stays bounded at 500
    let _ = session.take_render_update(true);
    let notifications_before = notify_count.load(Ordering::Acquire);
    assert!(session.send_bytes(b"flood\r".to_vec()));
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.visible_text().contains("FLOOD-DONE")
        })
        .await,
        "large output stream did not finish; visible:\n{}",
        session.visible_text()
    );

    let summary = session.summary();
    assert_eq!(summary.scrollback_limit, 500);
    assert_eq!(summary.scrollback_len, 500);
    assert!(session.visible_text().contains("stream-line-1499"));
    // Because output is batched and notifications are coalesced via AtomicBool until the UI drains,
    // 1,500 server data packets produce dramatically fewer UI wakeups than 1,500.
    let wakeups = notify_count.load(Ordering::Acquire) - notifications_before;
    assert!(
        wakeups < 200,
        "expected coalesced UI wakeups during 1,500-line flood, got {wakeups}"
    );

    // 5. Disconnect during active output: must NOT panic or corrupt state, and must recover via reconnect()
    server.disconnect_mid_stream.store(true, Ordering::Release);
    session.clear_terminal();
    let _ = session.take_render_update(true);
    assert!(session.send_bytes(b"flood\r".to_vec()));

    assert!(
        wait_until(Duration::from_secs(5), || !session.status().is_connected()).await,
        "session should leave Connected state after abrupt server disconnect during output"
    );

    // Output received prior to the mid-stream disconnect must remain safely readable in the buffer
    let partial_text = session.visible_text();
    assert!(
        partial_text.contains("stream-line-"),
        "expected partial output captured before disconnect to remain intact, got:\n{partial_text}"
    );

    // Reconnect on the same tab -> establishes fresh SSH connection & PTY shell #2
    session.reconnect();
    assert!(
        wait_until(Duration::from_secs(5), || {
            session.status() == TerminalSessionStatus::Connected
                && session.summary().title == "terbax-test-shell-2"
        })
        .await,
        "reconnect did not restore live shell; status={:?}, title={:?}",
        session.status(),
        session.summary().title
    );

    // Verify new PTY allocated with the resized dimensions (110x32)
    {
        let t = server.telemetry.lock().unwrap();
        assert_eq!(t.shell_count, 2);
        assert!(
            t.pty_requests
                .contains(&("xterm-256color".to_owned(), 110, 32))
        );
    }

    // Verify post-reconnect interactive command works
    assert!(session.send_bytes(b"after-reconnect\r".to_vec()));
    assert!(
        wait_until(Duration::from_secs(3), || {
            session.visible_text().contains("ran: after-reconnect")
        })
        .await,
        "post-reconnect command did not run"
    );

    // Cleanly close tab
    manager.close_all();
    assert!(manager.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mouse_input_reaches_the_program_and_ends_with_the_connection() {
    let server = start_terminal_server("terbax-secret-pass").await;
    let controller = build_test_controller();
    let mut manager = TerminalSessionManager::new(500);
    let session = controller
        .open_endpoint_terminal_tab(
            &mut manager,
            "Mouse".to_owned(),
            server.addr.ip().to_string(),
            server.addr.port(),
            "dev".to_owned(),
            AuthCredentials::Password(SecretBytes::from_string("terbax-secret-pass".to_owned())),
            TerminalSize::new(80, 24).unwrap(),
            None,
        )
        .expect("open terminal tab");
    let prompt = |title: &str| {
        session.status() == TerminalSessionStatus::Connected && session.summary().title == title
    };
    let received = |bytes: &[u8]| {
        let telemetry = server.telemetry.lock().unwrap();
        telemetry
            .received_bytes
            .windows(bytes.len())
            .any(|window| window == bytes)
    };
    let click = MouseEvent {
        action: MouseAction::Press(MouseButton::Left),
        col: 9,
        row: 4,
        modifiers: KeyModifiers::NONE,
    };
    assert!(wait_until(Duration::from_secs(5), || prompt("terbax-test-shell-1")).await);

    // A plain shell gets neither clicks nor wheel steps.
    assert!(!session.mouse_reporting());
    assert!(!session.send_mouse(click));
    session.scroll_at(3, 0, 0, KeyModifiers::NONE);

    assert!(session.send_bytes(b"mouse\r".to_vec()));
    assert!(wait_until(Duration::from_secs(3), || session.mouse_reporting()).await);
    assert!(session.send_mouse(click));
    session.scroll_at(-3, 9, 4, KeyModifiers::NONE);
    assert!(
        wait_until(Duration::from_secs(3), || received(
            b"mouse\r\x1b[<0;10;5M\x1b[<65;10;5M"
        ))
        .await,
        "the click and the wheel step did not arrive"
    );

    // Shift keeps the wheel for the local history.
    let shift = KeyModifiers {
        shift: true,
        ..KeyModifiers::NONE
    };
    session.scroll_at(3, 9, 4, shift);

    // The connection ends without the program turning the mouse off.
    session.disconnect();
    assert!(wait_until(Duration::from_secs(5), || !session.status().is_connected()).await);
    assert!(!session.mouse_reporting());
    assert!(!session.send_mouse(click));

    session.reconnect();
    assert!(wait_until(Duration::from_secs(5), || prompt("terbax-test-shell-2")).await);
    assert!(
        !session.mouse_reporting(),
        "the new shell must not get mouse reports"
    );
    assert!(!session.visible_text().contains("MOUSE-ON"));
    assert!(!received(b"\x1b[<64"));

    manager.close_all();
}

/// Opens a tab that reconnects by itself and waits for its shell.
async fn open_restoring_tab(
    server: &RunningServer,
    manager: &mut TerminalSessionManager,
) -> Arc<InteractiveTerminalSession> {
    manager.set_auto_reconnect(true);
    let session = build_test_controller()
        .open_endpoint_terminal_tab(
            manager,
            "Restore".to_owned(),
            server.addr.ip().to_string(),
            server.addr.port(),
            "dev".to_owned(),
            AuthCredentials::Password(SecretBytes::from_string("terbax-secret-pass".to_owned())),
            TerminalSize::new(80, 24).unwrap(),
            None,
        )
        .expect("open terminal tab");
    assert!(connected_to_shell(&session, 1).await);
    session
}

async fn connected_to_shell(session: &InteractiveTerminalSession, number: u32) -> bool {
    let title = format!("terbax-test-shell-{number}");
    wait_until(Duration::from_secs(8), || {
        session.status() == TerminalSessionStatus::Connected && session.summary().title == title
    })
    .await
}

fn is_reconnecting(session: &InteractiveTerminalSession) -> bool {
    matches!(session.status(), TerminalSessionStatus::Reconnecting(_))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_is_restored_but_a_finished_shell_is_not() {
    let server = start_terminal_server("terbax-secret-pass").await;
    let mut manager = TerminalSessionManager::new(500);
    let session = open_restoring_tab(&server, &mut manager).await;

    session.send_bytes(b"first\rdrop\r".to_vec());
    assert!(
        connected_to_shell(&session, 2).await,
        "{:?}",
        session.status()
    );
    assert!(session.visible_text().contains("ran: first"));

    session.send_bytes(b"exit\r".to_vec());
    assert!(
        wait_until(Duration::from_secs(3), || {
            session.status() == TerminalSessionStatus::Exited(0)
        })
        .await
    );
    sleep(Duration::from_millis(300)).await;
    assert_eq!(server.telemetry.lock().unwrap().shell_count, 2);
    manager.close_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_lost_again_before_the_shell_opens_is_restored() {
    let server = start_terminal_server("terbax-secret-pass").await;
    let mut manager = TerminalSessionManager::new(500);
    let session = open_restoring_tab(&server, &mut manager).await;
    let drops = &server.server.drops_before_shell;

    drops.store(2, Ordering::Release);
    session.send_bytes(b"drop\r".to_vec());
    assert!(
        connected_to_shell(&session, 2).await,
        "{:?}",
        session.status()
    );

    // It is not repeated forever.
    drops.store(usize::MAX, Ordering::Release);
    session.send_bytes(b"drop\r".to_vec());
    assert!(
        wait_until(Duration::from_secs(5), || matches!(
            session.status(),
            TerminalSessionStatus::Error(_)
        ))
        .await
    );
    let left = drops.load(Ordering::Acquire);
    sleep(Duration::from_millis(500)).await;
    assert_eq!(drops.load(Ordering::Acquire), left);
    manager.close_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_drops_every_session_is_not_called_forever() {
    let server = start_terminal_server("terbax-secret-pass").await;
    let mut manager = TerminalSessionManager::new(500);
    let session = open_restoring_tab(&server, &mut manager).await;

    for shell in 2..=4 {
        session.send_bytes(b"drop\r".to_vec());
        assert!(connected_to_shell(&session, shell).await, "shell {shell}");
    }
    session.send_bytes(b"drop\r".to_vec());
    assert!(
        wait_until(Duration::from_secs(3), || matches!(
            session.status(),
            TerminalSessionStatus::Error(_)
        ))
        .await
    );

    // The user can start over.
    session.reconnect();
    assert!(connected_to_shell(&session, 5).await);
    session.send_bytes(b"drop\r".to_vec());
    assert!(connected_to_shell(&session, 6).await);
    manager.close_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_for_the_server_can_be_cut_short_or_stopped() {
    let mut server = start_terminal_server("terbax-secret-pass").await;
    let mut manager = TerminalSessionManager::new(500);
    let session = open_restoring_tab(&server, &mut manager).await;

    // Nobody listens on the port any more.
    server.stop_listening().await;
    session.send_bytes(b"drop\r".to_vec());
    let third_attempt = || match session.status() {
        TerminalSessionStatus::Reconnecting(attempt) => attempt >= 3,
        _ => false,
    };
    assert!(wait_until(Duration::from_secs(8), third_attempt).await);

    // Input must not reach the next shell.
    session.send_bytes(b"typed-blindly\r".to_vec());

    // The next attempt is seconds away, but the user does not want to wait.
    server.listen_again().await;
    session.reconnect();
    assert!(connected_to_shell(&session, 2).await);
    session.send_bytes(b"seen\r".to_vec());
    assert!(
        wait_until(Duration::from_secs(3), || session
            .visible_text()
            .contains("ran: seen"))
        .await
    );
    assert!(!session.visible_text().contains("typed-blindly"));

    server.stop_listening().await;
    session.send_bytes(b"drop\r".to_vec());
    assert!(wait_until(Duration::from_secs(3), || is_reconnecting(&session)).await);
    session.disconnect();
    assert!(
        wait_until(Duration::from_secs(3), || {
            session.status() == TerminalSessionStatus::Disconnected
        })
        .await
    );
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(session.status(), TerminalSessionStatus::Disconnected);
    manager.close_all();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mobile_sessions_return_with_the_network() {
    let server = start_terminal_server("terbax-secret-pass").await;
    let mut manager = TerminalSessionManager::new(500);
    let session = open_restoring_tab(&server, &mut manager).await;
    let mut lifecycle = MobileLifecycleCoordinator::default();
    let online = NetworkConnectivity::Online {
        transport: NetworkTransport::Wifi,
        metered: false,
    };

    lifecycle.handle_network_change(NetworkConnectivity::Offline, &mut manager);
    sleep(Duration::from_millis(300)).await;
    assert!(matches!(
        session.status(),
        TerminalSessionStatus::Interrupted(_)
    ));
    let report = lifecycle.handle_network_change(online, &mut manager);
    assert_eq!(
        report.user_notice.as_deref(),
        Some("Back online (Wi-Fi). Reconnecting 1 session(s).")
    );
    assert!(connected_to_shell(&session, 2).await);

    // Without the option the user decides.
    manager.set_auto_reconnect(false);
    lifecycle.handle_network_change(NetworkConnectivity::Offline, &mut manager);
    lifecycle.handle_network_change(online, &mut manager);
    sleep(Duration::from_millis(300)).await;
    assert!(matches!(
        session.status(),
        TerminalSessionStatus::Interrupted(_)
    ));
    manager.close_all();
}
