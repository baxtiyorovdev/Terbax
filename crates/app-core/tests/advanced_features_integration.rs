//! Integration tests for Phase 10 features wired through `AppController`:
//!
//! - Snippet storage (create/edit/search/delete) through the controller.
//! - Snippet execution in a live SSH terminal tab: commands reach the server only when
//!   explicitly executed, destructive commands require confirmation, and a snippet edited
//!   after preview is refused.
//! - Connection profiles: jump-host planning with saved identities and per-hop host key
//!   verification, profile options applied to the session (terminal type, environment).
//! - Forwarding rules: only rules marked *auto-start* start, and they tunnel traffic.

use app_core::{
    AppController, AppError, AppServices, ForwardingRuleInput, ServerFormInput, SnippetInput,
    TerminalSessionManager, TerminalSessionStatus,
};
use crypto::SecretBytes;
use platform::{AppDirectories, InMemorySecretStore, PlatformContext, PlatformKind};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::getrandom::SysRng;
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use ssh_core::{
    AuthCredentials, ChannelInteractiveAuthHandler, ForwardState, HostKeyDecision,
    HostKeyPromptHandler, HostKeyVerificationRequest, InteractiveAuthHandler,
};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use storage::{AuthenticationMethod, EnvironmentVariable, SnippetQuery, SqliteStorage};
use terminal_core::TerminalSize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const IO_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// In-process SSH test server: password auth, PTY shell, env, direct-tcpip.
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Telemetry {
    received_bytes: Vec<u8>,
    commands: Vec<String>,
    pty_terms: Vec<String>,
    env_vars: Vec<(String, String)>,
    direct_tcpip_targets: Vec<(String, u32)>,
}

#[derive(Clone)]
struct TestServer {
    username: String,
    password: String,
    telemetry: Arc<StdMutex<Telemetry>>,
}

struct TestHandler {
    state: TestServer,
    line_buf: Vec<u8>,
    /// Channels running the emulated shell. russh also passes tunnelled
    /// (direct-tcpip) channel data to `data()`, which must be left alone.
    shell_channels: Vec<ChannelId>,
}

impl russh::server::Server for TestServer {
    type Handler = TestHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestHandler {
            state: self.clone(),
            line_buf: Vec::new(),
            shell_channels: Vec::new(),
        }
    }

    fn handle_session_error(&mut self, _error: <Self::Handler as russh::server::Handler>::Error) {}
}

impl russh::server::Handler for TestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.state.username && password == self.state.password {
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
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.state
            .telemetry
            .lock()
            .unwrap()
            .env_vars
            .push((variable_name.to_owned(), variable_value.to_owned()));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_channels.push(channel);
        session.channel_success(channel)?;
        session.data(channel, &b"test@host:~$ "[..])?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.shell_channels.contains(&channel) {
            return Ok(());
        }
        self.state
            .telemetry
            .lock()
            .unwrap()
            .received_bytes
            .extend_from_slice(data);
        for &b in data {
            if b == b'\r' || b == b'\n' {
                let cmd = String::from_utf8_lossy(&self.line_buf).trim().to_owned();
                self.line_buf.clear();
                if cmd.is_empty() {
                    continue;
                }
                self.state
                    .telemetry
                    .lock()
                    .unwrap()
                    .commands
                    .push(cmd.clone());
                let reply = format!("\r\nran: {cmd}\r\ntest@host:~$ ");
                session.data(channel, reply.into_bytes())?;
            } else {
                self.line_buf.push(b);
            }
        }
        Ok(())
    }
}

struct RunningServer {
    addr: SocketAddr,
    telemetry: Arc<StdMutex<Telemetry>>,
    task: JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_server(username: &str, password: &str) -> RunningServer {
    let key = PrivateKey::random(
        &mut UnwrapErr(SysRng),
        russh::keys::ssh_key::Algorithm::Ed25519,
    )
    .expect("server host key");
    let mut config = russh::server::Config::default();
    config.keys.push(key);
    config.auth_rejection_time = Duration::from_millis(20);
    config.auth_rejection_time_initial = Some(Duration::from_millis(0));
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let telemetry = Arc::new(StdMutex::new(Telemetry::default()));
    let mut server = TestServer {
        username: username.to_owned(),
        password: password.to_owned(),
        telemetry: Arc::clone(&telemetry),
    };
    let task = tokio::spawn(async move {
        while let Ok((socket, peer)) = listener.accept().await {
            let cfg = Arc::clone(&config);
            let handler = server.new_client(Some(peer));
            tokio::spawn(async move {
                let _ = russh::server::run_stream(cfg, socket, handler).await;
            });
        }
    });
    RunningServer {
        addr,
        telemetry,
        task,
    }
}

async fn start_echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, task)
}

/// Trusts every unknown host key and records each prompt's `host:port`.
#[derive(Debug, Default)]
struct RecordingTrustHandler {
    prompts: StdMutex<Vec<(String, u16)>>,
}

impl HostKeyPromptHandler for RecordingTrustHandler {
    fn verify_unknown_host(
        &self,
        request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        self.prompts
            .lock()
            .unwrap()
            .push((request.host_info.hostname.clone(), request.host_info.port));
        Box::pin(async { HostKeyDecision::TrustAndRemember })
    }
}

fn build_services() -> AppServices {
    let platform = PlatformContext::new(
        PlatformKind::DesktopLinux,
        AppDirectories {
            config_dir: PathBuf::from("/tmp/terbax-adv-test/config"),
            data_dir: PathBuf::from("/tmp/terbax-adv-test/data"),
            cache_dir: PathBuf::from("/tmp/terbax-adv-test/cache"),
        },
    );
    let db = Arc::new(SqliteStorage::open_in_memory().expect("sqlite"));
    AppServices::with_sqlite_and_keys(platform, db, Arc::new(InMemorySecretStore::new()), None)
}

fn build_controller(prompts: Arc<RecordingTrustHandler>) -> AppController {
    AppController::new(build_services().with_host_key_prompt_handler(prompts))
}

fn add_password_server(
    controller: &AppController,
    name: &str,
    addr: SocketAddr,
    username: &str,
    password: &str,
) -> storage::SshHost {
    controller
        .add_server(ServerFormInput {
            name: name.to_owned(),
            hostname: addr.ip().to_string(),
            port: addr.port().to_string(),
            username: username.to_owned(),
            authentication_method: AuthenticationMethod::Password,
            password: Some(SecretBytes::from_string(password.to_owned())),
            ..ServerFormInput::default()
        })
        .expect("add server")
}

async fn wait_until<F: Fn() -> bool>(limit: Duration, condition: F) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        sleep(Duration::from_millis(15)).await;
    }
    condition()
}

fn dev_password() -> AuthCredentials {
    AuthCredentials::Password(SecretBytes::from_string("dev-pass".to_owned()))
}

fn snippet(name: &str, command: &str, category: &str, tags: &str) -> SnippetInput {
    SnippetInput {
        name: name.to_owned(),
        description: format!("{name} description"),
        command: command.to_owned(),
        category: category.to_owned(),
        tags: tags.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snippet_storage_through_controller() {
    let controller = build_controller(Arc::new(RecordingTrustHandler::default()));

    let disk = controller
        .create_snippet(&snippet("Disk usage", "df -h", "Monitoring", "disk, Ops"))
        .expect("create");
    let logs = controller
        .create_snippet(&snippet(
            "Tail logs",
            "journalctl -u app -f",
            "Monitoring",
            "logs",
        ))
        .expect("create");
    controller
        .create_snippet(&snippet("Deploy", "./deploy.sh", "Release", "ops"))
        .expect("create");
    assert!(
        controller
            .create_snippet(&snippet("", "ls", "", ""))
            .is_err(),
        "empty name must be rejected"
    );
    assert!(
        controller
            .create_snippet(&snippet("Empty", "   ", "", ""))
            .is_err(),
        "empty command must be rejected"
    );

    assert_eq!(controller.list_snippets().unwrap().len(), 3);
    assert_eq!(
        controller.list_snippet_categories().unwrap(),
        vec!["Monitoring".to_owned(), "Release".to_owned()]
    );
    let found = controller
        .search_snippets(&SnippetQuery {
            text: "journal".to_owned(),
            ..SnippetQuery::default()
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, logs.id);
    let tagged = controller
        .search_snippets(&SnippetQuery {
            tag: Some("ops".to_owned()),
            ..SnippetQuery::default()
        })
        .unwrap();
    assert_eq!(tagged.len(), 2, "tags are matched case-insensitively");

    let updated = controller
        .update_snippet(
            &disk.id,
            &snippet("Disk usage", "df -hT", "Monitoring", "disk"),
        )
        .expect("update");
    assert_eq!(updated.command, "df -hT");
    assert_eq!(
        updated.created_at, disk.created_at,
        "created date is preserved"
    );
    assert_eq!(controller.get_snippet(&disk.id).unwrap().command, "df -hT");

    controller.delete_snippet(&logs.id).expect("delete");
    assert!(controller.get_snippet(&logs.id).is_err());
    assert_eq!(controller.list_snippets().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snippets_execute_only_on_request_with_confirmation_for_destructive_commands() {
    let server = start_server("dev", "dev-pass").await;
    let controller = build_controller(Arc::new(RecordingTrustHandler::default()));
    let host = add_password_server(&controller, "Box", server.addr, "dev", "dev-pass");

    let safe = controller
        .create_snippet(&snippet("Uptime", "uptime", "Info", ""))
        .unwrap();
    let dangerous = controller
        .create_snippet(&snippet("Clean", "rm -rf /tmp/build-cache", "Cleanup", ""))
        .unwrap();

    let mut terminals = TerminalSessionManager::new(200);
    let size = TerminalSize::new(80, 24).unwrap();
    let tab = controller
        .open_host_terminal_tab(&mut terminals, &host.id, Some(dev_password()), size, None)
        .expect("open tab");
    assert!(
        wait_until(IO_TIMEOUT, || tab.status()
            == TerminalSessionStatus::Connected
            && tab.visible_text().contains("test@host:~$"))
        .await,
        "terminal never connected: {:?}",
        tab.status()
    );

    // Opening a server never runs snippets on its own.
    sleep(Duration::from_millis(150)).await;
    assert!(
        server.telemetry.lock().unwrap().received_bytes.is_empty(),
        "no input may be sent when a tab opens"
    );

    // A safe snippet runs without confirmation.
    let plan = controller.prepare_snippet_execution(&safe.id).unwrap();
    assert!(!plan.requires_confirmation());
    controller.execute_snippet(&tab, &plan, false).expect("run");
    assert!(
        wait_until(IO_TIMEOUT, || server
            .telemetry
            .lock()
            .unwrap()
            .commands
            .contains(&"uptime".to_owned()))
        .await,
        "server never received the snippet"
    );

    // A destructive snippet is refused until the user confirms it.
    let plan = controller.prepare_snippet_execution(&dangerous.id).unwrap();
    assert!(plan.requires_confirmation());
    let err = controller.execute_snippet(&tab, &plan, false).unwrap_err();
    assert!(
        matches!(err, AppError::ConfirmationRequired(_)),
        "unexpected: {err:?}"
    );
    sleep(Duration::from_millis(100)).await;
    assert_eq!(server.telemetry.lock().unwrap().commands, vec!["uptime"]);

    // A snippet edited after the preview is refused, even with confirmation.
    controller
        .update_snippet(&dangerous.id, &snippet("Clean", "rm -rf /", "Cleanup", ""))
        .unwrap();
    let err = controller.execute_snippet(&tab, &plan, true).unwrap_err();
    assert!(
        matches!(err, AppError::InvalidInput(_)),
        "unexpected: {err:?}"
    );

    // Re-previewed and confirmed: it runs.
    let plan = controller.prepare_snippet_execution(&dangerous.id).unwrap();
    controller
        .execute_snippet(&tab, &plan, true)
        .expect("confirmed run");
    assert!(
        wait_until(IO_TIMEOUT, || server
            .telemetry
            .lock()
            .unwrap()
            .commands
            .contains(&"rm -rf /".to_owned()))
        .await
    );

    // A disconnected terminal refuses execution.
    tab.disconnect();
    assert!(
        wait_until(IO_TIMEOUT, || tab.status()
            != TerminalSessionStatus::Connected)
        .await
    );
    let plan = controller.prepare_snippet_execution(&safe.id).unwrap();
    assert!(controller.execute_snippet(&tab, &plan, false).is_err());
    terminals.close_all();
}

#[tokio::test]
async fn prompt_handlers_can_be_set_in_any_order() {
    let interactive: Arc<dyn InteractiveAuthHandler> =
        Arc::new(ChannelInteractiveAuthHandler::new(1).0);
    let host_keys = Arc::new(RecordingTrustHandler::default());
    let first = build_services()
        .with_interactive_auth_handler(Arc::clone(&interactive))
        .with_host_key_prompt_handler(Arc::clone(&host_keys) as Arc<dyn HostKeyPromptHandler>);
    let last = build_services()
        .with_host_key_prompt_handler(Arc::clone(&host_keys) as Arc<dyn HostKeyPromptHandler>)
        .with_interactive_auth_handler(Arc::clone(&interactive));
    for services in [first, last] {
        let manager = services.ssh_manager.expect("manager");
        assert!(Arc::ptr_eq(
            manager.interactive_auth_handler(),
            &interactive
        ));
        assert!(
            Arc::strong_count(&host_keys) > 1,
            "the host key handler is in use"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_jump_hosts_and_options_apply_to_terminal_sessions() {
    let bastion = start_server("jump", "jump-pass").await;
    let target = start_server("dev", "dev-pass").await;
    let prompts = Arc::new(RecordingTrustHandler::default());
    let controller = build_controller(Arc::clone(&prompts));
    let jump_host = add_password_server(&controller, "Bastion", bastion.addr, "jump", "jump-pass");
    let target_host = add_password_server(&controller, "Inner", target.addr, "dev", "dev-pass");

    // Profiles are validated before saving.
    let mut bad = controller.get_connection_profile(&target_host.id).unwrap();
    bad.jump_host_ids = vec![target_host.id.clone()];
    assert!(
        controller.save_connection_profile(bad).is_err(),
        "self-jump"
    );
    let mut bad = controller.get_connection_profile(&target_host.id).unwrap();
    bad.jump_host_ids = vec![storage::HostId("host-missing".to_owned())];
    assert!(
        controller.save_connection_profile(bad).is_err(),
        "unknown jump"
    );

    let mut profile = controller.get_connection_profile(&target_host.id).unwrap();
    assert!(profile.is_default());
    profile.jump_host_ids = vec![jump_host.id.clone()];
    profile.terminal_type = "vt100".to_owned();
    profile.environment = vec![EnvironmentVariable {
        name: "LANG".to_owned(),
        value: "C.UTF-8".to_owned(),
    }];
    profile.connect_timeout_secs = Some(7);
    controller.save_connection_profile(profile).expect("save");

    let plan = controller
        .plan_host_connection(&target_host.id)
        .expect("plan");
    assert_eq!(plan.config.jump_hosts.len(), 1);
    assert_eq!(plan.jump_credentials.len(), 1);
    assert_eq!(plan.config.connect_timeout, Duration::from_secs(7));

    let mut terminals = TerminalSessionManager::new(200);
    let tab = controller
        .open_host_terminal_tab(
            &mut terminals,
            &target_host.id,
            Some(dev_password()),
            TerminalSize::new(80, 24).unwrap(),
            None,
        )
        .expect("open tab");
    assert!(
        wait_until(IO_TIMEOUT, || tab.status()
            == TerminalSessionStatus::Connected)
        .await,
        "jump connection failed: {:?} / {}",
        tab.status(),
        tab.visible_text()
    );

    // The target was reached through the bastion, and both hops were verified.
    let tunnelled = bastion
        .telemetry
        .lock()
        .unwrap()
        .direct_tcpip_targets
        .clone();
    assert_eq!(
        tunnelled,
        vec![(target.addr.ip().to_string(), u32::from(target.addr.port()))]
    );
    let prompted = prompts.prompts.lock().unwrap().clone();
    assert!(prompted.contains(&(bastion.addr.ip().to_string(), bastion.addr.port())));
    assert!(prompted.contains(&(target.addr.ip().to_string(), target.addr.port())));
    {
        let t = target.telemetry.lock().unwrap();
        assert_eq!(t.pty_terms, vec!["vt100".to_owned()]);
        assert!(
            t.env_vars
                .contains(&("LANG".to_owned(), "C.UTF-8".to_owned()))
        );
    }
    assert!(
        bastion.telemetry.lock().unwrap().pty_terms.is_empty(),
        "no shell is opened on a jump host"
    );
    terminals.close_all();

    // A jump host without a saved identity is rejected at planning time.
    controller
        .edit_server(
            &jump_host.id,
            ServerFormInput {
                name: "Bastion".to_owned(),
                hostname: bastion.addr.ip().to_string(),
                port: bastion.addr.port().to_string(),
                username: "jump".to_owned(),
                authentication_method: AuthenticationMethod::Password,
                clear_saved_password: true,
                ..ServerFormInput::default()
            },
        )
        .expect("clear password");
    let err = controller
        .plan_host_connection(&target_host.id)
        .unwrap_err();
    assert!(err.to_string().contains("Bastion"), "{err}");

    // The SSH agent and questions from the server need no saved identity.
    for method in [
        AuthenticationMethod::Agent,
        AuthenticationMethod::KeyboardInteractive,
    ] {
        controller
            .edit_server(
                &jump_host.id,
                ServerFormInput {
                    name: "Bastion".to_owned(),
                    hostname: bastion.addr.ip().to_string(),
                    port: bastion.addr.port().to_string(),
                    username: "jump".to_owned(),
                    authentication_method: method,
                    ..ServerFormInput::default()
                },
            )
            .expect("change login method");
        let plan = controller.plan_host_connection(&target_host.id);
        let credentials = plan.expect("plan").jump_credentials;
        assert!(
            matches!(
                (method, credentials.as_slice()),
                (AuthenticationMethod::Agent, [AuthCredentials::Agent])
                    | (
                        AuthenticationMethod::KeyboardInteractive,
                        [AuthCredentials::KeyboardInteractive]
                    )
            ),
            "{method:?}"
        );
    }

    // Deleting the jump host's record makes planning fail with a clear message.
    controller.delete_server(&jump_host.id).expect("delete");
    assert!(controller.plan_host_connection(&target_host.id).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_auto_start_forwarding_rules_start_after_connecting() {
    let server = start_server("dev", "dev-pass").await;
    let (echo_addr, _echo) = start_echo_server().await;
    let controller = build_controller(Arc::new(RecordingTrustHandler::default()));
    let host = add_password_server(&controller, "Box", server.addr, "dev", "dev-pass");

    // Public binds need explicit opt-in.
    assert!(
        controller
            .upsert_forwarding_rule(
                &host.id,
                &ForwardingRuleInput {
                    kind: "local".to_owned(),
                    bind_address: "0.0.0.0".to_owned(),
                    bind_port: "0".to_owned(),
                    target_host: "127.0.0.1".to_owned(),
                    target_port: "80".to_owned(),
                    ..ForwardingRuleInput::default()
                },
            )
            .is_err()
    );

    let auto = controller
        .upsert_forwarding_rule(
            &host.id,
            &ForwardingRuleInput {
                label: "echo".to_owned(),
                kind: "local".to_owned(),
                bind_port: "0".to_owned(),
                target_host: echo_addr.ip().to_string(),
                target_port: echo_addr.port().to_string(),
                auto_start: true,
                ..ForwardingRuleInput::default()
            },
        )
        .expect("auto rule");
    let manual = controller
        .upsert_forwarding_rule(
            &host.id,
            &ForwardingRuleInput {
                label: "socks".to_owned(),
                kind: "dynamic".to_owned(),
                bind_port: "0".to_owned(),
                ..ForwardingRuleInput::default()
            },
        )
        .expect("manual rule");
    assert_eq!(auto.bind_address, "127.0.0.1", "loopback by default");

    let session = controller
        .connect_host_async(&host.id, Some(dev_password()))
        .await
        .expect("connect");
    let session_id = session.id().clone();
    assert!(
        controller.list_forwards(&session_id).is_empty(),
        "nothing starts until requested"
    );

    let started = controller
        .start_auto_forwards(&session_id, &host.id)
        .await
        .expect("auto forwards");
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].0, auto.id);
    let status = started[0].1.as_ref().expect("forward started").clone();
    assert_eq!(status.state, ForwardState::Active);
    assert_eq!(controller.list_forwards(&session_id).len(), 1);

    let mut stream = TcpStream::connect(("127.0.0.1", status.bound_port))
        .await
        .expect("connect forward");
    stream.write_all(b"ping-through-tunnel").await.unwrap();
    let mut buf = [0u8; 19];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("echo timeout")
        .expect("echo");
    assert_eq!(&buf, b"ping-through-tunnel");
    drop(stream);

    // The manual rule starts only on request.
    let socks = controller
        .start_forwarding_rule(&session_id, &host.id, &manual.id)
        .await
        .expect("start socks");
    assert_eq!(controller.list_forwards(&session_id).len(), 2);

    let stopped = controller
        .stop_forward(&session_id, &status.id)
        .await
        .expect("stop");
    assert_eq!(stopped.state, ForwardState::Stopped);
    assert!(
        TcpStream::connect(("127.0.0.1", status.bound_port))
            .await
            .is_err(),
        "listener must be closed after stop"
    );
    controller
        .stop_forward(&session_id, &socks.id)
        .await
        .expect("stop socks");

    controller
        .delete_forwarding_rule(&host.id, &manual.id)
        .expect("delete rule");
    assert_eq!(
        controller
            .get_connection_profile(&host.id)
            .unwrap()
            .forwarding_rules
            .len(),
        1
    );
    session.disconnect().await.ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_command_persists_through_server_form_and_applies_to_ssh_and_sftp_connect() {
    let server = start_server("dev", "dev-pass").await;
    let controller = build_controller(Arc::new(RecordingTrustHandler::default()));

    // 1. Adding a server with a ProxyCommand stores it in ConnectionProfile and plans it for SSH & SFTP.
    let host = controller
        .add_server(ServerFormInput {
            name: "Proxied Box".to_owned(),
            hostname: server.addr.ip().to_string(),
            port: server.addr.port().to_string(),
            username: "dev".to_owned(),
            authentication_method: AuthenticationMethod::Password,
            password: Some(SecretBytes::from_string("dev-pass".to_owned())),
            proxy_command: "  cloudflared access ssh --hostname %h --port %p  ".to_owned(),
            ..ServerFormInput::default()
        })
        .expect("add server with proxy_command");

    let profile = controller.get_connection_profile(&host.id).unwrap();
    assert_eq!(
        profile.proxy_command.as_deref(),
        Some("cloudflared access ssh --hostname %h --port %p")
    );

    // SSH connection planning picks up the saved ProxyCommand.
    let plan = controller.plan_host_connection(&host.id).unwrap();
    assert_eq!(
        plan.config.proxy_command.as_deref(),
        Some("cloudflared access ssh --hostname %h --port %p")
    );

    // SFTP saved-host target picks up the saved ProxyCommand.
    match controller.sftp_target_for_host(&host.id, None).unwrap() {
        app_core::SftpHostTarget::Connect { session, .. } => {
            assert_eq!(
                session.config().proxy_command.as_deref(),
                Some("cloudflared access ssh --hostname %h --port %p")
            );
        }
        other => panic!("expected SftpHostTarget::Connect, got {other:?}"),
    }

    // SFTP saved-host target with an ad-hoc ProxyCommand override overrides the saved one.
    match controller
        .sftp_target_for_host_with_proxy(
            &host.id,
            None,
            Some("nc -X connect -x p:8080 %h %p".to_owned()),
        )
        .unwrap()
    {
        app_core::SftpHostTarget::Connect { session, .. } => {
            assert_eq!(
                session.config().proxy_command.as_deref(),
                Some("nc -X connect -x p:8080 %h %p")
            );
        }
        other => panic!("expected SftpHostTarget::Connect, got {other:?}"),
    }

    // Ad-hoc SFTP endpoint session applies ProxyCommand.
    let adhoc_sftp = controller
        .create_endpoint_sftp_session(
            "10.0.0.5".to_owned(),
            2222,
            "ops".to_owned(),
            dev_password(),
            Some("ssh -W %h:%p bastion".to_owned()),
        )
        .expect("create endpoint sftp session");
    assert_eq!(
        adhoc_sftp.config().proxy_command.as_deref(),
        Some("ssh -W %h:%p bastion")
    );

    // Ad-hoc SSH Quick Connect validates invalid ProxyCommand tokens up front.
    let mut terminals = TerminalSessionManager::new(200);
    assert!(
        controller
            .open_endpoint_terminal_tab_with_proxy(
                &mut terminals,
                "Quick".to_owned(),
                "10.0.0.5".to_owned(),
                22,
                "ops".to_owned(),
                dev_password(),
                Some("nc %z %p".to_owned()),
                TerminalSize::new(80, 24).unwrap(),
                None,
            )
            .is_err()
    );

    // Duplicating the server copies its ProxyCommand profile.
    let copy = controller.duplicate_server(&host.id).expect("duplicate");
    assert_eq!(
        controller
            .get_connection_profile(&copy.id)
            .unwrap()
            .proxy_command
            .as_deref(),
        Some("cloudflared access ssh --hostname %h --port %p")
    );

    // Editing the server with an empty proxy_command clears it cleanly.
    controller
        .edit_server(
            &host.id,
            ServerFormInput {
                name: "Proxied Box".to_owned(),
                hostname: server.addr.ip().to_string(),
                port: server.addr.port().to_string(),
                username: "dev".to_owned(),
                authentication_method: AuthenticationMethod::Password,
                proxy_command: String::new(),
                ..ServerFormInput::default()
            },
        )
        .expect("clear proxy_command");
    assert_eq!(
        controller
            .get_connection_profile(&host.id)
            .unwrap()
            .proxy_command,
        None
    );

    // Error classification maps ProxyCommandFailed to a clear UX message.
    let details = app_core::classify_ssh_error(&ssh_core::SshError::ProxyCommandFailed(
        "cloudflared not found".to_owned(),
    ));
    assert_eq!(details.title, "ProxyCommand Failed");
    assert!(details.message.contains("cloudflared not found"));
}
