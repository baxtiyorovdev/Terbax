//! End-to-end integration tests for `ssh-core` using an in-process `russh` test SSH server.

use crypto::SecretBytes;
use platform::InMemorySecretStore;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec, Disconnect, MethodKind, MethodSet, Pty};
use ssh_core::{
    AuthCredentials, AuthenticationProvider, ChannelHostKeyPromptHandler, ConnectionConfig,
    ConnectionState, HostKeyDecision, HostKeyPromptHandler, HostKeySecurityWarning,
    HostKeyVerificationRequest, HostKeyVerifier, PasswordAuthProvider, PrivateKeyAuthProvider,
    PtyConfig, ReconnectPolicy, SessionEvent, SharedRuntime, ShellEvent, SshConnectionManager,
    SshError, format_host_pattern,
};
use ssh_keys::{
    GenerateKeyRequest, KeyAlgorithm, KeyStore, SshKeyManager, generate_ed25519_keypair,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use storage::{HostId, InMemoryKnownHostsRepository, KnownHostsRepository, SqliteStorage};
use terminal_core::TerminalSize;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::sleep;

// ---------------------------------------------------------------------------
// Local in-process SSH test server
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ServerTelemetry {
    pty_requests: Vec<(String, u32, u32)>,
    window_changes: Vec<(u32, u32)>,
    executed_commands: Vec<String>,
    shell_opened_count: usize,
    active_sessions: usize,
}

#[derive(Clone)]
struct TestServerState {
    passwords: HashMap<String, String>,
    authorized_key_fingerprints: HashMap<String, HashSet<String>>,
    allowed_methods: MethodSet,
    telemetry: Arc<StdMutex<ServerTelemetry>>,
}

struct TestSshHandler {
    state: TestServerState,
    current_user: Option<String>,
    pty_size: (u32, u32),
    shell_line_buf: Vec<u8>,
}

impl russh::server::Server for TestServerState {
    type Handler = TestSshHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        if let Ok(mut t) = self.telemetry.lock() {
            t.active_sessions += 1;
        }
        TestSshHandler {
            state: self.clone(),
            current_user: None,
            pty_size: (80, 24),
            shell_line_buf: Vec::new(),
        }
    }

    fn handle_session_error(&mut self, _error: <Self::Handler as russh::server::Handler>::Error) {}
}

impl Drop for TestSshHandler {
    fn drop(&mut self) {
        if let Ok(mut t) = self.state.telemetry.lock() {
            t.active_sessions = t.active_sessions.saturating_sub(1);
        }
    }
}

impl russh::server::Handler for TestSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.state.allowed_methods.contains(&MethodKind::Password) {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(self.state.allowed_methods.clone()),
                partial_success: false,
            });
        }
        if self
            .state
            .passwords
            .get(user)
            .is_some_and(|expected| expected == password)
        {
            self.current_user = Some(user.to_owned());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(self.state.allowed_methods.clone()),
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if !self.state.allowed_methods.contains(&MethodKind::PublicKey) {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(self.state.allowed_methods.clone()),
                partial_success: false,
            });
        }
        let fp = public_key.fingerprint(HashAlg::Sha256).to_string();
        if self
            .state
            .authorized_key_fingerprints
            .get(user)
            .is_some_and(|keys| keys.contains(&fp))
        {
            self.current_user = Some(user.to_owned());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(self.state.allowed_methods.clone()),
                partial_success: false,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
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
        self.pty_size = (col_width, row_height);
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
        self.pty_size = (col_width, row_height);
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
        if let Ok(mut t) = self.state.telemetry.lock() {
            t.shell_opened_count += 1;
        }
        session.channel_success(channel)?;
        let banner = format!(
            "welcome {} ({}x{})\n",
            self.current_user.as_deref().unwrap_or("unknown"),
            self.pty_size.0,
            self.pty_size.1
        );
        session.data(channel, CryptoVec::from_slice(banner.as_bytes()))?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_owned();
        if let Ok(mut t) = self.state.telemetry.lock() {
            t.executed_commands.push(cmd.clone());
        }
        session.channel_success(channel)?;

        if let Some(rest) = cmd.strip_prefix("echo ") {
            let out = format!("{rest}\n");
            session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
            session.exit_status_request(channel, 0)?;
        } else if let Some(rest) = cmd.strip_prefix("stderr ") {
            let err_out = format!("{rest}\n");
            session.extended_data(channel, 1, CryptoVec::from_slice(err_out.as_bytes()))?;
            session.exit_status_request(channel, 2)?;
        } else if cmd == "whoami" {
            let out = format!("{}\n", self.current_user.as_deref().unwrap_or("unknown"));
            session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
            session.exit_status_request(channel, 0)?;
        } else if cmd == "disconnect-me" {
            session.disconnect(
                Disconnect::ByApplication,
                "simulated server disconnect",
                "en",
            )?;
            return Ok(());
        } else if let Some(ms_str) = cmd.strip_prefix("sleep ") {
            let ms = ms_str.trim().parse::<u64>().unwrap_or(500);
            sleep(Duration::from_millis(ms)).await;
            session.data(channel, CryptoVec::from_slice(b"slept\n"))?;
            session.exit_status_request(channel, 0)?;
        } else {
            let msg = format!("unknown command: {cmd}\n");
            session.extended_data(channel, 1, CryptoVec::from_slice(msg.as_bytes()))?;
            session.exit_status_request(channel, 127)?;
        }

        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_line_buf.extend_from_slice(data);
        while let Some(pos) = self.shell_line_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.shell_line_buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes).trim().to_owned();
            if line == "size" {
                let reply = format!("size={}x{}\n", self.pty_size.0, self.pty_size.1);
                session.data(channel, CryptoVec::from_slice(reply.as_bytes()))?;
            } else if line == "exit" {
                session.data(channel, CryptoVec::from_slice(b"bye\n"))?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            } else {
                let reply = format!("echo:{line}\n");
                session.data(channel, CryptoVec::from_slice(reply.as_bytes()))?;
            }
        }
        Ok(())
    }
}

struct LocalTestSshServer {
    addr: SocketAddr,
    host_key_fingerprint: String,
    telemetry: Arc<StdMutex<ServerTelemetry>>,
    shutdown_handle: Option<russh::server::RunningServerHandle>,
    task: Option<JoinHandle<()>>,
}

impl LocalTestSshServer {
    async fn start_on(bind_addr: SocketAddr, host_key: PrivateKey, state: TestServerState) -> Self {
        let host_key_fingerprint = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let telemetry = Arc::clone(&state.telemetry);

        let config = Arc::new(russh::server::Config {
            inactivity_timeout: Some(Duration::from_secs(60)),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            methods: state.allowed_methods.clone(),
            keys: vec![host_key],
            ..russh::server::Config::default()
        });

        let listener = TcpListener::bind(bind_addr)
            .await
            .expect("bind local test SSH server");
        let addr = listener.local_addr().expect("read local addr");

        let mut server = state;
        let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let running = server.run_on_socket(config, &listener);
            let _ = handle_tx.send(running.handle());
            let _ = running.await;
        });
        let shutdown_handle = handle_rx.await.expect("receive server handle");

        Self {
            addr,
            host_key_fingerprint,
            telemetry,
            shutdown_handle: Some(shutdown_handle),
            task: Some(task),
        }
    }

    async fn stop(mut self) {
        if let Some(handle) = self.shutdown_handle.take() {
            handle.shutdown("test shutdown".to_owned());
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
    }
}

impl Drop for LocalTestSshServer {
    fn drop(&mut self) {
        if let Some(handle) = self.shutdown_handle.take() {
            handle.shutdown("drop shutdown".to_owned());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn generate_russh_ed25519_key() -> PrivateKey {
    let generated = generate_ed25519_keypair("test-server", None).expect("generate ed25519 key");
    let pem = generated.stored_pem.as_str().expect("utf8 pem");
    russh::keys::decode_secret_key(pem, None).expect("decode server ed25519 key")
}

fn default_server_state() -> TestServerState {
    let mut passwords = HashMap::new();
    passwords.insert("alice".to_owned(), "correct-password-42".to_owned());
    TestServerState {
        passwords,
        authorized_key_fingerprints: HashMap::new(),
        allowed_methods: MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]),
        telemetry: Arc::new(StdMutex::new(ServerTelemetry::default())),
    }
}

/// Configurable prompt handler for tests that counts unknown-host prompts and records
/// changed-host-key warnings.
struct RecordingPromptHandler {
    unknown_decision: HostKeyDecision,
    unknown_prompts: AtomicUsize,
    changed_warnings: StdMutex<Vec<HostKeySecurityWarning>>,
}

impl RecordingPromptHandler {
    fn new(decision: HostKeyDecision) -> Self {
        Self {
            unknown_decision: decision,
            unknown_prompts: AtomicUsize::new(0),
            changed_warnings: StdMutex::new(Vec::new()),
        }
    }

    fn unknown_prompt_count(&self) -> usize {
        self.unknown_prompts.load(Ordering::SeqCst)
    }

    fn changed_warnings(&self) -> Vec<HostKeySecurityWarning> {
        self.changed_warnings
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl fmt::Debug for RecordingPromptHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingPromptHandler")
            .field("unknown_decision", &self.unknown_decision)
            .field("unknown_prompts", &self.unknown_prompt_count())
            .finish()
    }
}

impl HostKeyPromptHandler for RecordingPromptHandler {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        self.unknown_prompts.fetch_add(1, Ordering::SeqCst);
        let decision = self.unknown_decision;
        Box::pin(async move { decision })
    }

    fn notify_changed_host_key(&self, warning: HostKeySecurityWarning) {
        if let Ok(mut guard) = self.changed_warnings.lock() {
            guard.push(warning);
        }
    }
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn password_authentication_persists_known_host_and_executes_commands() {
    let server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;

    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("open sqlite"));
    let known_hosts: Arc<dyn KnownHostsRepository> =
        Arc::clone(&sqlite) as Arc<dyn KnownHostsRepository>;
    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));

    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("shared runtime"),
        Arc::new(HostKeyVerifier::new(
            Arc::clone(&known_hosts),
            prompt_handler.clone(),
        )),
        None,
    );

    let config = ConnectionConfig::new("127.0.0.1", server.addr.port(), "alice")
        .with_host_id(HostId("host-pw-1".to_owned()));
    let session = manager
        .connect_with_credentials(
            config.clone(),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect("password auth succeeds");

    assert_eq!(session.state(), ConnectionState::Connected);
    assert_eq!(session.host_id(), Some(&HostId("host-pw-1".to_owned())));
    assert_eq!(prompt_handler.unknown_prompt_count(), 1);
    assert_eq!(
        session.server_host_key().expect("host key").fingerprint,
        server.host_key_fingerprint
    );

    // Known host must be stored in SQLite.
    let saved_hosts = manager.list_known_hosts().expect("list known hosts");
    assert_eq!(saved_hosts.len(), 1);
    assert_eq!(
        saved_hosts[0].host_pattern,
        format_host_pattern("127.0.0.1", server.addr.port())
    );
    assert_eq!(saved_hosts[0].fingerprint, server.host_key_fingerprint);

    // Execute stdout command.
    let out = session
        .exec_command("echo hello terbax", Some(Duration::from_secs(5)))
        .await
        .expect("exec succeeds");
    assert_eq!(out.stdout_lossy(), "hello terbax\n");
    assert_eq!(out.stderr_lossy(), "");
    assert_eq!(out.exit_status, Some(0));

    // Execute stderr + non-zero exit command.
    let err_out = session
        .exec_command("stderr something failed", Some(Duration::from_secs(5)))
        .await
        .expect("exec stderr succeeds");
    assert_eq!(err_out.stderr_lossy(), "something failed\n");
    assert_eq!(err_out.exit_status, Some(2));

    // Second connection to the same host must NOT prompt again.
    let second = manager
        .connect_with_credentials(
            config,
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect("second connection succeeds without prompt");
    assert_eq!(prompt_handler.unknown_prompt_count(), 1);

    manager
        .disconnect_session(session.id())
        .await
        .expect("disconnect 1");
    manager
        .disconnect_session(second.id())
        .await
        .expect("disconnect 2");
    server.stop().await;
}

#[tokio::test]
async fn public_key_and_passphrase_protected_key_authentication() {
    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("open sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let key_store: Arc<dyn KeyStore> = Arc::new(SshKeyManager::new(
        Arc::clone(&sqlite) as Arc<dyn storage::KeyMetadataRepository>,
        secret_store,
    ));

    // Generate both an unencrypted key and a passphrase-protected key via SshKeyManager.
    let plain_key = key_store
        .generate_key(GenerateKeyRequest {
            label: "Plain Ed25519".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "plain@terbax".to_owned(),
            passphrase: None,
        })
        .expect("generate plain key");

    let key_passphrase = SecretBytes::from_string("ultra-secret-passphrase-99".to_owned());
    let encrypted_key = key_store
        .generate_key(GenerateKeyRequest {
            label: "Protected Ed25519".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "protected@terbax".to_owned(),
            passphrase: Some(key_passphrase.clone()),
        })
        .expect("generate encrypted key");

    let mut state = default_server_state();
    state.authorized_key_fingerprints.insert(
        "alice".to_owned(),
        HashSet::from([
            plain_key.fingerprint.clone(),
            encrypted_key.fingerprint.clone(),
        ]),
    );

    let server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        state,
    )
    .await;

    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("shared runtime"),
        Arc::new(HostKeyVerifier::new(
            Arc::clone(&sqlite) as Arc<dyn KnownHostsRepository>,
            prompt_handler,
        )),
        Some(Arc::clone(&key_store)),
    );

    let config = ConnectionConfig::new("127.0.0.1", server.addr.port(), "alice");

    // 1. Unencrypted managed key succeeds.
    let s1 = manager
        .connect_with_credentials(
            config.clone(),
            AuthCredentials::ManagedKey {
                key_id: plain_key.id.clone(),
                passphrase: None,
            },
        )
        .await
        .expect("unencrypted key auth succeeds");
    assert_eq!(
        s1.exec_command("whoami", None)
            .await
            .expect("whoami")
            .stdout_lossy(),
        "alice\n"
    );

    // 2. Passphrase-protected key without passphrase fails cleanly with PassphraseRequired.
    let err_missing = manager
        .connect_with_credentials(
            config.clone(),
            AuthCredentials::ManagedKey {
                key_id: encrypted_key.id.clone(),
                passphrase: None,
            },
        )
        .await
        .expect_err("missing passphrase rejected");
    assert_eq!(err_missing, SshError::PassphraseRequired);

    // 3. Passphrase-protected key with wrong passphrase fails cleanly with InvalidPassphrase.
    let err_wrong = manager
        .connect_with_credentials(
            config.clone(),
            AuthCredentials::ManagedKey {
                key_id: encrypted_key.id.clone(),
                passphrase: Some(SecretBytes::from_string("wrong-pass".to_owned())),
            },
        )
        .await
        .expect_err("wrong passphrase rejected");
    assert_eq!(err_wrong, SshError::InvalidPassphrase);

    // 4. Passphrase-protected key with correct passphrase succeeds.
    let s2 = manager
        .connect_with_credentials(
            config.clone(),
            AuthCredentials::ManagedKey {
                key_id: encrypted_key.id.clone(),
                passphrase: Some(key_passphrase),
            },
        )
        .await
        .expect("passphrase-protected key auth succeeds");
    assert_eq!(
        s2.exec_command("whoami", None)
            .await
            .expect("whoami")
            .stdout_lossy(),
        "alice\n"
    );

    // 5. Raw encrypted OpenSSH PEM via PrivateKeyAuthProvider also succeeds.
    let raw_pass = SecretBytes::from_string("pem-passphrase-123".to_owned());
    let raw_generated = generate_ed25519_keypair("raw@terbax", Some(&raw_pass)).expect("gen pem");
    let raw_err = manager
        .connect_async(
            config,
            Arc::new(PrivateKeyAuthProvider::from_pem(
                raw_generated.stored_pem.clone(),
                None,
            )),
        )
        .await
        .expect_err("raw encrypted pem without passphrase fails");
    assert_eq!(raw_err, SshError::PassphraseRequired);

    manager.disconnect_all().await;
    server.stop().await;
}

#[tokio::test]
async fn invalid_credentials_and_unsupported_authentication_errors() {
    // Public-key-only server to test UnsupportedAuthentication when client tries password.
    let mut pk_only_state = default_server_state();
    pk_only_state.allowed_methods = MethodSet::from(&[MethodKind::PublicKey][..]);

    let pk_server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        pk_only_state,
    )
    .await;

    let pw_server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;

    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());
    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("shared runtime"),
        Arc::new(HostKeyVerifier::new(known_hosts, prompt_handler)),
        None,
    );

    // Wrong password against password-capable server -> AuthenticationFailed.
    let wrong_pw = SecretBytes::from_string("definitely-wrong-secret".to_owned());
    let err = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", pw_server.addr.port(), "alice"),
            AuthCredentials::Password(wrong_pw),
        )
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, SshError::AuthenticationFailed(_)));
    assert!(!err.to_string().contains("definitely-wrong-secret"));

    // Unauthorized public key -> AuthenticationFailed.
    let rogue_key = generate_ed25519_keypair("rogue", None).expect("gen key");
    let err_key = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", pw_server.addr.port(), "alice"),
            AuthCredentials::PrivateKeyPem {
                pem: rogue_key.stored_pem,
                passphrase: None,
            },
        )
        .await
        .expect_err("unauthorized key must fail");
    assert!(matches!(err_key, SshError::AuthenticationFailed(_)));

    // Password against publickey-only server -> UnsupportedAuthentication.
    let err_unsupported = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", pk_server.addr.port(), "alice"),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect_err("password against publickey-only server must report unsupported");
    assert!(matches!(
        err_unsupported,
        SshError::UnsupportedAuthentication { .. }
    ));

    // Agent auth -> UnsupportedAuthentication.
    let err_agent = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", pw_server.addr.port(), "alice"),
            AuthCredentials::Agent,
        )
        .await
        .expect_err("agent auth unsupported");
    assert!(matches!(
        err_agent,
        SshError::UnsupportedAuthentication { .. }
    ));

    pk_server.stop().await;
    pw_server.stop().await;
}

#[tokio::test]
async fn unknown_host_rejected_by_default_and_supports_explicit_confirmation_flow() {
    let server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;

    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());

    // 1. Strict (fail-closed) verifier rejects unknown host and does NOT save it.
    let strict_manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::strict(Arc::clone(&known_hosts))),
        None,
    );
    let err = strict_manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", server.addr.port(), "alice"),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect_err("unknown host must be rejected without explicit confirmation");
    assert!(matches!(err, SshError::UnknownHostKey { .. }));
    assert!(known_hosts.list_known_hosts().expect("list").is_empty());

    // 2. Interactive channel prompt: TrustOnce connects without persisting; TrustAndRemember persists.
    let (prompt_handler, mut prompt_rx) = ChannelHostKeyPromptHandler::new(8);
    let interactive_manager = Arc::new(SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::new(
            Arc::clone(&known_hosts),
            Arc::new(prompt_handler),
        )),
        None,
    ));

    let mgr_clone = Arc::clone(&interactive_manager);
    let port = server.addr.port();
    let connect_task = tokio::spawn(async move {
        mgr_clone
            .connect_with_credentials(
                ConnectionConfig::new("127.0.0.1", port, "alice"),
                AuthCredentials::Password(SecretBytes::from_string(
                    "correct-password-42".to_owned(),
                )),
            )
            .await
    });

    let pending = tokio::time::timeout(Duration::from_secs(5), prompt_rx.recv())
        .await
        .expect("prompt arrived in time")
        .expect("prompt channel open");
    assert_eq!(
        pending.request.host_info.fingerprint,
        server.host_key_fingerprint
    );
    assert_eq!(
        pending.request.warning.severity,
        ssh_core::HostKeyWarningSeverity::Notice
    );
    pending.respond(HostKeyDecision::TrustOnce);

    let session_once = connect_task
        .await
        .expect("task ok")
        .expect("TrustOnce succeeds");
    assert!(session_once.is_connected());
    assert!(
        known_hosts.list_known_hosts().expect("list").is_empty(),
        "TrustOnce must not persist host key"
    );

    // Now confirm with TrustAndRemember.
    let mgr_clone2 = Arc::clone(&interactive_manager);
    let connect_task2 = tokio::spawn(async move {
        mgr_clone2
            .connect_with_credentials(
                ConnectionConfig::new("127.0.0.1", port, "alice"),
                AuthCredentials::Password(SecretBytes::from_string(
                    "correct-password-42".to_owned(),
                )),
            )
            .await
    });
    let pending2 = tokio::time::timeout(Duration::from_secs(5), prompt_rx.recv())
        .await
        .expect("second prompt arrived")
        .expect("prompt channel open");
    pending2.respond(HostKeyDecision::TrustAndRemember);
    let session_saved = connect_task2
        .await
        .expect("task ok")
        .expect("TrustAndRemember succeeds");
    assert!(session_saved.is_connected());
    assert_eq!(known_hosts.list_known_hosts().expect("list").len(), 1);

    interactive_manager.disconnect_all().await;
    server.stop().await;
}

#[tokio::test]
async fn changed_host_key_is_never_auto_accepted_and_requires_explicit_removal() {
    let key_a = generate_russh_ed25519_key();
    let key_b = generate_russh_ed25519_key();

    let server_a = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        key_a,
        default_server_state(),
    )
    .await;
    let bound_addr = server_a.addr;
    let fp_a = server_a.host_key_fingerprint.clone();

    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("sqlite"));
    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::new(
            Arc::clone(&sqlite) as Arc<dyn KnownHostsRepository>,
            prompt_handler.clone(),
        )),
        None,
    );

    let mut events_rx = manager.subscribe_events();

    // Trust Server A initially.
    let s1 = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", bound_addr.port(), "alice"),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect("initial trust succeeds");
    assert_eq!(prompt_handler.unknown_prompt_count(), 1);
    manager
        .disconnect_session(s1.id())
        .await
        .expect("disconnect");
    server_a.stop().await;

    // Start Server B with a DIFFERENT host key on the exact same port.
    let server_b = LocalTestSshServer::start_on(bound_addr, key_b, default_server_state()).await;
    let fp_b = server_b.host_key_fingerprint.clone();
    assert_ne!(fp_a, fp_b);

    // Even though prompt_handler would return TrustAndRemember for unknown hosts,
    // a CHANGED host key MUST NEVER be automatically accepted and MUST NEVER prompt to accept.
    let err = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", bound_addr.port(), "alice"),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect_err("changed host key MUST be blocked");

    match err {
        SshError::HostKeyChanged {
            expected_fingerprint,
            presented_fingerprint,
            ..
        } => {
            assert_eq!(expected_fingerprint, fp_a);
            assert_eq!(presented_fingerprint, fp_b);
        }
        other => panic!("expected HostKeyChanged, got {other:?}"),
    }

    // verify_unknown_host must NOT have been called again.
    assert_eq!(prompt_handler.unknown_prompt_count(), 1);

    // Critical security warning must have been emitted.
    let warnings = prompt_handler.changed_warnings();
    assert_eq!(warnings.len(), 1);
    assert_eq!(
        warnings[0].severity,
        ssh_core::HostKeyWarningSeverity::Critical
    );
    assert_eq!(
        warnings[0].expected_fingerprint.as_deref(),
        Some(fp_a.as_str())
    );
    assert_eq!(warnings[0].presented_fingerprint, fp_b);

    // Event stream must have received the HostKeyWarning event.
    let mut saw_warning_event = false;
    while let Ok(evt) = events_rx.try_recv() {
        if let SessionEvent::HostKeyWarning { warning, .. } = evt
            && warning.severity == ssh_core::HostKeyWarningSeverity::Critical
        {
            saw_warning_event = true;
        }
    }
    assert!(saw_warning_event, "expected Critical HostKeyWarning event");

    // Stored known_hosts entry must remain unchanged (old fp_a still intact).
    let stored = manager.list_known_hosts().expect("list known hosts");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].fingerprint, fp_a);

    // Now user explicitly removes the old trusted host key.
    manager
        .remove_known_host_endpoint("127.0.0.1", bound_addr.port())
        .expect("remove trusted host key");
    assert!(manager.list_known_hosts().expect("list").is_empty());

    // Reconnecting now treats Server B as a new unknown host requiring confirmation, then succeeds.
    let s2 = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", bound_addr.port(), "alice"),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect("connect after explicit host key removal succeeds");
    assert_eq!(prompt_handler.unknown_prompt_count(), 2);
    assert_eq!(
        manager.list_known_hosts().expect("list")[0].fingerprint,
        fp_b
    );

    manager
        .disconnect_session(s2.id())
        .await
        .expect("disconnect");
    server_b.stop().await;
}

#[tokio::test]
async fn timeout_connection_refused_and_dns_failure_are_classified_cleanly() {
    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::strict(known_hosts)),
        None,
    );

    // 1. Timeout against a TCP listener that accepts and stalls without sending an SSH banner.
    let stalled_listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let stalled_port = stalled_listener.local_addr().expect("addr").port();
    let stall_task = tokio::spawn(async move {
        if let Ok((_socket, _)) = stalled_listener.accept().await {
            sleep(Duration::from_secs(10)).await;
        }
    });

    let err_timeout = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", stalled_port, "alice")
                .with_connect_timeout(Duration::from_millis(250)),
            AuthCredentials::Password(SecretBytes::from_string("pw".to_owned())),
        )
        .await
        .expect_err("stalled handshake must time out");
    assert!(matches!(err_timeout, SshError::Timeout { .. }));
    stall_task.abort();

    // 2. Connection refused against an unbound ephemeral port.
    let probe = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind probe");
    let closed_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let err_refused = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", closed_port, "alice")
                .with_connect_timeout(Duration::from_secs(3)),
            AuthCredentials::Password(SecretBytes::from_string("pw".to_owned())),
        )
        .await
        .expect_err("closed port must refuse connection");
    assert!(matches!(
        err_refused,
        SshError::ConnectionRefused { port, .. } if port == closed_port
    ));

    // 3. DNS failure for a guaranteed invalid TLD (.invalid per RFC 2606).
    let err_dns = manager
        .connect_with_credentials(
            ConnectionConfig::new("nonexistent-host.terbax.invalid", 22, "alice")
                .with_connect_timeout(Duration::from_secs(5)),
            AuthCredentials::Password(SecretBytes::from_string("pw".to_owned())),
        )
        .await
        .expect_err("invalid hostname must produce DnsFailure");
    assert!(matches!(err_dns, SshError::DnsFailure { .. }));
}

#[tokio::test]
async fn connection_cancellation_aborts_handshake_and_pending_host_prompt() {
    // 1. Cancel during stalled handshake.
    let stalled_listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let stalled_port = stalled_listener.local_addr().expect("addr").port();
    let stall_task = tokio::spawn(async move {
        if let Ok((_socket, _)) = stalled_listener.accept().await {
            sleep(Duration::from_secs(10)).await;
        }
    });

    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());
    let (prompt_handler, mut prompt_rx) = ChannelHostKeyPromptHandler::new(4);
    let manager = Arc::new(SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::new(
            Arc::clone(&known_hosts),
            Arc::new(prompt_handler),
        )),
        None,
    ));

    let session = manager
        .create_session(
            ConnectionConfig::new("127.0.0.1", stalled_port, "alice")
                .with_connect_timeout(Duration::from_secs(10)),
            Arc::new(PasswordAuthProvider::new(SecretBytes::from_string(
                "pw".to_owned(),
            ))),
        )
        .expect("create session");

    let session_for_cancel = Arc::clone(&session);
    let cancel_task = tokio::spawn(async move {
        sleep(Duration::from_millis(120)).await;
        session_for_cancel.cancel();
    });

    let err = session.connect().await.expect_err("must be cancelled");
    assert_eq!(err, SshError::Cancelled);
    assert_eq!(session.last_error(), Some(SshError::Cancelled));
    cancel_task.await.expect("cancel task");
    stall_task.abort();

    // 2. Cancel while waiting for interactive unknown-host confirmation.
    let server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;

    let session2 = manager
        .create_session(
            ConnectionConfig::new("127.0.0.1", server.addr.port(), "alice")
                .with_connect_timeout(Duration::from_secs(10)),
            Arc::new(PasswordAuthProvider::new(SecretBytes::from_string(
                "correct-password-42".to_owned(),
            ))),
        )
        .expect("create session 2");

    let mgr_cancel = Arc::clone(&manager);
    let s2_id = session2.id().clone();
    let cancel_on_prompt = tokio::spawn(async move {
        let _pending = tokio::time::timeout(Duration::from_secs(5), prompt_rx.recv())
            .await
            .expect("prompt arrived")
            .expect("prompt open");
        mgr_cancel.cancel_session(&s2_id).expect("cancel session");
    });

    let err2 = session2
        .connect()
        .await
        .expect_err("cancelled during host key prompt");
    assert_eq!(err2, SshError::Cancelled);
    cancel_on_prompt.await.expect("cancel prompt task");
    assert!(known_hosts.list_known_hosts().expect("list").is_empty());

    server.stop().await;
}

#[tokio::test]
async fn interactive_shell_allocates_remote_pty_and_resizes() {
    let server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;

    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());
    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::new(known_hosts, prompt_handler)),
        None,
    );

    let session = manager
        .connect_with_credentials(
            ConnectionConfig::new("127.0.0.1", server.addr.port(), "alice"),
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect("connect");

    let pty = PtyConfig {
        term: "xterm-256color".to_owned(),
        size: TerminalSize::new(120, 36).expect("valid size"),
        ..PtyConfig::default()
    };

    let shell = session
        .open_interactive_shell(pty)
        .await
        .expect("open interactive shell");
    let (mut reader, writer) = shell.split();

    // Receive welcome banner showing allocated PTY dimensions.
    let first = tokio::time::timeout(Duration::from_secs(5), reader.recv())
        .await
        .expect("banner timeout")
        .expect("banner event");
    assert_eq!(
        first,
        ShellEvent::Stdout(b"welcome alice (120x36)\n".to_vec())
    );

    // Send input and read echoed output.
    writer.write(b"hello interactive\n").await.expect("write");
    let echo = tokio::time::timeout(Duration::from_secs(5), reader.recv())
        .await
        .expect("echo timeout")
        .expect("echo event");
    assert_eq!(
        echo,
        ShellEvent::Stdout(b"echo:hello interactive\n".to_vec())
    );

    // Resize remote PTY and verify server acknowledges updated size.
    writer
        .resize(TerminalSize::new(160, 48).expect("valid size"))
        .await
        .expect("resize");
    writer.write(b"size\n").await.expect("ask size");
    let size_evt = tokio::time::timeout(Duration::from_secs(5), reader.recv())
        .await
        .expect("size timeout")
        .expect("size event");
    assert_eq!(size_evt, ShellEvent::Stdout(b"size=160x48\n".to_vec()));

    // Exit shell cleanly.
    writer.write(b"exit\n").await.expect("exit");
    let mut saw_exit_zero = false;
    while let Ok(Some(evt)) = tokio::time::timeout(Duration::from_secs(2), reader.recv()).await {
        if evt == ShellEvent::ExitStatus(0) {
            saw_exit_zero = true;
        }
        if evt == ShellEvent::Closed {
            break;
        }
    }
    assert!(
        saw_exit_zero,
        "expected ExitStatus(0) from interactive shell"
    );

    {
        let telemetry = server.telemetry.lock().expect("telemetry");
        assert_eq!(
            telemetry.pty_requests,
            vec![("xterm-256color".to_owned(), 120, 36)]
        );
        assert_eq!(telemetry.window_changes, vec![(160, 48)]);
        assert_eq!(telemetry.shell_opened_count, 1);
    }

    manager.disconnect_all().await;
    server.stop().await;
}

#[tokio::test]
async fn graceful_disconnect_and_reconnection_after_connection_loss() {
    let host_key = generate_russh_ed25519_key();
    let host_key_clone = host_key.clone();

    let server = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        host_key,
        default_server_state(),
    )
    .await;
    let bound_addr = server.addr;

    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());
    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));
    let manager = SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("runtime"),
        Arc::new(HostKeyVerifier::new(known_hosts, prompt_handler)),
        None,
    );

    let config = ConnectionConfig::new("127.0.0.1", bound_addr.port(), "alice")
        .with_host_id(HostId("host-reconn".to_owned()))
        .with_reconnect_policy(ReconnectPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(200),
        });

    let session = manager
        .connect_with_credentials(
            config,
            AuthCredentials::Password(SecretBytes::from_string("correct-password-42".to_owned())),
        )
        .await
        .expect("initial connect");
    let original_id = session.id().clone();
    let mut state_rx = session.subscribe_state();

    // Trigger server-side disconnect.
    let _ = session
        .exec_command("disconnect-me", Some(Duration::from_secs(3)))
        .await;

    // Wait for session state to reflect connection loss.
    let lost = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let current = state_rx.borrow().clone();
            if matches!(current, ConnectionState::Failed(_)) {
                return current;
            }
            if state_rx.changed().await.is_err() {
                return state_rx.borrow().clone();
            }
        }
    })
    .await
    .expect("session detected server disconnect");

    assert!(
        matches!(
            lost,
            ConnectionState::Failed(
                SshError::ServerDisconnected { .. } | SshError::NetworkInterruption(_)
            )
        ),
        "unexpected state after disconnect: {lost:?}"
    );
    assert!(!session.is_connected());

    // Restart server on the same address with the same host key, then reconnect the SAME session.
    server.stop().await;
    let server2 =
        LocalTestSshServer::start_on(bound_addr, host_key_clone, default_server_state()).await;

    manager
        .reconnect_session(&original_id)
        .await
        .expect("reconnect succeeds");
    assert_eq!(session.id(), &original_id);
    assert_eq!(session.host_id(), Some(&HostId("host-reconn".to_owned())));
    assert_eq!(session.state(), ConnectionState::Connected);
    assert!(session.is_connected());

    let out = session
        .exec_command("echo back online", Some(Duration::from_secs(5)))
        .await
        .expect("exec after reconnect succeeds");
    assert_eq!(out.stdout_lossy(), "back online\n");

    // Graceful disconnect releases transport resources.
    manager
        .disconnect_session(&original_id)
        .await
        .expect("graceful disconnect");
    assert_eq!(session.state(), ConnectionState::Disconnected);
    assert!(!session.is_connected());
    assert_eq!(session.last_error(), None);
    assert_eq!(
        session.exec_command("whoami", None).await,
        Err(SshError::NotConnected)
    );

    manager
        .disconnect_and_remove_session(&original_id)
        .await
        .expect("remove session");
    assert!(manager.list_sessions().is_empty());

    server2.stop().await;
}

#[tokio::test]
async fn multiple_simultaneous_sessions_execute_concurrently_on_shared_runtime() {
    let server_a = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;
    let server_b = LocalTestSshServer::start_on(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        generate_russh_ed25519_key(),
        default_server_state(),
    )
    .await;

    let known_hosts: Arc<dyn KnownHostsRepository> = Arc::new(InMemoryKnownHostsRepository::new());
    let prompt_handler = Arc::new(RecordingPromptHandler::new(
        HostKeyDecision::TrustAndRemember,
    ));
    let manager = Arc::new(SshConnectionManager::with_runtime(
        SharedRuntime::current_or_new().expect("shared runtime"),
        Arc::new(HostKeyVerifier::new(known_hosts, prompt_handler)),
        None,
    ));

    // Open 4 simultaneous sessions across both servers.
    let mut sessions = Vec::new();
    for idx in 0..4_u8 {
        let port = if idx % 2 == 0 {
            server_a.addr.port()
        } else {
            server_b.addr.port()
        };
        let cfg = ConnectionConfig::new("127.0.0.1", port, "alice")
            .with_host_id(HostId(format!("host-{idx}")));
        let session = manager
            .connect_with_credentials(
                cfg,
                AuthCredentials::Password(SecretBytes::from_string(
                    "correct-password-42".to_owned(),
                )),
            )
            .await
            .expect("multi-session connect succeeds");
        sessions.push(session);
    }

    // All 4 sessions must have distinct IDs and be active simultaneously.
    let unique_ids: HashSet<_> = sessions.iter().map(|s| s.id().clone()).collect();
    assert_eq!(unique_ids.len(), 4);
    assert_eq!(manager.active_session_count(), 4);
    assert_eq!(manager.list_sessions().len(), 4);

    // Run commands concurrently across all 4 sessions.
    let mut handles = Vec::new();
    for (idx, session) in sessions.iter().enumerate() {
        let s = Arc::clone(session);
        handles.push(tokio::spawn(async move {
            let out = s
                .exec_command(&format!("echo session-{idx}"), Some(Duration::from_secs(5)))
                .await
                .expect("concurrent exec succeeds");
            assert_eq!(out.stdout_lossy(), format!("session-{idx}\n"));
        }));
    }
    for handle in handles {
        handle.await.expect("concurrent task ok");
    }

    // Disconnecting one session leaves the other 3 connected and operational.
    manager
        .disconnect_session(sessions[0].id())
        .await
        .expect("disconnect session 0");
    assert_eq!(manager.active_session_count(), 3);
    assert_eq!(
        sessions[1]
            .exec_command("echo still-alive", None)
            .await
            .expect("session 1 still alive")
            .stdout_lossy(),
        "still-alive\n"
    );

    manager.disconnect_all().await;
    assert_eq!(manager.active_session_count(), 0);
    assert!(manager.list_sessions().is_empty());

    server_a.stop().await;
    server_b.stop().await;
}

#[test]
fn passwords_passphrases_and_private_keys_never_leak_in_debug_or_errors() {
    let secret_pw = "SUPER_SECRET_PASSWORD_987654321";
    let secret_pass = "SUPER_SECRET_KEY_PASSPHRASE_123456";
    let generated = generate_ed25519_keypair(
        "redaction-test",
        Some(&SecretBytes::from_string(secret_pass.to_owned())),
    )
    .expect("gen key");
    let pem_snippet = &generated.stored_pem.as_str().expect("utf8")[35..75];

    let pw_provider = PasswordAuthProvider::new(SecretBytes::from_string(secret_pw.to_owned()));
    let key_provider = PrivateKeyAuthProvider::from_pem(
        generated.stored_pem.clone(),
        Some(SecretBytes::from_string(secret_pass.to_owned())),
    );
    let creds_pw = AuthCredentials::Password(SecretBytes::from_string(secret_pw.to_owned()));
    let creds_pem = AuthCredentials::PrivateKeyPem {
        pem: generated.stored_pem.clone(),
        passphrase: Some(SecretBytes::from_string(secret_pass.to_owned())),
    };

    for rendered in [
        format!("{pw_provider:?}"),
        format!("{key_provider:?}"),
        format!("{creds_pw:?}"),
        format!("{creds_pem:?}"),
    ] {
        assert!(!rendered.contains(secret_pw), "password leaked: {rendered}");
        assert!(
            !rendered.contains(secret_pass),
            "passphrase leaked: {rendered}"
        );
        assert!(
            !rendered.contains(pem_snippet),
            "private key leaked: {rendered}"
        );
    }

    // Decoding invalid PEM must never echo the invalid input bytes.
    let runtime = SharedRuntime::new().expect("rt");
    let bad_secret = "BEGIN_SECRET_PRIVATE_KEY_MATERIAL_DO_NOT_LOG";
    let bad_provider = PrivateKeyAuthProvider::from_pem(
        SecretBytes::from_string(bad_secret.to_owned()),
        Some(SecretBytes::from_string(secret_pass.to_owned())),
    );
    let err = runtime
        .handle()
        .block_on(bad_provider.resolve(&ssh_core::AuthTarget {
            host_id: None,
            hostname: "example.com".to_owned(),
            port: 22,
            username: "alice".to_owned(),
        }))
        .expect_err("bad key must fail");

    let err_display = err.to_string();
    let err_debug = format!("{err:?}");
    for text in [err_display, err_debug] {
        assert!(
            !text.contains(bad_secret),
            "raw key input leaked in error: {text}"
        );
        assert!(
            !text.contains(secret_pass),
            "passphrase leaked in error: {text}"
        );
    }
}
