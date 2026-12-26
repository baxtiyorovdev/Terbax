//! End-to-end integration tests for Phase 7 — Server Manager.
//!
//! Tests complete flows against real `SqliteStorage`, real `InMemorySecretStore`,
//! real `SshKeyManager`, and real in-process `russh` SSH servers:
//! - Add server (with input validation & default port 22)
//! - Edit server (including password replacement / clearing & auth method switch)
//! - Duplicate server configuration
//! - Delete server (and secure password cleanup)
//! - Search, sort, filter, favorites, group management, and recent connections
//! - Dashboard summary with active sessions and zero background pinging
//! - One-click connect using saved password & prompted password + auth error handling
//! - One-click connect using managed SSH key (unencrypted & passphrase-protected)
//! - Unknown host warning (reject vs trust & save)
//! - Open multiple servers simultaneously
//! - Disconnect and reconnect flows

use app_core::{
    AppController, AppServices, ConnectPreparation, ConnectionFailureKind, CredentialPromptReason,
    DEFAULT_SSH_PORT, ServerFormInput, TerminalSessionManager, TerminalSessionStatus,
    classify_connection_error,
};
use crypto::SecretBytes;
use platform::{AppDirectories, InMemorySecretStore, PlatformContext, PlatformKind};
use russh::keys::ssh_key::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use ssh_core::{
    AuthCredentials, ConnectionState, HostKeyDecision, HostKeyPromptHandler,
    HostKeyVerificationRequest,
};
use ssh_keys::{
    GenerateKeyRequest, ImportPublicKeyRequest, KeyAlgorithm, generate_ed25519_keypair,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use storage::{
    AuthenticationMethod, HostQuery, HostSort, HostSortField, KeyId, SortDirection, SqliteStorage,
};
use terminal_core::TerminalSize;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

// ---------------------------------------------------------------------------
// In-process dual-auth (Password + PublicKey) interactive PTY SSH test server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ServerManagerTestSsh {
    server_tag: String,
    passwords: HashMap<String, String>,
    authorized_keys: HashMap<String, HashSet<String>>,
    shell_opens: Arc<AtomicUsize>,
}

struct ServerManagerTestHandler {
    state: ServerManagerTestSsh,
    line_buf: Vec<u8>,
}

impl russh::server::Server for ServerManagerTestSsh {
    type Handler = ServerManagerTestHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        ServerManagerTestHandler {
            state: self.clone(),
            line_buf: Vec::new(),
        }
    }

    fn handle_session_error(&mut self, _error: <Self::Handler as russh::server::Handler>::Error) {}
}

impl russh::server::Handler for ServerManagerTestHandler {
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
                proceed_with_methods: Some(MethodSet::from(
                    &[MethodKind::Password, MethodKind::PublicKey][..],
                )),
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if self
            .state
            .authorized_keys
            .get(user)
            .is_some_and(|fps| fps.contains(&fp))
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(
                    &[MethodKind::Password, MethodKind::PublicKey][..],
                )),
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let count = self.state.shell_opens.fetch_add(1, Ordering::AcqRel) + 1;
        session.channel_success(channel)?;
        let banner = format!("welcome-{}#shell-{count}$ ", self.state.server_tag);
        session.data(channel, banner.into_bytes())?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        for &b in data {
            if b == b'\r' || b == b'\n' {
                let cmd = String::from_utf8_lossy(&self.line_buf).trim().to_owned();
                self.line_buf.clear();
                let reply = format!("\r\n[{}]:{cmd}\r\n$ ", self.state.server_tag);
                session.data(channel, reply.into_bytes())?;
            } else {
                self.line_buf.push(b);
            }
        }
        Ok(())
    }
}

struct RunningTestSsh {
    addr: SocketAddr,
    shell_opens: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for RunningTestSsh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_test_ssh(
    tag: &str,
    passwords: HashMap<String, String>,
    authorized_keys: HashMap<String, HashSet<String>>,
) -> RunningTestSsh {
    let key_gen = generate_ed25519_keypair(tag, None).expect("generate host key");
    let server_key =
        russh::keys::decode_secret_key(key_gen.stored_pem.as_str().expect("utf8"), None)
            .expect("decode host key");

    let config = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        methods: MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]),
        keys: vec![server_key],
        ..russh::server::Config::default()
    });

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let shell_opens = Arc::new(AtomicUsize::new(0));

    let mut server = ServerManagerTestSsh {
        server_tag: tag.to_owned(),
        passwords,
        authorized_keys,
        shell_opens: Arc::clone(&shell_opens),
    };

    let task = tokio::spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });

    RunningTestSsh {
        addr,
        shell_opens,
        task,
    }
}

struct CountingHostKeyHandler {
    decision: HostKeyDecision,
    prompt_count: Arc<AtomicUsize>,
}

impl fmt::Debug for CountingHostKeyHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingHostKeyHandler")
            .field("decision", &self.decision)
            .finish()
    }
}

impl HostKeyPromptHandler for CountingHostKeyHandler {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        self.prompt_count.fetch_add(1, Ordering::AcqRel);
        let decision = self.decision;
        Box::pin(async move { decision })
    }
}

fn test_platform() -> PlatformContext {
    PlatformContext::new(
        PlatformKind::DesktopLinux,
        AppDirectories {
            config_dir: PathBuf::from("/tmp/terbax-p7/config"),
            data_dir: PathBuf::from("/tmp/terbax-p7/data"),
            cache_dir: PathBuf::from("/tmp/terbax-p7/cache"),
        },
    )
}

async fn wait_for<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        sleep(Duration::from_millis(15)).await;
    }
    panic!("condition not met within {timeout:?}");
}

// ---------------------------------------------------------------------------
// 1. Add, Edit, Duplicate, Delete, Validation, Search, Sort, Filter, Groups
// ---------------------------------------------------------------------------

#[test]
fn server_manager_crud_validation_search_sort_filter_and_groups() {
    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let controller = AppController::new(AppServices::with_sqlite_and_keys(
        test_platform(),
        sqlite,
        Arc::clone(&secret_store) as Arc<dyn platform::SecureSecretStore>,
        None,
    ));

    // Validation failures
    assert!(controller.add_server(ServerFormInput::default()).is_err());
    assert!(
        controller
            .add_server(ServerFormInput {
                name: "Bad Port".to_owned(),
                hostname: "10.0.0.1".to_owned(),
                port: "70000".to_owned(),
                username: "ops".to_owned(),
                ..ServerFormInput::default()
            })
            .is_err()
    );
    assert!(
        controller
            .add_server(ServerFormInput {
                name: "Space Host".to_owned(),
                hostname: "bad host.local".to_owned(),
                port: "22".to_owned(),
                username: "ops".to_owned(),
                ..ServerFormInput::default()
            })
            .is_err()
    );

    // Public-only key cannot be assigned to a server
    let pub_gen = generate_ed25519_keypair("pubonly", None).expect("gen");
    let pub_only = controller
        .import_public_key(ImportPublicKeyRequest {
            label: "Public Only".to_owned(),
            public_key_openssh: pub_gen.public.public_key,
        })
        .expect("import pub");
    assert!(
        controller
            .add_server(ServerFormInput {
                name: "Pub Key Host".to_owned(),
                hostname: "10.0.0.9".to_owned(),
                port: "".to_owned(),
                username: "ops".to_owned(),
                authentication_method: AuthenticationMethod::PublicKey,
                key_id: Some(KeyId(pub_only.id.0.clone())),
                ..ServerFormInput::default()
            })
            .is_err()
    );

    // Group creation & update
    let prod = controller
        .create_server_group("Production", "Primary cluster")
        .expect("create prod");
    let staging = controller
        .create_server_group("Staging", "QA nodes")
        .expect("create staging");
    let staging = controller
        .update_server_group(&staging.id, "Staging EU", "Updated QA cluster")
        .expect("update staging");
    assert_eq!(staging.name, "Staging EU");

    // Add server with blank port -> defaults to 22; saved password goes to SecureSecretStore
    let api = controller
        .add_server(ServerFormInput {
            name: "API Alpha".to_owned(),
            hostname: "10.24.0.10".to_owned(),
            port: "".to_owned(), // defaults to 22
            username: "deploy".to_owned(),
            authentication_method: AuthenticationMethod::Password,
            password: Some(SecretBytes::from_string("super-secret-pw".to_owned())),
            group_id: Some(prod.id.clone()),
            tags: vec!["#api, rust, eu".to_owned()],
            notes: "Primary API node".to_owned(),
            favorite: true,
            ..ServerFormInput::default()
        })
        .expect("add api");
    assert_eq!(api.port, DEFAULT_SSH_PORT);
    assert!(api.favorite);
    assert_eq!(api.tags, vec!["api", "eu", "rust"]);
    assert!(controller.has_host_password(&api.id));
    assert_eq!(
        controller
            .get_host_password(&api.id)
            .expect("read pw")
            .expect("pw present")
            .as_str()
            .expect("utf8"),
        "super-secret-pw"
    );

    // Add second server
    let db_host = controller
        .add_server(ServerFormInput {
            name: "DB Primary".to_owned(),
            hostname: "10.24.1.20".to_owned(),
            port: "2222".to_owned(),
            username: "postgres".to_owned(),
            authentication_method: AuthenticationMethod::Agent,
            group_id: Some(staging.id.clone()),
            tags: vec!["postgres".to_owned()],
            notes: "Replica database".to_owned(),
            favorite: false,
            ..ServerFormInput::default()
        })
        .expect("add db");

    // Duplicate server configuration (copy has unique ID, copy name, favorite=false, no copied password)
    let dup = controller.duplicate_server(&api.id).expect("duplicate");
    assert_ne!(dup.id, api.id);
    assert_eq!(dup.name, "API Alpha (Copy)");
    assert_eq!(dup.hostname, api.hostname);
    assert_eq!(dup.port, api.port);
    assert_eq!(dup.group_id, api.group_id);
    assert!(!dup.favorite);
    assert!(!controller.has_host_password(&dup.id));

    let dup2 = controller.duplicate_server(&api.id).expect("duplicate 2");
    assert_eq!(dup2.name, "API Alpha (Copy 2)");

    // Edit server: change port, tags, notes, and clear saved password
    let edited = controller
        .edit_server(
            &api.id,
            ServerFormInput {
                name: "API Alpha Primary".to_owned(),
                hostname: "10.24.0.11".to_owned(),
                port: "2200".to_owned(),
                username: "deploy".to_owned(),
                authentication_method: AuthenticationMethod::Password,
                password: None,
                clear_saved_password: true,
                group_id: Some(prod.id.clone()),
                tags: vec!["api".to_owned(), "critical".to_owned()],
                notes: "Updated notes".to_owned(),
                favorite: true,
                ..ServerFormInput::default()
            },
        )
        .expect("edit api");
    assert_eq!(edited.name, "API Alpha Primary");
    assert_eq!(edited.port, 2200);
    assert!(!controller.has_host_password(&api.id));

    // Toggle favorite
    let toggled = controller
        .toggle_host_favorite(&db_host.id)
        .expect("toggle favorite");
    assert!(toggled.favorite);

    // Search by group name, tag, hostname, notes
    let by_group_search = controller
        .search_hosts(&HostQuery {
            search: Some("Staging EU".to_owned()),
            ..HostQuery::default()
        })
        .expect("search group name");
    assert_eq!(by_group_search.len(), 1);
    assert_eq!(by_group_search[0].id, db_host.id);

    // Filter favorites + Sort by port descending
    let favs = controller
        .search_hosts(&HostQuery {
            favorite_only: true,
            sort: HostSort::new(HostSortField::Port, SortDirection::Descending),
            ..HostQuery::default()
        })
        .expect("favorites");
    assert_eq!(favs.len(), 2);
    assert_eq!(favs[0].id, db_host.id); // port 2222
    assert_eq!(favs[1].id, api.id); // port 2200

    // Deleting group unassigns its hosts instead of deleting them
    controller
        .delete_server_group(&staging.id)
        .expect("delete group");
    assert_eq!(
        controller
            .get_host(&db_host.id)
            .expect("get db")
            .expect("exists")
            .group_id,
        None
    );

    // Delete server removes both SQLite row and any stored password
    controller
        .set_host_password(&dup.id, &SecretBytes::from_string("temp-pw".to_owned()))
        .expect("set temp pw");
    assert!(controller.has_host_password(&dup.id));
    controller.delete_server(&dup.id).expect("delete dup");
    assert!(controller.get_host(&dup.id).expect("get dup").is_none());
    assert!(!controller.has_host_password(&dup.id));
}

// ---------------------------------------------------------------------------
// 2. Full Async One-Click Connect Flows: Password, SSH Key, Unknown Host,
//    Auth Error, Multiple Servers, Dashboard Status, Disconnect & Reconnect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn server_manager_password_key_multi_server_disconnect_and_reconnect_flows() {
    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let prompt_count = Arc::new(AtomicUsize::new(0));
    let host_key_handler = Arc::new(CountingHostKeyHandler {
        decision: HostKeyDecision::TrustAndRemember,
        prompt_count: Arc::clone(&prompt_count),
    });

    let services = AppServices::with_sqlite_and_keys(
        test_platform(),
        Arc::clone(&sqlite),
        Arc::clone(&secret_store) as Arc<dyn platform::SecureSecretStore>,
        None,
    )
    .with_host_key_prompt_handler(host_key_handler);
    let controller = AppController::new(services);

    // Generate two managed Ed25519 keys: one unencrypted, one passphrase-protected
    let plain_key = controller
        .generate_ssh_key(GenerateKeyRequest {
            label: "Auto Deploy Key".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "ops@terbax".to_owned(),
            passphrase: None,
        })
        .expect("generate plain key");
    let enc_pass = SecretBytes::from_string("key-pass-123".to_owned());
    let enc_key = controller
        .generate_ssh_key(GenerateKeyRequest {
            label: "Protected Key".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "secure@terbax".to_owned(),
            passphrase: Some(enc_pass.clone()),
        })
        .expect("generate encrypted key");

    // Start Server A (Password auth) and Server B (PublicKey auth)
    let srv_a = start_test_ssh(
        "srv-pw",
        HashMap::from([("alice".to_owned(), "alice-pass-99".to_owned())]),
        HashMap::new(),
    )
    .await;
    let srv_b = start_test_ssh(
        "srv-key",
        HashMap::new(),
        HashMap::from([(
            "ops".to_owned(),
            HashSet::from([plain_key.fingerprint.clone(), enc_key.fingerprint.clone()]),
        )]),
    )
    .await;

    let grp = controller
        .create_server_group("Cluster", "Test servers")
        .expect("group");

    // Save Server A (Password saved in SecureSecretStore)
    let host_a = controller
        .add_server(ServerFormInput {
            name: "Password Server".to_owned(),
            hostname: "127.0.0.1".to_owned(),
            port: srv_a.addr.port().to_string(),
            username: "alice".to_owned(),
            authentication_method: AuthenticationMethod::Password,
            password: Some(SecretBytes::from_string("alice-pass-99".to_owned())),
            group_id: Some(grp.id.clone()),
            tags: vec!["password".to_owned()],
            favorite: true,
            ..ServerFormInput::default()
        })
        .expect("add host_a");

    // Save Server B (Unencrypted managed SSH key)
    let host_b = controller
        .add_server(ServerFormInput {
            name: "Key Server".to_owned(),
            hostname: "127.0.0.1".to_owned(),
            port: srv_b.addr.port().to_string(),
            username: "ops".to_owned(),
            authentication_method: AuthenticationMethod::PublicKey,
            key_id: Some(KeyId(plain_key.id.0.clone())),
            group_id: Some(grp.id.clone()),
            tags: vec!["ssh-key".to_owned()],
            favorite: false,
            ..ServerFormInput::default()
        })
        .expect("add host_b");

    // Save Server C (Passphrase-protected SSH key — never connected initially)
    let host_c = controller
        .add_server(ServerFormInput {
            name: "Protected Key Server".to_owned(),
            hostname: "127.0.0.1".to_owned(),
            port: srv_b.addr.port().to_string(),
            username: "ops".to_owned(),
            authentication_method: AuthenticationMethod::PublicKey,
            key_id: Some(KeyId(enc_key.id.0.clone())),
            group_id: None,
            ..ServerFormInput::default()
        })
        .expect("add host_c");

    let mut terminals = TerminalSessionManager::new(2000);
    let runtime = controller
        .services()
        .ssh_manager
        .as_ref()
        .expect("ssh manager")
        .runtime()
        .clone();

    // Dashboard before any connection: 3 saved, 0 active, 0 recent, 0 shell opens (no pinging!)
    let initial_dash = controller
        .dashboard_summary(&terminals, &[])
        .expect("initial dash");
    assert_eq!(initial_dash.total_servers, 3);
    assert_eq!(initial_dash.favorite_servers.len(), 1);
    assert_eq!(initial_dash.recent_servers.len(), 0);
    assert_eq!(initial_dash.active_session_count, 0);
    assert_eq!(initial_dash.groups.len(), 1);
    assert_eq!(initial_dash.groups[0].host_count, 2);
    assert_eq!(initial_dash.groups[0].active_count, 0);
    assert_eq!(srv_a.shell_opens.load(Ordering::Acquire), 0);
    assert_eq!(srv_b.shell_opens.load(Ordering::Acquire), 0);

    // --- Test Auth Error (wrong password) does NOT open a terminal tab ---
    let wrong_prep = match controller
        .prepare_host_connection(
            &host_a.id,
            Some(AuthCredentials::Password(SecretBytes::from_string(
                "wrong-password".to_owned(),
            ))),
        )
        .expect("prep wrong")
    {
        ConnectPreparation::Ready(p) => p,
        ConnectPreparation::NeedsCredentials { .. } => panic!("expected ready"),
    };
    let wrong_err = controller
        .connect_prepared_host_async(wrong_prep)
        .await
        .expect_err("wrong password must fail");
    assert_eq!(
        classify_connection_error(&wrong_err).kind,
        ConnectionFailureKind::Authentication
    );
    assert!(terminals.is_empty());

    // --- One-click Connect Server A using saved password from SecureSecretStore ---
    let prep_a = match controller
        .prepare_host_connection(&host_a.id, None)
        .expect("prep A")
    {
        ConnectPreparation::Ready(p) => p,
        ConnectPreparation::NeedsCredentials { reason, .. } => {
            panic!("expected Ready with saved password, got {reason:?}")
        }
    };
    let ssh_a = controller
        .connect_prepared_host_async(prep_a)
        .await
        .expect("connect A succeeds");
    assert_eq!(ssh_a.state(), ConnectionState::Connected);
    let tab_a = terminals.attach_ssh_session(
        ssh_a,
        &runtime,
        host_a.name.clone(),
        TerminalSize::default(),
        None,
    );
    wait_for(Duration::from_secs(4), || {
        tab_a.status() == TerminalSessionStatus::Connected
            && tab_a.visible_text().contains("welcome-srv-pw")
    })
    .await;
    tab_a.send_bytes(b"whoami\r".to_vec());
    wait_for(Duration::from_secs(4), || {
        tab_a.visible_text().contains("[srv-pw]:whoami")
    })
    .await;

    // --- One-click Connect Server B concurrently using unencrypted managed SSH key ---
    let prep_b = match controller
        .prepare_host_connection(&host_b.id, None)
        .expect("prep B")
    {
        ConnectPreparation::Ready(p) => p,
        ConnectPreparation::NeedsCredentials { reason, .. } => {
            panic!("expected Ready with managed key, got {reason:?}")
        }
    };
    let ssh_b = controller
        .connect_prepared_host_async(prep_b)
        .await
        .expect("connect B succeeds");
    let tab_b = terminals.attach_ssh_session(
        ssh_b,
        &runtime,
        host_b.name.clone(),
        TerminalSize::default(),
        None,
    );
    wait_for(Duration::from_secs(4), || {
        tab_b.status() == TerminalSessionStatus::Connected
            && tab_b.visible_text().contains("welcome-srv-key")
    })
    .await;
    tab_b.send_bytes(b"uptime\r".to_vec());
    wait_for(Duration::from_secs(4), || {
        tab_b.visible_text().contains("[srv-key]:uptime")
    })
    .await;

    // --- Passphrase-protected SSH key prompts for passphrase, then connects ---
    match controller
        .prepare_host_connection(&host_c.id, None)
        .expect("prep C")
    {
        ConnectPreparation::NeedsCredentials {
            reason: CredentialPromptReason::KeyPassphraseRequired { key_label, .. },
            ..
        } => {
            assert_eq!(key_label, "Protected Key");
        }
        other => panic!("expected KeyPassphraseRequired, got {other:?}"),
    }
    let prep_c = match controller
        .prepare_host_connection(
            &host_c.id,
            Some(AuthCredentials::ManagedKey {
                key_id: enc_key.id.clone(),
                passphrase: Some(enc_pass),
            }),
        )
        .expect("prep C with passphrase")
    {
        ConnectPreparation::Ready(p) => p,
        ConnectPreparation::NeedsCredentials { .. } => panic!("expected Ready"),
    };
    let ssh_c = controller
        .connect_prepared_host_async(prep_c)
        .await
        .expect("connect C succeeds");
    // Host key for srv_b was already saved on connect B -> host key prompt didn't fire again!
    assert_eq!(prompt_count.load(Ordering::Acquire), 2);
    controller
        .disconnect_ssh_session_async(ssh_c.id())
        .await
        .expect("disconnect C");

    // --- Verify Dashboard reflects 2 open servers simultaneously + 3 recent connections ---
    let active_dash = controller
        .dashboard_summary(&terminals, &[])
        .expect("active dash");
    assert_eq!(active_dash.total_servers, 3);
    assert_eq!(active_dash.connected_session_count, 2);
    assert_eq!(active_dash.active_sessions.len(), 2);
    assert_eq!(active_dash.recent_servers.len(), 3);
    assert_eq!(active_dash.groups[0].active_count, 2);

    // --- Disconnect Server A (while Server B remains connected) ---
    tab_a.disconnect();
    wait_for(Duration::from_secs(4), || {
        tab_a.status() == TerminalSessionStatus::Disconnected
    })
    .await;
    assert_eq!(tab_b.status(), TerminalSessionStatus::Connected);

    let after_disc_dash = controller
        .dashboard_summary(&terminals, &[])
        .expect("dash after disconnect");
    assert_eq!(after_disc_dash.connected_session_count, 1);

    // --- Reconnect Server A cleanly ---
    tab_a.reconnect();
    wait_for(Duration::from_secs(4), || {
        tab_a.status() == TerminalSessionStatus::Connected
            && srv_a.shell_opens.load(Ordering::Acquire) >= 2
    })
    .await;
    tab_a.send_bytes(b"after-reconnect\r".to_vec());
    wait_for(Duration::from_secs(4), || {
        tab_a.visible_text().contains("[srv-pw]:after-reconnect")
    })
    .await;

    let after_reconn_dash = controller
        .dashboard_summary(&terminals, &[])
        .expect("dash after reconnect");
    assert_eq!(after_reconn_dash.connected_session_count, 2);

    terminals.close_all();
}

// ---------------------------------------------------------------------------
// 3. Unknown Host Rejection prevents terminal tab opening & classifies cleanly
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_host_rejection_surfaces_meaningful_error_without_opening_tab() {
    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let prompt_count = Arc::new(AtomicUsize::new(0));
    let reject_handler = Arc::new(CountingHostKeyHandler {
        decision: HostKeyDecision::Reject,
        prompt_count: Arc::clone(&prompt_count),
    });

    let services = AppServices::with_sqlite_and_keys(test_platform(), sqlite, secret_store, None)
        .with_host_key_prompt_handler(reject_handler);
    let controller = AppController::new(services);

    let srv = start_test_ssh(
        "srv-reject",
        HashMap::from([("ops".to_owned(), "secret".to_owned())]),
        HashMap::new(),
    )
    .await;

    let host = controller
        .add_server(ServerFormInput {
            name: "Untrusted Host".to_owned(),
            hostname: "127.0.0.1".to_owned(),
            port: srv.addr.port().to_string(),
            username: "ops".to_owned(),
            authentication_method: AuthenticationMethod::Password,
            password: Some(SecretBytes::from_string("secret".to_owned())),
            ..ServerFormInput::default()
        })
        .expect("add host");

    let prep = match controller
        .prepare_host_connection(&host.id, None)
        .expect("prep")
    {
        ConnectPreparation::Ready(p) => p,
        ConnectPreparation::NeedsCredentials { .. } => panic!("expected Ready"),
    };

    let err = controller
        .connect_prepared_host_async(prep)
        .await
        .expect_err("rejected host key must fail");
    assert_eq!(prompt_count.load(Ordering::Acquire), 1);
    let details = classify_connection_error(&err);
    assert_eq!(details.kind, ConnectionFailureKind::UnknownHost);
    assert!(
        controller
            .list_known_hosts()
            .expect("known hosts")
            .is_empty()
    );
}
