//! Integration tests verifying `app-core` orchestration of the `ssh-core` engine,
//! `SqliteStorage` (hosts + known_hosts), and `SshKeyManager`.

use app_core::{AppController, AppServices, SftpHostTarget};
use crypto::SecretBytes;
use platform::{AppDirectories, InMemorySecretStore, PlatformContext, PlatformKind};
use russh::keys::ssh_key::HashAlg;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use ssh_core::{
    AuthCredentials, ConnectionState, HostKeyDecision, HostKeyPromptHandler,
    HostKeyVerificationRequest,
};
use ssh_keys::{GenerateKeyRequest, KeyAlgorithm, generate_ed25519_keypair};
use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use storage::{AuthenticationMethod, HostId, KeyId, SqliteStorage, SshHost};
use tokio::net::TcpListener;

#[derive(Clone)]
struct AppCoreTestServer {
    authorized_fingerprints: HashSet<String>,
}

impl russh::server::Server for AppCoreTestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.clone()
    }
}

impl russh::server::Handler for AppCoreTestServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if user == "ops" && self.authorized_fingerprints.contains(&fp) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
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

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_owned();
        session.channel_success(channel)?;
        let out = format!("app-core-exec:{cmd}\n");
        session.data(channel, out.into_bytes())?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

struct ConfirmNewHostHandler;

impl fmt::Debug for ConfirmNewHostHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfirmNewHostHandler")
    }
}

impl HostKeyPromptHandler for ConfirmNewHostHandler {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        Box::pin(async { HostKeyDecision::TrustAndRemember })
    }
}

fn test_platform() -> PlatformContext {
    PlatformContext::new(
        PlatformKind::DesktopLinux,
        AppDirectories {
            config_dir: PathBuf::from("/tmp/terbax-test/config"),
            data_dir: PathBuf::from("/tmp/terbax-test/data"),
            cache_dir: PathBuf::from("/tmp/terbax-test/cache"),
        },
    )
}

#[tokio::test]
async fn app_controller_connects_saved_host_with_managed_key_and_manages_known_hosts() {
    let sqlite = Arc::new(SqliteStorage::open_in_memory().expect("open sqlite"));
    let secret_store = Arc::new(InMemorySecretStore::new());
    let services = AppServices::with_sqlite_and_keys(test_platform(), sqlite, secret_store, None)
        .with_host_key_prompt_handler(Arc::new(ConfirmNewHostHandler));
    let controller = AppController::new(services);

    // 1. Generate a passphrase-protected Ed25519 key through AppController.
    let key_pass = SecretBytes::from_string("app-core-key-pass".to_owned());
    let managed_key = controller
        .generate_ssh_key(GenerateKeyRequest {
            label: "Deploy Key".to_owned(),
            algorithm: KeyAlgorithm::Ed25519,
            comment: "ops@terbax".to_owned(),
            passphrase: Some(key_pass.clone()),
        })
        .expect("generate key");

    // 2. Start local test SSH server trusting the generated key.
    let server_key_gen = generate_ed25519_keypair("srv", None).expect("gen server key");
    let server_key =
        russh::keys::decode_secret_key(server_key_gen.stored_pem.as_str().expect("utf8"), None)
            .expect("decode server key");
    let server_config = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        keys: vec![server_key],
        ..russh::server::Config::default()
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut server = AppCoreTestServer {
        authorized_fingerprints: HashSet::from([managed_key.fingerprint.clone()]),
    };
    let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let running = server.run_on_socket(server_config, &listener);
        let _ = handle_tx.send(running.handle());
        let _ = running.await;
    });
    let shutdown = handle_rx.await.expect("receive server handle");

    // 3. Save SSH host profile associated with the managed key.
    let host_id = HostId("host-local-1".to_owned());
    controller
        .create_host(SshHost {
            id: host_id.clone(),
            name: "Local Test Server".to_owned(),
            hostname: "127.0.0.1".to_owned(),
            port: addr.port(),
            username: "ops".to_owned(),
            authentication_method: AuthenticationMethod::PublicKey,
            key_id: Some(KeyId(managed_key.id.0.clone())),
            group_id: None,
            notes: "Integration test target".to_owned(),
            tags: vec!["test".to_owned()],
            favorite: false,
            last_connected_at: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        })
        .expect("create host");

    // 4. Connect via AppController using the saved host + key passphrase.
    let session = controller
        .connect_host_async(
            &host_id,
            Some(AuthCredentials::ManagedKey {
                key_id: managed_key.id.clone(),
                passphrase: Some(key_pass),
            }),
        )
        .await
        .expect("app-core connect succeeds");

    assert_eq!(session.state(), ConnectionState::Connected);
    assert_eq!(session.host_id(), Some(&host_id));
    assert_eq!(
        controller
            .snapshot()
            .expect("snapshot")
            .active_session_count,
        1
    );

    // 5. Execute remote command via AppController.
    let out = controller
        .exec_ssh_command_async(session.id(), "status", Some(Duration::from_secs(5)))
        .await
        .expect("exec succeeds");
    assert_eq!(out.stdout_lossy(), "app-core-exec:status\n");
    assert_eq!(out.exit_status, Some(0));

    // 5b. The SFTP browser reuses the live SSH session instead of opening a new connection.
    assert!(controller.sftp_manager().is_ok());
    let choices = controller.list_sftp_session_choices();
    assert_eq!(choices.len(), 1);
    assert_eq!(&choices[0].session_id, session.id());
    assert_eq!(choices[0].host_id.as_ref(), Some(&host_id));
    match controller
        .sftp_target_for_host(&host_id, None)
        .expect("resolve SFTP target")
    {
        SftpHostTarget::Reuse(ctx) => {
            assert_eq!(ctx.session().id(), session.id());
            assert!(ctx.label().starts_with("Local Test Server ("));
        }
        other => panic!("expected session reuse, got {other:?}"),
    }
    let ctx = controller
        .sftp_context_for_session(session.id())
        .expect("context for live session");
    assert!(ctx.is_connected());
    assert_eq!(
        controller.list_ssh_sessions().len(),
        1,
        "no extra SSH session created"
    );

    // 6. Verify known_hosts persisted in SQLite and can be listed & removed via AppController.
    let known = controller.list_known_hosts().expect("list known hosts");
    assert_eq!(known.len(), 1);
    controller
        .remove_known_host_endpoint("127.0.0.1", addr.port())
        .expect("remove known host");
    assert!(controller.list_known_hosts().expect("list").is_empty());

    // 7. Disconnect gracefully and verify active session count drops to 0.
    controller
        .disconnect_ssh_session_async(session.id())
        .await
        .expect("disconnect succeeds");
    assert_eq!(
        controller
            .snapshot()
            .expect("snapshot")
            .active_session_count,
        0
    );

    // A disconnected session is never reused for SFTP.
    assert!(controller.list_sftp_session_choices().is_empty());
    assert!(controller.sftp_context_for_session(session.id()).is_err());
    assert!(!matches!(
        controller.sftp_target_for_host(&host_id, None),
        Ok(SftpHostTarget::Reuse(_))
    ));

    shutdown.shutdown("done".to_owned());
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
}
