//! Logging in with an SSH agent, with questions from the server, and with two factors,
//! against an in-process `russh` server and a small in-process agent.
#![cfg(unix)]

use crypto::SecretBytes;
use russh::keys::signature::Signer as _;
use russh::keys::ssh_key::getrandom::SysRng;
use russh::keys::ssh_key::rand_core::UnwrapErr;
use russh::keys::ssh_key::{HashAlg, PublicKey};
use russh::keys::{Algorithm, PrivateKey, ssh_encoding::Encode};
use russh::server::{Auth, PublicKeyOffer, Response, Server as _, VerifiedPublicKey};
use russh::{MethodKind, MethodSet};
use ssh_core::{
    AgentAuthProvider, AgentLocation, AuthCredentials, ChannelInteractiveAuthHandler,
    ConnectionConfig, HostKeyDecision, HostKeyPromptHandler, HostKeyVerificationRequest,
    HostKeyVerifier, InteractiveAuthRequest, KeyboardInteractiveAuthProvider,
    PendingInteractiveAuth, SharedRuntime, SshConnectionManager, SshError,
};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage::InMemoryKnownHostsRepository;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

const PASSWORD: &str = "correct horse";
const CODE: &str = "123456";

// ---------------------------------------------------------------------------
// SSH server
// ---------------------------------------------------------------------------

/// Accepts `key` for `alice`. Other users need: `otp` a password and a code as answers,
/// `mfa` first `key` or a password and then a code.
#[derive(Clone)]
struct TestServer {
    key: Option<PublicKey>,
    offered: Arc<Mutex<Vec<String>>>,
}

fn reject(methods: &[MethodKind], partial_success: bool) -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(MethodSet::from(methods)),
        partial_success,
    }
}

impl TestServer {
    fn methods(user: &str) -> &'static [MethodKind] {
        match user {
            "alice" => &[MethodKind::PublicKey],
            "otp" => &[MethodKind::KeyboardInteractive],
            _ => &[MethodKind::PublicKey, MethodKind::Password],
        }
    }

    fn is_known(&self, key: &PublicKey) -> bool {
        self.key
            .as_ref()
            .is_some_and(|known| known.key_data() == key.key_data())
    }
}

impl russh::server::Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = offer.public_key.fingerprint(HashAlg::Sha256).to_string();
        self.offered.lock().expect("lock").push(fingerprint);
        Ok(if self.is_known(offer.public_key) {
            Auth::Accept
        } else {
            reject(Self::methods(user), false)
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(match user {
            "mfa" => reject(&[MethodKind::KeyboardInteractive], true),
            _ => Auth::Accept,
        })
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == "mfa" && password == PASSWORD {
            reject(&[MethodKind::KeyboardInteractive], true)
        } else {
            reject(Self::methods(user), false)
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(response) = response else {
            let code = ("Code\u{1b}[2J: ".into(), true);
            return Ok(Auth::Partial {
                name: "Example Corp".into(),
                instructions: "Open your authenticator app.".into(),
                prompts: if user == "otp" {
                    vec![("Password: ".into(), false), code].into()
                } else {
                    vec![code].into()
                },
            });
        };
        let answers: Vec<_> = response
            .map(|answer| String::from_utf8_lossy(&answer).into_owned())
            .collect();
        let expected: &[&str] = if user == "otp" {
            &[PASSWORD, CODE]
        } else {
            &[CODE]
        };
        Ok(if answers == expected {
            Auth::Accept
        } else {
            reject(&[MethodKind::KeyboardInteractive], false)
        })
    }
}

async fn start_server(key: Option<PublicKey>) -> (SocketAddr, TestServer) {
    let server = TestServer {
        key,
        offered: Arc::default(),
    };
    let config = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(1),
        keys: vec![new_key()],
        ..russh::server::Config::default()
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let mut running = server.clone();
    tokio::spawn(async move { running.run_on_socket(config, &listener).await });
    (addr, server)
}

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).expect("generate key")
}

// ---------------------------------------------------------------------------
// SSH agent
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Signing {
    Allowed,
    /// The user takes this long to confirm.
    AfterDelay(Duration),
    Refused,
}

struct TestAgent {
    _dir: tempfile::TempDir,
    socket: PathBuf,
}

impl TestAgent {
    fn start(keys: Vec<PrivateKey>, signing: Signing) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let socket = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket).expect("bind agent");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                while let Ok(len) = stream.read_u32().await {
                    let mut request = vec![0; len as usize];
                    stream.read_exact(&mut request).await.expect("request");
                    let reply = Self::reply(&keys, signing, &request).await;
                    let mut message = Vec::new();
                    reply.encode(&mut message).expect("encode reply");
                    stream.write_all(&message).await.expect("send reply");
                }
            }
        });
        Self { _dir: dir, socket }
    }

    async fn reply(keys: &[PrivateKey], signing: Signing, request: &[u8]) -> Vec<u8> {
        let blob = |key: &PrivateKey| key.public_key().to_bytes().expect("encode key");
        match request.split_first().expect("request type") {
            (11, _) => {
                let mut reply = vec![12];
                (keys.len() as u32).encode(&mut reply).expect("encode");
                for key in keys {
                    blob(key).encode(&mut reply).expect("encode");
                    "test key".encode(&mut reply).expect("encode");
                }
                reply
            }
            (13, body) => {
                match signing {
                    Signing::Allowed => {}
                    Signing::AfterDelay(delay) => sleep(delay).await,
                    Signing::Refused => return vec![5],
                }
                let (requested, rest) = take_string(body);
                let (data, _flags) = take_string(rest);
                let key = keys.iter().find(|key| blob(key) == requested);
                let signature = key.expect("known key").try_sign(data).expect("sign");
                let mut encoded = Vec::new();
                signature.encode(&mut encoded).expect("encode");
                let mut reply = vec![14];
                encoded.encode(&mut reply).expect("encode");
                reply
            }
            (other, _) => panic!("unexpected agent request {other}"),
        }
    }

    fn provider(&self) -> Arc<AgentAuthProvider> {
        Arc::new(AgentAuthProvider::new(AgentLocation::Path(
            self.socket.clone(),
        )))
    }
}

fn take_string(input: &[u8]) -> (&[u8], &[u8]) {
    let (len, rest) = input.split_first_chunk::<4>().expect("length");
    rest.split_at(u32::from_be_bytes(*len) as usize)
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TrustEveryHost;

impl HostKeyPromptHandler for TrustEveryHost {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        Box::pin(async { HostKeyDecision::TrustOnce })
    }
}

fn manager() -> (SshConnectionManager, mpsc::Receiver<PendingInteractiveAuth>) {
    let (handler, requests) = ChannelInteractiveAuthHandler::new(4);
    let verifier = HostKeyVerifier::new(
        Arc::new(InMemoryKnownHostsRepository::new()),
        Arc::new(TrustEveryHost),
    );
    let runtime = SharedRuntime::current_or_new().expect("runtime");
    let manager = SshConnectionManager::with_runtime(runtime, Arc::new(verifier), None)
        .with_interactive_auth_handler(Arc::new(handler));
    (manager, requests)
}

fn config(addr: SocketAddr, user: &str) -> ConnectionConfig {
    ConnectionConfig::new("127.0.0.1", addr.port(), user)
}

/// Answers each request with the next entry of `rounds`, and returns the requests.
fn answer_with(
    mut requests: mpsc::Receiver<PendingInteractiveAuth>,
    rounds: &[&[&str]],
) -> tokio::task::JoinHandle<Vec<InteractiveAuthRequest>> {
    let rounds: Vec<Vec<SecretBytes>> = rounds
        .iter()
        .map(|round| {
            round
                .iter()
                .map(|answer| SecretBytes::from_string((*answer).to_owned()))
                .collect()
        })
        .collect();
    tokio::spawn(async move {
        let mut seen = Vec::new();
        for answers in rounds {
            let pending = requests.recv().await.expect("a request");
            seen.push(pending.request.clone());
            pending.respond(answers);
        }
        seen
    })
}

// ---------------------------------------------------------------------------
// SSH agent logins
// ---------------------------------------------------------------------------

#[tokio::test]
async fn agent_keys_are_offered_until_one_is_accepted() {
    let keys = vec![new_key(), new_key(), new_key()];
    let accepted = keys[1].public_key().clone();
    let (addr, server) = start_server(Some(accepted.clone())).await;
    let agent = TestAgent::start(keys, Signing::Allowed);

    let (manager, _requests) = manager();
    let session = manager
        .connect_async(config(addr, "alice"), agent.provider())
        .await
        .expect("log in with an agent key");
    assert!(session.is_connected());

    let offered = server.offered.lock().expect("lock").clone();
    assert_eq!(offered.len(), 2, "the third key is not offered");
    assert_eq!(
        offered[1],
        accepted.fingerprint(HashAlg::Sha256).to_string()
    );
}

#[tokio::test]
async fn confirming_an_agent_key_may_take_longer_than_the_timeout() {
    let key = new_key();
    let (addr, _server) = start_server(Some(key.public_key().clone())).await;
    let agent = TestAgent::start(vec![key], Signing::AfterDelay(Duration::from_millis(2500)));
    let (manager, _requests) = manager();
    let config = config(addr, "alice").with_connect_timeout(Duration::from_secs(1));
    manager
        .connect_async(config, agent.provider())
        .await
        .expect("the time to confirm does not count");
}

#[tokio::test]
async fn agent_failures_are_explained() {
    let key = new_key();
    let (addr, _server) = start_server(Some(key.public_key().clone())).await;
    let (manager, _requests) = manager();
    let login = async |agent: &TestAgent| {
        let login = manager.connect_async(config(addr, "alice"), agent.provider());
        timeout(Duration::from_secs(5), login)
            .await
            .expect("no hang")
            .expect_err("login must fail")
    };

    let refused = login(&TestAgent::start(vec![key], Signing::Refused)).await;
    assert!(
        matches!(&refused, SshError::Agent(reason) if reason.contains("refused to use the key `test key`")),
        "{refused}"
    );

    let empty = login(&TestAgent::start(Vec::new(), Signing::Allowed)).await;
    assert!(
        matches!(&empty, SshError::Agent(reason) if reason.contains("no usable keys")),
        "{empty}"
    );

    let unknown = vec![new_key(), new_key()];
    let unknown = login(&TestAgent::start(unknown, Signing::Allowed)).await;
    assert!(
        matches!(&unknown, SshError::AuthenticationFailed(reason) if reason.contains("none of the 2 keys")),
        "{unknown}"
    );

    let mut stopped = TestAgent::start(Vec::new(), Signing::Allowed);
    stopped.socket.set_extension("missing");
    let missing = login(&stopped).await;
    assert!(
        matches!(&missing, SshError::Agent(reason) if reason.contains("no SSH agent answers")),
        "{missing}"
    );
}

// ---------------------------------------------------------------------------
// Questions from the server
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wrong_answers_can_be_corrected() {
    let (addr, _server) = start_server(None).await;
    let (manager, requests) = manager();
    let user = answer_with(requests, &[&[PASSWORD, "000000"], &[PASSWORD, CODE]]);
    manager
        .connect_with_credentials(config(addr, "otp"), AuthCredentials::KeyboardInteractive)
        .await
        .expect("log in with answers");

    let seen = user.await.expect("answers");
    let first = &seen[0];
    assert_eq!((first.username.as_str(), first.port), ("otp", addr.port()));
    assert_eq!(first.name, "Example Corp");
    assert_eq!(first.instructions, "Open your authenticator app.");
    assert_eq!(first.prompts[0].text, "Password:");
    assert!(!first.prompts[0].echo);
    // The escape character is gone.
    assert_eq!(first.prompts[1].text, "Code[2J:");
    assert!(first.prompts[1].echo);
    assert_eq!([seen[0].retry, seen[1].retry], [false, true]);
}

#[tokio::test]
async fn login_fails_after_three_wrong_answers() {
    let (addr, _server) = start_server(None).await;
    let (manager, requests) = manager();
    let user = answer_with(requests, &[&["a", "1"], &["b", "2"], &["c", "3"]]);
    let err = manager
        .connect_with_credentials(config(addr, "otp"), AuthCredentials::KeyboardInteractive)
        .await
        .expect_err("wrong answers");
    assert!(matches!(err, SshError::AuthenticationFailed(_)), "{err}");
    assert_eq!(user.await.expect("answers").len(), 3);
}

#[tokio::test]
async fn closing_the_prompt_or_the_session_cancels_the_login() {
    let (addr, _server) = start_server(None).await;
    let (manager, mut requests) = manager();

    let login =
        manager.connect_with_credentials(config(addr, "otp"), AuthCredentials::KeyboardInteractive);
    let close_prompt = async { drop(requests.recv().await.expect("a request")) };
    let (result, ()) = tokio::join!(login, close_prompt);
    assert_eq!(result.expect_err("cancelled"), SshError::Cancelled);

    let session = manager
        .start_connect(
            config(addr, "otp"),
            Arc::new(KeyboardInteractiveAuthProvider),
        )
        .expect("start");
    let pending = requests.recv().await.expect("a request");
    assert!(!pending.is_abandoned());
    session.cancel();
    let abandoned = async {
        while !pending.is_abandoned() {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(5), abandoned)
        .await
        .expect("the prompt is no longer needed");
}

// ---------------------------------------------------------------------------
// Two factors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn code_is_asked_after_a_key_or_a_password() {
    let key = new_key();
    let (addr, _server) = start_server(Some(key.public_key().clone())).await;
    let agent = TestAgent::start(vec![new_key(), key], Signing::Allowed);

    let (with_agent, requests) = manager();
    let user = answer_with(requests, &[&[CODE]]);
    with_agent
        .connect_async(config(addr, "mfa"), agent.provider())
        .await
        .expect("key and code");
    assert!(!user.await.expect("answers")[0].retry);

    let (with_password, requests) = manager();
    let user = answer_with(requests, &[&["wrong"], &[CODE]]);
    let password = SecretBytes::from_string(PASSWORD.to_owned());
    with_password
        .connect_with_credentials(config(addr, "mfa"), AuthCredentials::Password(password))
        .await
        .expect("password and code");
    assert_eq!(user.await.expect("answers").len(), 2);
}
