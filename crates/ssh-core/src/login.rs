//! User authentication on a connection whose host key has been verified.

use crate::SessionId;
use crate::agent::SshAgent;
use crate::auth::{AuthTarget, AuthenticationProvider, ResolvedAuth};
use crate::error::SshError;
use crate::interactive::{
    InteractiveAuthHandler, InteractiveAuthRequest, InteractivePrompt, MAX_PROMPTS, clean_line,
    clean_text,
};
use crate::session::PromptTimer;
use crypto::SecretBytes;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::{Algorithm, HashAlg};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg};
use russh::{MethodKind, Signer};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::error::Elapsed;
use tokio::time::{Instant, timeout};

/// How often the user may answer before the connection fails (the same as in OpenSSH).
const MAX_INTERACTIVE_ATTEMPTS: u32 = 3;

/// Upper bound on the rounds of questions in one login.
const MAX_INTERACTIVE_ROUNDS: u32 = 32;

/// How long the server may take to reply during keyboard-interactive login. It can be waiting
/// for the user to confirm the login on a phone, so the connection timeout is too short.
const INTERACTIVE_REPLY_TIMEOUT: Duration = Duration::from_secs(120);

/// One login attempt.
pub(crate) struct Login<'a, H: client::Handler> {
    pub(crate) handle: &'a mut Handle<H>,
    pub(crate) target: AuthTarget,
    pub(crate) session_id: &'a SessionId,
    pub(crate) interactive: &'a dyn InteractiveAuthHandler,
    /// Extends `deadline` by the time the user needs to confirm the use of an agent key.
    pub(crate) timer: &'a PromptTimer,
    pub(crate) deadline: Instant,
    pub(crate) timeout_secs: u64,
}

impl<H: client::Handler> Login<'_, H> {
    pub(crate) async fn run(&mut self, auth: &dyn AuthenticationProvider) -> Result<(), SshError> {
        let resolved = self
            .timer
            .timeout_at(self.deadline, auth.resolve(&self.target))
            .await
            .ok_or(self.timeout("credential resolution"))??;

        let (result, kind, label) = match resolved {
            ResolvedAuth::Password(password) => (
                self.password(&password).await?,
                MethodKind::Password,
                "password",
            ),
            ResolvedAuth::PublicKey { key, .. } => (
                self.private_key(key).await?,
                MethodKind::PublicKey,
                "publickey",
            ),
            ResolvedAuth::Agent(mut agent) => (
                self.agent(&mut agent).await?,
                MethodKind::PublicKey,
                "publickey",
            ),
            ResolvedAuth::KeyboardInteractive => return self.keyboard_interactive().await,
        };

        // Either the server accepted this as the first factor and now wants a code, or it only
        // takes answers to its questions, as with `PasswordAuthentication no` and PAM.
        if let AuthResult::Failure {
            partial_success,
            remaining_methods,
        } = &result
            && remaining_methods.contains(&MethodKind::KeyboardInteractive)
            && (*partial_success || !remaining_methods.contains(&kind))
        {
            return self.keyboard_interactive().await;
        }
        evaluate_auth_result(result, kind, label)
    }

    async fn password(&mut self, password: &SecretBytes) -> Result<AuthResult, SshError> {
        let password = password.as_str().map_err(|_| {
            SshError::AuthenticationFailed("password contains invalid UTF-8 bytes".to_owned())
        })?;
        let login = self
            .handle
            .authenticate_password(&self.target.username, password);
        let result = self.timer.timeout_at(self.deadline, login).await;
        result
            .ok_or(self.timeout("password authentication"))?
            .map_err(|err| self.transport_error(err))
    }

    async fn private_key(&mut self, key: Arc<PrivateKey>) -> Result<AuthResult, SshError> {
        let hash_alg = self.rsa_hash(&key.algorithm()).await;
        let key = PrivateKeyWithHashAlg::new(key, hash_alg);
        let login = self
            .handle
            .authenticate_publickey(&self.target.username, key);
        let result = self.timer.timeout_at(self.deadline, login).await;
        result
            .ok_or(self.timeout("public key authentication"))?
            .map_err(|err| self.transport_error(err))
    }

    /// Offers the keys of the agent until the server accepts one.
    async fn agent(&mut self, agent: &mut SshAgent) -> Result<AuthResult, SshError> {
        let keys = agent.keys().to_vec();
        for (index, key) in keys.iter().enumerate() {
            let hash_alg = self.rsa_hash(&key.algorithm()).await;
            let mut signer = TimedSigner {
                agent,
                timer: self.timer,
            };
            let login = self.handle.authenticate_publickey_with(
                &self.target.username,
                key.clone(),
                hash_alg,
                &mut signer,
            );
            let result = self.timer.timeout_at(self.deadline, login).await;
            let result = match result.ok_or(self.timeout("public key authentication"))? {
                Ok(result) => result,
                // The server is still waiting for this signature, so no other key can be tried.
                Err(AgentSignError::Agent(reason)) => return Err(SshError::Agent(reason)),
                Err(AgentSignError::ConnectionClosed) => return Err(closed_during_login()),
            };
            match &result {
                AuthResult::Failure {
                    partial_success: false,
                    remaining_methods,
                } if remaining_methods.is_empty() => {
                    // Servers close the connection after a few refused keys.
                    return Err(SshError::AuthenticationFailed(format!(
                        "the server stopped the login after refusing {} of the {} keys in the SSH agent",
                        index + 1,
                        keys.len()
                    )));
                }
                AuthResult::Failure {
                    partial_success: false,
                    remaining_methods,
                } if remaining_methods.contains(&MethodKind::PublicKey) => {}
                _ => return Ok(result),
            }
        }
        Err(SshError::AuthenticationFailed(match keys.len() {
            1 => "the server does not accept the key in the SSH agent".to_owned(),
            n => format!("the server accepts none of the {n} keys in the SSH agent"),
        }))
    }

    /// Passes the questions of the server to the user and the answers back.
    async fn keyboard_interactive(&mut self) -> Result<(), SshError> {
        let mut attempt = 1;
        // Whether the user has answered anything since the exchange was last started.
        let mut answered = false;
        let mut reply = self.start_interactive().await?;
        for _ in 0..MAX_INTERACTIVE_ROUNDS {
            reply = match reply {
                KeyboardInteractiveAuthResponse::Success => return Ok(()),
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let answers = if prompts.is_empty() {
                        Vec::new()
                    } else {
                        let prompts = prompts
                            .into_iter()
                            .map(|prompt| InteractivePrompt {
                                text: clean_line(&prompt.prompt),
                                echo: prompt.echo,
                            })
                            .collect();
                        let retry = attempt > 1 && !answered;
                        answered = true;
                        self.ask(&name, &instructions, prompts, retry).await?
                    };
                    self.answer_interactive(answers).await?
                }
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    let again = remaining_methods.contains(&MethodKind::KeyboardInteractive);
                    if partial_success && again {
                        attempt = 1;
                    } else if !partial_success
                        && again
                        && answered
                        && attempt < MAX_INTERACTIVE_ATTEMPTS
                    {
                        attempt += 1;
                    } else {
                        return evaluate_auth_result(
                            AuthResult::Failure {
                                remaining_methods,
                                partial_success,
                            },
                            MethodKind::KeyboardInteractive,
                            "keyboard-interactive",
                        );
                    }
                    answered = false;
                    self.start_interactive().await?
                }
            };
        }
        Err(SshError::ProtocolError(
            "the server keeps asking questions without finishing the login".to_owned(),
        ))
    }

    async fn ask(
        &self,
        name: &str,
        instructions: &str,
        prompts: Vec<InteractivePrompt>,
        retry: bool,
    ) -> Result<Vec<String>, SshError> {
        let count = prompts.len();
        if count > MAX_PROMPTS {
            return Err(SshError::ProtocolError(format!(
                "the server asked {count} questions at once"
            )));
        }
        let request = InteractiveAuthRequest {
            session_id: self.session_id.clone(),
            hostname: self.target.hostname.clone(),
            port: self.target.port,
            username: self.target.username.clone(),
            name: clean_line(name),
            instructions: clean_text(instructions),
            prompts,
            retry,
        };
        let answers = self
            .interactive
            .answer(request)
            .await
            .ok_or(SshError::Cancelled)?;
        if answers.len() != count {
            return Err(SshError::AuthenticationFailed(
                "not every question of the server was answered".to_owned(),
            ));
        }
        answers
            .iter()
            .map(|answer| answer.as_str().map(str::to_owned))
            .collect::<Result<_, _>>()
            .map_err(|_| {
                SshError::AuthenticationFailed("an answer contains invalid UTF-8 bytes".to_owned())
            })
    }

    async fn start_interactive(&mut self) -> Result<KeyboardInteractiveAuthResponse, SshError> {
        let start = self
            .handle
            .authenticate_keyboard_interactive_start(&self.target.username, None::<String>);
        let reply = timeout(INTERACTIVE_REPLY_TIMEOUT, start).await;
        self.interactive_reply(reply)
    }

    async fn answer_interactive(
        &mut self,
        answers: Vec<String>,
    ) -> Result<KeyboardInteractiveAuthResponse, SshError> {
        let respond = self
            .handle
            .authenticate_keyboard_interactive_respond(answers);
        let reply = timeout(INTERACTIVE_REPLY_TIMEOUT, respond).await;
        self.interactive_reply(reply)
    }

    fn interactive_reply(
        &self,
        reply: Result<Result<KeyboardInteractiveAuthResponse, russh::Error>, Elapsed>,
    ) -> Result<KeyboardInteractiveAuthResponse, SshError> {
        match reply {
            Ok(Ok(reply)) => Ok(reply),
            // Servers give up when nobody answers for a while.
            Ok(Err(russh::Error::SendError | russh::Error::RecvError)) => {
                Err(closed_during_login())
            }
            Ok(Err(err)) => Err(self.transport_error(err)),
            Err(_) => Err(SshError::Timeout {
                operation: "keyboard-interactive authentication",
                timeout_secs: INTERACTIVE_REPLY_TIMEOUT.as_secs(),
            }),
        }
    }

    /// Picks the hash for RSA signatures that the server supports.
    async fn rsa_hash(&self, algorithm: &Algorithm) -> Option<HashAlg> {
        if !matches!(algorithm, Algorithm::Rsa { .. }) {
            return None;
        }
        match timeout(
            Duration::from_secs(2),
            self.handle.best_supported_rsa_hash(),
        )
        .await
        {
            Ok(Ok(Some(hash_alg))) => hash_alg,
            _ => None,
        }
    }

    fn timeout(&self, operation: &'static str) -> SshError {
        SshError::Timeout {
            operation,
            timeout_secs: self.timeout_secs,
        }
    }

    fn transport_error(&self, err: russh::Error) -> SshError {
        SshError::from_russh_error(
            err,
            &self.target.hostname,
            self.target.port,
            self.timeout_secs,
        )
    }
}

/// Why signing a login request with an agent key failed.
enum AgentSignError {
    Agent(String),
    /// The SSH connection closed meanwhile.
    ConnectionClosed,
}

impl From<russh::SendError> for AgentSignError {
    fn from(_: russh::SendError) -> Self {
        Self::ConnectionClosed
    }
}

/// Signs with an agent key without counting the time the user needs to confirm it.
struct TimedSigner<'a> {
    agent: &'a mut SshAgent,
    timer: &'a PromptTimer,
}

impl Signer for TimedSigner<'_> {
    type Error = AgentSignError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let AgentIdentity::PublicKey { key, .. } = key else {
            // Logins offer plain agent keys only.
            return Err(AgentSignError::Agent(
                "certificates of the SSH agent are not supported".to_owned(),
            ));
        };
        self.timer.open();
        let signed = self.agent.sign_request(key, hash_alg, to_sign).await;
        self.timer.close();
        signed.map_err(AgentSignError::Agent)
    }
}

fn closed_during_login() -> SshError {
    SshError::ServerDisconnected {
        reason: "the server closed the connection before the login was finished".to_owned(),
    }
}

fn evaluate_auth_result(
    result: AuthResult,
    attempted_kind: MethodKind,
    attempted_label: &str,
) -> Result<(), SshError> {
    match result {
        AuthResult::Success => Ok(()),
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } => {
            let available = || -> Vec<String> {
                remaining_methods
                    .iter()
                    .map(|kind| <&str>::from(kind).to_owned())
                    .collect()
            };
            if partial_success {
                return Err(SshError::AuthenticationFailed(format!(
                    "{attempted_label} was accepted, but the server also requires {}",
                    available().join(" or ")
                )));
            }
            if !remaining_methods.is_empty() && !remaining_methods.contains(&attempted_kind) {
                return Err(SshError::UnsupportedAuthentication {
                    requested: attempted_label.to_owned(),
                    available: available(),
                });
            }
            Err(SshError::AuthenticationFailed(format!(
                "{attempted_label} authentication rejected by server"
            )))
        }
    }
}
