//! Client for the SSH agent running on this computer.
//!
//! Speaks the two requests needed to log in, "list keys" and "sign", over the OpenSSH agent
//! protocol. The client in `russh` is not used because it drops the extra data at the end of
//! a FIDO security key signature, and cannot list keys if the agent also holds a certificate.

use crate::SshError;
use russh::CryptoVec;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, HashAlg, PublicKey};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const AGENT_FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

const SIGN_RSA_SHA2_256: u32 = 2;
const SIGN_RSA_SHA2_512: u32 = 4;

/// Largest reply accepted from an agent (the same limit as in OpenSSH).
const MAX_REPLY_LEN: usize = 256 * 1024;

trait AgentStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Unpin> AgentStream for S {}

/// Where to look for the SSH agent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AgentLocation {
    /// The agent of the desktop session: `SSH_AUTH_SOCK` on Unix; the OpenSSH agent service
    /// and then Pageant on Windows.
    #[default]
    System,
    /// A Unix socket, or a named pipe on Windows.
    Path(PathBuf),
}

/// Connection to an SSH agent together with the keys it offers.
///
/// Private keys stay in the agent: only signatures leave it.
pub struct SshAgent {
    stream: Box<dyn AgentStream>,
    keys: Vec<PublicKey>,
}

impl fmt::Debug for SshAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshAgent")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl SshAgent {
    /// Connects to the agent at `location` and lists its keys.
    ///
    /// Fails if there is no agent, or if it holds no key that can be used to log in.
    pub async fn connect(location: &AgentLocation) -> Result<Self, SshError> {
        let mut reason = None;
        for candidate in candidates(location) {
            match Self::open(candidate).await {
                Ok(agent) if !agent.keys.is_empty() => return Ok(agent),
                // A running agent without keys says more than a missing one.
                Ok(_) => reason = Some("the SSH agent holds no usable keys".to_owned()),
                Err(err) => reason = reason.or(Some(err)),
            }
        }
        Err(SshError::Agent(reason.unwrap_or_else(|| {
            if cfg!(target_os = "android") {
                "there is no SSH agent on Android".to_owned()
            } else {
                "no SSH agent is running (SSH_AUTH_SOCK is not set)".to_owned()
            }
        })))
    }

    async fn open(candidate: Candidate) -> Result<Self, String> {
        let mut agent = Self {
            stream: candidate.open().await?,
            keys: Vec::new(),
        };
        agent.keys = agent.list_keys().await?;
        Ok(agent)
    }

    /// Keys that can be offered to a server, in the order of the agent.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    async fn list_keys(&mut self) -> Result<Vec<PublicKey>, String> {
        let reply = self.request(&[REQUEST_IDENTITIES]).await?;
        parse_identities(&reply).ok_or_else(malformed)
    }

    /// Asks the agent to sign `data`, and returns the signature in SSH wire format.
    ///
    /// This may take as long as the user needs to confirm it or to touch a security key.
    async fn sign(
        &mut self,
        key: &PublicKey,
        hash_alg: Option<HashAlg>,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let blob = key.to_bytes().map_err(|_| malformed())?;
        let is_rsa = matches!(key.algorithm(), Algorithm::Rsa { .. });
        let (flags, rsa_name): (u32, &[u8]) = match hash_alg {
            Some(HashAlg::Sha256) => (SIGN_RSA_SHA2_256, b"rsa-sha2-256"),
            Some(HashAlg::Sha512) => (SIGN_RSA_SHA2_512, b"rsa-sha2-512"),
            _ => (0, b"ssh-rsa"),
        };

        let mut request = vec![SIGN_REQUEST];
        put_string(&mut request, &blob);
        put_string(&mut request, data);
        request.extend_from_slice(&(if is_rsa { flags } else { 0 }).to_be_bytes());

        let reply = self.request(&request).await?;
        match reply.split_first() {
            Some((&SIGN_RESPONSE, mut rest)) => {
                let signature = take_string(&mut rest).ok_or_else(malformed)?;
                let mut inner = signature;
                let algorithm = take_string(&mut inner).ok_or_else(malformed)?;
                // Old agents ignore the flags and sign with SHA-1, which servers refuse.
                if is_rsa && algorithm != rsa_name {
                    return Err("the SSH agent cannot sign with rsa-sha2".to_owned());
                }
                Ok(signature.to_vec())
            }
            Some((&AGENT_FAILURE, _)) => {
                let comment = key.comment();
                let name = if comment.is_empty() {
                    key.fingerprint(HashAlg::Sha256).to_string()
                } else {
                    comment.to_owned()
                };
                Err(format!("the SSH agent refused to use the key `{name}`"))
            }
            _ => Err(malformed()),
        }
    }

    /// Signs a login request and appends the signature, as `russh` expects it.
    pub(crate) async fn sign_request(
        &mut self,
        key: &PublicKey,
        hash_alg: Option<HashAlg>,
        mut request: CryptoVec,
    ) -> Result<CryptoVec, String> {
        let signature = self.sign(key, hash_alg, &request).await?;
        let mut field = Vec::with_capacity(signature.len() + 4);
        put_string(&mut field, &signature);
        request.extend(&field);
        Ok(request)
    }

    async fn request(&mut self, body: &[u8]) -> Result<Vec<u8>, String> {
        let exchange = async {
            let mut message = Vec::with_capacity(body.len() + 4);
            put_string(&mut message, body);
            self.stream.write_all(&message).await?;
            self.stream.flush().await?;
            let len = self.stream.read_u32().await? as usize;
            if len == 0 || len > MAX_REPLY_LEN {
                return Ok(None);
            }
            let mut reply = vec![0; len];
            self.stream.read_exact(&mut reply).await?;
            Ok::<_, std::io::Error>(Some(reply))
        };
        match exchange.await {
            Ok(Some(reply)) => Ok(reply),
            Ok(None) => Err(malformed()),
            Err(err) => Err(format!("lost the connection to the SSH agent ({err})")),
        }
    }
}

type OpenFuture = Pin<Box<dyn Future<Output = Result<Box<dyn AgentStream>, String>> + Send>>;

/// A place where an agent may listen.
#[derive(Debug, Clone)]
enum Candidate {
    Path(PathBuf),
    #[cfg(windows)]
    Pageant,
}

#[cfg(unix)]
fn candidates(location: &AgentLocation) -> Vec<Candidate> {
    match location {
        AgentLocation::Path(path) => vec![Candidate::Path(path.clone())],
        AgentLocation::System => std::env::var_os("SSH_AUTH_SOCK")
            .filter(|path| !path.is_empty())
            .map(|path| Candidate::Path(path.into()))
            .into_iter()
            .collect(),
    }
}

#[cfg(windows)]
fn candidates(location: &AgentLocation) -> Vec<Candidate> {
    match location {
        AgentLocation::Path(path) => vec![Candidate::Path(path.clone())],
        AgentLocation::System => {
            // Git Bash and Cygwin set `SSH_AUTH_SOCK` to a socket that only they can open.
            let pipe = std::env::var("SSH_AUTH_SOCK")
                .ok()
                .filter(|path| path.replace('/', "\\").starts_with(r"\\.\pipe\"))
                .unwrap_or_else(|| r"\\.\pipe\openssh-ssh-agent".to_owned());
            vec![Candidate::Path(pipe.into()), Candidate::Pageant]
        }
    }
}

impl Candidate {
    #[cfg(unix)]
    fn open(self) -> OpenFuture {
        Box::pin(async move {
            let Self::Path(path) = self;
            match tokio::net::UnixStream::connect(&path).await {
                Ok(stream) => Ok(Box::new(stream) as Box<dyn AgentStream>),
                Err(err) => Err(format!(
                    "no SSH agent answers at {} ({err})",
                    path.display()
                )),
            }
        })
    }

    #[cfg(windows)]
    fn open(self) -> OpenFuture {
        use russh::keys::agent::client::AgentClient;
        const NOT_RUNNING: &str = "no SSH agent is running (neither the OpenSSH Authentication Agent service nor Pageant)";

        Box::pin(async move {
            let stream = match self {
                Self::Path(path) => AgentClient::connect_named_pipe(&path)
                    .await
                    .map(AgentClient::into_inner),
                Self::Pageant => AgentClient::connect_pageant()
                    .await
                    .map(AgentClient::into_inner),
            };
            match stream {
                Ok(stream) => Ok(Box::new(stream) as Box<dyn AgentStream>),
                Err(_) => Err(NOT_RUNNING.to_owned()),
            }
        })
    }
}

fn malformed() -> String {
    "the SSH agent sent an invalid reply".to_owned()
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
}

fn take_u32(input: &mut &[u8]) -> Option<u32> {
    let (head, rest) = input.split_first_chunk::<4>()?;
    *input = rest;
    Some(u32::from_be_bytes(*head))
}

fn take_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = take_u32(input)? as usize;
    let (head, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(head)
}

/// Reads the list of keys, leaving out entries that cannot be used, such as certificates.
/// Returns `None` if the reply itself is invalid.
fn parse_identities(reply: &[u8]) -> Option<Vec<PublicKey>> {
    let (&IDENTITIES_ANSWER, mut rest) = reply.split_first()? else {
        return None;
    };
    let count = take_u32(&mut rest)?;
    let mut keys = Vec::new();
    for _ in 0..count {
        let blob = take_string(&mut rest)?;
        let comment = take_string(&mut rest)?;
        if let Ok(mut key) = russh::keys::key::parse_public_key(blob)
            && !matches!(key.key_data(), KeyData::Other(_))
        {
            key.set_comment(crate::interactive::clean_line(&String::from_utf8_lossy(
                comment,
            )));
            keys.push(key);
        }
    }
    Some(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    const SK_ED25519: &str = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICFo/k5LU8863u66YC9eUO2170QduohPURkQnbLa/dczAAAABHNzaDo=";

    fn blob(base64: &str) -> Vec<u8> {
        russh::keys::parse_public_key_base64(base64)
            .expect("test key")
            .to_bytes()
            .expect("encode test key")
    }

    fn answer(entries: &[(&[u8], &str)]) -> Vec<u8> {
        let mut reply = vec![IDENTITIES_ANSWER];
        reply.extend_from_slice(
            &u32::try_from(entries.len())
                .expect("few keys")
                .to_be_bytes(),
        );
        for (key, comment) in entries {
            put_string(&mut reply, key);
            put_string(&mut reply, comment.as_bytes());
        }
        reply
    }

    #[test]
    fn certificates_do_not_hide_the_other_keys() {
        let mut certificate = Vec::new();
        put_string(&mut certificate, b"ssh-ed25519-cert-v01@openssh.com");
        put_string(&mut certificate, &[7; 32]);
        put_string(&mut certificate, &[8; 32]);

        let reply = answer(&[
            (&certificate, "certificate"),
            (&blob(ED25519), "laptop"),
            (&blob(SK_ED25519), "security\u{7} key"),
        ]);
        let keys = parse_identities(&reply).expect("valid reply");
        let names: Vec<_> = keys.iter().map(|key| key.comment().to_owned()).collect();
        assert_eq!(names, ["laptop", "security key"]);
        assert_eq!(keys[1].algorithm(), Algorithm::SkEd25519);
    }

    #[test]
    fn truncated_replies_are_rejected() {
        let reply = answer(&[(&blob(ED25519), "laptop")]);
        for len in 0..reply.len() {
            assert!(parse_identities(&reply[..len]).is_none(), "{len} bytes");
        }
        assert_eq!(parse_identities(&answer(&[])), Some(Vec::new()));
    }

    #[tokio::test]
    async fn security_key_signatures_are_passed_on_whole() {
        let (client, mut agent_side) = tokio::io::duplex(4096);
        let mut signature = Vec::new();
        put_string(&mut signature, b"sk-ssh-ed25519@openssh.com");
        put_string(&mut signature, &[9; 64]);
        // Flags and counter, which the server needs to check the signature.
        signature.extend_from_slice(&[1, 0, 0, 0, 42]);

        let expected = signature.clone();
        let server = tokio::spawn(async move {
            let len = agent_side.read_u32().await.expect("request length") as usize;
            let mut request = vec![0; len];
            agent_side.read_exact(&mut request).await.expect("request");
            let mut body = vec![SIGN_RESPONSE];
            put_string(&mut body, &signature);
            let mut reply = Vec::new();
            put_string(&mut reply, &body);
            agent_side.write_all(&reply).await.expect("reply");
            request
        });

        let key = russh::keys::parse_public_key_base64(SK_ED25519).expect("test key");
        let mut agent = SshAgent {
            stream: Box::new(client),
            keys: vec![key.clone()],
        };
        assert_eq!(agent.sign(&key, None, b"challenge").await, Ok(expected));
        assert_eq!(server.await.expect("agent task")[0], SIGN_REQUEST);
    }
}
