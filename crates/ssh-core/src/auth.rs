//! SSH authentication providers supporting passwords, public keys, and
//! passphrase-protected keys without exposing secrets in errors or logs.

use crate::SshError;
use crate::agent::{AgentLocation, SshAgent};
use crypto::SecretBytes;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::HashAlg;
use ssh_keys::{
    ExportPrivateKeyRequest, KeyId, KeyStore, PrivateKeyExportConfirmation, PrivateKeyExportMode,
    SshKeyError,
};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use storage::HostId;

/// Non-secret metadata identifying the connection endpoint being authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTarget {
    /// Associated saved host ID, if any.
    pub host_id: Option<HostId>,
    /// Target hostname or IP address.
    pub hostname: String,
    /// Target TCP port.
    pub port: u16,
    /// Remote SSH username.
    pub username: String,
}

/// Resolved credential material ready to be used in an SSH authentication exchange.
///
/// `Debug` output is strictly redacted and never exposes passwords or private keys.
pub enum ResolvedAuth {
    /// Password credential wrapped in zeroizing [`SecretBytes`].
    Password(SecretBytes),
    /// Decoded private key ready for public-key signature authentication.
    PublicKey {
        /// Decoded `russh` private key.
        key: Arc<PrivateKey>,
        /// Public SHA-256 fingerprint for diagnostics/logging (never secret).
        fingerprint: String,
    },
    /// Connected SSH agent whose keys are offered one after another.
    Agent(SshAgent),
    /// The server asks its questions during the exchange.
    KeyboardInteractive,
}

impl fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("ResolvedAuth::Password([REDACTED])"),
            Self::PublicKey { fingerprint, .. } => f
                .debug_struct("ResolvedAuth::PublicKey")
                .field("fingerprint", fingerprint)
                .finish(),
            Self::Agent(agent) => f.debug_tuple("ResolvedAuth::Agent").field(agent).finish(),
            Self::KeyboardInteractive => f.write_str("ResolvedAuth::KeyboardInteractive"),
        }
    }
}

/// Strategy trait supplying credentials for an SSH connection attempt.
///
/// Implementations may resolve static secrets, unlock managed keys from [`KeyStore`],
/// or asynchronously prompt a frontend for credentials.
pub trait AuthenticationProvider: Send + Sync + fmt::Debug {
    /// Canonical SSH authentication method label (`"password"`, `"publickey"`, etc.).
    fn method_name(&self) -> &'static str;

    /// Resolves authentication credentials for `target`.
    fn resolve(
        &self,
        target: &AuthTarget,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedAuth, SshError>> + Send + '_>>;
}

/// [`AuthenticationProvider`] supplying a password wrapped in [`SecretBytes`].
pub struct PasswordAuthProvider {
    password: SecretBytes,
}

impl PasswordAuthProvider {
    /// Creates a new password provider.
    #[must_use]
    pub fn new(password: SecretBytes) -> Self {
        Self { password }
    }
}

impl fmt::Debug for PasswordAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordAuthProvider")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl AuthenticationProvider for PasswordAuthProvider {
    fn method_name(&self) -> &'static str {
        "password"
    }

    fn resolve(
        &self,
        _target: &AuthTarget,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedAuth, SshError>> + Send + '_>> {
        let password = self.password.clone();
        Box::pin(async move { Ok(ResolvedAuth::Password(password)) })
    }
}

/// [`AuthenticationProvider`] decoding a raw OpenSSH private key PEM (plain or passphrase-protected).
pub struct PrivateKeyAuthProvider {
    private_key_pem: SecretBytes,
    passphrase: Option<SecretBytes>,
}

impl PrivateKeyAuthProvider {
    /// Creates a provider from an OpenSSH private key PEM and optional passphrase.
    #[must_use]
    pub fn from_pem(private_key_pem: SecretBytes, passphrase: Option<SecretBytes>) -> Self {
        Self {
            private_key_pem,
            passphrase,
        }
    }
}

impl fmt::Debug for PrivateKeyAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKeyAuthProvider")
            .field("private_key_pem", &"[REDACTED]")
            .field("has_passphrase", &self.passphrase.is_some())
            .finish()
    }
}

impl AuthenticationProvider for PrivateKeyAuthProvider {
    fn method_name(&self) -> &'static str {
        "publickey"
    }

    fn resolve(
        &self,
        _target: &AuthTarget,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedAuth, SshError>> + Send + '_>> {
        let pem = self.private_key_pem.clone();
        let passphrase = self.passphrase.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || decode_private_key_pem(&pem, passphrase.as_ref()))
                .await
                .map_err(|err| SshError::RuntimeError(format!("key decode task failed: {err}")))?
        })
    }
}

/// [`AuthenticationProvider`] loading a managed SSH key from [`ssh_keys::KeyStore`].
///
/// Supports both unencrypted and passphrase-protected keys stored in the platform
/// [`platform::SecureSecretStore`] without exposing private key material or passphrases.
pub struct KeyStoreAuthProvider {
    key_store: Arc<dyn KeyStore>,
    key_id: KeyId,
    passphrase: Option<SecretBytes>,
}

impl KeyStoreAuthProvider {
    /// Creates a provider referencing `key_id` inside `key_store`.
    #[must_use]
    pub fn new(
        key_store: Arc<dyn KeyStore>,
        key_id: KeyId,
        passphrase: Option<SecretBytes>,
    ) -> Self {
        Self {
            key_store,
            key_id,
            passphrase,
        }
    }
}

impl fmt::Debug for KeyStoreAuthProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStoreAuthProvider")
            .field("key_id", &self.key_id)
            .field("has_passphrase", &self.passphrase.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthenticationProvider for KeyStoreAuthProvider {
    fn method_name(&self) -> &'static str {
        "publickey"
    }

    fn resolve(
        &self,
        _target: &AuthTarget,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedAuth, SshError>> + Send + '_>> {
        let key_store = Arc::clone(&self.key_store);
        let key_id = self.key_id.clone();
        let passphrase = self.passphrase.clone();

        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let decrypted_pem = key_store
                    .export_private_key(ExportPrivateKeyRequest {
                        key_id,
                        confirmation: PrivateKeyExportConfirmation::ExplicitlyConfirmed,
                        passphrase,
                        mode: PrivateKeyExportMode::Decrypted,
                    })
                    .map_err(map_ssh_key_error)?;

                decode_private_key_pem(&decrypted_pem, None)
            })
            .await
            .map_err(|err| SshError::RuntimeError(format!("keystore auth task failed: {err}")))?
        })
    }
}

/// [`AuthenticationProvider`] using the keys held by an SSH agent on this computer.
#[derive(Debug, Clone, Default)]
pub struct AgentAuthProvider {
    location: AgentLocation,
}

impl AgentAuthProvider {
    /// Creates a provider for the agent at `location`.
    #[must_use]
    pub const fn new(location: AgentLocation) -> Self {
        Self { location }
    }
}

impl AuthenticationProvider for AgentAuthProvider {
    fn method_name(&self) -> &'static str {
        "publickey"
    }

    fn resolve(
        &self,
        _target: &AuthTarget,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedAuth, SshError>> + Send + '_>> {
        Box::pin(async move {
            SshAgent::connect(&self.location)
                .await
                .map(ResolvedAuth::Agent)
        })
    }
}

/// [`AuthenticationProvider`] for keyboard-interactive login. The answers come from the
/// [`crate::InteractiveAuthHandler`] of the connection manager once the server asks.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyboardInteractiveAuthProvider;

impl AuthenticationProvider for KeyboardInteractiveAuthProvider {
    fn method_name(&self) -> &'static str {
        "keyboard-interactive"
    }

    fn resolve(
        &self,
        _target: &AuthTarget,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedAuth, SshError>> + Send + '_>> {
        Box::pin(async { Ok(ResolvedAuth::KeyboardInteractive) })
    }
}

/// Convenience credential descriptor convertible into an [`AuthenticationProvider`].
#[derive(Clone)]
pub enum AuthCredentials {
    /// Password authentication.
    Password(SecretBytes),
    /// Public key authentication using a managed key ID from [`KeyStore`].
    ManagedKey {
        /// Managed key identifier.
        key_id: KeyId,
        /// Optional passphrase if the managed key is encrypted.
        passphrase: Option<SecretBytes>,
    },
    /// Public key authentication using raw OpenSSH private key PEM bytes.
    PrivateKeyPem {
        /// OpenSSH private key PEM material.
        pem: SecretBytes,
        /// Optional passphrase if the PEM key is encrypted.
        passphrase: Option<SecretBytes>,
    },
    /// Keys held by the SSH agent of this computer.
    Agent,
    /// Questions asked by the server, such as one-time codes.
    KeyboardInteractive,
}

impl fmt::Debug for AuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("AuthCredentials::Password([REDACTED])"),
            Self::ManagedKey { key_id, passphrase } => f
                .debug_struct("AuthCredentials::ManagedKey")
                .field("key_id", key_id)
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::PrivateKeyPem { passphrase, .. } => f
                .debug_struct("AuthCredentials::PrivateKeyPem")
                .field("pem", &"[REDACTED]")
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::Agent => f.write_str("AuthCredentials::Agent"),
            Self::KeyboardInteractive => f.write_str("AuthCredentials::KeyboardInteractive"),
        }
    }
}

impl AuthCredentials {
    /// Converts these credentials into a concrete [`AuthenticationProvider`].
    pub fn into_provider(
        self,
        key_store: Option<Arc<dyn KeyStore>>,
    ) -> Result<Arc<dyn AuthenticationProvider>, SshError> {
        match self {
            Self::Password(password) => Ok(Arc::new(PasswordAuthProvider::new(password))),
            Self::ManagedKey { key_id, passphrase } => {
                let store = key_store.ok_or_else(|| {
                    SshError::KeyLoadFailed(
                        "managed SSH key store is not configured on the connection manager"
                            .to_owned(),
                    )
                })?;
                Ok(Arc::new(KeyStoreAuthProvider::new(
                    store, key_id, passphrase,
                )))
            }
            Self::PrivateKeyPem { pem, passphrase } => {
                Ok(Arc::new(PrivateKeyAuthProvider::from_pem(pem, passphrase)))
            }
            Self::Agent => Ok(Arc::new(AgentAuthProvider::default())),
            Self::KeyboardInteractive => Ok(Arc::new(KeyboardInteractiveAuthProvider)),
        }
    }
}

fn map_ssh_key_error(err: SshKeyError) -> SshError {
    match err {
        SshKeyError::PassphraseRequired => SshError::PassphraseRequired,
        SshKeyError::InvalidPassphrase => SshError::InvalidPassphrase,
        SshKeyError::NotFound(id) => {
            SshError::KeyLoadFailed(format!("managed key `{id}` not found"))
        }
        SshKeyError::PublicKeyOnly(label) => SshError::KeyLoadFailed(format!(
            "key `{label}` is public-only and has no private key for authentication"
        )),
        SshKeyError::SecureStorage(err) => {
            SshError::KeyLoadFailed(format!("secure key store error: {err}"))
        }
        other => SshError::KeyLoadFailed(other.to_string()),
    }
}

/// Decodes an OpenSSH/PKCS#8 private key PEM into a [`russh::keys::PrivateKey`].
///
/// Errors are strictly sanitized and never include key bytes or passphrases.
pub(crate) fn decode_private_key_pem(
    pem: &SecretBytes,
    passphrase: Option<&SecretBytes>,
) -> Result<ResolvedAuth, SshError> {
    let pem_str = pem.as_str().map_err(|_| {
        SshError::KeyLoadFailed("private key material is not valid UTF-8".to_owned())
    })?;

    let pass_str = match passphrase {
        Some(secret) => Some(secret.as_str().map_err(|_| SshError::InvalidPassphrase)?),
        None => None,
    };

    let key = russh::keys::decode_secret_key(pem_str, pass_str).map_err(|err| match err {
        russh::keys::Error::KeyIsEncrypted => SshError::PassphraseRequired,
        russh::keys::Error::SshKey(ssh_err) => {
            let lower = ssh_err.to_string().to_ascii_lowercase();
            if lower.contains("encrypted") && pass_str.is_none() {
                SshError::PassphraseRequired
            } else if pass_str.is_some()
                && (lower.contains("decrypt")
                    || lower.contains("crypto")
                    || lower.contains("mac")
                    || lower.contains("padding")
                    || lower.contains("passphrase"))
            {
                SshError::InvalidPassphrase
            } else {
                SshError::KeyLoadFailed("invalid or unsupported SSH private key format".to_owned())
            }
        }
        russh::keys::Error::KeyIsCorrupt => {
            if pass_str.is_some() {
                SshError::InvalidPassphrase
            } else {
                SshError::KeyLoadFailed("corrupt SSH private key".to_owned())
            }
        }
        russh::keys::Error::UnsupportedKeyType {
            key_type_string, ..
        } => SshError::KeyLoadFailed(format!("unsupported SSH key algorithm `{key_type_string}`")),
        _ => {
            if pass_str.is_some() {
                SshError::InvalidPassphrase
            } else {
                SshError::KeyLoadFailed("failed to decode SSH private key".to_owned())
            }
        }
    })?;

    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    Ok(ResolvedAuth::PublicKey {
        key: Arc::new(key),
        fingerprint,
    })
}
