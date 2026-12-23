//! SSH host key verification (`known_hosts`) and security warnings.
//!
//! # Security Policy
//! - Trusted host fingerprints are persisted via [`storage::KnownHostsRepository`].
//! - Unknown hosts emit a [`HostKeySecurityWarning`] and REQUIRE explicit user
//!   confirmation ([`HostKeyDecision::TrustAndRemember`] or [`HostKeyDecision::TrustOnce`])
//!   before the handshake may proceed.
//! - Changed host keys emit a critical MITM [`HostKeySecurityWarning`] and are
//!   **NEVER** automatically accepted. To trust a legitimately rotated host key,
//!   the user must explicitly remove the old trusted entry first.

use crate::{CancellationToken, SessionId, SshError};
use russh::keys::ssh_key::{HashAlg, PublicKey};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use storage::{KnownHostRecord, KnownHostsRepository};
use tokio::sync::{mpsc, oneshot};

/// Formats the canonical OpenSSH `known_hosts` host pattern for `(hostname, port)`.
///
/// - Port `22` uses the normalized lowercase host (e.g. `example.com`, `127.0.0.1`, `::1`).
/// - Non-default ports use bracketed notation (e.g. `[example.com]:2222`, `[::1]:2222`).
#[must_use]
pub fn format_host_pattern(hostname: &str, port: u16) -> String {
    let trimmed = hostname.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.to_ascii_lowercase();
    if port == 22 {
        normalized
    } else {
        format!("[{normalized}]:{port}")
    }
}

/// Public information describing a server host key presented during SSH handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyInfo {
    /// Canonical `known_hosts` pattern (`host` or `[host]:port`).
    pub host_pattern: String,
    /// Target hostname or IP address.
    pub hostname: String,
    /// Target TCP port.
    pub port: u16,
    /// SSH public key algorithm name (e.g. `ssh-ed25519`).
    pub algorithm: String,
    /// Canonical OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// Canonical OpenSSH public key line.
    pub public_key_openssh: String,
}

impl HostKeyInfo {
    /// Extracts [`HostKeyInfo`] from a `russh` server [`PublicKey`].
    pub fn from_public_key(
        hostname: &str,
        port: u16,
        public_key: &PublicKey,
    ) -> Result<Self, SshError> {
        let host_pattern = format_host_pattern(hostname, port);
        let algorithm = public_key.algorithm().as_str().to_owned();
        if algorithm.trim().is_empty() {
            return Err(SshError::InvalidHostKey {
                host: host_pattern,
                reason: "server presented host key with empty algorithm".to_owned(),
            });
        }
        let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
        if fingerprint.trim().is_empty() {
            return Err(SshError::InvalidHostKey {
                host: host_pattern,
                reason: "failed to compute SHA-256 fingerprint for server host key".to_owned(),
            });
        }
        let public_key_openssh =
            public_key
                .to_openssh()
                .map_err(|err| SshError::InvalidHostKey {
                    host: host_pattern.clone(),
                    reason: format!("failed to encode server public key: {err}"),
                })?;

        Ok(Self {
            host_pattern,
            hostname: hostname.to_owned(),
            port,
            algorithm,
            fingerprint,
            public_key_openssh,
        })
    }

    /// Converts this key info into a [`KnownHostRecord`] suitable for persistence.
    #[must_use]
    pub fn to_known_host_record(&self) -> KnownHostRecord {
        KnownHostRecord {
            host_pattern: self.host_pattern.clone(),
            algorithm: self.algorithm.clone(),
            fingerprint: self.fingerprint.clone(),
        }
    }
}

/// Severity level for a [`HostKeySecurityWarning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyWarningSeverity {
    /// First-time connection to an unknown host requiring explicit verification.
    Notice,
    /// Previously trusted host presented a different key (possible MITM attack).
    Critical,
}

/// Result of comparing a presented host key against local `known_hosts` storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// Host key matches a previously trusted `known_hosts` entry.
    Trusted,
    /// Host is not present in `known_hosts` yet.
    Unknown,
    /// Host already has a trusted entry whose fingerprint/key does not match.
    Changed {
        /// Previously trusted fingerprint recorded in `known_hosts`.
        expected_fingerprint: String,
        /// Previously trusted algorithm recorded in `known_hosts`.
        expected_algorithm: String,
    },
}

/// Structured security warning surfaced to UI/callers when a host key is unknown or changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeySecurityWarning {
    /// Warning severity (`Notice` for unknown host, `Critical` for changed key).
    pub severity: HostKeyWarningSeverity,
    /// Verification status that triggered the warning.
    pub status: HostKeyStatus,
    /// Canonical host pattern (`host` or `[host]:port`).
    pub host_pattern: String,
    /// Algorithm of the presented key.
    pub algorithm: String,
    /// SHA-256 fingerprint of the presented key.
    pub presented_fingerprint: String,
    /// Previously trusted SHA-256 fingerprint, if this is a changed-key warning.
    pub expected_fingerprint: Option<String>,
    /// Short user-facing warning headline.
    pub title: String,
    /// Detailed explanation of the security risk.
    pub message: String,
    /// Actionable guidance for the user.
    pub remediation: String,
}

impl HostKeySecurityWarning {
    /// Constructs a security warning for a first-time (unknown) host connection.
    #[must_use]
    pub fn unknown_host(info: &HostKeyInfo) -> Self {
        Self {
            severity: HostKeyWarningSeverity::Notice,
            status: HostKeyStatus::Unknown,
            host_pattern: info.host_pattern.clone(),
            algorithm: info.algorithm.clone(),
            presented_fingerprint: info.fingerprint.clone(),
            expected_fingerprint: None,
            title: format!("Unknown SSH host `{}`", info.host_pattern),
            message: format!(
                "The authenticity of host `{}` cannot be established. Its {} key fingerprint is {}.",
                info.host_pattern, info.algorithm, info.fingerprint
            ),
            remediation:
                "Verify the fingerprint with the server administrator before confirming trust."
                    .to_owned(),
        }
    }

    /// Constructs a critical MITM security warning for a changed host key.
    #[must_use]
    pub fn changed_host_key(
        info: &HostKeyInfo,
        expected_algorithm: String,
        expected_fingerprint: String,
    ) -> Self {
        Self {
            severity: HostKeyWarningSeverity::Critical,
            status: HostKeyStatus::Changed {
                expected_fingerprint: expected_fingerprint.clone(),
                expected_algorithm,
            },
            host_pattern: info.host_pattern.clone(),
            algorithm: info.algorithm.clone(),
            presented_fingerprint: info.fingerprint.clone(),
            expected_fingerprint: Some(expected_fingerprint.clone()),
            title: format!("REMOTE HOST IDENTIFICATION HAS CHANGED for `{}`", info.host_pattern),
            message: format!(
                "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY! Host `{}` presented {} key {}, which does NOT match the trusted fingerprint {}. This connection has been blocked.",
                info.host_pattern, info.algorithm, info.fingerprint, expected_fingerprint
            ),
            remediation: "Do not proceed unless you have confirmed an intentional server key rotation. If legitimate, explicitly remove the previously trusted host key and reconnect."
                .to_owned(),
        }
    }
}

/// Explicit user decision for an unknown host key prompt.
///
/// Note: Changed host keys NEVER prompt for acceptance; they are always rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyDecision {
    /// Explicitly trust the new host and persist its fingerprint to `known_hosts`.
    TrustAndRemember,
    /// Explicitly trust the new host for this connection only (do not persist).
    TrustOnce,
    /// Reject the unknown host and abort the connection.
    Reject,
}

/// Interactive confirmation request emitted when connecting to an unknown host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyVerificationRequest {
    /// Session awaiting confirmation.
    pub session_id: SessionId,
    /// Presented server host key metadata.
    pub host_info: HostKeyInfo,
    /// Human-readable security warning to display to the user.
    pub warning: HostKeySecurityWarning,
}

/// Outcome returned when host key verification succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyVerificationOutcome {
    /// Host matched an existing trusted entry in `known_hosts`.
    AlreadyTrusted(HostKeyInfo),
    /// Unknown host was explicitly confirmed and saved to `known_hosts`.
    TrustedAndSaved(HostKeyInfo),
    /// Unknown host was explicitly confirmed for this session only.
    TrustedOnce(HostKeyInfo),
}

impl HostKeyVerificationOutcome {
    /// Returns the verified server [`HostKeyInfo`].
    #[must_use]
    pub const fn host_info(&self) -> &HostKeyInfo {
        match self {
            Self::AlreadyTrusted(info) | Self::TrustedAndSaved(info) | Self::TrustedOnce(info) => {
                info
            }
        }
    }
}

/// Callback interface for prompting the user on unknown hosts and surfacing
/// changed-host-key security warnings without blocking the async runtime or UI event loop.
pub trait HostKeyPromptHandler: Send + Sync + fmt::Debug {
    /// Prompts the user to confirm or reject an **unknown** host key.
    ///
    /// Implementations MUST NOT be invoked for changed host keys; [`HostKeyVerifier`]
    /// unconditionally rejects changed keys.
    fn verify_unknown_host(
        &self,
        request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>>;

    /// Optional notification hook invoked whenever a changed host key is detected and blocked.
    fn notify_changed_host_key(&self, _warning: HostKeySecurityWarning) {}
}

/// Default fail-closed prompt handler that rejects all unknown hosts.
#[derive(Debug, Default, Clone, Copy)]
pub struct RejectUnknownHostHandler;

impl HostKeyPromptHandler for RejectUnknownHostHandler {
    fn verify_unknown_host(
        &self,
        _request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        Box::pin(async { HostKeyDecision::Reject })
    }
}

/// Pending unknown-host verification prompt delivered over a bounded channel to a UI or controller.
pub struct PendingHostKeyPrompt {
    /// Request details and security warning to show to the user.
    pub request: HostKeyVerificationRequest,
    responder: oneshot::Sender<HostKeyDecision>,
}

impl PendingHostKeyPrompt {
    /// Completes the prompt with the user's explicit [`HostKeyDecision`].
    pub fn respond(self, decision: HostKeyDecision) {
        let _ = self.responder.send(decision);
    }
}

impl fmt::Debug for PendingHostKeyPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingHostKeyPrompt")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// Bounded-channel [`HostKeyPromptHandler`] suitable for Slint/UI integration.
///
/// Unknown host requests are sent through a bounded `mpsc` channel; if the channel is
/// closed or full, the handler fails closed with [`HostKeyDecision::Reject`].
pub struct ChannelHostKeyPromptHandler {
    prompt_tx: mpsc::Sender<PendingHostKeyPrompt>,
    warning_tx: Option<mpsc::Sender<HostKeySecurityWarning>>,
}

impl ChannelHostKeyPromptHandler {
    /// Creates a new channel-backed prompt handler and its bounded receiver.
    #[must_use]
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<PendingHostKeyPrompt>) {
        let (prompt_tx, prompt_rx) = mpsc::channel(capacity.max(1));
        (
            Self {
                prompt_tx,
                warning_tx: None,
            },
            prompt_rx,
        )
    }

    /// Attaches an optional bounded channel to receive changed-host-key security warnings.
    #[must_use]
    pub fn with_warning_channel(
        mut self,
        warning_tx: mpsc::Sender<HostKeySecurityWarning>,
    ) -> Self {
        self.warning_tx = Some(warning_tx);
        self
    }
}

impl fmt::Debug for ChannelHostKeyPromptHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelHostKeyPromptHandler")
            .field("prompt_channel_closed", &self.prompt_tx.is_closed())
            .field("warning_channel_configured", &self.warning_tx.is_some())
            .finish()
    }
}

impl HostKeyPromptHandler for ChannelHostKeyPromptHandler {
    fn verify_unknown_host(
        &self,
        request: HostKeyVerificationRequest,
    ) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> {
        let tx = self.prompt_tx.clone();
        Box::pin(async move {
            let (resp_tx, resp_rx) = oneshot::channel();
            let pending = PendingHostKeyPrompt {
                request,
                responder: resp_tx,
            };
            if tx.send(pending).await.is_err() {
                return HostKeyDecision::Reject;
            }
            resp_rx.await.unwrap_or(HostKeyDecision::Reject)
        })
    }

    fn notify_changed_host_key(&self, warning: HostKeySecurityWarning) {
        if let Some(tx) = &self.warning_tx {
            let _ = tx.try_send(warning);
        }
    }
}

/// Host key verifier implementing local `known_hosts` trust management.
///
/// Enforces:
/// 1. Local fingerprint lookup and persistence via [`KnownHostsRepository`].
/// 2. Detection of unknown hosts with explicit user confirmation before trusting.
/// 3. Detection of changed host keys with a critical security warning and
///    **strict refusal** (never automatically accepted).
/// 4. Explicit removal of previously trusted host keys.
pub struct HostKeyVerifier {
    repo: Arc<dyn KnownHostsRepository>,
    prompt_handler: Arc<dyn HostKeyPromptHandler>,
}

impl HostKeyVerifier {
    /// Creates a [`HostKeyVerifier`] backed by `repo` and `prompt_handler`.
    #[must_use]
    pub fn new(
        repo: Arc<dyn KnownHostsRepository>,
        prompt_handler: Arc<dyn HostKeyPromptHandler>,
    ) -> Self {
        Self {
            repo,
            prompt_handler,
        }
    }

    /// Creates a fail-closed [`HostKeyVerifier`] that rejects all unknown hosts
    /// unless already present in `repo`.
    #[must_use]
    pub fn strict(repo: Arc<dyn KnownHostsRepository>) -> Self {
        Self::new(repo, Arc::new(RejectUnknownHostHandler))
    }

    /// Returns a clone of this verifier with a different [`HostKeyPromptHandler`].
    #[must_use]
    pub fn with_prompt_handler(&self, prompt_handler: Arc<dyn HostKeyPromptHandler>) -> Self {
        Self {
            repo: Arc::clone(&self.repo),
            prompt_handler,
        }
    }

    /// Algorithms of the keys already trusted for this host.
    ///
    /// Negotiating them first, as OpenSSH does, avoids a false "host key changed" alarm
    /// when a known server gets an additional key of another type.
    pub(crate) fn known_algorithms(
        &self,
        hostname: &str,
        port: u16,
    ) -> Result<Vec<String>, SshError> {
        let pattern = format_host_pattern(hostname, port);
        let records = self
            .repo
            .list_known_hosts()
            .map_err(|err| SshError::StorageError(err.to_string()))?;
        Ok(records
            .into_iter()
            .filter(|record| record.host_pattern == pattern)
            .map(|record| record.algorithm)
            .collect())
    }

    /// Evaluates the trust status of `(host_pattern, algorithm, fingerprint)` against `known_hosts`.
    pub fn check_key_status(
        &self,
        host_pattern: &str,
        algorithm: &str,
        fingerprint: &str,
    ) -> Result<HostKeyStatus, SshError> {
        let records = self
            .repo
            .list_known_hosts()
            .map_err(|err| SshError::StorageError(err.to_string()))?;

        let matching_host: Vec<KnownHostRecord> = records
            .into_iter()
            .filter(|rec| rec.host_pattern == host_pattern)
            .collect();

        if matching_host.is_empty() {
            return Ok(HostKeyStatus::Unknown);
        }

        // Exact match on both algorithm and fingerprint -> trusted.
        if matching_host
            .iter()
            .any(|rec| rec.algorithm == algorithm && rec.fingerprint == fingerprint)
        {
            return Ok(HostKeyStatus::Trusted);
        }

        // Same algorithm with different fingerprint -> definite host key change.
        if let Some(same_algo) = matching_host.iter().find(|rec| rec.algorithm == algorithm) {
            return Ok(HostKeyStatus::Changed {
                expected_fingerprint: same_algo.fingerprint.clone(),
                expected_algorithm: same_algo.algorithm.clone(),
            });
        }

        // Host already has a trusted key under another algorithm and does not match the
        // presented key -> treat as changed to prevent key-substitution downgrade attacks.
        let existing = &matching_host[0];
        Ok(HostKeyStatus::Changed {
            expected_fingerprint: existing.fingerprint.clone(),
            expected_algorithm: existing.algorithm.clone(),
        })
    }

    /// Verifies a server host key presented during SSH handshake.
    ///
    /// - Trusted keys succeed immediately.
    /// - Changed keys emit a critical security warning and ALWAYS return
    ///   [`SshError::HostKeyChanged`] (never automatically accepted).
    /// - Unknown keys invoke [`HostKeyPromptHandler::verify_unknown_host`] and wait
    ///   cooperatively with `cancel`.
    pub async fn verify(
        &self,
        session_id: &SessionId,
        hostname: &str,
        port: u16,
        public_key: &PublicKey,
        cancel: &CancellationToken,
        on_warning: impl FnOnce(HostKeySecurityWarning),
    ) -> Result<HostKeyVerificationOutcome, SshError> {
        if cancel.is_cancelled() {
            return Err(SshError::Cancelled);
        }

        let info = HostKeyInfo::from_public_key(hostname, port, public_key)?;
        let status =
            self.check_key_status(&info.host_pattern, &info.algorithm, &info.fingerprint)?;

        match status {
            HostKeyStatus::Trusted => Ok(HostKeyVerificationOutcome::AlreadyTrusted(info)),
            HostKeyStatus::Changed {
                expected_fingerprint,
                expected_algorithm,
            } => {
                let warning = HostKeySecurityWarning::changed_host_key(
                    &info,
                    expected_algorithm,
                    expected_fingerprint.clone(),
                );
                on_warning(warning.clone());
                self.prompt_handler.notify_changed_host_key(warning);
                Err(SshError::HostKeyChanged {
                    host: info.host_pattern,
                    algorithm: info.algorithm,
                    expected_fingerprint,
                    presented_fingerprint: info.fingerprint,
                })
            }
            HostKeyStatus::Unknown => {
                let warning = HostKeySecurityWarning::unknown_host(&info);
                on_warning(warning.clone());
                let request = HostKeyVerificationRequest {
                    session_id: session_id.clone(),
                    host_info: info.clone(),
                    warning,
                };

                let prompt_fut = self.prompt_handler.verify_unknown_host(request);
                let decision = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(SshError::Cancelled),
                    decision = prompt_fut => decision,
                };

                match decision {
                    HostKeyDecision::TrustAndRemember => {
                        // Re-check right before persisting so concurrent races can never
                        // overwrite a newly discovered mismatch.
                        match self.check_key_status(
                            &info.host_pattern,
                            &info.algorithm,
                            &info.fingerprint,
                        )? {
                            HostKeyStatus::Changed {
                                expected_fingerprint,
                                expected_algorithm,
                            } => {
                                let warning = HostKeySecurityWarning::changed_host_key(
                                    &info,
                                    expected_algorithm,
                                    expected_fingerprint.clone(),
                                );
                                self.prompt_handler.notify_changed_host_key(warning);
                                Err(SshError::HostKeyChanged {
                                    host: info.host_pattern,
                                    algorithm: info.algorithm,
                                    expected_fingerprint,
                                    presented_fingerprint: info.fingerprint,
                                })
                            }
                            HostKeyStatus::Trusted => {
                                Ok(HostKeyVerificationOutcome::AlreadyTrusted(info))
                            }
                            HostKeyStatus::Unknown => {
                                self.repo
                                    .trust_host(info.to_known_host_record())
                                    .map_err(|err| SshError::StorageError(err.to_string()))?;
                                Ok(HostKeyVerificationOutcome::TrustedAndSaved(info))
                            }
                        }
                    }
                    HostKeyDecision::TrustOnce => Ok(HostKeyVerificationOutcome::TrustedOnce(info)),
                    HostKeyDecision::Reject => Err(SshError::UnknownHostKey {
                        host: info.host_pattern,
                        algorithm: info.algorithm,
                        fingerprint: info.fingerprint,
                    }),
                }
            }
        }
    }

    /// Lists all locally trusted host-key records.
    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, SshError> {
        self.repo
            .list_known_hosts()
            .map_err(|err| SshError::StorageError(err.to_string()))
    }

    /// Explicitly stores a trusted host record (fails if a conflicting key already exists
    /// for the same `host_pattern` — callers must remove the old entry first).
    pub fn trust_host(&self, record: KnownHostRecord) -> Result<(), SshError> {
        match self.check_key_status(&record.host_pattern, &record.algorithm, &record.fingerprint)? {
            HostKeyStatus::Trusted => Ok(()),
            HostKeyStatus::Changed {
                expected_fingerprint,
                ..
            } => Err(SshError::HostKeyChanged {
                host: record.host_pattern,
                algorithm: record.algorithm,
                expected_fingerprint,
                presented_fingerprint: record.fingerprint,
            }),
            HostKeyStatus::Unknown => self
                .repo
                .trust_host(record)
                .map_err(|err| SshError::StorageError(err.to_string())),
        }
    }

    /// Removes all previously trusted host keys matching `host_pattern`.
    pub fn remove_host(&self, host_pattern: &str) -> Result<(), SshError> {
        self.repo
            .remove_host(host_pattern)
            .map_err(|err| SshError::StorageError(err.to_string()))
    }

    /// Removes all previously trusted host keys for `(hostname, port)`.
    pub fn remove_host_endpoint(&self, hostname: &str, port: u16) -> Result<(), SshError> {
        let pattern = format_host_pattern(hostname, port);
        self.remove_host(&pattern)
    }
}

impl fmt::Debug for HostKeyVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostKeyVerifier")
            .field("prompt_handler", &self.prompt_handler)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{HostKeyStatus, HostKeyVerifier, format_host_pattern};
    use std::sync::Arc;
    use storage::{InMemoryKnownHostsRepository, KnownHostRecord};

    #[test]
    fn format_host_pattern_handles_default_port_custom_port_and_ipv6() {
        assert_eq!(format_host_pattern("Example.COM", 22), "example.com");
        assert_eq!(
            format_host_pattern("Example.COM", 2222),
            "[example.com]:2222"
        );
        assert_eq!(format_host_pattern("127.0.0.1", 22), "127.0.0.1");
        assert_eq!(format_host_pattern("127.0.0.1", 2200), "[127.0.0.1]:2200");
        assert_eq!(format_host_pattern("[::1]", 22), "::1");
        assert_eq!(format_host_pattern("::1", 2222), "[::1]:2222");
    }

    #[test]
    fn host_key_verifier_refuses_to_overwrite_changed_host_without_removal() {
        let repo = Arc::new(InMemoryKnownHostsRepository::new());
        let verifier = HostKeyVerifier::strict(repo);

        verifier
            .trust_host(KnownHostRecord {
                host_pattern: "prod.example.com".to_owned(),
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "SHA256:old-fingerprint".to_owned(),
            })
            .expect("initial trust succeeds");

        assert_eq!(
            verifier
                .check_key_status("prod.example.com", "ssh-ed25519", "SHA256:old-fingerprint")
                .expect("status"),
            HostKeyStatus::Trusted
        );

        let err = verifier
            .trust_host(KnownHostRecord {
                host_pattern: "prod.example.com".to_owned(),
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "SHA256:new-fingerprint".to_owned(),
            })
            .expect_err("changed host key cannot be silently overwritten");
        assert!(matches!(err, crate::SshError::HostKeyChanged { .. }));

        verifier
            .remove_host("prod.example.com")
            .expect("remove old key");
        verifier
            .trust_host(KnownHostRecord {
                host_pattern: "prod.example.com".to_owned(),
                algorithm: "ssh-ed25519".to_owned(),
                fingerprint: "SHA256:new-fingerprint".to_owned(),
            })
            .expect("trust succeeds after explicit removal");
    }
}
