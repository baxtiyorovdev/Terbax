//! Per-host connection profiles: timeouts, keepalive, preferred authentication, terminal
//! type, environment, compression, saved port-forwarding rules, and ProxyJump chains.
//!
//! # Opt-in only
//! Nothing here runs in the background. Forwarding rules start only when the UI calls
//! [`AppController::start_forwarding_rule`] (or [`AppController::start_auto_forwards`],
//! which starts just the rules the user explicitly marked *auto-start*).
//!
//! # Jump hosts
//! Jump hosts reference other saved hosts. Their stored identities are reused
//! non-interactively: a saved password, an unencrypted managed key, or nothing else.
//! Each hop's host key is verified independently by `ssh-core`.

use crate::{AppController, AppError};
use ssh_core::{
    AuthCredentials, CompressionPreference, ConnectionConfig, ForwardId, ForwardKind, ForwardSpec,
    ForwardStatus, JumpHost, SessionId, SshSession, normalize_proxy_command, validate_environment,
    validate_proxy_command, validate_terminal_type,
};
use ssh_keys::KeyId as SshKeyId;
use std::sync::Arc;
use std::time::Duration;
use storage::{
    AuthenticationMethod, ConnectionProfile, EnvironmentVariable, ForwardingKind, ForwardingRule,
    HostId, PreferredAuthentication, SshHost, StorageError,
};

/// Raw text input for a forwarding rule, as entered in a UI form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForwardingRuleInput {
    /// Optional existing rule ID (empty = new rule).
    pub id: String,
    /// Display label.
    pub label: String,
    /// `local`, `remote`, or `dynamic`.
    pub kind: String,
    /// Bind address (empty = `127.0.0.1`).
    pub bind_address: String,
    /// Bind port text.
    pub bind_port: String,
    /// Target host (ignored for dynamic).
    pub target_host: String,
    /// Target port text (ignored for dynamic).
    pub target_port: String,
    /// Explicit opt-in to bind a non-loopback interface.
    pub allow_non_loopback: bool,
    /// Start automatically after connecting.
    pub auto_start: bool,
}

fn parse_port(field: &'static str, text: &str, allow_zero: bool) -> Result<u16, AppError> {
    let trimmed = text.trim();
    let port: u16 = trimmed.parse().map_err(|_| {
        AppError::InvalidInput(format!("{field} `{trimmed}` is not a valid port (0-65535)"))
    })?;
    if port == 0 && !allow_zero {
        return Err(AppError::InvalidInput(format!(
            "{field} must be between 1 and 65535"
        )));
    }
    Ok(port)
}

/// Parses and validates a [`ForwardingRuleInput`] into a [`ForwardingRule`].
///
/// Validation includes the full `ssh-core` policy (address syntax, loopback-only default).
pub fn parse_forwarding_rule_input(
    input: &ForwardingRuleInput,
) -> Result<ForwardingRule, AppError> {
    let kind = match ForwardKind::parse(&input.kind) {
        Some(ForwardKind::Local) => ForwardingKind::Local,
        Some(ForwardKind::Remote) => ForwardingKind::Remote,
        Some(ForwardKind::Dynamic) => ForwardingKind::Dynamic,
        None => {
            return Err(AppError::InvalidInput(format!(
                "unknown forwarding type `{}` (use local, remote, or dynamic)",
                input.kind
            )));
        }
    };
    let bind_address = if input.bind_address.trim().is_empty() {
        ssh_core::DEFAULT_FORWARD_BIND_ADDRESS.to_owned()
    } else {
        input.bind_address.trim().to_owned()
    };
    let bind_port = parse_port("listen port", &input.bind_port, true)?;
    let (target_host, target_port) = if kind == ForwardingKind::Dynamic {
        (String::new(), 0)
    } else {
        (
            input.target_host.trim().to_owned(),
            parse_port("destination port", &input.target_port, false)?,
        )
    };
    let id = if input.id.trim().is_empty() {
        format!("rule-{}", crate::random_hex(6))
    } else {
        input.id.trim().to_owned()
    };
    let rule = ForwardingRule {
        id,
        label: input.label.trim().to_owned(),
        kind,
        bind_address,
        bind_port,
        target_host,
        target_port,
        allow_non_loopback: input.allow_non_loopback,
        auto_start: input.auto_start,
    };
    rule.validate()?;
    forward_spec_from_rule(&rule).validate()?;
    Ok(rule)
}

/// Converts a saved [`ForwardingRule`] into an `ssh-core` [`ForwardSpec`].
#[must_use]
pub fn forward_spec_from_rule(rule: &ForwardingRule) -> ForwardSpec {
    let base = match rule.kind {
        ForwardingKind::Local => {
            ForwardSpec::local(rule.bind_port, rule.target_host.clone(), rule.target_port)
        }
        ForwardingKind::Remote => {
            ForwardSpec::remote(rule.bind_port, rule.target_host.clone(), rule.target_port)
        }
        ForwardingKind::Dynamic => ForwardSpec::dynamic(rule.bind_port),
    };
    base.with_bind_address(rule.bind_address.clone())
        .allow_non_loopback(rule.allow_non_loopback)
}

/// Parses `NAME=value` lines (blank lines and `#` comments ignored) into env variables.
pub fn parse_environment_input(text: &str) -> Result<Vec<EnvironmentVariable>, AppError> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(AppError::InvalidInput(format!(
                "environment line {} must look like NAME=value",
                index + 1
            )));
        };
        out.push(EnvironmentVariable {
            name: name.trim().to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(out)
}

/// Formats environment variables back to `NAME=value` lines.
#[must_use]
pub fn format_environment(env: &[EnvironmentVariable]) -> String {
    env.iter()
        .map(|v| format!("{}={}", v.name, v.value))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Applies a profile's overrides to a [`ConnectionConfig`] (jump hosts excluded).
#[must_use]
pub fn apply_profile_options(
    mut config: ConnectionConfig,
    profile: &ConnectionProfile,
) -> ConnectionConfig {
    if let Some(timeout) = profile.connect_timeout_secs {
        config = config.with_connect_timeout(Duration::from_secs(u64::from(timeout)));
    }
    if let Some(keepalive) = profile.keepalive_interval_secs {
        let interval = (keepalive > 0).then(|| Duration::from_secs(u64::from(keepalive)));
        config = config.with_keepalive(interval, ssh_core::DEFAULT_KEEPALIVE_MAX);
    }
    config
        .with_compression(if profile.compression {
            CompressionPreference::Enabled
        } else {
            CompressionPreference::Disabled
        })
        .with_terminal_type(profile.terminal_type.clone())
        .with_environment(
            profile
                .environment
                .iter()
                .map(|v| (v.name.clone(), v.value.clone()))
                .collect(),
        )
        .with_proxy_command(profile.proxy_command.clone())
}

/// Effective authentication method after applying the profile preference.
#[must_use]
pub const fn effective_auth_method(
    host_method: AuthenticationMethod,
    preference: PreferredAuthentication,
) -> AuthenticationMethod {
    match preference {
        PreferredAuthentication::HostDefault => host_method,
        PreferredAuthentication::PublicKey => AuthenticationMethod::PublicKey,
        PreferredAuthentication::Password => AuthenticationMethod::Password,
        PreferredAuthentication::Agent => AuthenticationMethod::Agent,
    }
}

/// Connection parameters for a saved host after applying its profile.
#[derive(Debug, Clone)]
pub struct HostConnectionPlan {
    /// Host record with the effective authentication method applied.
    pub host: SshHost,
    /// Fully configured connection (including resolved jump hosts).
    pub config: ConnectionConfig,
    /// Credentials for each jump host, parallel to `config.jump_hosts`.
    pub jump_credentials: Vec<AuthCredentials>,
}

impl AppController {
    fn require_host(&self, host_id: &HostId) -> Result<SshHost, AppError> {
        Ok(self
            .services
            .hosts
            .get_host(host_id)?
            .ok_or_else(|| StorageError::NotFound {
                entity: "host",
                id: host_id.0.clone(),
            })?)
    }

    /// Returns the saved profile for `host_id`, or a default profile if none is saved.
    pub fn get_connection_profile(&self, host_id: &HostId) -> Result<ConnectionProfile, AppError> {
        Ok(self
            .services
            .connection_profiles
            .get_connection_profile(host_id)?
            .unwrap_or_else(|| ConnectionProfile::new(host_id.clone())))
    }

    /// Validates and saves a connection profile (or deletes it when it only holds defaults).
    ///
    /// Checks that the host and every jump host exist, and validates terminal type,
    /// environment, and forwarding rules with the same rules `ssh-core` enforces.
    pub fn save_connection_profile(
        &self,
        mut profile: ConnectionProfile,
    ) -> Result<ConnectionProfile, AppError> {
        profile.proxy_command = normalize_proxy_command(profile.proxy_command);
        profile.validate()?;
        self.require_host(&profile.host_id)?;
        validate_terminal_type(&profile.terminal_type)?;
        if let Some(cmd) = &profile.proxy_command {
            validate_proxy_command(cmd)?;
        }
        validate_environment(
            &profile
                .environment
                .iter()
                .map(|v| (v.name.clone(), v.value.clone()))
                .collect::<Vec<_>>(),
        )?;
        for rule in &profile.forwarding_rules {
            forward_spec_from_rule(rule).validate()?;
        }
        for jump in &profile.jump_host_ids {
            let host = self.services.hosts.get_host(jump)?.ok_or_else(|| {
                AppError::InvalidInput(format!("jump host `{}` does not exist", jump.0))
            })?;
            host.validate()?;
        }
        if profile.is_default() {
            self.services
                .connection_profiles
                .delete_connection_profile(&profile.host_id)?;
            return Ok(profile);
        }
        Ok(self
            .services
            .connection_profiles
            .save_connection_profile(profile)?)
    }

    /// Adds or replaces (by ID) a forwarding rule in a host's profile.
    pub fn upsert_forwarding_rule(
        &self,
        host_id: &HostId,
        input: &ForwardingRuleInput,
    ) -> Result<ForwardingRule, AppError> {
        let rule = parse_forwarding_rule_input(input)?;
        let mut profile = self.get_connection_profile(host_id)?;
        if let Some(slot) = profile
            .forwarding_rules
            .iter_mut()
            .find(|r| r.id == rule.id)
        {
            *slot = rule.clone();
        } else {
            profile.forwarding_rules.push(rule.clone());
        }
        self.save_connection_profile(profile)?;
        Ok(rule)
    }

    /// Removes a forwarding rule from a host's profile.
    pub fn delete_forwarding_rule(&self, host_id: &HostId, rule_id: &str) -> Result<(), AppError> {
        let mut profile = self.get_connection_profile(host_id)?;
        let before = profile.forwarding_rules.len();
        profile.forwarding_rules.retain(|r| r.id != rule_id);
        if profile.forwarding_rules.len() == before {
            return Err(AppError::InvalidInput(format!(
                "forwarding rule `{rule_id}` not found"
            )));
        }
        self.save_connection_profile(profile)?;
        Ok(())
    }

    /// Builds the effective connection for a saved host: application defaults, then the
    /// host's profile overrides, then its resolved jump chain.
    pub fn plan_host_connection(&self, host_id: &HostId) -> Result<HostConnectionPlan, AppError> {
        let mut host = self.require_host(host_id)?;
        host.validate()?;
        let profile = self.get_connection_profile(host_id)?;
        host.authentication_method =
            effective_auth_method(host.authentication_method, profile.preferred_auth);

        let base = self.base_connection_config(&host)?;
        let mut config = apply_profile_options(base, &profile);
        let mut jump_credentials = Vec::with_capacity(profile.jump_host_ids.len());
        let mut jumps = Vec::with_capacity(profile.jump_host_ids.len());
        for (index, jump_id) in profile.jump_host_ids.iter().enumerate() {
            let jump_host = self.services.hosts.get_host(jump_id)?.ok_or_else(|| {
                AppError::InvalidInput(format!(
                    "jump host {} for `{}` no longer exists; edit its connection profile",
                    index + 1,
                    host.name
                ))
            })?;
            let jump_profile = self.get_connection_profile(jump_id)?;
            let method =
                effective_auth_method(jump_host.authentication_method, jump_profile.preferred_auth);
            jump_credentials.push(self.saved_jump_credentials(&jump_host, method)?);
            jumps.push(
                JumpHost::new(
                    jump_host.hostname.clone(),
                    jump_host.port,
                    jump_host.username.clone(),
                )
                .with_host_id(jump_host.id.clone())
                .with_proxy_command(jump_profile.proxy_command.clone()),
            );
        }
        config = config.with_jump_hosts(jumps);
        config.validate()?;
        Ok(HostConnectionPlan {
            host,
            config,
            jump_credentials,
        })
    }

    /// Resolves how to log in to a jump host. Only saved identities and the SSH agent are
    /// used; a server that asks questions itself does so while connecting.
    fn saved_jump_credentials(
        &self,
        host: &SshHost,
        method: AuthenticationMethod,
    ) -> Result<AuthCredentials, AppError> {
        let unusable = |reason: &str| {
            AppError::InvalidInput(format!(
                "jump host `{}` cannot be used: {reason}",
                host.name
            ))
        };
        match method {
            AuthenticationMethod::Password => match self.get_host_password(&host.id) {
                Ok(Some(secret)) if !secret.is_empty() => Ok(AuthCredentials::Password(secret)),
                Ok(_) => Err(unusable("save its password first")),
                Err(AppError::Platform(platform::PlatformError::SecretStoreLocked)) => {
                    Err(unusable("unlock the encrypted vault first"))
                }
                Err(err) => Err(err),
            },
            AuthenticationMethod::PublicKey => {
                let key_id = host
                    .key_id
                    .clone()
                    .ok_or_else(|| unusable("no SSH key is assigned"))?;
                let meta = self
                    .get_key(&SshKeyId(key_id.0.clone()))?
                    .ok_or_else(|| unusable("its SSH key no longer exists"))?;
                if !meta.has_private_key {
                    return Err(unusable("its SSH key has no private key"));
                }
                if meta.passphrase_protected {
                    return Err(unusable(
                        "its SSH key is passphrase-protected (not supported for jump hosts)",
                    ));
                }
                Ok(AuthCredentials::ManagedKey {
                    key_id: SshKeyId(key_id.0),
                    passphrase: None,
                })
            }
            AuthenticationMethod::Agent => Ok(AuthCredentials::Agent),
            AuthenticationMethod::KeyboardInteractive => Ok(AuthCredentials::KeyboardInteractive),
        }
    }

    // ---- Port forwarding orchestration ----

    fn live_session(&self, session_id: &SessionId) -> Result<Arc<SshSession>, AppError> {
        self.get_ssh_session(session_id)
            .ok_or_else(|| AppError::Ssh(ssh_core::SshError::SessionNotFound(session_id.0.clone())))
    }

    /// Starts an ad-hoc forward on a connected session.
    pub async fn start_forward(
        &self,
        session_id: &SessionId,
        spec: ForwardSpec,
    ) -> Result<ForwardStatus, AppError> {
        Ok(self.live_session(session_id)?.start_forward(spec).await?)
    }

    /// Starts one saved forwarding rule of `host_id` on a connected session.
    pub async fn start_forwarding_rule(
        &self,
        session_id: &SessionId,
        host_id: &HostId,
        rule_id: &str,
    ) -> Result<ForwardStatus, AppError> {
        let profile = self.get_connection_profile(host_id)?;
        let rule = profile
            .forwarding_rules
            .iter()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| {
                AppError::InvalidInput(format!("forwarding rule `{rule_id}` not found"))
            })?;
        self.start_forward(session_id, forward_spec_from_rule(rule))
            .await
    }

    /// Starts only the rules the user explicitly marked *auto-start*. Returns one result
    /// per such rule (`(rule_id, result)`), so one conflict does not block the others.
    pub async fn start_auto_forwards(
        &self,
        session_id: &SessionId,
        host_id: &HostId,
    ) -> Result<Vec<(String, Result<ForwardStatus, AppError>)>, AppError> {
        let session = self.live_session(session_id)?;
        let profile = self.get_connection_profile(host_id)?;
        let mut results = Vec::new();
        for rule in profile.forwarding_rules.iter().filter(|r| r.auto_start) {
            let outcome = session
                .start_forward(forward_spec_from_rule(rule))
                .await
                .map_err(AppError::from);
            results.push((rule.id.clone(), outcome));
        }
        Ok(results)
    }

    /// Stops a running forward.
    pub async fn stop_forward(
        &self,
        session_id: &SessionId,
        forward_id: &ForwardId,
    ) -> Result<ForwardStatus, AppError> {
        Ok(self
            .live_session(session_id)?
            .stop_forward(forward_id)
            .await?)
    }

    /// Lists forward status snapshots for a session (empty when the session is unknown).
    #[must_use]
    pub fn list_forwards(&self, session_id: &SessionId) -> Vec<ForwardStatus> {
        self.get_ssh_session(session_id)
            .map(|s| s.list_forwards())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(kind: &str, bind: &str, port: &str, host: &str, tport: &str) -> ForwardingRuleInput {
        ForwardingRuleInput {
            kind: kind.to_owned(),
            bind_address: bind.to_owned(),
            bind_port: port.to_owned(),
            target_host: host.to_owned(),
            target_port: tport.to_owned(),
            ..ForwardingRuleInput::default()
        }
    }

    #[test]
    fn rule_input_parsing_and_validation() {
        let rule = parse_forwarding_rule_input(&input("local", "", "8080", "db", "5432")).unwrap();
        assert_eq!(rule.bind_address, "127.0.0.1");
        assert_eq!(rule.kind, ForwardingKind::Local);
        assert!(rule.id.starts_with("rule-"));
        assert!(!rule.auto_start);

        let socks = parse_forwarding_rule_input(&input("socks5", "", "1080", "x", "1")).unwrap();
        assert_eq!(socks.kind, ForwardingKind::Dynamic);
        assert!(socks.target_host.is_empty());

        assert!(parse_forwarding_rule_input(&input("local", "", "70000", "db", "1")).is_err());
        assert!(parse_forwarding_rule_input(&input("local", "", "80", "db", "0")).is_err());
        assert!(parse_forwarding_rule_input(&input("local", "", "80", "", "22")).is_err());
        assert!(parse_forwarding_rule_input(&input("tunnel", "", "80", "db", "22")).is_err());
        // Public bind requires the explicit flag.
        assert!(parse_forwarding_rule_input(&input("local", "0.0.0.0", "80", "db", "22")).is_err());
        let mut public = input("local", "0.0.0.0", "8080", "db", "22");
        public.allow_non_loopback = true;
        assert!(parse_forwarding_rule_input(&public).is_ok());
    }

    #[test]
    fn environment_parsing_round_trip() {
        let env = parse_environment_input("# comment\nLANG=C.UTF-8\n\nGREETING=a=b\n").unwrap();
        assert_eq!(env.len(), 2);
        assert_eq!(env[1].value, "a=b");
        assert_eq!(format_environment(&env), "LANG=C.UTF-8\nGREETING=a=b");
        assert!(parse_environment_input("NOVALUE").is_err());
    }

    #[test]
    fn profile_options_are_applied() {
        let mut profile = ConnectionProfile::new(HostId("h".to_owned()));
        profile.connect_timeout_secs = Some(42);
        profile.keepalive_interval_secs = Some(0);
        profile.compression = true;
        profile.terminal_type = "vt220".to_owned();
        profile.environment = vec![EnvironmentVariable {
            name: "TZ".to_owned(),
            value: "UTC".to_owned(),
        }];
        let config = apply_profile_options(ConnectionConfig::new("h", 22, "u"), &profile);
        assert_eq!(config.connect_timeout, Duration::from_secs(42));
        assert_eq!(config.keepalive_interval, None);
        assert_eq!(config.compression, CompressionPreference::Enabled);
        assert_eq!(config.terminal_type, "vt220");
        assert_eq!(
            config.environment,
            vec![("TZ".to_owned(), "UTC".to_owned())]
        );

        // Defaults leave inherited values untouched.
        let base = ConnectionConfig::new("h", 22, "u");
        let untouched = apply_profile_options(
            base.clone(),
            &ConnectionProfile::new(HostId("h".to_owned())),
        );
        assert_eq!(untouched.connect_timeout, base.connect_timeout);
        assert_eq!(untouched.keepalive_interval, base.keepalive_interval);
        assert_eq!(untouched.compression, CompressionPreference::Disabled);
    }

    #[test]
    fn preferred_auth_overrides_host_method() {
        assert_eq!(
            effective_auth_method(
                AuthenticationMethod::Password,
                PreferredAuthentication::HostDefault
            ),
            AuthenticationMethod::Password
        );
        assert_eq!(
            effective_auth_method(
                AuthenticationMethod::Password,
                PreferredAuthentication::PublicKey
            ),
            AuthenticationMethod::PublicKey
        );
    }
}
