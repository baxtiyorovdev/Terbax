//! ProxyJump-style jump host (bastion) endpoints.
//!
//! A connection with jump hosts is established hop by hop: TCP to the first jump host,
//! full SSH handshake + **host key verification** + authentication, then a `direct-tcpip`
//! channel to the next hop, over which the next SSH handshake runs, and so on until the
//! final target. Each hop is verified against `known_hosts` independently, so a
//! compromised bastion cannot impersonate the hosts behind it.

use crate::SshError;
use crate::forwarding::validate_host_token;
use crate::proxy::{normalize_proxy_command, validate_proxy_command};
use storage::HostId;

/// Maximum number of chained jump hosts supported per connection.
///
/// Every hop adds a full SSH handshake and a nested encryption layer; chains longer than
/// this are rarely needed and become fragile, so they are rejected up front.
pub const MAX_JUMP_HOSTS: usize = 4;

/// One intermediate SSH server in a ProxyJump chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpHost {
    /// Saved host profile this hop was resolved from (used to reuse its saved identity).
    pub host_id: Option<HostId>,
    /// Jump host DNS name or IP address (resolved from the previous hop for hops `> 0`).
    pub hostname: String,
    /// Jump host SSH port.
    pub port: u16,
    /// Username on the jump host.
    pub username: String,
    /// Optional `ProxyCommand` used to reach this jump host (supported on the first hop).
    pub proxy_command: Option<String>,
}

impl JumpHost {
    /// Creates a jump host endpoint.
    #[must_use]
    pub fn new(hostname: impl Into<String>, port: u16, username: impl Into<String>) -> Self {
        Self {
            host_id: None,
            hostname: hostname.into(),
            port,
            username: username.into(),
            proxy_command: None,
        }
    }

    /// Associates the saved host profile this hop came from.
    #[must_use]
    pub fn with_host_id(mut self, host_id: HostId) -> Self {
        self.host_id = Some(host_id);
        self
    }

    /// Configures an optional `ProxyCommand` for reaching this jump host.
    #[must_use]
    pub fn with_proxy_command(mut self, proxy_command: Option<String>) -> Self {
        self.proxy_command = normalize_proxy_command(proxy_command);
        self
    }

    /// Validates hostname, port, username, and optional proxy command.
    pub fn validate(&self) -> Result<(), SshError> {
        validate_host_token(&self.hostname, "jump host").map_err(|err| match err {
            SshError::InvalidForward(msg) => SshError::InvalidTarget(msg),
            other => other,
        })?;
        if self.port == 0 {
            return Err(SshError::InvalidTarget(format!(
                "jump host `{}` port must be between 1 and 65535",
                self.hostname
            )));
        }
        let user = self.username.trim();
        if user.is_empty() || user.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(SshError::InvalidTarget(format!(
                "jump host `{}` needs a valid username",
                self.hostname
            )));
        }
        if let Some(cmd) = &self.proxy_command {
            validate_proxy_command(cmd)?;
        }
        Ok(())
    }
}

/// Validates a full jump chain (length bound, per-hop validity, no hop repeated).
pub(crate) fn validate_chain(
    hops: &[JumpHost],
    target_host: &str,
    target_port: u16,
) -> Result<(), SshError> {
    if hops.len() > MAX_JUMP_HOSTS {
        return Err(SshError::InvalidTarget(format!(
            "at most {MAX_JUMP_HOSTS} jump hosts are supported (got {})",
            hops.len()
        )));
    }
    let mut seen: Vec<(String, u16)> = Vec::with_capacity(hops.len() + 1);
    seen.push((target_host.trim().to_ascii_lowercase(), target_port));
    for (index, hop) in hops.iter().enumerate() {
        hop.validate()?;
        if index > 0 && hop.proxy_command.is_some() {
            return Err(SshError::InvalidTarget(format!(
                "jump host `{}` cannot use proxy_command after an earlier jump host",
                hop.hostname
            )));
        }
        let key = (hop.hostname.trim().to_ascii_lowercase(), hop.port);
        if seen.contains(&key) {
            return Err(SshError::InvalidTarget(format!(
                "jump chain visits {}:{} more than once",
                hop.hostname, hop.port
            )));
        }
        seen.push(key);
    }
    Ok(())
}

/// Human-readable hop label used in [`SshError::HopFailed`].
#[must_use]
pub fn hop_label(hop: usize, jump_count: usize) -> String {
    if hop >= jump_count {
        "target".to_owned()
    } else {
        format!("jump host {} of {jump_count}", hop + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hops_and_chain() {
        assert!(JumpHost::new("bastion", 22, "ops").validate().is_ok());
        assert!(JumpHost::new("", 22, "ops").validate().is_err());
        assert!(JumpHost::new("bastion", 0, "ops").validate().is_err());
        assert!(JumpHost::new("bastion", 22, " ").validate().is_err());

        let hops = vec![JumpHost::new("a", 22, "u"), JumpHost::new("b", 22, "u")];
        assert!(validate_chain(&hops, "target", 22).is_ok());
        let looped = vec![JumpHost::new("a", 22, "u"), JumpHost::new("A", 22, "u")];
        assert!(validate_chain(&looped, "target", 22).is_err());
        let to_self = vec![JumpHost::new("target", 22, "u")];
        assert!(validate_chain(&to_self, "target", 22).is_err());
        let too_many: Vec<_> = (0..=MAX_JUMP_HOSTS)
            .map(|i| JumpHost::new(format!("h{i}"), 22, "u"))
            .collect();
        assert!(validate_chain(&too_many, "target", 22).is_err());
    }

    #[test]
    fn hop_labels() {
        assert_eq!(hop_label(0, 2), "jump host 1 of 2");
        assert_eq!(hop_label(1, 2), "jump host 2 of 2");
        assert_eq!(hop_label(2, 2), "target");
    }
}
