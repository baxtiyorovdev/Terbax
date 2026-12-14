//! Models for Phase 10 advanced SSH features: reusable command snippets and per-host
//! connection profiles (timeouts, keepalive, authentication preference, terminal type,
//! environment, compression, saved port-forwarding rules, and jump host chains).
//!
//! These records never contain secrets: jump hosts reference other saved hosts by ID and
//! reuse their stored identities at connect time.

use crate::{HostId, StorageError};
use std::collections::BTreeSet;

/// Maximum snippet name length (characters).
pub const MAX_SNIPPET_NAME_LEN: usize = 100;
/// Maximum snippet description length (characters).
pub const MAX_SNIPPET_DESCRIPTION_LEN: usize = 1_000;
/// Maximum snippet command length (bytes).
pub const MAX_SNIPPET_COMMAND_LEN: usize = 16 * 1024;
/// Maximum snippet category length (characters).
pub const MAX_SNIPPET_CATEGORY_LEN: usize = 64;
/// Maximum number of tags per snippet.
pub const MAX_SNIPPET_TAGS: usize = 20;
/// Maximum tag length (characters).
pub const MAX_TAG_LEN: usize = 32;
/// Maximum number of saved forwarding rules per host profile.
pub const MAX_FORWARDING_RULES: usize = 32;
/// Maximum number of jump hosts per connection profile.
pub const MAX_PROFILE_JUMP_HOSTS: usize = 4;
/// Maximum number of environment variables per connection profile.
pub const MAX_PROFILE_ENV_VARS: usize = 32;
/// Maximum `ProxyCommand` length (bytes).
pub const MAX_PROXY_COMMAND_LEN: usize = 2048;

fn invalid(field: &'static str, reason: impl Into<String>) -> StorageError {
    StorageError::InvalidRecord {
        field,
        reason: reason.into(),
    }
}

/// Trims, de-duplicates (case-sensitively), and sorts tags.
#[must_use]
pub fn normalize_tag_list(tags: &[String]) -> Vec<String> {
    let unique: BTreeSet<String> = tags
        .iter()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();
    unique.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Snippets
// ---------------------------------------------------------------------------

/// Unique identifier for a saved command snippet.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SnippetId(pub String);

/// Reusable shell command snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snippet {
    /// Stable identifier.
    pub id: SnippetId,
    /// Short display name.
    pub name: String,
    /// Optional free-form description.
    pub description: String,
    /// Command text sent to the shell (may span multiple lines).
    pub command: String,
    /// Optional category used for grouping (empty = uncategorized).
    pub category: String,
    /// Organizational tags.
    pub tags: Vec<String>,
    /// Creation timestamp (UTC Unix epoch seconds).
    pub created_at: i64,
    /// Last modification timestamp (UTC Unix epoch seconds).
    pub updated_at: i64,
}

impl Snippet {
    /// Validates all fields before persistence.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.id.0.trim().is_empty() {
            return Err(invalid("id", "snippet id must not be empty"));
        }
        let name = self.name.trim();
        if name.is_empty() {
            return Err(invalid("name", "snippet name must not be empty"));
        }
        if name.chars().count() > MAX_SNIPPET_NAME_LEN {
            return Err(invalid(
                "name",
                format!("snippet name must be at most {MAX_SNIPPET_NAME_LEN} characters"),
            ));
        }
        if self.description.chars().count() > MAX_SNIPPET_DESCRIPTION_LEN {
            return Err(invalid(
                "description",
                format!("description must be at most {MAX_SNIPPET_DESCRIPTION_LEN} characters"),
            ));
        }
        if self.command.trim().is_empty() {
            return Err(invalid("command", "command must not be empty"));
        }
        if self.command.len() > MAX_SNIPPET_COMMAND_LEN {
            return Err(invalid(
                "command",
                format!("command must be at most {MAX_SNIPPET_COMMAND_LEN} bytes"),
            ));
        }
        if self.command.contains('\0') {
            return Err(invalid("command", "command must not contain NUL bytes"));
        }
        if self.category.chars().count() > MAX_SNIPPET_CATEGORY_LEN
            || self.category.chars().any(char::is_control)
        {
            return Err(invalid(
                "category",
                format!("category must be at most {MAX_SNIPPET_CATEGORY_LEN} printable characters"),
            ));
        }
        validate_tags(&self.tags)?;
        if self.created_at < 0 || self.updated_at < 0 {
            return Err(invalid("created_at", "timestamps must be non-negative"));
        }
        Ok(())
    }

    /// Returns a copy with trimmed text fields and normalized tags.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.name = self.name.trim().to_owned();
        self.description = self.description.trim().to_owned();
        self.category = self.category.trim().to_owned();
        self.tags = normalize_tag_list(&self.tags);
        self
    }
}

fn validate_tags(tags: &[String]) -> Result<(), StorageError> {
    if tags.len() > MAX_SNIPPET_TAGS {
        return Err(invalid(
            "tags",
            format!("at most {MAX_SNIPPET_TAGS} tags are allowed"),
        ));
    }
    for tag in tags {
        let t = tag.trim();
        if t.is_empty() || t.chars().count() > MAX_TAG_LEN || t.chars().any(char::is_control) {
            return Err(invalid(
                "tags",
                format!("tag `{t}` must be 1..={MAX_TAG_LEN} printable characters"),
            ));
        }
    }
    Ok(())
}

/// Snippet search filter. All populated criteria must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnippetQuery {
    /// Case-insensitive free text matched against name, description, command,
    /// category, and tags (whitespace-separated terms must all match).
    pub text: String,
    /// Exact (case-insensitive) category filter.
    pub category: Option<String>,
    /// Exact (case-insensitive) tag filter.
    pub tag: Option<String>,
}

impl SnippetQuery {
    /// Free-text query.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }

    /// Returns `true` when `snippet` satisfies this query.
    #[must_use]
    pub fn matches(&self, snippet: &Snippet) -> bool {
        if let Some(category) = self.category.as_deref().map(str::trim)
            && !category.is_empty()
            && !snippet.category.eq_ignore_ascii_case(category)
        {
            return false;
        }
        if let Some(tag) = self.tag.as_deref().map(str::trim)
            && !tag.is_empty()
            && !snippet.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
        {
            return false;
        }
        let haystack = format!(
            "{}\n{}\n{}\n{}\n{}",
            snippet.name,
            snippet.description,
            snippet.command,
            snippet.category,
            snippet.tags.join(" ")
        )
        .to_lowercase();
        self.text
            .split_whitespace()
            .all(|term| haystack.contains(&term.to_lowercase()))
    }
}

/// Sorts snippets by case-insensitive name, then creation time, then ID.
pub fn sort_snippets(snippets: &mut [Snippet]) {
    snippets.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.created_at.cmp(&b.created_at))
            .then(a.id.cmp(&b.id))
    });
}

// ---------------------------------------------------------------------------
// Connection profiles
// ---------------------------------------------------------------------------

/// Authentication method preference for a host's connection profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PreferredAuthentication {
    /// Use the method saved on the host record (default).
    #[default]
    HostDefault,
    /// Prefer the assigned managed SSH key.
    PublicKey,
    /// Prefer password authentication.
    Password,
    /// Prefer the local SSH agent.
    Agent,
}

impl PreferredAuthentication {
    /// Canonical database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostDefault => "host_default",
            Self::PublicKey => "public_key",
            Self::Password => "password",
            Self::Agent => "agent",
        }
    }

    /// Parses a stored representation.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "host_default" | "" => Ok(Self::HostDefault),
            "public_key" => Ok(Self::PublicKey),
            "password" => Ok(Self::Password),
            "agent" => Ok(Self::Agent),
            other => Err(invalid(
                "preferred_auth",
                format!("unknown authentication preference `{other}`"),
            )),
        }
    }
}

/// Port-forward direction stored in a [`ForwardingRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardingKind {
    /// Local (`-L`).
    Local,
    /// Remote (`-R`).
    Remote,
    /// Dynamic SOCKS5 (`-D`).
    Dynamic,
}

impl ForwardingKind {
    /// Canonical representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
            Self::Dynamic => "dynamic",
        }
    }

    /// Parses a stored representation.
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            "dynamic" => Ok(Self::Dynamic),
            other => Err(invalid(
                "forwarding_rules",
                format!("unknown forwarding kind `{other}`"),
            )),
        }
    }
}

/// Saved port-forwarding rule. Rules never start on their own unless `auto_start`
/// is explicitly enabled by the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardingRule {
    /// Rule identifier (unique within a profile).
    pub id: String,
    /// Optional display label.
    pub label: String,
    /// Direction.
    pub kind: ForwardingKind,
    /// Listening address (IP literal or `localhost`).
    pub bind_address: String,
    /// Listening port (`0` = ephemeral).
    pub bind_port: u16,
    /// Destination host (empty for dynamic).
    pub target_host: String,
    /// Destination port (`0` for dynamic).
    pub target_port: u16,
    /// Explicit opt-in to bind a non-loopback interface.
    pub allow_non_loopback: bool,
    /// Start automatically after connecting (off by default).
    pub auto_start: bool,
}

impl ForwardingRule {
    /// Structural validation (deep address/port policy is enforced by `ssh-core`).
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err(invalid(
                "forwarding_rules",
                "rule id must be 1..=64 characters",
            ));
        }
        if self.label.chars().count() > 100 {
            return Err(invalid(
                "forwarding_rules",
                "rule label must be at most 100 characters",
            ));
        }
        if self.bind_address.trim().is_empty() || self.bind_address.len() > 64 {
            return Err(invalid(
                "forwarding_rules",
                "bind address must not be empty",
            ));
        }
        match self.kind {
            ForwardingKind::Local | ForwardingKind::Remote => {
                if self.target_host.trim().is_empty() || self.target_host.len() > 253 {
                    return Err(invalid("forwarding_rules", "target host must not be empty"));
                }
                if self.target_port == 0 {
                    return Err(invalid(
                        "forwarding_rules",
                        "target port must be between 1 and 65535",
                    ));
                }
            }
            ForwardingKind::Dynamic => {
                if !self.target_host.trim().is_empty() || self.target_port != 0 {
                    return Err(invalid(
                        "forwarding_rules",
                        "dynamic forwards must not specify a target",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Environment variable requested for interactive shells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentVariable {
    /// Variable name (POSIX identifier).
    pub name: String,
    /// Variable value.
    pub value: String,
}

/// Per-host advanced connection settings. `None` values fall back to application settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProfile {
    /// Host this profile belongs to.
    pub host_id: HostId,
    /// Connection timeout override in seconds (`1..=300`).
    pub connect_timeout_secs: Option<u32>,
    /// Keepalive interval override in seconds (`0` disables keepalive, max `3600`).
    pub keepalive_interval_secs: Option<u32>,
    /// Preferred authentication method.
    pub preferred_auth: PreferredAuthentication,
    /// PTY terminal type (`TERM`).
    pub terminal_type: String,
    /// Environment variables sent when opening shells (server `AcceptEnv` permitting).
    pub environment: Vec<EnvironmentVariable>,
    /// Whether to negotiate transport compression.
    pub compression: bool,
    /// Saved port-forwarding rules.
    pub forwarding_rules: Vec<ForwardingRule>,
    /// Ordered jump host chain referencing other saved hosts (first hop first).
    pub jump_host_ids: Vec<HostId>,
    /// Optional OpenSSH-style `ProxyCommand` (mutually exclusive with `jump_host_ids`).
    pub proxy_command: Option<String>,
    /// Last modification timestamp (UTC Unix epoch seconds).
    pub updated_at: i64,
}

impl ConnectionProfile {
    /// Default terminal type.
    pub const DEFAULT_TERMINAL_TYPE: &'static str = "xterm-256color";

    /// Creates a profile with sensible defaults (inherit timeouts, host auth method,
    /// `xterm-256color`, no compression, no forwards, direct connection).
    #[must_use]
    pub fn new(host_id: HostId) -> Self {
        Self {
            host_id,
            connect_timeout_secs: None,
            keepalive_interval_secs: None,
            preferred_auth: PreferredAuthentication::HostDefault,
            terminal_type: Self::DEFAULT_TERMINAL_TYPE.to_owned(),
            environment: Vec::new(),
            compression: false,
            forwarding_rules: Vec::new(),
            jump_host_ids: Vec::new(),
            proxy_command: None,
            updated_at: 0,
        }
    }

    /// Returns `true` when this profile only contains defaults.
    #[must_use]
    pub fn is_default(&self) -> bool {
        let mut baseline = Self::new(self.host_id.clone());
        baseline.updated_at = self.updated_at;
        *self == baseline
    }

    /// Validates the profile before persistence.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.host_id.0.trim().is_empty() {
            return Err(invalid("host_id", "host id must not be empty"));
        }
        if let Some(t) = self.connect_timeout_secs
            && !(1..=300).contains(&t)
        {
            return Err(invalid(
                "connect_timeout_secs",
                "connection timeout must be between 1 and 300 seconds",
            ));
        }
        if let Some(k) = self.keepalive_interval_secs
            && k > 3600
        {
            return Err(invalid(
                "keepalive_interval_secs",
                "keepalive interval must be at most 3600 seconds (0 disables)",
            ));
        }
        let term = self.terminal_type.as_str();
        if term.is_empty()
            || term.len() > 64
            || !term
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
        {
            return Err(invalid(
                "terminal_type",
                format!("invalid terminal type `{term}`"),
            ));
        }
        if self.environment.len() > MAX_PROFILE_ENV_VARS {
            return Err(invalid(
                "environment",
                format!("at most {MAX_PROFILE_ENV_VARS} environment variables are allowed"),
            ));
        }
        let mut names = BTreeSet::new();
        for var in &self.environment {
            let mut bytes = var.name.bytes();
            let valid = var.name.len() <= 128
                && bytes
                    .next()
                    .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !valid {
                return Err(invalid(
                    "environment",
                    format!("invalid environment variable name `{}`", var.name),
                ));
            }
            if var.value.len() > 4096 || var.value.chars().any(|c| c.is_control() && c != '\t') {
                return Err(invalid(
                    "environment",
                    format!("environment variable `{}` has an invalid value", var.name),
                ));
            }
            if !names.insert(var.name.as_str()) {
                return Err(invalid(
                    "environment",
                    format!("environment variable `{}` is defined twice", var.name),
                ));
            }
        }
        if self.forwarding_rules.len() > MAX_FORWARDING_RULES {
            return Err(invalid(
                "forwarding_rules",
                format!("at most {MAX_FORWARDING_RULES} forwarding rules are allowed"),
            ));
        }
        let mut rule_ids = BTreeSet::new();
        for rule in &self.forwarding_rules {
            rule.validate()?;
            if !rule_ids.insert(rule.id.as_str()) {
                return Err(invalid(
                    "forwarding_rules",
                    format!("duplicate forwarding rule id `{}`", rule.id),
                ));
            }
        }
        if self.jump_host_ids.len() > MAX_PROFILE_JUMP_HOSTS {
            return Err(invalid(
                "jump_host_ids",
                format!("at most {MAX_PROFILE_JUMP_HOSTS} jump hosts are allowed"),
            ));
        }
        let mut seen = BTreeSet::new();
        for jump in &self.jump_host_ids {
            if jump.0.trim().is_empty() {
                return Err(invalid("jump_host_ids", "jump host id must not be empty"));
            }
            if *jump == self.host_id {
                return Err(invalid(
                    "jump_host_ids",
                    "a host cannot be its own jump host",
                ));
            }
            if !seen.insert(jump) {
                return Err(invalid(
                    "jump_host_ids",
                    "the same jump host appears more than once",
                ));
            }
        }
        if let Some(raw_cmd) = &self.proxy_command {
            let cmd = raw_cmd.trim();
            if cmd.is_empty() {
                return Err(invalid(
                    "proxy_command",
                    "proxy command must not be empty when specified",
                ));
            }
            if cmd.len() > MAX_PROXY_COMMAND_LEN {
                return Err(invalid(
                    "proxy_command",
                    format!("proxy command must be at most {MAX_PROXY_COMMAND_LEN} bytes"),
                ));
            }
            if cmd.chars().any(|c| c.is_control() && c != '\t') {
                return Err(invalid(
                    "proxy_command",
                    "proxy command must be a single line without control characters",
                ));
            }
            let mut chars = cmd.chars();
            while let Some(ch) = chars.next() {
                if ch == '%' {
                    match chars.next() {
                        Some('%' | 'h' | 'p' | 'r') => {}
                        Some(other) => {
                            return Err(invalid(
                                "proxy_command",
                                format!(
                                    "unsupported proxy command token `%{other}` (use %h, %p, %r, or %%)"
                                ),
                            ));
                        }
                        None => {
                            return Err(invalid(
                                "proxy_command",
                                "dangling `%` at end of proxy command (use `%%` for a literal `%`)",
                            ));
                        }
                    }
                }
            }
            if !self.jump_host_ids.is_empty() {
                return Err(invalid(
                    "proxy_command",
                    "proxy command cannot be combined with jump hosts on the same server",
                ));
            }
        }
        if self.updated_at < 0 {
            return Err(invalid("updated_at", "timestamp must be non-negative"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snippet(name: &str, command: &str) -> Snippet {
        Snippet {
            id: SnippetId(format!("s-{name}")),
            name: name.to_owned(),
            description: "Shows disk usage".to_owned(),
            command: command.to_owned(),
            category: "Monitoring".to_owned(),
            tags: vec!["disk".to_owned(), "ops".to_owned()],
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn snippet_validation() {
        assert!(snippet("df", "df -h").validate().is_ok());
        assert!(snippet("", "df -h").validate().is_err());
        assert!(snippet("df", "   ").validate().is_err());
        assert!(snippet("df", "a\0b").validate().is_err());
        let mut s = snippet("df", "df -h");
        s.tags = (0..=MAX_SNIPPET_TAGS).map(|i| format!("t{i}")).collect();
        assert!(s.validate().is_err());
        let mut s = snippet("df", "df -h");
        s.command = "x".repeat(MAX_SNIPPET_COMMAND_LEN + 1);
        assert!(s.validate().is_err());
    }

    #[test]
    fn snippet_query_matching() {
        let s = snippet("Disk usage", "df -h /var");
        assert!(SnippetQuery::text("").matches(&s));
        assert!(SnippetQuery::text("DISK").matches(&s));
        assert!(SnippetQuery::text("df var").matches(&s));
        assert!(SnippetQuery::text("ops").matches(&s));
        assert!(!SnippetQuery::text("df docker").matches(&s));
        let by_category = SnippetQuery {
            category: Some("monitoring".to_owned()),
            ..SnippetQuery::default()
        };
        assert!(by_category.matches(&s));
        let wrong_tag = SnippetQuery {
            tag: Some("db".to_owned()),
            ..SnippetQuery::default()
        };
        assert!(!wrong_tag.matches(&s));
    }

    #[test]
    fn profile_defaults_and_validation() {
        let host = HostId("h1".to_owned());
        let mut p = ConnectionProfile::new(host.clone());
        assert!(p.validate().is_ok());
        assert!(p.is_default());
        p.connect_timeout_secs = Some(0);
        assert!(p.validate().is_err());
        p.connect_timeout_secs = Some(30);
        p.keepalive_interval_secs = Some(0);
        assert!(p.validate().is_ok());
        assert!(!p.is_default());
        p.jump_host_ids = vec![host.clone()];
        assert!(p.validate().is_err(), "self-jump rejected");
        p.jump_host_ids = vec![HostId("j".to_owned()), HostId("j".to_owned())];
        assert!(p.validate().is_err(), "duplicate jump rejected");
        p.jump_host_ids.clear();
        p.terminal_type = "xterm;evil".to_owned();
        assert!(p.validate().is_err());
        p.terminal_type = "screen-256color".to_owned();
        p.environment = vec![EnvironmentVariable {
            name: "LANG".to_owned(),
            value: "C.UTF-8\n".to_owned(),
        }];
        assert!(p.validate().is_err(), "control chars rejected");
        p.environment[0].value = "C.UTF-8".to_owned();
        assert!(p.validate().is_ok());
        p.forwarding_rules = vec![ForwardingRule {
            id: "r1".to_owned(),
            label: String::new(),
            kind: ForwardingKind::Dynamic,
            bind_address: "127.0.0.1".to_owned(),
            bind_port: 1080,
            target_host: "x".to_owned(),
            target_port: 0,
            allow_non_loopback: false,
            auto_start: false,
        }];
        assert!(p.validate().is_err(), "dynamic with target rejected");
        p.forwarding_rules[0].target_host.clear();
        assert!(p.validate().is_ok());
    }
}
