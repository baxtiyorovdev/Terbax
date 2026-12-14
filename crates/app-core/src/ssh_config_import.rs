//! OpenSSH `~/.ssh/config` parser and idempotent importer.
//!
//! Supports standard `ssh_config(5)` directives (`Host`, `HostName`, `User`, `Port`,
//! `IdentityFile`, `ConnectTimeout`, `ServerAliveInterval`, `Compression`, `ProxyCommand`,
//! `ProxyJump`, `LocalForward`, `RemoteForward`, `DynamicForward`, `SetEnv`, and `Include`)
//! using OpenSSH's first-match-wins precedence rules.
//!
//! Private key files referenced by `IdentityFile` are **never** read automatically:
//! their path is recorded in the imported server's notes so users can import keys explicitly.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use storage::{
    AuthenticationMethod, ConnectionProfile, EnvironmentVariable, ForwardingKind, ForwardingRule,
    HostId, MAX_FORWARDING_RULES, MAX_PROFILE_ENV_VARS, MAX_PROFILE_JUMP_HOSTS, SshHost,
    now_unix_timestamp,
};

/// Maximum size of any single SSH config file read from disk (1 MiB).
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum `Include` nesting depth to guard against recursive configs.
const MAX_INCLUDE_DEPTH: usize = 4;

/// A concrete server entry extracted from an OpenSSH configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshConfigHost {
    /// Concrete `Host` alias from the config.
    pub alias: String,
    /// Target hostname (`HostName`, or `alias` when omitted).
    pub hostname: String,
    /// Target SSH port (defaults to 22).
    pub port: u16,
    /// Login username (`User`, or caller's default user when omitted).
    pub username: String,
    /// First `IdentityFile` path if specified (informational; never auto-read).
    pub identity_file: Option<String>,
    /// Optional `ConnectTimeout` override in seconds (`1..=300`).
    pub connect_timeout_secs: Option<u32>,
    /// Optional `ServerAliveInterval` override in seconds (`0..=3600`).
    pub keepalive_interval_secs: Option<u32>,
    /// Whether `Compression yes` was configured.
    pub compression: bool,
    /// Optional `ProxyCommand` (excluding `none`).
    pub proxy_command: Option<String>,
    /// Ordered `ProxyJump` hop aliases (excluding `none`).
    pub proxy_jump: Vec<String>,
    /// Port-forwarding rules (`LocalForward`, `RemoteForward`, `DynamicForward`).
    pub forwarding_rules: Vec<ForwardingRule>,
    /// Environment variables (`SetEnv`).
    pub environment: Vec<EnvironmentVariable>,
}

impl ParsedSshConfigHost {
    /// Returns `true` when this host has any non-default connection profile attributes.
    #[must_use]
    pub fn has_profile_overrides(&self) -> bool {
        self.connect_timeout_secs.is_some()
            || self.keepalive_interval_secs.is_some()
            || self.compression
            || self.proxy_command.is_some()
            || !self.proxy_jump.is_empty()
            || !self.forwarding_rules.is_empty()
            || !self.environment.is_empty()
    }
}

/// Output of parsing an OpenSSH configuration file or string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfigParseResult {
    /// Concrete hosts extracted in order of appearance.
    pub hosts: Vec<ParsedSshConfigHost>,
    /// Non-fatal warnings encountered while parsing.
    pub warnings: Vec<String>,
}

/// Summary of importing parsed OpenSSH hosts into Terbax storage.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshConfigImportReport {
    /// Newly created saved servers.
    pub imported: usize,
    /// Connection profiles created for newly imported servers.
    pub profiles_saved: usize,
    /// Hosts skipped because a server with the same alias or `user@host:port` already exists.
    pub skipped_existing: usize,
    /// Hosts skipped because their fields failed domain validation.
    pub skipped_invalid: usize,
    /// Non-fatal notes (e.g., unresolved `ProxyJump` hops).
    pub warnings: Vec<String>,
}

impl SshConfigImportReport {
    /// Human-readable one-line summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.imported > 0 {
            parts.push(format!("{} server(s) imported", self.imported));
        }
        if self.profiles_saved > 0 {
            parts.push(format!("{} profile(s) configured", self.profiles_saved));
        }
        if self.skipped_existing > 0 {
            parts.push(format!("{} already present", self.skipped_existing));
        }
        if self.skipped_invalid > 0 {
            parts.push(format!("{} skipped (invalid)", self.skipped_invalid));
        }
        if parts.is_empty() {
            "No hosts found in SSH config".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

/// Returns the user's default `~/.ssh/config` path if a home directory is known.
#[must_use]
pub fn default_ssh_config_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .map(|home| home.join(".ssh").join("config"))
}

/// Returns a sensible fallback login username from the OS environment.
#[must_use]
pub fn default_system_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "root".to_owned())
}

#[derive(Debug, Clone)]
enum SectionScope {
    /// Applies to every host (lines before any `Host`/`Match` block).
    Global,
    /// `Host pattern1 pattern2 ...`
    Host(Vec<String>),
    /// `Match ...` block (ignored statically).
    Match,
}

#[derive(Debug, Clone)]
struct ConfigSection {
    scope: SectionScope,
    directives: Vec<(String, String)>,
}

/// Parses an OpenSSH configuration file from disk, resolving `Include` directives safely.
pub fn parse_ssh_config_file(
    path: &Path,
    default_user: &str,
) -> Result<SshConfigParseResult, String> {
    let mut visited = BTreeSet::new();
    let mut sections = Vec::new();
    let mut warnings = Vec::new();
    load_file_recursive(path, 0, &mut visited, &mut sections, &mut warnings)?;
    Ok(resolve_sections(&sections, default_user, warnings))
}

/// Parses OpenSSH configuration text directly (does not follow filesystem `Include` directives).
#[must_use]
pub fn parse_ssh_config_str(content: &str, default_user: &str) -> SshConfigParseResult {
    let mut sections = Vec::new();
    let mut warnings = Vec::new();
    parse_into_sections(content, &mut sections, &mut warnings, None);
    resolve_sections(&sections, default_user, warnings)
}

fn load_file_recursive(
    path: &Path,
    depth: usize,
    visited: &mut BTreeSet<PathBuf>,
    sections: &mut Vec<ConfigSection>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_INCLUDE_DEPTH {
        warnings.push(format!(
            "Skipped Include `{}`: maximum include depth ({MAX_INCLUDE_DEPTH}) reached.",
            path.display()
        ));
        return Ok(());
    }
    let meta = fs::metadata(path)
        .map_err(|err| format!("cannot read `{}`: {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("`{}` is not a regular file", path.display()));
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "`{}` exceeds the maximum supported config size ({} bytes)",
            path.display(),
            MAX_CONFIG_FILE_BYTES
        ));
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        warnings.push(format!(
            "Skipped recursive Include `{}`.",
            path.display()
        ));
        return Ok(());
    }

    let content = fs::read_to_string(path)
        .map_err(|err| format!("cannot read `{}`: {err}", path.display()))?;
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut include_patterns: Vec<String> = Vec::new();
    parse_into_sections(&content, sections, warnings, Some(&mut include_patterns));

    for pattern in include_patterns {
        let resolved_paths = expand_include_pattern(&pattern, base_dir);
        for inc_path in resolved_paths {
            if let Err(err) =
                load_file_recursive(&inc_path, depth + 1, visited, sections, warnings)
            {
                warnings.push(format!("Include `{pattern}`: {err}"));
            }
        }
    }

    Ok(())
}

fn expand_include_pattern(pattern: &str, base_dir: &Path) -> Vec<PathBuf> {
    let expanded = if let Some(rest) = pattern
        .strip_prefix("~/")
        .or_else(|| pattern.strip_prefix("~\\"))
    {
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            PathBuf::from(home).join(rest)
        } else {
            PathBuf::from(pattern)
        }
    } else {
        let candidate = PathBuf::from(pattern);
        if candidate.is_absolute() {
            candidate
        } else {
            base_dir.join(candidate)
        }
    };

    let Some(file_name) = expanded.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    if !file_name.contains('*') && !file_name.contains('?') {
        return if expanded.is_file() {
            vec![expanded]
        } else {
            Vec::new()
        };
    }

    let Some(parent) = expanded.parent() else {
        return Vec::new();
    };
    let Ok(read_dir) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut matched: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| wildcard_match(file_name, name))
        })
        .collect();
    matched.sort();
    matched
}

fn parse_into_sections(
    content: &str,
    sections: &mut Vec<ConfigSection>,
    warnings: &mut Vec<String>,
    mut include_patterns: Option<&mut Vec<String>>,
) {
    let mut current = ConfigSection {
        scope: SectionScope::Global,
        directives: Vec::new(),
    };
    let mut match_warned = false;

    for raw_line in content.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((keyword, value)) = split_directive(line) else {
            continue;
        };
        let key_lower = keyword.to_ascii_lowercase();
        match key_lower.as_str() {
            "host" => {
                if !current.directives.is_empty() || matches!(current.scope, SectionScope::Host(_)) {
                    sections.push(current);
                }
                let patterns = tokenize_args(value);
                current = ConfigSection {
                    scope: SectionScope::Host(patterns),
                    directives: Vec::new(),
                };
            }
            "match" => {
                if !current.directives.is_empty() || matches!(current.scope, SectionScope::Host(_)) {
                    sections.push(current);
                }
                if !match_warned {
                    warnings.push(
                        "`Match` conditional blocks are skipped during static import.".to_owned(),
                    );
                    match_warned = true;
                }
                current = ConfigSection {
                    scope: SectionScope::Match,
                    directives: Vec::new(),
                };
            }
            "include" => {
                if let Some(ref mut out) = include_patterns {
                    out.extend(tokenize_args(value));
                }
            }
            _ => {
                if !matches!(current.scope, SectionScope::Match) {
                    current
                        .directives
                        .push((key_lower, unquote_single_value(value)));
                }
            }
        }
    }
    if !current.directives.is_empty() || matches!(current.scope, SectionScope::Host(_)) {
        sections.push(current);
    }
}

fn resolve_sections(
    sections: &[ConfigSection],
    default_user: &str,
    mut warnings: Vec<String>,
) -> SshConfigParseResult {
    // Collect concrete host aliases in first-seen order.
    let mut aliases: Vec<String> = Vec::new();
    let mut seen_aliases: BTreeSet<String> = BTreeSet::new();
    for section in sections {
        if let SectionScope::Host(patterns) = &section.scope {
            for pat in patterns {
                if is_concrete_alias(pat) && seen_aliases.insert(pat.clone()) {
                    aliases.push(pat.clone());
                }
            }
        }
    }

    let fallback_user = if default_user.trim().is_empty() {
        "root"
    } else {
        default_user.trim()
    };

    let mut hosts = Vec::with_capacity(aliases.len());
    for alias in aliases {
        let mut hostname: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut username: Option<String> = None;
        let mut identity_file: Option<String> = None;
        let mut connect_timeout_secs: Option<u32> = None;
        let mut keepalive_interval_secs: Option<u32> = None;
        let mut compression: Option<bool> = None;
        let mut proxy_command: Option<Option<String>> = None;
        let mut proxy_jump: Option<Vec<String>> = None;
        let mut forwarding_rules: Vec<ForwardingRule> = Vec::new();
        let mut env_map: BTreeMap<String, String> = BTreeMap::new();

        for section in sections {
            if !section_matches(&section.scope, &alias) {
                continue;
            }
            for (key, value) in &section.directives {
                match key.as_str() {
                    "hostname" if hostname.is_none() => {
                        let expanded = expand_hostname_tokens(value, &alias);
                        if !expanded.is_empty() {
                            hostname = Some(expanded);
                        }
                    }
                    "port" if port.is_none() => {
                        if let Ok(p) = value.trim().parse::<u16>()
                            && p > 0
                        {
                            port = Some(p);
                        }
                    }
                    "user" if username.is_none() => {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() {
                            username = Some(trimmed.to_owned());
                        }
                    }
                    "identityfile" if identity_file.is_none() => {
                        let trimmed = value.trim();
                        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                            identity_file = Some(trimmed.to_owned());
                        }
                    }
                    "connecttimeout" if connect_timeout_secs.is_none() => {
                        if let Ok(secs) = value.trim().parse::<u32>()
                            && secs > 0
                        {
                            connect_timeout_secs = Some(secs.clamp(1, 300));
                        }
                    }
                    "serveraliveinterval" if keepalive_interval_secs.is_none() => {
                        if let Ok(secs) = value.trim().parse::<u32>() {
                            keepalive_interval_secs = Some(secs.min(3600));
                        }
                    }
                    "compression" if compression.is_none() => {
                        if let Some(flag) = parse_ssh_bool(value) {
                            compression = Some(flag);
                        }
                    }
                    "proxycommand" if proxy_command.is_none() => {
                        let trimmed = value.trim();
                        if trimmed.eq_ignore_ascii_case("none") {
                            proxy_command = Some(None);
                        } else if !trimmed.is_empty() {
                            proxy_command = Some(Some(trimmed.to_owned()));
                        }
                    }
                    "proxyjump" if proxy_jump.is_none() => {
                        let trimmed = value.trim();
                        if trimmed.eq_ignore_ascii_case("none") {
                            proxy_jump = Some(Vec::new());
                        } else {
                            let hops: Vec<String> = trimmed
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(extract_jump_alias)
                                .take(MAX_PROFILE_JUMP_HOSTS)
                                .collect();
                            proxy_jump = Some(hops);
                        }
                    }
                    "localforward" => {
                        if forwarding_rules.len() < MAX_FORWARDING_RULES
                            && let Some(rule) = parse_forward_directive(
                                ForwardingKind::Local,
                                value,
                                forwarding_rules.len() + 1,
                            )
                        {
                            forwarding_rules.push(rule);
                        }
                    }
                    "remoteforward" => {
                        if forwarding_rules.len() < MAX_FORWARDING_RULES
                            && let Some(rule) = parse_forward_directive(
                                ForwardingKind::Remote,
                                value,
                                forwarding_rules.len() + 1,
                            )
                        {
                            forwarding_rules.push(rule);
                        }
                    }
                    "dynamicforward" => {
                        if forwarding_rules.len() < MAX_FORWARDING_RULES
                            && let Some(rule) = parse_forward_directive(
                                ForwardingKind::Dynamic,
                                value,
                                forwarding_rules.len() + 1,
                            )
                        {
                            forwarding_rules.push(rule);
                        }
                    }
                    "setenv" => {
                        for token in tokenize_args(value) {
                            if env_map.len() >= MAX_PROFILE_ENV_VARS {
                                break;
                            }
                            if let Some((k, v)) = token.split_once('=')
                                && !k.is_empty()
                            {
                                env_map
                                    .entry(k.to_owned())
                                    .or_insert_with(|| v.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        // OpenSSH treats ProxyJump and ProxyCommand as mutually exclusive; ProxyCommand
        // is ignored if ProxyJump was configured (or vice versa — we keep ProxyCommand only
        // when ProxyJump is empty to satisfy Terbax's ConnectionProfile validation).
        let final_jumps = proxy_jump.unwrap_or_default();
        let final_proxy_cmd = if final_jumps.is_empty() {
            proxy_command.flatten()
        } else {
            if proxy_command.as_ref().and_then(|o| o.as_ref()).is_some() {
                warnings.push(format!(
                    "Host `{alias}` defines both ProxyJump and ProxyCommand; keeping ProxyJump."
                ));
            }
            None
        };

        let environment = env_map
            .into_iter()
            .map(|(name, value)| EnvironmentVariable { name, value })
            .collect();

        hosts.push(ParsedSshConfigHost {
            hostname: hostname.unwrap_or_else(|| alias.clone()),
            alias,
            port: port.unwrap_or(22),
            username: username.unwrap_or_else(|| fallback_user.to_owned()),
            identity_file,
            connect_timeout_secs,
            keepalive_interval_secs,
            compression: compression.unwrap_or(false),
            proxy_command: final_proxy_cmd,
            proxy_jump: final_jumps,
            forwarding_rules,
            environment,
        });
    }

    SshConfigParseResult { hosts, warnings }
}

/// Converts a parsed host into a Terbax [`SshHost`] ready for persistence.
pub(crate) fn parsed_host_to_ssh_host(parsed: &ParsedSshConfigHost, id: HostId) -> SshHost {
    let now = now_unix_timestamp();
    let notes = match &parsed.identity_file {
        Some(path) => format!("Imported from SSH config (IdentityFile: {path})"),
        None => "Imported from SSH config".to_owned(),
    };
    let auth_method = if parsed.identity_file.is_some() {
        AuthenticationMethod::PublicKey
    } else {
        AuthenticationMethod::Agent
    };
    SshHost {
        id,
        name: parsed.alias.clone(),
        hostname: parsed.hostname.clone(),
        port: parsed.port,
        username: parsed.username.clone(),
        authentication_method: auth_method,
        key_id: None,
        group_id: None,
        notes,
        tags: vec!["ssh-config".to_owned()],
        favorite: false,
        last_connected_at: None,
        created_at: now,
        updated_at: now,
    }
}

/// Builds a [`ConnectionProfile`] from a parsed host and resolved jump host IDs.
pub(crate) fn parsed_host_to_profile(
    parsed: &ParsedSshConfigHost,
    host_id: HostId,
    jump_host_ids: Vec<HostId>,
) -> ConnectionProfile {
    let mut profile = ConnectionProfile::new(host_id);
    profile.connect_timeout_secs = parsed.connect_timeout_secs;
    profile.keepalive_interval_secs = parsed.keepalive_interval_secs;
    profile.compression = parsed.compression;
    profile.environment = parsed.environment.clone();
    profile.forwarding_rules = parsed.forwarding_rules.clone();
    profile.jump_host_ids = jump_host_ids;
    if profile.jump_host_ids.is_empty() {
        profile.proxy_command = parsed.proxy_command.clone();
    }
    profile
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let mut split_idx = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() || ch == '=' {
            split_idx = Some(idx);
            break;
        }
    }
    let idx = split_idx?;
    let keyword = line[..idx].trim();
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').map_or(rest, str::trim_start);
    if keyword.is_empty() || rest.is_empty() {
        return None;
    }
    Some((keyword, rest))
}

fn unquote_single_value(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn tokenize_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_concrete_alias(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.starts_with('!')
        && !pattern.contains('*')
        && !pattern.contains('?')
}

fn section_matches(scope: &SectionScope, alias: &str) -> bool {
    match scope {
        SectionScope::Global => true,
        SectionScope::Match => false,
        SectionScope::Host(patterns) => {
            let mut positive = false;
            for pat in patterns {
                if let Some(neg) = pat.strip_prefix('!') {
                    if wildcard_match(neg, alias) {
                        return false;
                    }
                } else if wildcard_match(pat, alias) {
                    positive = true;
                }
            }
            positive
        }
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_p, mut star_t) = (None, 0_usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn expand_hostname_tokens(raw: &str, alias: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.trim().chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.peek() {
                Some('h') => {
                    chars.next();
                    out.push_str(alias);
                }
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                _ => out.push(ch),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_ssh_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn extract_jump_alias(raw: &str) -> String {
    let without_user = raw.rsplit_once('@').map_or(raw, |(_, host)| host);
    // Strip optional :port on non-IPv6 hostnames.
    if let Some(bracketed) = without_user.strip_prefix('[') {
        bracketed
            .split_once(']')
            .map_or_else(|| without_user.to_owned(), |(h, _)| h.to_owned())
    } else if without_user.matches(':').count() == 1 {
        without_user
            .split_once(':')
            .map_or_else(|| without_user.to_owned(), |(h, _)| h.to_owned())
    } else {
        without_user.to_owned()
    }
}

fn parse_bind_spec(spec: &str) -> Option<(String, u16)> {
    let trimmed = spec.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        return Some(("127.0.0.1".to_owned(), port));
    }
    let (addr_raw, port_raw) = split_host_port(trimmed)?;
    let port = port_raw.parse::<u16>().ok()?;
    let addr = match addr_raw {
        "" | "*" => "0.0.0.0".to_owned(),
        other => other.to_owned(),
    };
    Some((addr, port))
}

fn split_host_port(spec: &str) -> Option<(&str, &str)> {
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, tail) = rest.split_once("]:")?;
        return Some((host, tail));
    }
    spec.rsplit_once(':')
}

fn is_loopback_bind(addr: &str) -> bool {
    if addr.eq_ignore_ascii_case("localhost") {
        return true;
    }
    addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_forward_directive(
    kind: ForwardingKind,
    raw: &str,
    index: usize,
) -> Option<ForwardingRule> {
    let args = tokenize_args(raw);
    let id = format!("sshcfg-{}-{index}", kind.as_str());
    match kind {
        ForwardingKind::Dynamic => {
            let bind_spec = args.first()?;
            let (bind_address, bind_port) = parse_bind_spec(bind_spec)?;
            let allow_non_loopback = !is_loopback_bind(&bind_address);
            let rule = ForwardingRule {
                id,
                label: format!("SOCKS :{bind_port}"),
                kind,
                bind_address,
                bind_port,
                target_host: String::new(),
                target_port: 0,
                allow_non_loopback,
                auto_start: false,
            };
            rule.validate().ok()?;
            Some(rule)
        }
        ForwardingKind::Local | ForwardingKind::Remote => {
            if args.len() < 2 {
                return None;
            }
            let (bind_address, bind_port) = parse_bind_spec(&args[0])?;
            let (target_host, target_port_raw) = split_host_port(&args[1])?;
            let target_port = target_port_raw.parse::<u16>().ok()?;
            let allow_non_loopback = !is_loopback_bind(&bind_address);
            let rule = ForwardingRule {
                id,
                label: format!("{target_host}:{target_port}"),
                kind,
                bind_address,
                bind_port,
                target_host: target_host.to_owned(),
                target_port,
                allow_non_loopback,
                auto_start: false,
            };
            rule.validate().ok()?;
            Some(rule)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "terbax-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_hosts_wildcards_first_match_wins_and_forwards() {
        let cfg = r#"
# Global defaults
ServerAliveInterval 60

Host bastion
    HostName bastion.example.com
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_ed25519_ops

Host app-prod
    HostName 10.0.1.20
    User deploy
    ProxyJump bastion
    LocalForward 15432 127.0.0.1:5432
    DynamicForward 127.0.0.1:1080
    SetEnv APP_ENV=prod LANG=en_US.UTF-8
    Compression yes
    ConnectTimeout=15

Host cf-box
    HostName cf.internal.example
    ProxyCommand cloudflared access ssh --hostname %h

Host *.example.com !bastion
    User wildcard_user
    Port 2200

Host *
    User fallback
    Port 22
    ServerAliveInterval 30
    ConnectTimeout 45
"#;

        let parsed = parse_ssh_config_str(cfg, "alice");
        assert_eq!(parsed.hosts.len(), 3);

        let bastion = &parsed.hosts[0];
        assert_eq!(bastion.alias, "bastion");
        assert_eq!(bastion.hostname, "bastion.example.com");
        assert_eq!(bastion.username, "ops");
        assert_eq!(bastion.port, 2222);
        assert_eq!(
            bastion.identity_file.as_deref(),
            Some("~/.ssh/id_ed25519_ops")
        );
        // Global ServerAliveInterval 60 wins over Host * 30.
        assert_eq!(bastion.keepalive_interval_secs, Some(60));
        // Host * ConnectTimeout 45 applies because bastion did not set it.
        assert_eq!(bastion.connect_timeout_secs, Some(45));

        let app = &parsed.hosts[1];
        assert_eq!(app.alias, "app-prod");
        assert_eq!(app.hostname, "10.0.1.20");
        assert_eq!(app.username, "deploy");
        assert_eq!(app.port, 22);
        assert_eq!(app.connect_timeout_secs, Some(15));
        assert!(app.compression);
        assert_eq!(app.proxy_jump, vec!["bastion"]);
        assert_eq!(app.forwarding_rules.len(), 2);
        assert_eq!(app.forwarding_rules[0].kind, ForwardingKind::Local);
        assert_eq!(app.forwarding_rules[0].bind_port, 15432);
        assert_eq!(app.forwarding_rules[0].target_port, 5432);
        assert_eq!(app.forwarding_rules[1].kind, ForwardingKind::Dynamic);
        assert_eq!(app.forwarding_rules[1].bind_port, 1080);
        assert_eq!(app.environment.len(), 2);

        let cf = &parsed.hosts[2];
        assert_eq!(cf.alias, "cf-box");
        assert_eq!(
            cf.proxy_command.as_deref(),
            Some("cloudflared access ssh --hostname %h")
        );
        // Fallback user from `Host *` applies.
        assert_eq!(cf.username, "fallback");
    }

    #[test]
    fn resolves_includes_and_guards_against_cycles() {
        let dir = TestDir::new("ssh-config-include");
        let conf_d = dir.path().join("conf.d");
        fs::create_dir_all(&conf_d).expect("mkdir");

        fs::write(
            dir.path().join("config"),
            "Include conf.d/*.conf\n\nHost main-box\n  HostName 192.168.1.10\n  User admin\n",
        )
        .expect("write root");
        fs::write(
            conf_d.join("work.conf"),
            "Include ../config\nHost work-api\n  HostName %h.corp.internal\n  Port 2202\n",
        )
        .expect("write include");

        let parsed = parse_ssh_config_file(&dir.path().join("config"), "dev").expect("parse");
        assert_eq!(parsed.hosts.len(), 2);
        assert!(parsed.hosts.iter().any(|h| h.alias == "main-box"));
        let work = parsed
            .hosts
            .iter()
            .find(|h| h.alias == "work-api")
            .expect("work-api");
        assert_eq!(work.hostname, "work-api.corp.internal");
        assert_eq!(work.port, 2202);
        assert_eq!(work.username, "dev");
        assert!(
            parsed.warnings.iter().any(|w| w.contains("recursive")),
            "{:?}",
            parsed.warnings
        );
    }

    #[test]
    fn wildcard_matching_supports_star_question_and_negation() {
        assert!(wildcard_match("*.prod.*", "web.prod.internal"));
        assert!(wildcard_match("db-?", "db-1"));
        assert!(!wildcard_match("db-?", "db-10"));
        assert!(!section_matches(
            &SectionScope::Host(vec!["*.corp".to_owned(), "!jump.corp".to_owned()]),
            "jump.corp"
        ));
        assert!(section_matches(
            &SectionScope::Host(vec!["*.corp".to_owned(), "!jump.corp".to_owned()]),
            "api.corp"
        ));
    }
}
