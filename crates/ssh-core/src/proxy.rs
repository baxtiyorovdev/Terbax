//! OpenSSH-style `ProxyCommand` transport execution.
//!
//! Spawns a user-configured external command (for example `cloudflared access ssh --hostname %h`,
//! `nc -X connect -x proxy:8080 %h %p`, or `ssh -W %h:%p bastion`) and exposes its
//! `stdin`/`stdout` pipes as a bidirectional [`AsyncRead`] + [`AsyncWrite`] transport
//! stream for `russh`.
//!
//! # Token Expansion
//! Supports the standard OpenSSH tokens:
//! - `%h`: target hostname (trimmed, IPv6 brackets removed)
//! - `%p`: target TCP port (`1..=65535`)
//! - `%r`: target SSH username
//! - `%%`: literal `%`
//!
//! # Process Lifecycle
//! Spawned proxy processes are configured with `kill_on_drop(true)` and explicitly
//! terminated on [`ProxyCommandStream::drop`] so cancelling, disconnecting, or dropping
//! a session never leaks orphan proxy processes.

use crate::SshError;
use std::fmt;
use std::io;
use std::pin::Pin;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tokio::io::AsyncReadExt;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Maximum length in bytes of a `ProxyCommand` template string.
pub const MAX_PROXY_COMMAND_LEN: usize = 2048;

/// Maximum stderr bytes retained from a proxy process for failure diagnostics.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const MAX_PROXY_STDERR_BYTES: usize = 4096;

/// Windows process creation flag preventing a flashing console window (`CREATE_NO_WINDOW`).
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Shell metacharacters forbidden inside `%h` / `%r` when substituted into a shell command.
const SHELL_META_CHARS: &[char] = &[
    ';', '&', '|', '`', '$', '(', ')', '<', '>', '"', '\'', '\\', '!', '*', '?', '[', ']', '{',
    '}', '~', '#', '%', '^',
];

/// Normalizes an optional `ProxyCommand` string.
///
/// Empty, whitespace-only, or OpenSSH's explicit disable value `"none"` (case-insensitive)
/// normalize to `None`.
#[must_use]
pub fn normalize_proxy_command(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_owned();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        None
    } else {
        Some(trimmed)
    }
}

/// Validates a `ProxyCommand` template string (syntax, length, and `%` tokens).
pub fn validate_proxy_command(template: &str) -> Result<(), SshError> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Err(SshError::InvalidTarget(
            "proxy_command must not be empty when specified".to_owned(),
        ));
    }
    if trimmed.len() > MAX_PROXY_COMMAND_LEN {
        return Err(SshError::InvalidTarget(format!(
            "proxy_command must be at most {MAX_PROXY_COMMAND_LEN} bytes"
        )));
    }
    if trimmed.chars().any(|c| c.is_control() && c != '\t') {
        return Err(SshError::InvalidTarget(
            "proxy_command must be a single line without control characters".to_owned(),
        ));
    }

    let mut chars = trimmed.chars();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.next() {
                Some('%' | 'h' | 'p' | 'r') => {}
                Some(other) => {
                    return Err(SshError::InvalidTarget(format!(
                        "unsupported proxy_command token `%{other}` (supported: %h, %p, %r, %%)"
                    )));
                }
                None => {
                    return Err(SshError::InvalidTarget(
                        "dangling `%` at end of proxy_command (use `%%` for a literal `%`)"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_shell_token(label: &str, value: &str) -> Result<(), SshError> {
    if value.is_empty() {
        return Err(SshError::InvalidTarget(format!(
            "{label} must not be empty when used in proxy_command"
        )));
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || SHELL_META_CHARS.contains(&c))
    {
        return Err(SshError::InvalidTarget(format!(
            "{label} `{value}` contains characters that cannot be safely substituted into proxy_command"
        )));
    }
    Ok(())
}

/// Expands OpenSSH `%h`, `%p`, `%r`, and `%%` tokens in `template` after validating safety.
pub fn expand_proxy_command(
    template: &str,
    hostname: &str,
    port: u16,
    username: &str,
) -> Result<String, SshError> {
    validate_proxy_command(template)?;
    if port == 0 {
        return Err(SshError::InvalidTarget(
            "port must be between 1 and 65535".to_owned(),
        ));
    }

    let host_trimmed = hostname.trim();
    let host_unbracketed = host_trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_trimmed);
    let user_trimmed = username.trim();
    let port_str = port.to_string();

    let mut expanded = String::with_capacity(template.len() + 32);
    let mut chars = template.trim().chars();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            match chars.next() {
                Some('%') => expanded.push('%'),
                Some('h') => {
                    validate_shell_token("hostname", host_unbracketed)?;
                    expanded.push_str(host_unbracketed);
                }
                Some('p') => expanded.push_str(&port_str),
                Some('r') => {
                    validate_shell_token("username", user_trimmed)?;
                    expanded.push_str(user_trimmed);
                }
                Some(other) => {
                    return Err(SshError::InvalidTarget(format!(
                        "unsupported proxy_command token `%{other}`"
                    )));
                }
                None => {
                    return Err(SshError::InvalidTarget(
                        "dangling `%` at end of proxy_command".to_owned(),
                    ));
                }
            }
        } else {
            expanded.push(ch);
        }
    }

    Ok(expanded)
}

/// Shared handle to bounded stderr captured from a running `ProxyCommand` child process.
#[derive(Clone)]
pub(crate) struct ProxyStderrBuffer {
    bytes: Arc<StdMutex<Vec<u8>>>,
}

impl ProxyStderrBuffer {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn new() -> Self {
        Self {
            bytes: Arc::new(StdMutex::new(Vec::new())),
        }
    }

    /// Returns a trimmed, single-line-normalized UTF-8 snippet of captured stderr (if any).
    pub(crate) fn snippet(&self) -> Option<String> {
        let guard = self.bytes.lock().ok()?;
        if guard.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&guard).trim().to_owned();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }
}

/// Bidirectional SSH transport stream backed by a spawned `ProxyCommand` child process.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) struct ProxyCommandStream {
    stdin: ChildStdin,
    stdout: ChildStdout,
    child: Child,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl fmt::Debug for ProxyCommandStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCommandStream")
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Drop for ProxyCommandStream {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Mobile placeholder stream type (never constructed; `spawn_proxy_command` returns an error
/// because Android/iOS sandboxes do not support arbitrary shell `ProxyCommand` subprocesses).
#[cfg(any(target_os = "android", target_os = "ios"))]
#[derive(Debug)]
pub(crate) struct ProxyCommandStream;

#[cfg(any(target_os = "android", target_os = "ios"))]
impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ProxyCommand is not supported on mobile platforms",
        )))
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ProxyCommand is not supported on mobile platforms",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Spawns `template` (with `%h`, `%p`, `%r`, `%%` expanded) and returns its stdio stream
/// along with a bounded stderr diagnostic buffer.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn spawn_proxy_command(
    template: &str,
    hostname: &str,
    port: u16,
    username: &str,
) -> Result<(ProxyCommandStream, ProxyStderrBuffer), SshError> {
    let expanded = expand_proxy_command(template, hostname, port, username)?;

    let mut cmd = build_shell_command(&expanded);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|err| {
        SshError::ProxyCommandFailed(format!("failed to start proxy command: {err}"))
    })?;

    let stdin = child.stdin.take().ok_or_else(|| {
        SshError::ProxyCommandFailed("failed to capture proxy command stdin".to_owned())
    })?;
    let stdout = child.stdout.take().ok_or_else(|| {
        SshError::ProxyCommandFailed("failed to capture proxy command stdout".to_owned())
    })?;
    let stderr_buf = ProxyStderrBuffer::new();

    if let Some(mut stderr) = child.stderr.take() {
        let shared = Arc::clone(&stderr_buf.bytes);
        tokio::spawn(async move {
            let mut chunk = [0u8; 512];
            loop {
                match stderr.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = shared.lock() {
                            let remaining = MAX_PROXY_STDERR_BYTES.saturating_sub(guard.len());
                            if remaining > 0 {
                                let take = n.min(remaining);
                                guard.extend_from_slice(&chunk[..take]);
                            }
                        }
                    }
                }
            }
        });
    }

    Ok((
        ProxyCommandStream {
            stdin,
            stdout,
            child,
        },
        stderr_buf,
    ))
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) fn spawn_proxy_command(
    template: &str,
    hostname: &str,
    port: u16,
    username: &str,
) -> Result<(ProxyCommandStream, ProxyStderrBuffer), SshError> {
    let _ = expand_proxy_command(template, hostname, port, username)?;
    Err(SshError::ProxyCommandFailed(
        "ProxyCommand external subprocesses are not supported on Android/iOS; configure ProxyJump (jump hosts) instead".to_owned(),
    ))
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
fn build_shell_command(expanded: &str) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c").arg(expanded);
    cmd
}

#[cfg(windows)]
fn build_shell_command(expanded: &str) -> Command {
    let comspec = std::env::var_os("COMSPEC").unwrap_or_else(|| "cmd.exe".into());
    let mut cmd = Command::new(comspec);
    cmd.raw_arg(format!("/D /S /C \"{expanded}\""));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_empty_and_none() {
        assert_eq!(normalize_proxy_command(None), None);
        assert_eq!(normalize_proxy_command(Some(String::new())), None);
        assert_eq!(normalize_proxy_command(Some("   \t ".to_owned())), None);
        assert_eq!(normalize_proxy_command(Some("none".to_owned())), None);
        assert_eq!(normalize_proxy_command(Some(" NONE ".to_owned())), None);
        assert_eq!(
            normalize_proxy_command(Some("  nc %h %p  ".to_owned())),
            Some("nc %h %p".to_owned())
        );
    }

    #[test]
    fn validates_template_syntax() {
        assert!(validate_proxy_command("nc -X connect -x proxy:8080 %h %p").is_ok());
        assert!(validate_proxy_command("cloudflared access ssh --hostname %h").is_ok());
        assert!(validate_proxy_command("ssh -W %h:%p -l %r bastion %%literal").is_ok());

        assert!(validate_proxy_command("").is_err());
        assert!(validate_proxy_command("   ").is_err());
        assert!(validate_proxy_command("nc %h %p\nwhoami").is_err());
        assert!(validate_proxy_command("nc %h\0%p").is_err());
        assert!(validate_proxy_command("nc %z %p").is_err());
        assert!(validate_proxy_command("nc %h %").is_err());
        assert!(validate_proxy_command(&"x".repeat(MAX_PROXY_COMMAND_LEN + 1)).is_err());
    }

    #[test]
    fn expands_tokens_and_rejects_shell_injection() {
        let expanded =
            expand_proxy_command("ssh -W %h:%p -l %r bastion %%1", "[::1]", 2222, "ops").unwrap();
        assert_eq!(expanded, "ssh -W ::1:2222 -l ops bastion %1");

        // Hostname with shell metacharacters is refused when %h is substituted.
        assert!(expand_proxy_command("nc %h %p", "host;rm -rf /", 22, "ops").is_err());
        assert!(expand_proxy_command("nc %h %p", "$(evil)", 22, "ops").is_err());
        assert!(expand_proxy_command("ssh -l %r bastion", "ok.host", 22, "u|id").is_err());

        // %r is not checked if the template does not reference %r.
        assert_eq!(
            expand_proxy_command("nc %h %p", "example.com", 22, "u").unwrap(),
            "nc example.com 22"
        );
    }
}
