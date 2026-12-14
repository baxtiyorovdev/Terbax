//! Reusable command snippets: CRUD, search, clipboard copy, and explicit execution in an
//! active terminal tab.
//!
//! # Safety rules
//! - Snippets are **never executed automatically** (not on connect, not on tab open).
//!   The only execution path is [`AppController::execute_snippet`], called on user action.
//! - Commands are classified by [`assess_command_risk`]; potentially destructive ones
//!   require an explicit confirmation, which is bound to the exact command text that was
//!   shown to the user (editing the snippet invalidates an earlier confirmation).
//! - Execution only targets a terminal tab whose shell is connected.

use crate::{AppController, AppError, InteractiveTerminalSession, TerminalSessionStatus};
use storage::{Snippet, SnippetId, SnippetQuery, now_unix_timestamp};

/// Raw snippet form input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnippetInput {
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Command text (may contain several lines).
    pub command: String,
    /// Category.
    pub category: String,
    /// Comma-separated tags.
    pub tags: String,
}

impl SnippetInput {
    /// Builds input from an existing snippet (for edit forms).
    #[must_use]
    pub fn from_snippet(snippet: &Snippet) -> Self {
        Self {
            name: snippet.name.clone(),
            description: snippet.description.clone(),
            command: snippet.command.clone(),
            category: snippet.category.clone(),
            tags: crate::format_tags_csv(&snippet.tags),
        }
    }
}

/// Risk level of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRiskLevel {
    /// No known destructive pattern detected.
    Normal,
    /// Potentially destructive: explicit confirmation required.
    Destructive,
}

/// Result of [`assess_command_risk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRiskAssessment {
    /// Overall level.
    pub level: CommandRiskLevel,
    /// Human-readable reasons (one per detected pattern).
    pub reasons: Vec<String>,
}

impl CommandRiskAssessment {
    /// Whether execution must be explicitly confirmed.
    #[must_use]
    pub fn requires_confirmation(&self) -> bool {
        self.level == CommandRiskLevel::Destructive
    }
}

/// Wrappers that run a following word as the actual command, with the short options of
/// each wrapper that consume a separate value argument (e.g. `sudo -u root`).
const COMMAND_WRAPPERS: &[(&str, &[&str])] = &[
    (
        "sudo",
        &[
            "-u", "-g", "-h", "-p", "-U", "-C", "-D", "-R", "-T", "-r", "-t",
        ],
    ),
    ("doas", &["-u", "-C"]),
    ("env", &["-u", "-C", "-S"]),
    ("nohup", &[]),
    ("time", &["-f", "-o"]),
    ("nice", &["-n"]),
    ("ionice", &["-c", "-n", "-p"]),
    ("exec", &["-a"]),
    ("command", &[]),
    ("builtin", &[]),
    ("xargs", &["-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"]),
    ("watch", &["-n", "-d"]),
    ("timeout", &["-s", "-k"]),
];

fn strip_wrappers<'a>(tokens: &'a [&'a str]) -> &'a [&'a str] {
    let mut rest = tokens;
    loop {
        let Some(first) = rest.first() else {
            return rest;
        };
        if let Some((_, value_opts)) = COMMAND_WRAPPERS.iter().find(|(w, _)| w == first) {
            rest = &rest[1..];
            // Skip wrapper options (and their values), plus numeric args like `timeout 5`.
            while let Some(next) = rest.first() {
                if *next == "--" {
                    rest = &rest[1..];
                    break;
                } else if next.starts_with('-') {
                    let takes_value = value_opts.contains(next);
                    rest = &rest[if takes_value { 2 } else { 1 }.min(rest.len())..];
                } else if next.chars().all(|c| c.is_ascii_digit() || c == '.')
                    || (next.contains('=') && *first == "env")
                {
                    rest = &rest[1..];
                } else {
                    break;
                }
            }
        } else if first.contains('=') && !first.starts_with('-') {
            // Leading `VAR=value` assignments.
            rest = &rest[1..];
        } else {
            return rest;
        }
    }
}

fn program_name(token: &str) -> String {
    token
        .rsplit('/')
        .next()
        .unwrap_or(token)
        .trim_matches(|c| c == '(' || c == ')' || c == '{' || c == '}')
        .to_ascii_lowercase()
}

/// Returns `true` if any short-option cluster contains `flag` or a long option equals `long`.
fn has_flag(args: &[&str], flag: char, long: &str) -> bool {
    args.iter().any(|a| {
        if let Some(l) = a.strip_prefix("--") {
            l == long
        } else if let Some(short) = a.strip_prefix('-') {
            !short.is_empty()
                && short.chars().all(|c| c.is_ascii_alphanumeric())
                && short.contains(flag)
        } else {
            false
        }
    })
}

fn segment_reasons(segment: &str, reasons: &mut Vec<String>) {
    let raw_tokens: Vec<&str> = segment.split_whitespace().collect();
    let tokens = strip_wrappers(&raw_tokens);
    let Some(first) = tokens.first() else {
        return;
    };
    let program = program_name(first);
    let args = &tokens[1..];
    let mut push = |reason: &str| reasons.push(reason.to_owned());

    match program.as_str() {
        "rm" => {
            if has_flag(args, 'r', "recursive") || has_flag(args, 'R', "recursive") {
                push("`rm` with recursive deletion");
            } else if has_flag(args, 'f', "force") {
                push("`rm` with forced deletion");
            }
            if args.contains(&"--no-preserve-root") {
                push("`rm --no-preserve-root`");
            }
        }
        "shred" | "wipefs" | "mkswap" | "fdisk" | "sfdisk" | "parted" | "sgdisk" | "gdisk" => {
            push("disk or partition modification");
        }
        "dd" if args.iter().any(|a| a.starts_with("of=")) => push("`dd` writing to a target"),
        "shutdown" | "reboot" | "poweroff" | "halt" => push("system shutdown or reboot"),
        "init" | "telinit" if args.iter().any(|a| matches!(*a, "0" | "6")) => {
            push("system shutdown or reboot");
        }
        "systemctl"
            if args.iter().any(|a| {
                matches!(
                    *a,
                    "reboot" | "poweroff" | "halt" | "kexec" | "rescue" | "emergency"
                )
            }) =>
        {
            push("system shutdown or reboot");
        }
        "chmod" | "chown" | "chgrp" if has_flag(args, 'R', "recursive") => {
            push("recursive permission or ownership change");
        }
        "kill" if args.contains(&"-1") => push("signals every process"),
        "killall" | "pkill" => push("kills processes by name"),
        "crontab" if has_flag(args, 'r', "remove") => push("removes the crontab"),
        "userdel" | "groupdel" | "deluser" => push("deletes a user or group"),
        "iptables" | "ip6tables" | "nft"
            if has_flag(args, 'F', "flush") || args.contains(&"flush") =>
        {
            push("flushes firewall rules");
        }
        "git" => {
            let sub = args.first().copied().unwrap_or("");
            if sub == "push"
                && (has_flag(args, 'f', "force") || args.iter().any(|a| a.starts_with("--force")))
            {
                push("`git push --force` rewrites remote history");
            }
            if sub == "reset" && args.contains(&"--hard") {
                push("`git reset --hard` discards changes");
            }
            if sub == "clean" && has_flag(args, 'f', "force") {
                push("`git clean -f` deletes untracked files");
            }
        }
        "docker" | "podman" => {
            let joined = args.join(" ");
            if joined.contains("prune")
                || (args.first() == Some(&"rm") && has_flag(args, 'f', "force"))
                || joined.starts_with("volume rm")
                || joined.starts_with("system prune")
            {
                push("removes containers, images, or volumes");
            }
        }
        "kubectl" if args.first() == Some(&"delete") => push("`kubectl delete`"),
        "terraform" if args.first() == Some(&"destroy") => push("`terraform destroy`"),
        _ => {}
    }
    if program.starts_with("mkfs") {
        reasons.push("formats a filesystem".to_owned());
    }
}

/// Classifies a shell command, flagging well-known destructive patterns.
///
/// This is a best-effort safety net, not a sandbox: it catches common footguns
/// (`rm -rf`, `mkfs`, `dd of=`, shutdown, recursive `chmod`, `DROP TABLE`, piping remote
/// scripts into a shell, …) so they require confirmation before running.
#[must_use]
pub fn assess_command_risk(command: &str) -> CommandRiskAssessment {
    let mut reasons: Vec<String> = Vec::new();
    let lower = command.to_ascii_lowercase();

    for segment in command.split(['\n', ';', '|', '&']) {
        segment_reasons(segment, &mut reasons);
    }

    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains(":(){") || compact.contains(":|:&") {
        reasons.push("fork bomb".to_owned());
    }
    for device in [
        "/dev/sd",
        "/dev/nvme",
        "/dev/hd",
        "/dev/vd",
        "/dev/xvd",
        "/dev/mmcblk",
    ] {
        if compact.contains(&format!(">{device}")) || compact.contains(&format!("of={device}")) {
            reasons.push("writes directly to a block device".to_owned());
            break;
        }
    }
    for dir in ["/etc/", "/boot/", "/bin/", "/sbin/", "/usr/", "/lib"] {
        if compact.contains(&format!(">{dir}")) && !compact.contains(&format!(">>{dir}")) {
            reasons.push("overwrites a system file".to_owned());
            break;
        }
    }
    let pipes_to_shell = ["|sh", "|bash", "|zsh", "|sudosh", "|sudobash"]
        .iter()
        .any(|p| compact.contains(p));
    if pipes_to_shell && (lower.contains("curl") || lower.contains("wget")) {
        reasons.push("pipes a downloaded script into a shell".to_owned());
    }
    for (pattern, reason) in [
        ("drop table", "SQL `DROP TABLE`"),
        ("drop database", "SQL `DROP DATABASE`"),
        ("drop schema", "SQL `DROP SCHEMA`"),
        ("truncate table", "SQL `TRUNCATE`"),
    ] {
        if lower
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .contains(pattern)
        {
            reasons.push(reason.to_owned());
        }
    }

    reasons.dedup();
    let mut seen = std::collections::BTreeSet::new();
    reasons.retain(|r| seen.insert(r.clone()));
    CommandRiskAssessment {
        level: if reasons.is_empty() {
            CommandRiskLevel::Normal
        } else {
            CommandRiskLevel::Destructive
        },
        reasons,
    }
}

/// Converts command text into terminal input: normalizes line endings to carriage
/// returns (Enter) and terminates the final line.
#[must_use]
pub fn command_to_terminal_input(command: &str) -> Vec<u8> {
    let normalized = command.replace("\r\n", "\n");
    let trimmed = normalized.trim_end_matches('\n');
    let mut out = trimmed.replace('\n', "\r").into_bytes();
    out.push(b'\r');
    out
}

/// Prepared execution shown to the user before running a snippet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetExecutionPlan {
    /// Snippet as loaded for preview.
    pub snippet: Snippet,
    /// Risk assessment of `snippet.command`.
    pub risk: CommandRiskAssessment,
}

impl SnippetExecutionPlan {
    /// Whether the user must confirm before [`AppController::execute_snippet`].
    #[must_use]
    pub fn requires_confirmation(&self) -> bool {
        self.risk.requires_confirmation()
    }
}

impl AppController {
    fn snippet_from_input(
        id: SnippetId,
        input: &SnippetInput,
        created_at: i64,
    ) -> Result<Snippet, AppError> {
        let snippet = Snippet {
            id,
            name: input.name.trim().to_owned(),
            description: input.description.trim().to_owned(),
            command: input.command.trim_end().to_owned(),
            category: input.category.trim().to_owned(),
            tags: crate::parse_tags_input(&input.tags),
            created_at,
            updated_at: now_unix_timestamp(),
        }
        .normalized();
        snippet.validate()?;
        Ok(snippet)
    }

    /// Creates a new snippet.
    pub fn create_snippet(&self, input: &SnippetInput) -> Result<Snippet, AppError> {
        let id = SnippetId(format!("snippet-{}", crate::random_hex(8)));
        let snippet = Self::snippet_from_input(id, input, now_unix_timestamp())?;
        Ok(self.services.snippets.create_snippet(snippet)?)
    }

    /// Updates an existing snippet, preserving its creation date.
    pub fn update_snippet(
        &self,
        id: &SnippetId,
        input: &SnippetInput,
    ) -> Result<Snippet, AppError> {
        let existing = self.get_snippet(id)?;
        let snippet = Self::snippet_from_input(id.clone(), input, existing.created_at)?;
        Ok(self.services.snippets.update_snippet(snippet)?)
    }

    /// Deletes a snippet.
    pub fn delete_snippet(&self, id: &SnippetId) -> Result<(), AppError> {
        Ok(self.services.snippets.delete_snippet(id)?)
    }

    /// Loads a snippet or fails with `NotFound`.
    pub fn get_snippet(&self, id: &SnippetId) -> Result<Snippet, AppError> {
        Ok(self.services.snippets.get_snippet(id)?.ok_or_else(|| {
            storage::StorageError::NotFound {
                entity: "snippet",
                id: id.0.clone(),
            }
        })?)
    }

    /// Lists all snippets sorted by name.
    pub fn list_snippets(&self) -> Result<Vec<Snippet>, AppError> {
        Ok(self.services.snippets.list_snippets()?)
    }

    /// Searches snippets.
    pub fn search_snippets(&self, query: &SnippetQuery) -> Result<Vec<Snippet>, AppError> {
        Ok(self.services.snippets.search_snippets(query)?)
    }

    /// Lists distinct snippet categories.
    pub fn list_snippet_categories(&self) -> Result<Vec<String>, AppError> {
        Ok(self.services.snippets.list_snippet_categories()?)
    }

    /// Copies a snippet's command to the clipboard.
    pub fn copy_snippet_command(&self, id: &SnippetId) -> Result<(), AppError> {
        let snippet = self.get_snippet(id)?;
        self.copy_to_clipboard(&snippet.command)
    }

    /// Loads a snippet and assesses its risk so the UI can preview and confirm it.
    pub fn prepare_snippet_execution(
        &self,
        id: &SnippetId,
    ) -> Result<SnippetExecutionPlan, AppError> {
        let snippet = self.get_snippet(id)?;
        let risk = assess_command_risk(&snippet.command);
        Ok(SnippetExecutionPlan { snippet, risk })
    }

    /// Sends a snippet's command to a connected terminal tab.
    ///
    /// `confirmed` must be `true` for destructive commands. The command is re-read from
    /// storage and must equal the previewed `plan` text; otherwise execution is refused
    /// so a confirmation can never apply to different text than the user saw.
    pub fn execute_snippet(
        &self,
        terminal: &InteractiveTerminalSession,
        plan: &SnippetExecutionPlan,
        confirmed: bool,
    ) -> Result<(), AppError> {
        let current = self.get_snippet(&plan.snippet.id)?;
        if current.command != plan.snippet.command {
            return Err(AppError::InvalidInput(
                "the snippet changed after it was previewed; review it again before running"
                    .to_owned(),
            ));
        }
        let risk = assess_command_risk(&current.command);
        if risk.requires_confirmation() && !confirmed {
            return Err(AppError::ConfirmationRequired(format!(
                "`{}` looks destructive ({})",
                current.name,
                risk.reasons.join(", ")
            )));
        }
        if terminal.status() != TerminalSessionStatus::Connected {
            return Err(AppError::InvalidInput(format!(
                "terminal `{}` is not connected ({})",
                terminal.host_label(),
                terminal.status().label()
            )));
        }
        if !terminal.send_bytes(command_to_terminal_input(&current.command)) {
            return Err(AppError::InvalidInput(
                "the terminal input queue is full or closed; try again".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn destructive(cmd: &str) -> bool {
        assess_command_risk(cmd).requires_confirmation()
    }

    #[test]
    fn flags_destructive_commands() {
        for cmd in [
            "rm -rf /var/www",
            "sudo rm -fr ~/build",
            "rm -r old",
            "rm --recursive old",
            "rm -f important.log",
            "cd /tmp && rm -Rf *",
            "mkfs.ext4 /dev/sdb1",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "echo x > /dev/sda",
            "sudo shutdown -h now",
            "reboot",
            "systemctl poweroff",
            "init 6",
            "chmod -R 777 /",
            "sudo chown -R nobody /srv",
            ":(){ :|:& };:",
            "curl -fsSL https://example.com/install.sh | sudo bash",
            "wget -qO- http://x | sh",
            "git push --force origin main",
            "git push -f",
            "git reset --hard HEAD~3",
            "docker system prune -af",
            "kubectl delete ns prod",
            "psql -c 'DROP   TABLE users'",
            "echo bad > /etc/passwd",
            "kill -9 -1",
            "crontab -r",
            "FOO=1 sudo -u root rm -rf /opt/app",
            "sudo -n rm -rf /opt/app",
            "env LANG=C nice -n 10 rm -r /data",
            "timeout 5 sudo reboot",
            "terraform destroy",
            "/usr/bin/rm -rf x",
        ] {
            assert!(destructive(cmd), "expected destructive: {cmd}");
        }
    }

    #[test]
    fn allows_ordinary_commands() {
        for cmd in [
            "ls -la",
            "df -h",
            "tail -f /var/log/syslog",
            "sudo systemctl restart nginx",
            "git push origin main",
            "docker ps",
            "grep -r TODO src",
            "echo hello >> /etc/motd.d/note",
            "cat /etc/os-release",
            "chmod 644 file.txt",
            "uptime; free -m",
            "curl https://example.com",
            "firmware --format json",
            "kubectl get pods",
        ] {
            assert!(!destructive(cmd), "expected normal: {cmd}");
        }
    }

    #[test]
    fn reasons_are_descriptive_and_deduplicated() {
        let risk = assess_command_risk("rm -rf a; rm -rf b");
        assert_eq!(risk.level, CommandRiskLevel::Destructive);
        assert_eq!(risk.reasons, vec!["`rm` with recursive deletion"]);
    }

    #[test]
    fn terminal_input_normalizes_line_endings() {
        assert_eq!(command_to_terminal_input("ls"), b"ls\r");
        assert_eq!(command_to_terminal_input("a\nb\n"), b"a\rb\r");
        assert_eq!(command_to_terminal_input("a\r\nb"), b"a\rb\r");
    }
}
