//! Interactive SSH terminal session orchestration bridging `ssh-core` (`SshSession`,
//! `InteractiveShell`, PTY allocation) with `terminal-core` (`VtTerminal`).
//!
//! # Architecture & Performance
//! - Rendering never touches SSH protocol bytes directly: `ssh-core` produces raw PTY
//!   payloads, `terminal-core` parses VT/ANSI into the bounded screen buffer, and UI
//!   adapters consume coalesced dirty-row [`RenderUpdate`] frames.
//! - Output batching drains bursts up to 64 KiB (or 8 ms coalesce window) before raising
//!   a single event-driven wakeup (`AtomicBool` coalesced) — zero high-frequency polling.
//! - Input commands flow through a bounded `tokio::sync::mpsc` channel (never unbounded).
//! - Cleanly handles disconnects during active output and supports seamless reconnection
//!   with fresh PTY allocation matching the current viewport dimensions.

use ssh_core::{
    AuthCredentials, ConnectionConfig, ConnectionState, PtyConfig, SharedRuntime, ShellEvent,
    ShellReader, ShellWriter, SshConnectionManager, SshError, SshSession,
};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;
use storage::HostId;
use terminal_core::{
    DEFAULT_SCROLLBACK_LIMIT, KeyModifiers, MouseEvent, RenderUpdate, TerminalEmulator,
    TerminalEvent, TerminalKey, TerminalKeyAction, TerminalSize, VtTerminal,
};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout_at};

/// Bounded capacity for outbound keyboard/control commands per terminal session.
pub const TERMINAL_CMD_CHANNEL_CAPACITY: usize = 256;

/// Maximum raw output bytes batched per parse/notify cycle to stay responsive during large floods.
const OUTPUT_BATCH_MAX_BYTES: usize = 64 * 1024;

/// Maximum coalescing window after the first output chunk before notifying the UI (~120 Hz cap).
const OUTPUT_BATCH_COALESCE_WINDOW: Duration = Duration::from_millis(8);

/// Unique identifier for an interactive terminal tab/session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TerminalSessionId(pub String);

/// Lifecycle status of an interactive terminal tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalSessionStatus {
    /// Establishing TCP + SSH transport handshake.
    Connecting,
    /// Awaiting user confirmation of server host key fingerprint.
    VerifyingHostKey,
    /// Performing SSH user authentication.
    Authenticating,
    /// Authenticated with an active remote PTY interactive shell.
    Connected,
    /// Reconnecting to the remote SSH server after connection loss.
    Reconnecting(u32),
    /// Remote shell exited with a process exit status code.
    Exited(u32),
    /// Connection was interrupted by OS suspension, screen lock, or network change
    /// and awaits explicit user reconnection.
    Interrupted(String),
    /// Disconnected cleanly or closed by remote peer.
    Disconnected,
    /// Failed with a human-readable error message.
    Error(String),
}

impl TerminalSessionStatus {
    /// Maps status to UI indicator code: `0` = offline, `1` = online, `2` = connecting, `3` = error/interrupted.
    #[must_use]
    pub const fn ui_status_code(&self) -> i32 {
        match self {
            Self::Connected => 1,
            Self::Connecting
            | Self::VerifyingHostKey
            | Self::Authenticating
            | Self::Reconnecting(_) => 2,
            Self::Error(_) | Self::Interrupted(_) => 3,
            Self::Disconnected | Self::Exited(_) => 0,
        }
    }

    /// Returns a concise human-readable status label for toolbar display.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Connecting => "Connecting".to_owned(),
            Self::VerifyingHostKey => "Verify Host Key".to_owned(),
            Self::Authenticating => "Authenticating".to_owned(),
            Self::Connected => "Connected".to_owned(),
            Self::Reconnecting(n) => format!("Reconnecting (#{n})"),
            Self::Exited(code) => format!("Exited ({code})"),
            Self::Interrupted(reason) => format!("Interrupted: {reason}"),
            Self::Disconnected => "Disconnected".to_owned(),
            Self::Error(msg) => format!("Error: {msg}"),
        }
    }

    /// Returns `true` when the interactive PTY shell is live and accepting input.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected)
    }

    /// Returns `true` when the session is in progress or connected.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Connecting
                | Self::VerifyingHostKey
                | Self::Authenticating
                | Self::Connected
                | Self::Reconnecting(_)
        )
    }
}

/// Immutable summary metadata for a terminal tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalTabSummary {
    /// Unique terminal tab ID.
    pub id: TerminalSessionId,
    /// Display title (OSC window title when set by remote shell, otherwise host label).
    pub title: String,
    /// Configured host display label.
    pub host_label: String,
    /// Formatted `user@host:port` endpoint string.
    pub endpoint: String,
    /// Current connection/shell lifecycle status.
    pub status: TerminalSessionStatus,
    /// Current terminal grid dimensions.
    pub size: TerminalSize,
    /// Current scrollback lines retained.
    pub scrollback_len: usize,
    /// Configured scrollback line cap.
    pub scrollback_limit: usize,
    /// Current viewport scroll offset (`0` = live bottom).
    pub scroll_offset: usize,
}

/// Callback invoked asynchronously (from Tokio worker threads) whenever a terminal session
/// has new dirty output or status changes ready for UI rendering.
pub type TerminalNotifyFn = Arc<dyn Fn(&TerminalSessionId) + Send + Sync>;

#[derive(Debug)]
enum TerminalSessionCommand {
    WriteBytes(Vec<u8>),
    Resize(TerminalSize),
    Reconnect,
    Disconnect,
    Close,
}

/// Live interactive SSH terminal session coupling an [`SshSession`] PTY channel with
/// a headless [`VtTerminal`] screen buffer.
pub struct InteractiveTerminalSession {
    id: TerminalSessionId,
    host_label: String,
    endpoint: String,
    host_id: Option<HostId>,
    ssh_session: Arc<SshSession>,
    terminal: Arc<StdMutex<VtTerminal>>,
    status: Arc<StdRwLock<TerminalSessionStatus>>,
    cmd_tx: mpsc::Sender<TerminalSessionCommand>,
    update_pending: Arc<AtomicBool>,
    render_paused: Arc<AtomicBool>,
    dirty_while_paused: Arc<AtomicBool>,
    notify: Option<TerminalNotifyFn>,
}

impl fmt::Debug for InteractiveTerminalSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InteractiveTerminalSession")
            .field("id", &self.id)
            .field("host_label", &self.host_label)
            .field("endpoint", &self.endpoint)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl InteractiveTerminalSession {
    /// Spawns a new [`InteractiveTerminalSession`] on `runtime` backed by `ssh_session`.
    ///
    /// If `ssh_session` is not yet connected, the background task connects it first, then
    /// allocates a remote PTY (`xterm-256color`) and starts interactive shell I/O.
    #[must_use]
    pub fn spawn(
        id: TerminalSessionId,
        host_label: String,
        ssh_session: Arc<SshSession>,
        runtime: &SharedRuntime,
        initial_size: TerminalSize,
        scrollback_limit: usize,
        notify: Option<TerminalNotifyFn>,
    ) -> Arc<Self> {
        let cfg = ssh_session.config();
        let endpoint = format!("{}@{}:{}", cfg.username, cfg.hostname, cfg.port);
        let host_id = cfg.host_id.clone();

        let initial_status = if ssh_session.is_connected() {
            TerminalSessionStatus::Connecting
        } else {
            map_connection_state(&ssh_session.state())
        };

        let terminal = Arc::new(StdMutex::new(VtTerminal::new(
            initial_size,
            scrollback_limit,
        )));
        let status = Arc::new(StdRwLock::new(initial_status));
        let (cmd_tx, cmd_rx) = mpsc::channel(TERMINAL_CMD_CHANNEL_CAPACITY);
        let update_pending = Arc::new(AtomicBool::new(false));
        let render_paused = Arc::new(AtomicBool::new(false));
        let dirty_while_paused = Arc::new(AtomicBool::new(false));

        let session = Arc::new(Self {
            id: id.clone(),
            host_label,
            endpoint,
            host_id,
            ssh_session: Arc::clone(&ssh_session),
            terminal: Arc::clone(&terminal),
            status: Arc::clone(&status),
            cmd_tx,
            update_pending: Arc::clone(&update_pending),
            render_paused: Arc::clone(&render_paused),
            dirty_while_paused: Arc::clone(&dirty_while_paused),
            notify: notify.clone(),
        });

        let ctx = SessionLoopContext {
            id,
            ssh_session,
            terminal,
            status,
            update_pending,
            render_paused,
            dirty_while_paused,
            notify,
        };
        runtime.spawn(async move {
            run_session_loop(ctx, cmd_rx).await;
        });

        session
    }

    /// Returns this terminal session's unique [`TerminalSessionId`].
    #[must_use]
    pub const fn id(&self) -> &TerminalSessionId {
        &self.id
    }

    /// Returns the configured host label for this tab.
    #[must_use]
    pub fn host_label(&self) -> &str {
        &self.host_label
    }

    /// Returns the `user@host:port` endpoint string.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns the optional saved [`HostId`].
    #[must_use]
    pub const fn host_id(&self) -> Option<&HostId> {
        self.host_id.as_ref()
    }

    /// Returns the underlying [`SshSession`].
    #[must_use]
    pub const fn ssh_session(&self) -> &Arc<SshSession> {
        &self.ssh_session
    }

    /// Returns the current [`TerminalSessionStatus`].
    #[must_use]
    pub fn status(&self) -> TerminalSessionStatus {
        self.status
            .read()
            .map(|g| g.clone())
            .unwrap_or(TerminalSessionStatus::Disconnected)
    }

    /// Builds a [`TerminalTabSummary`] snapshot for UI display.
    #[must_use]
    pub fn summary(&self) -> TerminalTabSummary {
        let status = self.status();
        let (title, size, scrollback_len, scrollback_limit, scroll_offset) =
            if let Ok(term) = self.terminal.lock() {
                let title = term
                    .title()
                    .filter(|t| !t.trim().is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| self.host_label.clone());
                (
                    title,
                    term.size(),
                    term.scrollback_len(),
                    term.scrollback_limit(),
                    term.scroll_offset(),
                )
            } else {
                (
                    self.host_label.clone(),
                    TerminalSize::default(),
                    0,
                    DEFAULT_SCROLLBACK_LIMIT,
                    0,
                )
            };

        TerminalTabSummary {
            id: self.id.clone(),
            title,
            host_label: self.host_label.clone(),
            endpoint: self.endpoint.clone(),
            status,
            size,
            scrollback_len,
            scrollback_limit,
            scroll_offset,
        }
    }

    /// Sends raw input bytes to the remote shell PTY without blocking the caller.
    ///
    /// Automatically snaps viewport scrollback back to live bottom (`scroll_offset = 0`).
    pub fn send_bytes(&self, bytes: Vec<u8>) -> bool {
        if bytes.is_empty() {
            return false;
        }
        if let Ok(mut term) = self.terminal.lock()
            && term.scroll_offset() > 0
        {
            term.scroll_to_bottom();
            self.trigger_notify();
        }
        self.cmd_tx
            .try_send(TerminalSessionCommand::WriteBytes(bytes))
            .is_ok()
    }

    /// Encodes a [`TerminalKey`] + [`KeyModifiers`] using this session's current VT modes.
    #[must_use]
    pub fn encode_key(&self, key: TerminalKey, modifiers: KeyModifiers) -> TerminalKeyAction {
        if let Ok(term) = self.terminal.lock() {
            term.encode_key(key, modifiers)
        } else {
            TerminalKeyAction::Ignore
        }
    }

    /// Encodes and sends clipboard text for pasting (honoring bracketed paste mode).
    pub fn send_paste(&self, text: &str) -> bool {
        let bytes = if let Ok(term) = self.terminal.lock() {
            term.encode_paste(text)
        } else {
            return false;
        };
        self.send_bytes(bytes)
    }

    /// Resizes the local [`VtTerminal`] grid immediately and dispatches an async SSH PTY
    /// `window-change` notification to the remote server.
    pub fn resize(&self, size: TerminalSize) {
        let changed = if let Ok(mut term) = self.terminal.lock() {
            if term.size() != size {
                let _ = term.resize(size);
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            let _ = self.cmd_tx.try_send(TerminalSessionCommand::Resize(size));
            self.trigger_notify();
        }
    }

    /// Updates the bounded scrollback limit at runtime.
    pub fn set_scrollback_limit(&self, limit: usize) {
        if let Ok(mut term) = self.terminal.lock() {
            term.set_scrollback_limit(limit);
        }
        self.trigger_notify();
    }

    /// Scrolls the viewport up into scrollback history by `lines`.
    pub fn scroll_up(&self, lines: usize) {
        if let Ok(mut term) = self.terminal.lock() {
            term.scroll_up(lines);
        }
        self.trigger_notify();
    }

    /// Scrolls the viewport down toward live output by `lines`.
    pub fn scroll_down(&self, lines: usize) {
        if let Ok(mut term) = self.terminal.lock() {
            term.scroll_down(lines);
        }
        self.trigger_notify();
    }

    /// Returns `true` if clicks and movement go to the remote program instead of selecting text.
    #[must_use]
    pub fn mouse_reporting(&self) -> bool {
        self.status() == TerminalSessionStatus::Connected
            && self
                .terminal
                .lock()
                .is_ok_and(|term| term.mouse_reporting())
    }

    /// Sends a pointer event to the remote program if it asked for such events.
    pub fn send_mouse(&self, event: MouseEvent) -> bool {
        if self.status() != TerminalSessionStatus::Connected {
            return false;
        }
        let report = self
            .terminal
            .lock()
            .ok()
            .and_then(|mut term| term.encode_mouse(event));
        report.is_some_and(|bytes| self.send_bytes(bytes))
    }

    /// Scrolls by `lines` (positive is up) with the pointer at the cell `(col, row)`.
    ///
    /// Programs that use the mouse get wheel reports, other full-screen programs get arrow keys,
    /// and everything else scrolls the local history. `Shift` always scrolls the local history.
    pub fn scroll_at(&self, lines: i32, col: u16, row: u16, modifiers: KeyModifiers) {
        if !modifiers.shift && self.status() == TerminalSessionStatus::Connected {
            let input = self
                .terminal
                .lock()
                .ok()
                .and_then(|term| term.encode_scroll(lines, col, row, modifiers));
            if let Some(bytes) = input {
                self.send_bytes(bytes);
                return;
            }
        }
        let count = usize::try_from(lines.unsigned_abs()).unwrap_or(usize::MAX);
        if lines > 0 {
            self.scroll_up(count);
        } else if lines < 0 {
            self.scroll_down(count);
        }
    }

    /// Snaps the viewport back to live output (`scroll_offset = 0`).
    pub fn scroll_to_bottom(&self) {
        if let Ok(mut term) = self.terminal.lock() {
            term.scroll_to_bottom();
        }
        self.trigger_notify();
    }

    /// Clears the terminal screen buffer and scrollback history and homes the cursor.
    pub fn clear_terminal(&self) {
        if let Ok(mut term) = self.terminal.lock() {
            term.clear_terminal();
        }
        self.trigger_notify();
    }

    /// Updates viewport text selection coordinates.
    pub fn set_viewport_selection(
        &self,
        start_col: u16,
        start_row: u16,
        end_col: u16,
        end_row: u16,
    ) {
        if let Ok(mut term) = self.terminal.lock() {
            term.set_viewport_selection(start_col, start_row, end_col, end_row);
        }
        self.trigger_notify();
    }

    /// Clears any active text selection.
    pub fn clear_selection(&self) {
        if let Ok(mut term) = self.terminal.lock() {
            term.clear_selection();
        }
        self.trigger_notify();
    }

    /// Extracts currently selected text for copying to the clipboard.
    #[must_use]
    pub fn selected_text(&self) -> Option<String> {
        self.terminal
            .lock()
            .ok()
            .and_then(|term| term.selected_text())
    }

    /// Pauses or resumes UI redraw wakeups for this session (used on mobile when
    /// backgrounded, screen-locked, or viewing another tab to avoid wasted redraws).
    pub fn set_rendering_paused(&self, paused: bool) {
        let was_paused = self.render_paused.swap(paused, Ordering::AcqRel);
        if was_paused && !paused && self.dirty_while_paused.swap(false, Ordering::AcqRel) {
            self.trigger_notify();
        }
    }

    /// Transitions the session into an explicit interrupted state (e.g. after mobile OS
    /// suspension or network loss), disconnecting any stalled socket while keeping the
    /// terminal viewport readable and ready for safe user-initiated reconnection.
    pub fn mark_interrupted(&self, reason: impl Into<String>) {
        let reason_str = reason.into();
        self.ssh_session.cancel();
        let _ = self.cmd_tx.try_send(TerminalSessionCommand::Disconnect);
        if let Ok(mut guard) = self.status.write() {
            *guard = TerminalSessionStatus::Interrupted(reason_str);
        }
        self.trigger_notify();
    }

    /// Requests asynchronous reconnection + fresh PTY shell allocation on this tab.
    pub fn reconnect(&self) {
        let _ = self.cmd_tx.try_send(TerminalSessionCommand::Reconnect);
    }

    /// Gracefully disconnects the underlying SSH session without closing the terminal tab.
    pub fn disconnect(&self) {
        let _ = self.cmd_tx.try_send(TerminalSessionCommand::Disconnect);
    }

    /// Gracefully closes the interactive shell, disconnects SSH, and terminates the background loop.
    pub fn close(&self) {
        self.ssh_session.cancel();
        let _ = self.cmd_tx.try_send(TerminalSessionCommand::Close);
    }

    /// Consumes an incremental [`RenderUpdate`] (dirty rows only unless `force_full` is `true`)
    /// and clears the coalesced notification flag so future output triggers a new wakeup.
    #[must_use]
    pub fn take_render_update(&self, force_full: bool) -> Option<RenderUpdate> {
        // Clear pending flag BEFORE locking terminal so concurrent incoming bytes always re-notify.
        self.update_pending.store(false, Ordering::Release);
        let mut term = self.terminal.lock().ok()?;
        Some(term.render_update(force_full))
    }

    /// Returns visible plain text of the current terminal viewport (useful for tests & copy).
    #[must_use]
    pub fn visible_text(&self) -> String {
        self.terminal
            .lock()
            .map(|term| term.visible_text())
            .unwrap_or_default()
    }

    fn trigger_notify(&self) {
        if self.render_paused.load(Ordering::Acquire) {
            self.dirty_while_paused.store(true, Ordering::Release);
            return;
        }
        if let Some(notify) = &self.notify
            && !self.update_pending.swap(true, Ordering::AcqRel)
        {
            notify(&self.id);
        }
    }
}

struct SessionLoopContext {
    id: TerminalSessionId,
    ssh_session: Arc<SshSession>,
    terminal: Arc<StdMutex<VtTerminal>>,
    status: Arc<StdRwLock<TerminalSessionStatus>>,
    update_pending: Arc<AtomicBool>,
    render_paused: Arc<AtomicBool>,
    dirty_while_paused: Arc<AtomicBool>,
    notify: Option<TerminalNotifyFn>,
}

impl SessionLoopContext {
    fn set_status(&self, new_status: TerminalSessionStatus) {
        if let Ok(mut guard) = self.status.write() {
            if *guard == new_status {
                return;
            }
            // Preserve a more specific mobile interruption reason when background disconnect completes.
            if matches!(*guard, TerminalSessionStatus::Interrupted(_))
                && matches!(new_status, TerminalSessionStatus::Disconnected)
            {
                return;
            }
            *guard = new_status;
        }
        self.notify_ui();
    }

    fn notify_ui(&self) {
        if self.render_paused.load(Ordering::Acquire) {
            self.dirty_while_paused.store(true, Ordering::Release);
            return;
        }
        if let Some(notify) = &self.notify
            && !self.update_pending.swap(true, Ordering::AcqRel)
        {
            notify(&self.id);
        }
    }

    fn current_size(&self) -> TerminalSize {
        self.terminal.lock().map(|t| t.size()).unwrap_or_default()
    }

    fn feed_terminal_bytes(&self, chunks: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        if let Ok(mut term) = self.terminal.lock() {
            for chunk in chunks {
                if let Ok(events) = term.process_bytes(chunk) {
                    for event in events {
                        if let TerminalEvent::Reply(reply) = event {
                            replies.push(reply);
                        }
                    }
                }
            }
        }
        replies
    }
}

async fn run_session_loop(
    ctx: SessionLoopContext,
    mut cmd_rx: mpsc::Receiver<TerminalSessionCommand>,
) {
    let mut should_connect = true;
    let mut is_reconnect = false;

    loop {
        if should_connect {
            should_connect = false;
            match connect_and_open_shell(&ctx, is_reconnect).await {
                Ok((reader, writer)) => {
                    ctx.set_status(TerminalSessionStatus::Connected);
                    let outcome = run_shell_io(&ctx, reader, writer, &mut cmd_rx).await;
                    match outcome {
                        ShellLoopOutcome::ReconnectRequested => {
                            is_reconnect = true;
                            should_connect = true;
                            continue;
                        }
                        ShellLoopOutcome::DisconnectRequested => {
                            let _ = ctx.ssh_session.disconnect().await;
                            ctx.set_status(TerminalSessionStatus::Disconnected);
                        }
                        ShellLoopOutcome::CloseRequested => {
                            let _ = ctx.ssh_session.disconnect().await;
                            ctx.set_status(TerminalSessionStatus::Disconnected);
                            return;
                        }
                        ShellLoopOutcome::Ended(final_status) => {
                            ctx.set_status(final_status);
                        }
                    }
                }
                Err(err) => {
                    if matches!(err, SshError::Cancelled) {
                        ctx.set_status(TerminalSessionStatus::Disconnected);
                    } else {
                        ctx.set_status(TerminalSessionStatus::Error(err.to_string()));
                    }
                }
            }
        }

        // Parked while disconnected/errored: zero polling, waits strictly on user command.
        match cmd_rx.recv().await {
            Some(TerminalSessionCommand::Reconnect) => {
                is_reconnect = true;
                should_connect = true;
            }
            Some(TerminalSessionCommand::Disconnect) => {
                let _ = ctx.ssh_session.disconnect().await;
                ctx.set_status(TerminalSessionStatus::Disconnected);
            }
            Some(TerminalSessionCommand::Close) | None => {
                let _ = ctx.ssh_session.disconnect().await;
                ctx.set_status(TerminalSessionStatus::Disconnected);
                return;
            }
            Some(TerminalSessionCommand::Resize(_) | TerminalSessionCommand::WriteBytes(_)) => {
                // Ignore input/resize while disconnected (local VtTerminal already resized).
            }
        }
    }
}

async fn connect_and_open_shell(
    ctx: &SessionLoopContext,
    is_reconnect: bool,
) -> Result<(ShellReader, ShellWriter), SshError> {
    if is_reconnect {
        ctx.set_status(TerminalSessionStatus::Reconnecting(1));
    } else if !ctx.ssh_session.is_connected() {
        ctx.set_status(TerminalSessionStatus::Connecting);
    }

    if is_reconnect || !ctx.ssh_session.is_connected() {
        let mut state_rx = ctx.ssh_session.subscribe_state();
        let connect_fut = async {
            if is_reconnect {
                ctx.ssh_session.reconnect().await
            } else {
                ctx.ssh_session.connect().await
            }
        };
        tokio::pin!(connect_fut);

        loop {
            tokio::select! {
                res = &mut connect_fut => {
                    res?;
                    break;
                }
                changed = state_rx.changed() => {
                    if changed.is_ok() {
                        let st = state_rx.borrow().clone();
                        ctx.set_status(map_connection_state(&st));
                    }
                }
            }
        }
    }

    if is_reconnect && let Ok(mut term) = ctx.terminal.lock() {
        // The program that set these modes is gone, and the new shell does not expect them.
        term.reset_modes();
    }

    let pty = PtyConfig::for_connection(ctx.ssh_session.config(), ctx.current_size());
    let shell = ctx.ssh_session.open_interactive_shell(pty).await?;
    Ok(shell.split())
}

enum ShellLoopOutcome {
    ReconnectRequested,
    DisconnectRequested,
    CloseRequested,
    Ended(TerminalSessionStatus),
}

async fn run_shell_io(
    ctx: &SessionLoopContext,
    mut reader: ShellReader,
    writer: ShellWriter,
    cmd_rx: &mut mpsc::Receiver<TerminalSessionCommand>,
) -> ShellLoopOutcome {
    let mut exit_code: Option<u32> = None;
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(16);

    loop {
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(TerminalSessionCommand::WriteBytes(bytes)) => {
                        if let Err(err) = writer.write(&bytes).await {
                            return ShellLoopOutcome::Ended(classify_disconnect_status(
                                &ctx.ssh_session,
                                exit_code,
                                Some(err),
                            ));
                        }
                    }
                    Some(TerminalSessionCommand::Resize(mut latest_size)) => {
                        // Coalesce back-to-back resize requests queued during window dragging.
                        while let Ok(next_cmd) = cmd_rx.try_recv() {
                            match next_cmd {
                                TerminalSessionCommand::Resize(sz) => latest_size = sz,
                                TerminalSessionCommand::WriteBytes(b) => {
                                    let _ = writer.write(&b).await;
                                }
                                TerminalSessionCommand::Reconnect => {
                                    let _ = writer.close().await;
                                    return ShellLoopOutcome::ReconnectRequested;
                                }
                                TerminalSessionCommand::Disconnect => {
                                    let _ = writer.close().await;
                                    return ShellLoopOutcome::DisconnectRequested;
                                }
                                TerminalSessionCommand::Close => {
                                    let _ = writer.close().await;
                                    return ShellLoopOutcome::CloseRequested;
                                }
                            }
                        }
                        let _ = writer.resize(latest_size).await;
                    }
                    Some(TerminalSessionCommand::Reconnect) => {
                        let _ = writer.close().await;
                        return ShellLoopOutcome::ReconnectRequested;
                    }
                    Some(TerminalSessionCommand::Disconnect) => {
                        let _ = writer.close().await;
                        return ShellLoopOutcome::DisconnectRequested;
                    }
                    Some(TerminalSessionCommand::Close) | None => {
                        let _ = writer.close().await;
                        return ShellLoopOutcome::CloseRequested;
                    }
                }
            }
            event = reader.recv() => {
                match event {
                    Some(ShellEvent::Stdout(data) | ShellEvent::Stderr(data)) => {
                        batch.clear();
                        let mut batch_bytes = data.len();
                        batch.push(data);

                        // Coalesce burst output within bounded time & byte limits so large
                        // dumps don't spam the UI or re-render per character.
                        let deadline = Instant::now() + OUTPUT_BATCH_COALESCE_WINDOW;
                        let mut terminal_ended: Option<TerminalSessionStatus> = None;

                        while batch_bytes < OUTPUT_BATCH_MAX_BYTES {
                            match timeout_at(deadline, reader.recv()).await {
                                Ok(Some(ShellEvent::Stdout(more) | ShellEvent::Stderr(more))) => {
                                    batch_bytes = batch_bytes.saturating_add(more.len());
                                    batch.push(more);
                                }
                                Ok(Some(ShellEvent::ExitStatus(code))) => {
                                    exit_code = Some(code);
                                }
                                Ok(Some(ShellEvent::ExitSignal { signal, .. })) => {
                                    terminal_ended = Some(TerminalSessionStatus::Error(
                                        format!("terminated by signal {signal}"),
                                    ));
                                    break;
                                }
                                Ok(Some(ShellEvent::Eof | ShellEvent::Closed) | None) => {
                                    terminal_ended = Some(classify_disconnect_status(
                                        &ctx.ssh_session,
                                        exit_code,
                                        None,
                                    ));
                                    break;
                                }
                                Err(_) => {
                                    // Coalesce window elapsed; flush accumulated batch now.
                                    break;
                                }
                            }
                        }

                        let replies = ctx.feed_terminal_bytes(&batch);
                        batch.clear();
                        ctx.notify_ui();

                        for reply in replies {
                            let _ = writer.write(&reply).await;
                        }

                        if let Some(final_status) = terminal_ended {
                            return ShellLoopOutcome::Ended(final_status);
                        }
                    }
                    Some(ShellEvent::ExitStatus(code)) => {
                        exit_code = Some(code);
                    }
                    Some(ShellEvent::ExitSignal { signal, .. }) => {
                        return ShellLoopOutcome::Ended(TerminalSessionStatus::Error(
                            format!("terminated by signal {signal}"),
                        ));
                    }
                    Some(ShellEvent::Eof | ShellEvent::Closed) | None => {
                        return ShellLoopOutcome::Ended(classify_disconnect_status(
                            &ctx.ssh_session,
                            exit_code,
                            None,
                        ));
                    }
                }
            }
        }
    }
}

fn classify_disconnect_status(
    ssh_session: &SshSession,
    exit_code: Option<u32>,
    write_error: Option<SshError>,
) -> TerminalSessionStatus {
    if let Some(code) = exit_code {
        return TerminalSessionStatus::Exited(code);
    }
    if let Some(err) = write_error
        && !matches!(err, SshError::Cancelled)
    {
        return TerminalSessionStatus::Error(err.to_string());
    }
    if let ConnectionState::Failed(err) = ssh_session.state() {
        return TerminalSessionStatus::Error(err.to_string());
    }
    if let Some(err) = ssh_session.last_error()
        && !matches!(err, SshError::Cancelled)
    {
        return TerminalSessionStatus::Error(err.to_string());
    }
    TerminalSessionStatus::Disconnected
}

fn map_connection_state(state: &ConnectionState) -> TerminalSessionStatus {
    match state {
        ConnectionState::Disconnected | ConnectionState::Disconnecting => {
            TerminalSessionStatus::Disconnected
        }
        ConnectionState::Connecting => TerminalSessionStatus::Connecting,
        ConnectionState::VerifyingHostKey(_) => TerminalSessionStatus::VerifyingHostKey,
        ConnectionState::Authenticating => TerminalSessionStatus::Authenticating,
        ConnectionState::Connected => TerminalSessionStatus::Connected,
        ConnectionState::Reconnecting { attempt } => TerminalSessionStatus::Reconnecting(*attempt),
        ConnectionState::Failed(err) => TerminalSessionStatus::Error(err.to_string()),
    }
}

/// Multi-tab coordinator for interactive SSH terminal sessions.
pub struct TerminalSessionManager {
    sessions: Vec<Arc<InteractiveTerminalSession>>,
    active_index: usize,
    scrollback_limit: usize,
    next_seq: AtomicU64,
}

impl fmt::Debug for TerminalSessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalSessionManager")
            .field("session_count", &self.sessions.len())
            .field("active_index", &self.active_index)
            .field("scrollback_limit", &self.scrollback_limit)
            .finish()
    }
}

impl Default for TerminalSessionManager {
    fn default() -> Self {
        Self::new(DEFAULT_SCROLLBACK_LIMIT)
    }
}

impl TerminalSessionManager {
    /// Creates an empty [`TerminalSessionManager`] with the given default scrollback cap.
    #[must_use]
    pub fn new(scrollback_limit: usize) -> Self {
        Self {
            sessions: Vec::new(),
            active_index: 0,
            scrollback_limit,
            next_seq: AtomicU64::new(1),
        }
    }

    fn allocate_id(&self) -> TerminalSessionId {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        TerminalSessionId(format!("term-{seq}"))
    }

    /// Opens a new SSH terminal tab (creating a tracked [`SshSession`] via `ssh_manager`),
    /// selects it as active, and starts connecting + allocating a remote PTY asynchronously.
    #[allow(clippy::too_many_arguments)]
    pub fn open_ssh_tab(
        &mut self,
        ssh_manager: &SshConnectionManager,
        config: ConnectionConfig,
        credentials: AuthCredentials,
        host_label: String,
        initial_size: TerminalSize,
        notify: Option<TerminalNotifyFn>,
    ) -> Result<Arc<InteractiveTerminalSession>, SshError> {
        let provider = credentials.into_provider(None)?;
        let ssh_session = ssh_manager.create_session(config, provider)?;
        let tab = self.attach_ssh_session(
            ssh_session,
            ssh_manager.runtime(),
            host_label,
            initial_size,
            notify,
        );
        Ok(tab)
    }

    /// Opens a new SSH terminal tab using `ssh_manager`'s configured key store for managed keys.
    #[allow(clippy::too_many_arguments)]
    pub fn open_ssh_tab_with_manager_keys(
        &mut self,
        ssh_manager: &SshConnectionManager,
        config: ConnectionConfig,
        credentials: AuthCredentials,
        key_store: Option<Arc<dyn ssh_keys::KeyStore>>,
        host_label: String,
        initial_size: TerminalSize,
        notify: Option<TerminalNotifyFn>,
    ) -> Result<Arc<InteractiveTerminalSession>, SshError> {
        let provider = credentials.into_provider(key_store)?;
        let ssh_session = ssh_manager.create_session(config, provider)?;
        let tab = self.attach_ssh_session(
            ssh_session,
            ssh_manager.runtime(),
            host_label,
            initial_size,
            notify,
        );
        Ok(tab)
    }

    /// Attaches an interactive terminal tab to a pre-created or already-connected [`SshSession`].
    pub fn attach_ssh_session(
        &mut self,
        ssh_session: Arc<SshSession>,
        runtime: &SharedRuntime,
        host_label: String,
        initial_size: TerminalSize,
        notify: Option<TerminalNotifyFn>,
    ) -> Arc<InteractiveTerminalSession> {
        let id = self.allocate_id();
        let tab = InteractiveTerminalSession::spawn(
            id,
            host_label,
            ssh_session,
            runtime,
            initial_size,
            self.scrollback_limit,
            notify,
        );
        self.sessions.push(Arc::clone(&tab));
        self.active_index = self.sessions.len() - 1;
        tab
    }

    /// Returns all currently open terminal sessions in tab-bar order.
    #[must_use]
    pub fn sessions(&self) -> &[Arc<InteractiveTerminalSession>] {
        &self.sessions
    }

    /// Finds the first open terminal tab associated with `host_id` (preferring connected tabs).
    #[must_use]
    pub fn find_tab_index_by_host_id(&self, host_id: &HostId) -> Option<usize> {
        self.sessions
            .iter()
            .position(|s| s.host_id() == Some(host_id) && s.status().is_connected())
            .or_else(|| {
                self.sessions
                    .iter()
                    .position(|s| s.host_id() == Some(host_id))
            })
    }

    /// Returns the number of open terminal tabs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` when no terminal tabs are open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Returns the zero-based index of the active terminal tab.
    #[must_use]
    pub const fn active_index(&self) -> usize {
        self.active_index
    }

    /// Returns the currently active terminal session, if any.
    #[must_use]
    pub fn active_session(&self) -> Option<Arc<InteractiveTerminalSession>> {
        self.sessions.get(self.active_index).cloned()
    }

    /// Looks up a terminal session by [`TerminalSessionId`].
    #[must_use]
    pub fn get(&self, id: &TerminalSessionId) -> Option<Arc<InteractiveTerminalSession>> {
        self.sessions.iter().find(|s| s.id() == id).cloned()
    }

    /// Selects the tab at `index`, returning `true` if the active tab changed.
    pub fn select_tab(&mut self, index: usize) -> bool {
        if index < self.sessions.len() && index != self.active_index {
            self.active_index = index;
            true
        } else {
            false
        }
    }

    /// Closes the tab at `index`, disconnecting its SSH session cleanly.
    pub fn close_tab(&mut self, index: usize) -> Option<Arc<InteractiveTerminalSession>> {
        if index >= self.sessions.len() {
            return None;
        }
        let removed = self.sessions.remove(index);
        removed.close();
        if self.sessions.is_empty() {
            self.active_index = 0;
        } else if self.active_index >= self.sessions.len() {
            self.active_index = self.sessions.len() - 1;
        }
        Some(removed)
    }

    /// Closes the currently active tab.
    pub fn close_active_tab(&mut self) -> Option<Arc<InteractiveTerminalSession>> {
        if self.sessions.is_empty() {
            return None;
        }
        self.close_tab(self.active_index)
    }

    /// Closes all open terminal tabs cleanly.
    pub fn close_all(&mut self) {
        for session in self.sessions.drain(..) {
            session.close();
        }
        self.active_index = 0;
    }

    /// Updates the scrollback limit for future tabs and all currently open tabs.
    pub fn set_scrollback_limit(&mut self, limit: usize) {
        self.scrollback_limit = limit;
        for session in &self.sessions {
            session.set_scrollback_limit(limit);
        }
    }

    /// Pauses or resumes UI redraw wakeups across all open terminal tabs.
    pub fn set_rendering_paused(&self, paused: bool) {
        for session in &self.sessions {
            session.set_rendering_paused(paused);
        }
    }

    /// Trims scrollback buffers for memory optimization, giving the active tab `active_limit`
    /// lines and inactive background tabs `inactive_limit` lines.
    pub fn trim_scrollback(&self, active_limit: usize, inactive_limit: usize) {
        for (idx, session) in self.sessions.iter().enumerate() {
            let cap = if idx == self.active_index {
                active_limit
            } else {
                inactive_limit
            };
            session.set_scrollback_limit(cap);
        }
    }

    /// Closes and removes inactive (disconnected/exited/errored) non-active tabs so mobile
    /// devices do not retain unused sessions in memory. Returns the number of pruned tabs.
    pub fn prune_inactive_sessions(&mut self) -> usize {
        if self.sessions.len() <= 1 {
            return 0;
        }
        let active_id = self.active_session().map(|s| s.id().clone());
        let before = self.sessions.len();
        self.sessions.retain(|s| {
            let keep = Some(s.id()) == active_id.as_ref() || s.status().is_active();
            if !keep {
                s.close();
            }
            keep
        });
        if let Some(id) = active_id
            && let Some(pos) = self.sessions.iter().position(|s| s.id() == &id)
        {
            self.active_index = pos;
        } else if self.active_index >= self.sessions.len() {
            self.active_index = self.sessions.len().saturating_sub(1);
        }
        before.saturating_sub(self.sessions.len())
    }

    /// Marks all currently active/connecting sessions as interrupted with `reason`.
    pub fn mark_all_active_interrupted(&self, reason: &str) -> usize {
        let mut count = 0;
        for session in &self.sessions {
            if session.status().is_active() {
                session.mark_interrupted(reason);
                count += 1;
            }
        }
        count
    }

    /// Returns summaries of all open terminal tabs in tab-bar order.
    #[must_use]
    pub fn summaries(&self) -> Vec<TerminalTabSummary> {
        self.sessions.iter().map(|s| s.summary()).collect()
    }
}
