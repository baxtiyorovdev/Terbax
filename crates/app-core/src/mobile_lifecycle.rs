//! Mobile lifecycle, network change, and resource-optimization coordinator.
//!
//! Android aggressively suspends backgrounded
//! apps and reclaims TCP sockets. This coordinator tracks lifecycle state
//! honestly, pauses screen redraws while backgrounded or off-screen, prunes
//! unused sessions, trims terminal scrollback under memory pressure, and
//! reconnects interrupted sessions, or surfaces clear interruption states with safe one-tap
//! reconnection if the user turned that off.

use crate::terminal_session::{
    InteractiveTerminalSession, TerminalSessionId, TerminalSessionManager, TerminalSessionStatus,
};
use platform::{
    AppLifecycleState, EncryptedFileSecretStore, MemoryPressureLevel, NetworkConnectivity,
};
use std::time::{Duration, Instant};

/// Conservative default scrollback line cap for mobile terminals (memory-friendly).
pub const MOBILE_DEFAULT_SCROLLBACK_LIMIT: usize = 1_000;

/// Maximum user-configurable scrollback line cap on mobile devices.
pub const MOBILE_MAX_SCROLLBACK_LIMIT: usize = 2_000;

/// Default maximum concurrent live SSH tabs recommended on mobile.
pub const MOBILE_DEFAULT_MAX_SESSIONS: usize = 4;

/// Resource-optimization limits applied on mobile platforms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileResourcePolicy {
    /// Default scrollback lines per terminal tab.
    pub default_scrollback_limit: usize,
    /// Upper bound for user-configured scrollback on mobile.
    pub max_scrollback_limit: usize,
    /// Scrollback cap applied to active tab during [`MemoryPressureLevel::Moderate`].
    pub moderate_active_scrollback: usize,
    /// Scrollback cap applied to inactive tabs during [`MemoryPressureLevel::Moderate`].
    pub moderate_inactive_scrollback: usize,
    /// Scrollback cap applied to all tabs during [`MemoryPressureLevel::Critical`].
    pub critical_scrollback: usize,
    /// Soft cap on concurrent sessions (unused disconnected tabs are pruned first).
    pub max_concurrent_sessions: usize,
    /// Duration after which a backgrounded OS process is assumed to have been suspended.
    pub suspend_grace_period: Duration,
    /// Whether to lock the passphrase-protected encrypted file vault on screen lock.
    pub lock_vault_on_screen_lock: bool,
}

impl Default for MobileResourcePolicy {
    fn default() -> Self {
        Self {
            default_scrollback_limit: MOBILE_DEFAULT_SCROLLBACK_LIMIT,
            max_scrollback_limit: MOBILE_MAX_SCROLLBACK_LIMIT,
            moderate_active_scrollback: 500,
            moderate_inactive_scrollback: 250,
            critical_scrollback: 100,
            max_concurrent_sessions: MOBILE_DEFAULT_MAX_SESSIONS,
            suspend_grace_period: Duration::from_secs(20),
            lock_vault_on_screen_lock: true,
        }
    }
}

impl MobileResourcePolicy {
    /// Clamps a user-requested scrollback setting into the safe mobile range.
    #[must_use]
    pub fn clamp_scrollback(&self, requested: usize) -> usize {
        requested.clamp(self.critical_scrollback, self.max_scrollback_limit)
    }
}

/// Summary produced whenever mobile lifecycle, network, or memory state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileLifecycleReport {
    /// Current lifecycle state after handling the event.
    pub lifecycle: AppLifecycleState,
    /// Current network connectivity state.
    pub network: NetworkConnectivity,
    /// Current memory pressure level.
    pub memory_pressure: MemoryPressureLevel,
    /// Whether terminal UI redraw notifications are currently paused.
    pub rendering_paused: bool,
    /// Number of SSH sessions transitioned to an interrupted state by this event.
    pub interrupted_sessions: usize,
    /// Number of unused/inactive terminal tabs pruned to save memory.
    pub pruned_sessions: usize,
    /// Whether the passphrase-protected encrypted file vault was locked.
    pub vault_locked: bool,
    /// Optional concise banner/toast message explaining what happened to the user.
    pub user_notice: Option<String>,
}

/// Stateful coordinator bridging mobile OS lifecycle/network/memory callbacks
/// into `TerminalSessionManager` and optional encrypted vault handles.
#[derive(Debug)]
pub struct MobileLifecycleCoordinator {
    policy: MobileResourcePolicy,
    lifecycle: AppLifecycleState,
    network: NetworkConnectivity,
    memory_pressure: MemoryPressureLevel,
    terminal_section_visible: bool,
    backgrounded_at: Option<Instant>,
    connected_before_suspend: Vec<TerminalSessionId>,
}

impl Default for MobileLifecycleCoordinator {
    fn default() -> Self {
        Self::new(MobileResourcePolicy::default())
    }
}

impl MobileLifecycleCoordinator {
    /// Creates a new coordinator with the given [`MobileResourcePolicy`].
    #[must_use]
    pub fn new(policy: MobileResourcePolicy) -> Self {
        Self {
            policy,
            lifecycle: AppLifecycleState::Foreground,
            network: NetworkConnectivity::default(),
            memory_pressure: MemoryPressureLevel::Normal,
            terminal_section_visible: false,
            backgrounded_at: None,
            connected_before_suspend: Vec::new(),
        }
    }

    /// Returns the active [`MobileResourcePolicy`].
    #[must_use]
    pub const fn policy(&self) -> &MobileResourcePolicy {
        &self.policy
    }

    /// Returns the current [`AppLifecycleState`].
    #[must_use]
    pub const fn lifecycle_state(&self) -> AppLifecycleState {
        self.lifecycle
    }

    /// Returns the last known [`NetworkConnectivity`].
    #[must_use]
    pub const fn network_state(&self) -> NetworkConnectivity {
        self.network
    }

    /// Returns the last known [`MemoryPressureLevel`].
    #[must_use]
    pub const fn memory_pressure(&self) -> MemoryPressureLevel {
        self.memory_pressure
    }

    /// Returns `true` when terminal redraw notifications should currently be paused.
    #[must_use]
    pub const fn should_pause_rendering(&self) -> bool {
        self.lifecycle.should_pause_rendering() || !self.terminal_section_visible
    }

    /// Updates whether the Terminal view is currently visible on screen, avoiding
    /// unnecessary redraws while the user is browsing Hosts, Groups, Keys, or Settings.
    pub fn set_terminal_visible(&mut self, visible: bool, terminals: &TerminalSessionManager) {
        self.terminal_section_visible = visible;
        terminals.set_rendering_paused(self.should_pause_rendering());
    }

    /// Handles a mobile OS application lifecycle transition.
    pub fn handle_lifecycle_change(
        &mut self,
        next: AppLifecycleState,
        terminals: &mut TerminalSessionManager,
        encrypted_vault: Option<&EncryptedFileSecretStore>,
    ) -> MobileLifecycleReport {
        self.handle_lifecycle_change_at(next, Instant::now(), terminals, encrypted_vault)
    }

    /// Deterministic variant of [`Self::handle_lifecycle_change`] accepting an explicit timestamp.
    pub fn handle_lifecycle_change_at(
        &mut self,
        next: AppLifecycleState,
        now: Instant,
        terminals: &mut TerminalSessionManager,
        encrypted_vault: Option<&EncryptedFileSecretStore>,
    ) -> MobileLifecycleReport {
        let previous = self.lifecycle;
        self.lifecycle = next;

        let mut interrupted_sessions = 0usize;
        let mut pruned_sessions = 0usize;
        let mut vault_locked = false;
        let mut user_notice = None;

        match next {
            AppLifecycleState::Inactive => {
                // App switcher / system dialog: pause unnecessary redraws without tearing down sockets.
                terminals.set_rendering_paused(true);
            }
            AppLifecycleState::Background => {
                terminals.set_rendering_paused(true);
                if self.backgrounded_at.is_none() {
                    self.backgrounded_at = Some(now);
                    self.connected_before_suspend = collect_active_ids(terminals);
                }
                // Stop keeping unused/disconnected sessions around when moving to background.
                pruned_sessions = terminals.prune_inactive_sessions();
            }
            AppLifecycleState::ScreenLocked => {
                terminals.set_rendering_paused(true);
                if self.backgrounded_at.is_none() {
                    self.backgrounded_at = Some(now);
                    self.connected_before_suspend = collect_active_ids(terminals);
                }
                if self.policy.lock_vault_on_screen_lock
                    && let Some(vault) = encrypted_vault
                {
                    vault.lock();
                    vault_locked = true;
                }
                pruned_sessions = terminals.prune_inactive_sessions();
            }
            AppLifecycleState::Foreground => {
                let paused = self.should_pause_rendering();
                terminals.set_rendering_paused(paused);

                let bg_elapsed = self
                    .backgrounded_at
                    .take()
                    .map(|since| now.saturating_duration_since(since));
                let previously_connected = std::mem::take(&mut self.connected_before_suspend);

                if matches!(
                    previous,
                    AppLifecycleState::Background | AppLifecycleState::ScreenLocked
                ) {
                    let exceeded_grace =
                        bg_elapsed.is_some_and(|d| d >= self.policy.suspend_grace_period);
                    for id in &previously_connected {
                        if let Some(session) = terminals.get(id) {
                            let ssh_still_live = session.ssh_session().is_connected();
                            let status = session.status();
                            if matches!(status, TerminalSessionStatus::Exited(_)) {
                                // The shell has ended by itself, so there is nothing to restore.
                                continue;
                            }
                            if !ssh_still_live
                                || matches!(
                                    status,
                                    TerminalSessionStatus::Disconnected
                                        | TerminalSessionStatus::Error(_)
                                )
                            {
                                let reason = if previous == AppLifecycleState::ScreenLocked {
                                    "Session interrupted while screen was locked"
                                } else {
                                    "Session interrupted while app was backgrounded"
                                };
                                session.mark_interrupted(reason);
                                interrupted_sessions += 1;
                            } else if exceeded_grace {
                                // Mobile OSes frequently freeze sockets without sending FIN/RST
                                // until write; mark honestly if offline or keep verifiable.
                                if !self.network.is_online() {
                                    session.mark_interrupted(
                                        "Network unavailable after returning from background",
                                    );
                                    interrupted_sessions += 1;
                                }
                            }
                        }
                    }

                    if interrupted_sessions > 0 {
                        user_notice = Some(if self.can_reconnect(terminals) {
                            let count = terminals.reconnect_interrupted();
                            format!(
                                "Reconnecting {count} SSH session(s) interrupted while suspended."
                            )
                        } else {
                            format!(
                                "{interrupted_sessions} SSH session(s) interrupted while suspended. Tap Reconnect to resume safely."
                            )
                        });
                    }
                }
            }
            AppLifecycleState::Terminating => {
                terminals.set_rendering_paused(true);
                pruned_sessions = terminals.len();
                terminals.close_all();
                if let Some(vault) = encrypted_vault {
                    vault.lock();
                    vault_locked = true;
                }
                self.backgrounded_at = None;
                self.connected_before_suspend.clear();
            }
        }

        MobileLifecycleReport {
            lifecycle: self.lifecycle,
            network: self.network,
            memory_pressure: self.memory_pressure,
            rendering_paused: self.should_pause_rendering(),
            interrupted_sessions,
            pruned_sessions,
            vault_locked,
            user_notice,
        }
    }

    /// Handles a mobile OS network reachability or transport change.
    pub fn handle_network_change(
        &mut self,
        next: NetworkConnectivity,
        terminals: &mut TerminalSessionManager,
    ) -> MobileLifecycleReport {
        self.network = next;
        let mut interrupted_sessions = 0usize;
        let mut user_notice = None;

        match next {
            NetworkConnectivity::Offline => {
                interrupted_sessions = terminals
                    .mark_all_active_interrupted("Network offline — waiting for connectivity");
                if interrupted_sessions > 0 {
                    let next_step = if terminals.auto_reconnect() {
                        "They reconnect"
                    } else {
                        "Reconnect"
                    };
                    user_notice = Some(format!(
                        "Network lost ({interrupted_sessions} session(s) interrupted). {next_step} once back online."
                    ));
                } else {
                    user_notice = Some("Device is offline.".to_owned());
                }
            }
            NetworkConnectivity::Changed { transport, .. } => {
                let reason = format!(
                    "Network changed to {}; tap Reconnect if session stalled",
                    transport.label()
                );
                interrupted_sessions = terminals.mark_all_active_interrupted(&reason);
                if interrupted_sessions > 0 {
                    let label = transport.label();
                    user_notice = Some(if self.can_reconnect(terminals) {
                        let count = terminals.reconnect_interrupted();
                        format!("Network switched to {label}. Reconnecting {count} session(s).")
                    } else {
                        format!(
                            "Network switched to {label}. {interrupted_sessions} session(s) marked for safe reconnect."
                        )
                    });
                }
            }
            NetworkConnectivity::Online { transport, .. } => {
                let has_interrupted = terminals
                    .sessions()
                    .iter()
                    .any(|s| matches!(s.status(), TerminalSessionStatus::Interrupted(_)));
                if has_interrupted {
                    let label = transport.label();
                    user_notice = Some(if self.can_reconnect(terminals) {
                        let count = terminals.reconnect_interrupted();
                        format!("Back online ({label}). Reconnecting {count} session(s).")
                    } else {
                        format!(
                            "Back online ({label}). Tap Reconnect to restore interrupted SSH sessions."
                        )
                    });
                }
            }
        }

        MobileLifecycleReport {
            lifecycle: self.lifecycle,
            network: self.network,
            memory_pressure: self.memory_pressure,
            rendering_paused: self.should_pause_rendering(),
            interrupted_sessions,
            pruned_sessions: 0,
            vault_locked: false,
            user_notice,
        }
    }

    /// Responds to Android `onTrimMemory`.
    pub fn handle_memory_pressure(
        &mut self,
        level: MemoryPressureLevel,
        terminals: &mut TerminalSessionManager,
    ) -> MobileLifecycleReport {
        self.memory_pressure = level;
        // Without open tabs there is nothing to trim, so there is nothing to report.
        let had_sessions = !terminals.is_empty();
        let mut pruned_sessions = 0usize;
        let mut user_notice = None;

        match level {
            MemoryPressureLevel::Normal => {
                // Restore default mobile scrollback budget for future output.
                terminals.set_scrollback_limit(self.policy.default_scrollback_limit);
            }
            MemoryPressureLevel::Moderate => {
                pruned_sessions = terminals.prune_inactive_sessions();
                terminals.trim_scrollback(
                    self.policy.moderate_active_scrollback,
                    self.policy.moderate_inactive_scrollback,
                );
                user_notice = Some(
                    "Memory pressure detected: trimmed terminal scrollback and cleaned up idle tabs."
                        .to_owned(),
                );
            }
            MemoryPressureLevel::Critical => {
                pruned_sessions = terminals.prune_inactive_sessions();
                terminals.trim_scrollback(
                    self.policy.critical_scrollback,
                    self.policy.critical_scrollback,
                );
                user_notice = Some(
                    "Low memory: trimmed terminal history to keep active SSH session responsive."
                        .to_owned(),
                );
            }
        }

        MobileLifecycleReport {
            lifecycle: self.lifecycle,
            network: self.network,
            memory_pressure: self.memory_pressure,
            rendering_paused: self.should_pause_rendering(),
            interrupted_sessions: 0,
            pruned_sessions,
            vault_locked: false,
            user_notice: user_notice.filter(|_| had_sessions),
        }
    }

    fn can_reconnect(&self, terminals: &TerminalSessionManager) -> bool {
        terminals.auto_reconnect() && self.network.is_online()
    }

    /// Checks whether opening a new session would exceed [`MobileResourcePolicy::max_concurrent_sessions`],
    /// pruning unused disconnected tabs first. Returns `true` if a new session is allowed.
    pub fn prepare_for_new_session(&self, terminals: &mut TerminalSessionManager) -> bool {
        if terminals.len() < self.policy.max_concurrent_sessions {
            return true;
        }
        let _ = terminals.prune_inactive_sessions();
        terminals.len() < self.policy.max_concurrent_sessions
    }
}

fn collect_active_ids(terminals: &TerminalSessionManager) -> Vec<TerminalSessionId> {
    terminals
        .sessions()
        .iter()
        .filter(|s: &&std::sync::Arc<InteractiveTerminalSession>| s.status().is_active())
        .map(|s| s.id().clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::NetworkTransport;
    use ssh_core::{
        AuthCredentials, ConnectionConfig, RejectUnknownHostHandler, SshConnectionManager,
    };
    use std::sync::Arc;
    use storage::InMemoryKnownHostsRepository;
    use terminal_core::TerminalSize;

    fn test_ssh_manager() -> SshConnectionManager {
        SshConnectionManager::new(
            Arc::new(InMemoryKnownHostsRepository::new()),
            Arc::new(RejectUnknownHostHandler),
        )
        .expect("ssh manager")
    }

    #[test]
    fn policy_clamps_mobile_scrollback() {
        let policy = MobileResourcePolicy::default();
        assert_eq!(policy.clamp_scrollback(50), 100);
        assert_eq!(policy.clamp_scrollback(1_200), 1_200);
        assert_eq!(policy.clamp_scrollback(50_000), 2_000);
    }

    #[test]
    fn lifecycle_pauses_rendering_in_background_and_resumes_when_terminal_visible() {
        let mut coord = MobileLifecycleCoordinator::default();
        let mut mgr = TerminalSessionManager::new(MOBILE_DEFAULT_SCROLLBACK_LIMIT);

        // Initially not on terminal tab -> rendering paused
        coord.set_terminal_visible(false, &mgr);
        assert!(coord.should_pause_rendering());

        coord.set_terminal_visible(true, &mgr);
        assert!(!coord.should_pause_rendering());

        let t0 = Instant::now();
        let bg =
            coord.handle_lifecycle_change_at(AppLifecycleState::Background, t0, &mut mgr, None);
        assert!(bg.rendering_paused);
        assert_eq!(bg.lifecycle, AppLifecycleState::Background);

        let fg = coord.handle_lifecycle_change_at(
            AppLifecycleState::Foreground,
            t0 + Duration::from_secs(5),
            &mut mgr,
            None,
        );
        assert!(!fg.rendering_paused);
        assert_eq!(fg.lifecycle, AppLifecycleState::Foreground);
    }

    #[test]
    fn memory_pressure_trims_scrollback_and_network_offline_marks_sessions_interrupted() {
        let ssh_mgr = test_ssh_manager();
        let mut terminals = TerminalSessionManager::new(MOBILE_DEFAULT_SCROLLBACK_LIMIT);
        let cfg = ConnectionConfig::new("127.0.0.1", 1, "ops");
        let _tab = terminals
            .open_ssh_tab(
                &ssh_mgr,
                cfg,
                AuthCredentials::Password(crypto::SecretBytes::from_string("pw".to_owned())),
                "edge-1".to_owned(),
                TerminalSize::new(80, 24).expect("size"),
                None,
            )
            .expect("open tab");

        let mut coord = MobileLifecycleCoordinator::default();
        let mut no_tabs = TerminalSessionManager::new(MOBILE_DEFAULT_SCROLLBACK_LIMIT);
        let idle = coord.handle_memory_pressure(MemoryPressureLevel::Moderate, &mut no_tabs);
        assert_eq!(idle.user_notice, None);

        let mem = coord.handle_memory_pressure(MemoryPressureLevel::Critical, &mut terminals);
        assert_eq!(mem.memory_pressure, MemoryPressureLevel::Critical);
        assert!(mem.user_notice.is_some());
        assert_eq!(
            terminals
                .active_session()
                .expect("active")
                .summary()
                .scrollback_limit,
            coord.policy().critical_scrollback
        );

        let offline = coord.handle_network_change(NetworkConnectivity::Offline, &mut terminals);
        assert!(!offline.network.is_online());
        assert!(offline.user_notice.is_some());

        let term_report =
            coord.handle_lifecycle_change(AppLifecycleState::Terminating, &mut terminals, None);
        assert_eq!(term_report.lifecycle, AppLifecycleState::Terminating);
        assert!(terminals.is_empty());

        let online = coord.handle_network_change(
            NetworkConnectivity::Online {
                transport: NetworkTransport::Wifi,
                metered: false,
            },
            &mut terminals,
        );
        assert!(online.network.is_online());
    }
}
