# Terbax Roadmap

This roadmap outlines the phased evolution of Terbax from its Rust + Slint workspace foundation to a full cross-platform SSH client on desktop and Android.

## Phase 1 — Workspace & Project Foundation (Completed)

- [x] Initialize Cargo workspace (`resolver = "3"`, Rust Edition 2024) with 10 clean crates.
- [x] Centralize workspace dependencies, lints, and balanced dev/release build profiles.
- [x] Define UI-independent interfaces across `app-core`, `ssh-core`, `ssh-keys`, `terminal-core`, `storage`, `sftp-core`, `backup`, `crypto`, and `platform`.
- [x] Build initial Slint desktop application (`apps/desktop`) with dark theme tokens, window sizing, basic navigation, and responsive wide/rail/compact layout.
- [x] Document setup, architecture, and roadmap (`README.md`, `ARCHITECTURE.md`, `ROADMAP.md`).

## Phase 2 — Local Storage, Crypto & Key Management (Completed)

- [x] Implement authenticated encryption (`XChaCha20-Poly1305` / `AES-256-GCM`) and Argon2id key derivation in `crates/crypto` with zeroizing secret buffers.
- [x] Implement persistent SQLite-backed repositories in `crates/storage` for host profiles, tags, known hosts, and settings.
- [x] Implement desktop `SecretStore` and `ClipboardService` adapters in `crates/platform`.
- [x] Implement OpenSSH Ed25519/ECDSA/RSA key generation, import, fingerprint computation, and encrypted storage in `crates/ssh-keys`.
- [x] Build Hosts, SSH Keys, and Settings views in Slint.

## Phase 3 — SSH Transport & Terminal Emulator (Completed)

- [x] Implement async SSH client transport, host-key verification (TOFU + mismatch protection), keepalives, and jump-host/ProxyJump support in `crates/ssh-core`.
- [x] Implement VT100/xterm-256color parser, scrollback buffer, selection, and damage tracking in `crates/terminal-core`.
- [x] Add custom high-FPS terminal canvas rendering and multi-tab session management in `apps/desktop`.

## Phase 4 — SFTP Subsystem & Offline Encrypted Backups

- [x] Implement SFTP directory browsing, upload/download queue, progress reporting, and remote file operations in `crates/sftp-core`.
- [x] Implement portable offline encrypted archive export/import in `crates/backup` (`.sshx` format: Argon2id + XChaCha20-Poly1305, validated ZIP container, conflict-aware transactional restore; see [docs/BACKUP_FORMAT.md](docs/BACKUP_FORMAT.md)).
- [x] Add SFTP dual-pane / remote browser view to the UI.
- [x] Add Backup management views to the UI (Settings → Backup & Restore: export presets, private-key consent, import preview, per-item conflict resolution).

## Phase 10 — Advanced SSH Features (Completed)

- [x] Local, remote and dynamic (SOCKS5) port forwarding with start/stop, per-forward status, port conflict detection, saved rules and a loopback-only default (`crates/ssh-core/src/forwarding.rs`).
- [x] ProxyJump-style jump host chains (up to 4 hops) with host key verification and error reporting per hop, reusing saved identities (`crates/ssh-core/src/jump.rs`).
- [x] Command snippets (name, description, command, category, tags, created date) with search, copy, and run in the active terminal; destructive commands need confirmation (`crates/app-core/src/snippets.rs`).
- [x] Per-server connection profiles: timeout, keepalive, preferred authentication, terminal type, environment variables, compression, forwarding rules, jump hosts (schema v5).
- [x] Desktop UI: Terminal → Snippets and Terminal → Profiles & Forwarding.
- [x] Include profiles and snippets in `.sshx` backups.
- [x] Log in with the SSH agent of the computer, answer questions from the server (keyboard-interactive), and enter a one-time code after a key or a password (`crates/ssh-core/src/login.rs`).
- [x] Import hosts and profiles from OpenSSH `~/.ssh/config` (`crates/app-core/src/ssh_config_import.rs`).

## Phase 11 — Android (Completed)

- [x] Audit core crates for mobile compatibility (gate desktop-only `ProxyCommand` subprocess spawning and conservative Tokio thread counts on Android).
- [x] Extend `crates/platform` with `AndroidPlatformPaths`, `BridgeClipboard`, `DocumentPicker`, `ShareService`, and mobile lifecycle/network/memory/keyboard types alongside `AndroidKeystoreStore`.
- [x] Add mobile lifecycle, network interruption, low-memory scrollback trimming, redraw suppression, and sticky-modifier touch input state machines in `crates/app-core`.
- [x] Build `apps/mobile` (`terbax-mobile`) with a touch-first Slint UI, native soft keyboard input, special key toolbar, touch scroll & selection, and `.sshx` import/export.
- [x] Add Android JNI bridge (`backend-android-activity-06`) and Gradle project (`apps/mobile/android/`).
- [x] Bring the desktop features to Android: SFTP, snippets, port forwarding, jump hosts, connection profiles, key details and export, `ssh_config` import and in-app updates.
- [x] Keep sessions open in the background with a foreground service.
- [x] Document Android build requirements, signing, installation, and platform limitations in [docs/MOBILE.md](docs/MOBILE.md).

## Phase 6 — Polish, Packaging & Security Hardening

- [x] Native desktop installers/packages and code signing (Windows MSI/ZIP + Authenticode, Linux AppImage/deb/tar.gz + GPG).
- [x] Keyboard shortcuts for the desktop app, customizable in Settings → Shortcuts and included in backups.
- [x] Accessibility of the desktop app: full keyboard control with a visible focus, names and roles for screen readers, and text contrast of at least 4.5:1.
- [x] Internal security review of vault handling, known-host validation, and memory zeroization ([SECURITY.md](SECURITY.md)).
- [x] Mouse support in remote programs (xterm modes 1000, 1002, 1003 with SGR reports), and wheel scrolling in pagers (`crates/terminal-core/src/mouse.rs`).
- [x] Search in the terminal output and scrollback, on desktop and Android (`crates/terminal-core/src/search.rs`).
- [x] Automatic reconnection of terminal sessions after a lost connection, with growing pauses and a setting to turn it off.
- [ ] Independent security review.
- [ ] Accessibility check with real screen readers (NVDA, Orca), and accessibility of the Android app.
