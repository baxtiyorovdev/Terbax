# Terbax Roadmap

This roadmap outlines the phased evolution of Terbax from its Rust + Slint workspace foundation to a full cross-platform SSH client on Desktop, Android, and iOS.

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
- [x] Import hosts and profiles from OpenSSH `~/.ssh/config` (`crates/app-core/src/ssh_config_import.rs`).

## Phase 5 — Mobile Targets (Android & iOS)

- [ ] Extract shared Slint components and responsive layouts into a shared UI module.
- [ ] Add `apps/android` (Slint Android backend, Android Keystore, touch keyboard toolbar with Esc/Tab/Ctrl/Arrow accessory keys).
- [ ] Add `apps/ios` (Slint iOS backend, iOS Keychain, hardware & software keyboard integration).
- [ ] Add mobile-specific size-tuned release profiles where compatible with mobile FFI requirements.

## Phase 6 — Polish, Packaging & Security Hardening

- [x] Native desktop installers/packages and code signing (Windows MSI/ZIP + Authenticode, macOS DMG/tar.gz, Linux AppImage/deb/tar.gz + GPG).
- [ ] Keyboard shortcut customization, accessibility audit, and theme refinement.
- [ ] Security review of cryptographic vault handling, known-host validation, and memory zeroization.
