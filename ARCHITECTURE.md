# Terbax Architecture

Terbax is structured as a multi-crate Cargo workspace that keeps **all business logic, domain models, cryptographic contracts, and platform abstractions strictly outside the UI layer**. This allows the desktop Slint shell (`apps/desktop`) to stay thin and lets the Android app (`apps/mobile`) reuse the exact same core crates.

## Layered Overview

```text
+----------------------------------------------------------------------+
|                         UI / Platform Shells                         |
|     apps/desktop (Slint)  |          apps/mobile (Android)           |
+----------------------------------------------------------------------+
                                   |
                                   v
+----------------------------------------------------------------------+
|                      Application Orchestration                       |
|                            crates/app-core                           |
|       AppController, AppServices, NavigationSection, AppSnapshot     |
+----------------------------------------------------------------------+
        |          |           |            |           |          |
        v          v           v            v           v          v
+-----------+ +---------+ +----------+ +---------+ +---------+ +----------+
| ssh-core  | |sftp-core| |terminal- | |ssh-keys | | backup  | | storage  |
|           | |         | |  core    | |         | |         | |          |
+-----------+ +---------+ +----------+ +---------+ +---------+ +----------+
     |   |        |                         |           |   |
     |   +--------+-------------------------+           |   |
     |            |                         |           |   |
     v            v                         v           v   |
  ssh-keys  terminal-core                crypto <-------+   +--> storage
                                                                    ^
+-------------------------------------------------------------------+--+
|                       OS / Device Abstractions                       |
|                           crates/platform                            |
|           PlatformPaths, SecretStore, ClipboardService               |
+----------------------------------------------------------------------+
```

## Crate Dependency Graph

All workspace dependencies are strictly acyclic and declared once in the root `Cargo.toml` under `[workspace.dependencies]`:

| Crate | Purpose | Workspace Dependencies |
| --- | --- | --- |
| `crates/crypto` | Cryptographic traits (`KeyDerivation`, `VaultCipher`), cipher suite definitions, and redacted `SecretBytes` | *(none)* |
| `crates/platform` | OS/device contracts (`PlatformPaths`, `SecretStore`, `ClipboardService`, `PlatformContext`) plus desktop path resolution | *(none)* |
| `crates/storage` | Domain records (`HostProfile`, `KnownHostRecord`, `AppSettings`, `Snippet`, `ConnectionProfile`), repository traits, SQLite and in-memory implementations | *(none)* |
| `crates/terminal-core` | Headless VT grid/cursor types, events, input actions, and `TerminalEmulator` trait | *(none)* |
| `crates/ssh-keys` | SSH key metadata, import/generate requests, and `KeyStore` trait | `crypto` |
| `crates/ssh-core` | Async `russh` client sessions, host key verification, login (`login.rs`) with passwords, keys, the SSH agent (`agent.rs`) and questions from the server (`interactive.rs`), jump-host chains (`jump.rs`), and on-demand local/remote/SOCKS5 port forwarding (`forwarding.rs`) | `ssh-keys`, `terminal-core` |
| `crates/sftp-core` | SFTP client over `ssh-core` subsystem channels (`russh-sftp`), validated `RemotePath`, entry metadata, streaming upload/download engine, and `SftpManager` (per-session channel cache + transfer queue) | `ssh-core` |
| `crates/backup` | Offline `.sshx` backups: validated ZIP container, `TBX1`-encrypted payloads, export scopes with private-key consent, import preview/conflict planning, and atomic restore (`BackupService`, `BackupManager`, `RestoreStore`). Format spec: [docs/BACKUP_FORMAT.md](docs/BACKUP_FORMAT.md) | `crypto`, `platform`, `ssh-keys`, `storage` |
| `crates/updater` | Desktop self-update: finds the latest GitHub release, verifies the signed checksums and installs the matching file per platform | *(none)* |
| `crates/app-core` | UI-independent controller, navigation model, service registry (`AppServices`), and immutable view-model snapshots (`AppSnapshot`) | `backup`, `platform`, `sftp-core`, `ssh-core`, `ssh-keys`, `storage`, `terminal-core` |
| `apps/desktop` | Thin Slint desktop binary (`terbax`) binding desktop platform services and UI callbacks to `app-core` | `app-core`, `platform`, `storage`, `updater` |
| `apps/mobile` | Android app (`cdylib` + `backend-android-activity-06` + JNI/Gradle) with a touch Slint UI on the same Rust core; the `bin` is a desktop preview | `app-core`, `backup`, `crypto`, `platform`, `sftp-core`, `ssh-core`, `ssh-keys`, `storage`, `terminal-core`, `updater` |

## Interface Boundaries

1. **UI <-> Application Services (`apps/*` <-> `app-core`):**
   - Slint `.slint` files are purely declarative (`ui/theme.slint`, `ui/components/nav_item.slint`, `ui/app.slint`) and contain no domain logic.
   - `apps/desktop/src/main.rs` constructs `AppServices`, delegates user intents (e.g. `select-section`) to `AppController`, and pushes immutable `AppSnapshot` updates back to Slint properties.
   - Because `app-core` has zero dependency on Slint, all application state transitions can be tested headlessly with `cargo test`.

2. **Application Services <-> Domain Engines (`app-core` <-> `ssh-core`, `ssh-keys`, `terminal-core`, `sftp-core`, `backup`):**
   - `AppServices` holds trait objects (`Arc<dyn HostRepository>`, `Arc<dyn SettingsRepository>`, and optional `SshEngine`, `KeyStore`, `SftpManager`, `BackupService`). The SFTP file manager reuses live SSH sessions from `SshConnectionManager` via `AppController::sftp_target_for_host` / `SftpBrowserContext`.
   - Concrete implementations can be swapped independently (in-memory vs encrypted SQLite, mock SSH driver in tests vs async `russh` driver in production) without changing UI adapters.

3. **Core Crates <-> Operating System (`platform`):**
   - File paths, OS keychains, and clipboard access are isolated behind traits in `crates/platform`.
   - Desktop uses `DesktopPlatformPaths` (Windows `APPDATA`/`LOCALAPPDATA`, Linux XDG directories).

## Advanced SSH Features (Phase 10)

- **Port forwarding** lives in `ssh-core`. Each `SshSession` owns a `SessionForwards` set; listeners and tunnels are Tokio tasks that exist only while a forward is started, and they are torn down on stop or disconnect. Remote-forward channels are routed by the session's client handler to the forward that registered the port.
- **Jump hosts** are part of `ConnectionConfig::jump_hosts`. `SshSession` connects hop by hop, opening each next hop's SSH transport over a `direct-tcpip` channel of the previous one (`russh::client::connect_stream`), with its own host key verification and authentication.
- **Connection profiles** (`storage::ConnectionProfile`, one per host) are applied by `AppController::plan_host_connection`, which merges application defaults, the profile and the resolved jump chain (with saved jump credentials) into one `ConnectionConfig`.
- **Snippets** are stored by `SnippetRepository`; `app-core` classifies commands (`assess_command_risk`) and sends them to a terminal tab only through `AppController::execute_snippet`.
- The desktop shell exposes them under Terminal → Snippets and Terminal → Profiles & Forwarding (`apps/desktop/src/advanced_adapter.rs`).

## Desktop Updates

Release builds check for a new version at startup and from Settings → About. Local builds have no `TERBAX_RELEASE_TAG` and never check.

1. `crates/updater` requests `github.com/baxtiyorovdev/Terbax/releases/latest` and reads the version from the redirect. The request carries no user or device data.
2. `SHA256SUMS.txt` must have a valid signature from the release key compiled into the app (`signature.rs`), and must list the file for this copy.
3. After the user agrees, the file is downloaded, its SHA-256 is checked, and it is installed:

| Copy | What happens |
| --- | --- |
| Windows `.msi` | Terbax exits, `msiexec` runs (with the usual UAC prompt), Terbax starts again |
| Windows `.zip`, Linux `.tar.gz`, `.AppImage` | The program file is replaced in place |
| Linux `.deb` | `pkexec apt-get install` asks for the administrator password |

Copies that cannot be replaced (read-only folder, other packaging, unsigned release) get a link to the release page instead. The UI side is `apps/desktop/src/update_adapter.rs`.

## Android Architecture

`apps/mobile` reuses all core workspace crates with zero duplicated SSH protocol, key-management, or terminal logic. See [docs/MOBILE.md](docs/MOBILE.md) for full build, signing, and deployment instructions:

- **Shared tokens & fonts:** `apps/mobile/build.rs` includes `apps/desktop/ui` so mobile reuses `Theme` tokens and bundled `Inter` / `JetBrains Mono` fonts without duplicating binary assets.
- **Page modules (`sftp.rs`, `snippets.rs`, `profiles.rs`, `keys.rs`, `updates.rs`):** each one binds the Slint global of its page (`ui/mobile_state.slint`) to `app-core`. They share the controller and terminals through `shell.rs`.
- **Device features (`device.rs`):** the `DeviceBridge` trait covers file and folder pickers, the Downloads folder, package installation and the background notification. The desktop preview has a stub.
- **Android bridge (`apps/mobile/src/android_bridge.rs` + `apps/mobile/android/`):** Slint `backend-android-activity-06` (`android_main`), `AndroidPlatformPaths` (`Context.filesDir`/`cacheDir`), `AndroidKeystoreStore` (Android Keystore), JNI bridges for SAF Document Picker, Share Sheet, `ClipboardManager`, `ConnectivityManager`, `onTrimMemory`, screen lock, Back, and IME insets. `SessionService` is a foreground service that keeps the process alive while sessions, tunnels or transfers are open.
- **Mobile lifecycle & resource optimization (`crates/app-core/src/mobile_lifecycle.rs`):** Pauses terminal UI redraw wakeups when backgrounded/locked/off-screen, prunes idle sessions, caps mobile scrollback (trimming under OS memory warnings), and honestly marks OS-suspended or offline sessions as `Interrupted` with safe one-tap reconnect.

## Build Profile Rationale

Build settings in the root `Cargo.toml` avoid blind optimization:

- **`[profile.dev]`:** Keeps workspace crates at `opt-level = 0` with `debug = true` and `incremental = true` for fast edit-compile cycles, while setting `[profile.dev.package."*"] opt-level = 1` so Slint rendering stays smooth in debug runs.
- **`[profile.release]`:**
  - `opt-level = 3`: Appropriate for interactive terminal parsing/rendering throughput.
  - `lto = "thin"` + `codegen-units = 4`: Captures most cross-crate inlining and dead-code elimination benefits without the severe build-time and RAM penalty of fat LTO with `codegen-units = 1`.
  - `strip = "symbols"`: Trims symbol tables on Unix targets while preserving unwind tables.
  - `panic = "unwind"`: Explicitly preserved (rather than `panic = "abort"`) so `cargo test`, `catch_unwind` FFI boundaries (needed for the Android JNI bridge), and Slint platform callbacks remain safe and compatible across all targets.
