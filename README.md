# Terbax

Lightweight, cross-platform SSH client built in Rust with [Slint](https://slint.dev/).

> **Current status:** server manager, SSH key manager, interactive terminal, SFTP, offline `.sshx` backups, advanced SSH features (port forwarding, jump hosts, command snippets, per-server connection profiles), and Phase 11 Android & iOS mobile shells (`apps/mobile`) are implemented. See [ROADMAP.md](ROADMAP.md), [docs/MOBILE.md](docs/MOBILE.md), and [SECURITY.md](SECURITY.md).

## Workspace Layout

```text
.
├── Cargo.toml                 # Cargo workspace, shared dependencies, lints, build profiles
├── apps/
│   ├── desktop/               # Desktop Slint application shell (`terbax-desktop` -> `terbax`)
│   └── mobile/                # Android & iOS Slint mobile shell (`terbax-mobile`), Gradle & Xcode projects
└── crates/
    ├── app-core/              # UI-independent application controller & service registry
    ├── backup/                # Offline .sshx backup export/import (encrypted, transactional restore)
    ├── crypto/                # Symmetric cipher, KDF, and redacted secret abstractions
    ├── platform/              # OS abstraction traits (paths, secret store, clipboard)
    ├── sftp-core/             # SFTP client (russh-sftp over ssh-core sessions), transfers, path safety
    ├── ssh-core/              # SSH sessions, host key checks, jump hosts, port forwarding
    ├── ssh-keys/              # SSH key management domain models and keystore traits
    ├── storage/               # Host/settings/known-hosts repository traits & in-memory bootstrap
    └── terminal-core/         # Headless terminal grid/event models and emulator traits
```

## Prerequisites

- **Rust toolchain:** Rust `1.95+` (Edition `2024`, tested with `1.100.1`) with `rustfmt` and `clippy` components installed via [rustup](https://rustup.rs/).
- **Windows:** Visual Studio Build Tools with the *Desktop development with C++* workload (MSVC linker).
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).
- **Linux:** Standard C toolchain plus OpenGL/Wayland/X11 development headers required by Slint/winit (for example `libxkbcommon-dev`, `libwayland-dev`, `libfontconfig1-dev`, `libgl-dev` on Debian/Ubuntu).

No external cloud services, databases, or C++/CMake/Skia toolchains are required.

## Common Commands

### Check the entire workspace

```sh
cargo check --workspace --all-targets
```

### Format check & linting

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
```

### Run unit tests

```sh
cargo test --workspace
```

### Build and run the desktop application

Development build (fast workspace rebuilds with lightly optimized Slint dependencies):

```sh
cargo build -p terbax-desktop
cargo run -p terbax-desktop
```

Release build (Thin LTO, 4 codegen units, stripped symbols, unwind-safe panic strategy):

```sh
cargo build --release -p terbax-desktop
cargo run --release -p terbax-desktop
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — Crate boundaries, dependency graph, UI decoupling, build profile rationale, and Android/iOS readiness.
- [ROADMAP.md](ROADMAP.md) — Phased implementation plan from Phase 1 foundation through desktop and mobile releases.
- [docs/BACKUP_FORMAT.md](docs/BACKUP_FORMAT.md) — The `.sshx` backup format: container layout, versioning, encryption, validation, and restore semantics.
- [docs/MOBILE.md](docs/MOBILE.md) — Android and iOS build requirements, signing, installation, lifecycle guarantees, and platform limitations.

## Creator

Created by **baxtiyorov.dev** ([https://baxtiyorov.dev](https://baxtiyorov.dev)).

## License

Dual-licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

### Third-party components

Terbax's user interface is built with [Slint](https://slint.dev), used under the
Slint Royalty-free Desktop, Mobile, and Web Applications License 2.0. The
required `AboutSlint` attribution is shown in the app's About screen. Fonts
(Inter, JetBrains Mono) are under the SIL Open Font License 1.1. See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for details.

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)
