# Terbax

Lightweight, cross-platform SSH client built in Rust with [Slint](https://slint.dev/).

> **Current status:** Phase 1 — Workspace & Project Foundation.
> Core workspace structure, UI-independent crate boundaries, build profiles, and the initial dark-themed responsive Slint desktop shell are in place. SSH transport, terminal rendering, SFTP, and encrypted vault persistence are intentionally deferred to later phases.

## Workspace Layout

```text
.
├── Cargo.toml                 # Cargo workspace, shared dependencies, lints, build profiles
├── apps/
│   └── desktop/               # Desktop Slint application shell (`terbax-desktop` -> `terbax`)
└── crates/
    ├── app-core/              # UI-independent application controller & service registry
    ├── backup/                # Offline .sshx backup export/import (encrypted, transactional restore)
    ├── crypto/                # Symmetric cipher, KDF, and redacted secret abstractions
    ├── platform/              # OS abstraction traits (paths, secret store, clipboard)
    ├── sftp-core/             # SFTP client (russh-sftp over ssh-core sessions), transfers, path safety
    ├── ssh-core/              # SSH transport/session models and engine traits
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
