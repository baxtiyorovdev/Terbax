<div align="center">

<img src="website/img/icon-256.png" width="96" height="96" alt="Terbax icon">

# Terbax

**A light SSH client for desktop and phone, written in Rust.**<br>
Terminal, SFTP, keys and tunnels in one app. No account, no cloud.

[![CI](https://github.com/baxtiyorovdev/Terbax/actions/workflows/ci.yml/badge.svg)](https://github.com/baxtiyorovdev/Terbax/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/baxtiyorovdev/Terbax?color=F2C94C&label=release)](https://github.com/baxtiyorovdev/Terbax/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-F2C94C)](#license)

[**Download**](#download) · [Features](#features) · [Security](#security) · [Build from source](#build-from-source) · [Русский](README.ru.md)

<img src="website/img/terminal.webp" alt="Terbax with an open SSH session: terminal output, session details and saved commands">

</div>

## Download

Get the file for your system from the [**latest release**](https://github.com/baxtiyorovdev/Terbax/releases/latest).

| System | Requires | Choose the file ending in |
| --- | --- | --- |
| **Windows** | Windows 10 or 11 | `windows-x64.msi`, or `windows-arm64.msi` on ARM. Portable: `.zip` |
| **macOS** | macOS 12+ | `macos-arm64.dmg` for Apple silicon, `macos-x64.dmg` for Intel |
| **Ubuntu, Debian** | glibc 2.35+ | `linux-amd64.deb` or `linux-arm64.deb` |
| **Other Linux** | glibc 2.35+ | `linux-x64.AppImage` or `linux-arm64.AppImage`. Also `.tar.gz` |
| **Android** | Android 8.0+ | `android.apk` |
| **iOS** | iOS 15+ | `ios-unsigned.ipa`, which you have to sign yourself |

On Windows, macOS and Linux, Terbax looks for a new version when it starts and offers to install
it. You can also check in **Settings → About**.

### First launch

<details>
<summary><b>Windows</b>: SmartScreen shows a warning</summary>

The installer is signed with the project's own certificate, which Windows does not know yet.
Choose **More info**, then **Run anyway**.
</details>

<details>
<summary><b>macOS</b>: the app is blocked</summary>

Terbax is not notarised by Apple. After moving it to Applications, open
**System Settings → Privacy & Security** and choose **Open Anyway**, or run:

```sh
xattr -dr com.apple.quarantine /Applications/Terbax.app
```
</details>

<details>
<summary><b>Linux</b>: install commands</summary>

Run these in the folder with the downloaded file.

```sh
sudo apt install ./terbax-*-linux-amd64.deb
```

```sh
chmod +x terbax-*.AppImage && ./terbax-*.AppImage
```
</details>

<details>
<summary><b>iOS</b>: install the unsigned package</summary>

Sign the `.ipa` with your own Apple ID using a sideloading tool such as AltStore or Sideloadly.
With a free Apple ID the signature has to be renewed every 7 days.
</details>

<details>
<summary><b>Verify a download</b></summary>

Download `SHA256SUMS.txt`, `SHA256SUMS.txt.asc` and `terbax-release-key.asc` from the same release:

```sh
gpg --import terbax-release-key.asc
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```
</details>

## Features

| | |
| --- | --- |
| **Terminal** | xterm-256color emulation, tabs, scrollback, selection and copy |
| **Servers** | Groups, favourites, tags and search; import from `~/.ssh/config` |
| **SFTP** | Two panes, drag and drop, permissions, transfer queue; reuses the open SSH session |
| **SSH keys** | Generate Ed25519; import Ed25519, ECDSA and RSA; export encrypted copies |
| **Port forwarding** | Local, remote and SOCKS5, with saved rules; listens on loopback by default |
| **Jump hosts** | Chains of up to 4 hops, each host key verified; `ProxyCommand` on desktop |
| **Snippets** | Saved commands you can run in the active terminal; destructive ones ask first |
| **Profiles** | Timeout, keepalive, authentication, environment and compression per server |
| **Backup** | One encrypted `.sshx` file, with a preview and conflict resolution on restore |

The Android and iOS apps share the same SSH core and have a touch interface with hosts, groups, keys,
terminal and `.sshx` import and export. See the [mobile guide](docs/MOBILE.md).

<table>
<tr>
<td width="50%"><img src="website/img/sftp.webp" alt="SFTP with local and remote panes"><br><b>SFTP</b></td>
<td width="50%"><img src="website/img/hosts.webp" alt="Server list with groups"><br><b>Servers</b></td>
</tr>
<tr>
<td><img src="website/img/forwarding.webp" alt="Port forwarding settings"><br><b>Port forwarding</b></td>
<td><img src="website/img/snippets.webp" alt="Saved commands"><br><b>Snippets</b></td>
</tr>
</table>

## Security

- **Private keys never go into the database.** They are kept in Windows Credential Manager, the macOS or iOS
  Keychain, Secret Service on Linux, or Android Keystore.
- **There is no plaintext fallback.** Without a system store, Terbax asks you to create a vault encrypted with
  XChaCha20-Poly1305 and Argon2id.
- **Server keys are checked.** You see the fingerprint on first connection, and a changed key blocks it.
- **Snippets and environment variables are not encrypted** on disk, so do not put secrets in them.

An independent security review has not been done yet; it is on the [roadmap](ROADMAP.md).
Details and known limitations are in [SECURITY.md](SECURITY.md).

## Build from source

You need [Rust](https://rustup.rs/) 1.95 or later and the system tools for your platform:

| System | Install |
| --- | --- |
| Windows | Visual Studio Build Tools with *Desktop development with C++* |
| macOS | `xcode-select --install` |
| Debian, Ubuntu | `sudo apt install build-essential pkg-config libxkbcommon-dev libwayland-dev libfontconfig1-dev libgl-dev` |

```sh
git clone https://github.com/baxtiyorovdev/Terbax.git
cd Terbax
cargo run --release -p terbax-desktop
```

To build for Android or iOS, follow the [mobile guide](docs/MOBILE.md).

### Check your changes

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

## Project layout

```text
apps/
  desktop/        Desktop app (Slint)
  mobile/         Android and iOS app (Slint, Gradle, Xcode)
crates/
  app-core/       Application logic, independent of the UI
  ssh-core/       SSH sessions, host key checks, jump hosts, port forwarding
  sftp-core/      SFTP client and transfers
  terminal-core/  Terminal emulator
  ssh-keys/       Key generation, import and export
  storage/        SQLite storage
  crypto/         Encryption and key derivation
  platform/       Credential stores, clipboard, paths
  backup/         .sshx export and restore
website/          Landing page
packaging/        Installers and signing
```

## Documentation

- [Architecture](ARCHITECTURE.md): how the crates fit together
- [Security](SECURITY.md): cryptography, key storage, limitations
- [Mobile guide](docs/MOBILE.md): building and installing on Android and iOS
- [Backup format](docs/BACKUP_FORMAT.md): the `.sshx` file
- [Packaging](packaging/README.md): installers and code signing
- [Website](website/README.md): running and publishing the landing page
- [Roadmap](ROADMAP.md): what is done and what is next

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.

The interface is built with [Slint](https://slint.dev) under its Royalty-free Desktop, Mobile, and Web
Applications License 2.0. Inter and JetBrains Mono are under the SIL Open Font License 1.1.
See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)

Created by [baxtiyorov.dev](https://baxtiyorov.dev).
