# Terbax for Android

`apps/mobile` is the Android app. It uses the same Rust crates as the desktop app for SSH, SFTP, keys, storage and backups, with its own touch interface in Slint.

## Features

- **Hosts and groups**: search, favorites, tags, duplicating, and import from an OpenSSH `config` file.
- **Terminal**: tabs, touch scrolling and selection, and a key bar with `ESC`, `TAB`, sticky `CTRL` and `ALT`, arrows and more. Hardware keyboards work too. In programs that use the mouse, such as `htop`, a tap is a click and a swipe turns the wheel; the keyboard opens with its key on the key bar.
- **Files (SFTP)**: browse, upload files or whole folders, download to `Downloads/Terbax`, rename, delete, create folders and change permissions.
- **Snippets**: saved commands to run in the open terminal; destructive ones ask first.
- **Tunnels and connection options**: local, remote and SOCKS5 forwarding, jump hosts, timeouts, keepalive, environment variables and compression for each host.
- **Keys**: generate, import, rename, link to hosts, change the passphrase and export.
- **Backup**: encrypted `.sshx` files through the system file picker or the share sheet. A `.sshx` file opened in another app can be restored directly.
- **Updates**: the app downloads a new version, checks its signature, and Android asks before installing it.

## How it differs from the desktop app

| | Desktop | Android |
| --- | --- | --- |
| **Secrets** | Windows Credential Manager, Linux Secret Service | Android Keystore. Without it, a vault encrypted with your passphrase |
| **Files** | Native dialogs and direct access | System picker. Contents pass through the app cache |
| **`ProxyCommand`** | Yes | No, Android has no programs to run. Use a jump host. A command set on a computer is kept |
| **SSH agent** | OpenSSH agent, Pageant and others | No, phones do not have one. Use a key or a password |
| **Scrollback** | Up to 5,000 lines | 1,000 lines by default, 2,000 at most, less when memory is low |

### Background work

While a session, tunnel or transfer is open, a notification shows that Terbax is running, and Android keeps the app alive. Some manufacturers stop background apps anyway, and long sleep or a network change can break a connection. Terbax then reconnects the terminal sessions by itself as soon as the network is back, and opens a new shell in each. **Stop** ends the attempts, and *Reconnect automatically* in the settings turns this off: sessions are then marked as interrupted and offer **Reconnect**. Swiping the app away from the recent apps closes all sessions.

### Permissions

| Permission | Why |
| --- | --- |
| Internet, network state | SSH connections, updates, and noticing that the network changed |
| Foreground service, notifications | Background sessions. Without notifications they still work, but you do not see them |
| Install packages | Opening the system installer for an update. Android asks separately before the first one |

Terbax asks for no access to storage, contacts or location. Android cloud backup is off for its data, so move data between devices with `.sshx` files.

## Building

You need:

- Rust 1.95 or newer with the Android targets
- Android SDK 35 and the newest stable NDK (`ANDROID_HOME`, `ANDROID_NDK_HOME`)
- JDK 17 or newer, and Gradle 8
- `cargo-ndk`

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

```bash
cargo install cargo-ndk
```

The app runs on Android 8.0 (API 26) and newer. An NDK older than the one Skia was built with makes the app crash at launch with `cannot locate symbol "_ZNSt6__ndk1..."`; `apps/mobile/android/check_native_libs.sh` finds this.

Build a debug APK for a phone:

```bash
./apps/mobile/android/build_android.sh debug arm64-v8a
```

Install it:

```bash
adb install -r apps/mobile/android/app/build/outputs/apk/debug/app-debug.apk
```

Build a release APK for all architectures:

```bash
./apps/mobile/android/build_android.sh release arm64-v8a armeabi-v7a x86_64
```

`TERBAX_ANDROID_VERSION_NAME` and `TERBAX_ANDROID_VERSION_CODE` set the version. The release workflow takes both from the release tag.

### Preview on a computer

The interface also runs in a 390×844 window, without a phone:

```bash
cargo run -p terbax-mobile --bin terbax-mobile
```

The preview has no system pickers. It picks the file or folder in `TERBAX_PREVIEW_PICK` and saves to `~/Downloads/Terbax`.

## Signing

- **Debug builds** use the standard Android debug keystore automatically.
- **Release builds** require APK Signature Scheme v2/v3 (v1 disabled in `apps/mobile/android/app/build.gradle.kts`). Generate a release keystore once and keep it offline:
  ```bash
  keytool -genkeypair -v -keystore terbax-release.jks \
    -alias terbax -keyalg RSA -keysize 4096 -validity 10000
  ```
- Export environment variables before running `./apps/mobile/android/build_android.sh release`:
  ```bash
  export TERBAX_ANDROID_KEYSTORE_PATH=/path/to/terbax-release.jks
  export TERBAX_ANDROID_KEYSTORE_PASSWORD='...'
  export TERBAX_ANDROID_KEY_ALIAS=terbax
  export TERBAX_ANDROID_KEY_PASSWORD='...'
  ```
- For Google Play, build an AAB with `gradle bundleRelease` and use Play App Signing. Play does not allow apps to install their own updates, so remove `REQUEST_INSTALL_PACKAGES` and the update check from that build.

## Checklist for a real device

- [ ] The launcher shows the Terbax icon, also with themed icons.
- [ ] Settings → Secure Storage shows `Android Keystore`.
- [ ] Generate a key, add a host and connect. The host key prompt appears, then the shell.
- [ ] The keyboard opens in the terminal, and the rows resize above the key bar.
- [ ] `CTRL`, `ALT`, `^C`, arrows, scrolling, selection, copy and paste work.
- [ ] In `htop`, a tap selects a process and a swipe scrolls the list. In `less`, a swipe scrolls the text.
- [ ] Leave the app for a few minutes. The notification stays, and the session still answers.
- [ ] Switch between Wi-Fi and mobile data. The session shows that the connection was lost and returns by itself. With *Reconnect automatically* off, it shows that it was interrupted, and **Reconnect** works.
- [ ] More keys → search: the keyboard opens, the matches are highlighted, the arrows go through them, and Back closes the search.
- [ ] Upload several files and a folder, then download them. They appear in `Downloads/Terbax`.
- [ ] Start a local tunnel and open it in the phone's browser.
- [ ] Back closes sheets and pages first, and then leaves the app without closing sessions.
- [ ] Export a `.sshx` backup, open it from the file manager and restore it.
- [ ] Install an update from the app over the previous release.
