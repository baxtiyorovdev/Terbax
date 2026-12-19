# Terbax Mobile Guide (Android & iOS)

Terbax Mobile (`apps/mobile`) brings the exact same Rust SSH core (`ssh-core`, `ssh-keys`, `terminal-core`, `storage`, `backup`, `crypto`, `platform`, `app-core`) to **Android** and **iOS** using a dedicated touch-first Slint 1.19 UI shell.

Zero SSH protocol, key-management, backup, or terminal-emulation logic is duplicated between desktop and mobile.

---

## Architecture Overview

| Layer | Desktop (`apps/desktop`) | Android (`apps/mobile` + `android/`) | iOS (`apps/mobile` + `ios/`) |
| --- | --- | --- | --- |
| **UI Toolkit** | Slint 1.19 (`backend-winit`) | Slint 1.19 (`backend-android-activity-06` + FemtoVG/Software) | Slint 1.19 (`backend-winit` + Skia/Metal + `SlintWindowSceneDelegate`) |
| **Core Engine** | `app-core` + `ssh-core` + `terminal-core` + `storage` + `backup` | Identical workspace crates | Identical workspace crates |
| **Secure Storage** | Windows Credential Manager / macOS Keychain / Linux Secret Service | **Android Keystore** (`android-native-keyring-store` via `ndk-context`) | **iOS Data Protection Keychain** (`apple-native-keyring-store` `protected`) |
| **Fallback Vault** | `EncryptedFileSecretStore` (Argon2id + XChaCha20-Poly1305) | Explicit passphrase vault if Keystore unavailable (never plain SharedPreferences) | Explicit passphrase vault if Keychain entitlements unavailable (never `UserDefaults`) |
| **App Directories** | `DesktopPlatformPaths` | `AndroidPlatformPaths` (`Context.filesDir` / `cacheDir`) | `IosPlatformPaths` (`Library/Application Support` / `Caches`) |
| **File Picker & Share** | `rfd` native file dialogs | Android SAF (`ACTION_OPEN_DOCUMENT` / `ACTION_CREATE_DOCUMENT`) + `FileProvider` Share Sheet | `UIDocumentPickerViewController` + `UIActivityViewController` Share Sheet |
| **Clipboard** | `arboard` | `ClipboardManager` (JNI, `IS_SENSITIVE` on Android 13+) | `UIPasteboard.general` (local-only, 3-min expiration) |

---

## Mobile Navigation & Terminal Features

- **5-Section Bottom Navigation**: `Hosts`, `Groups`, `Keys`, `Terminal`, `Settings` (all controls >= 44dp/pt touch targets; bottom bar automatically hides while typing in Terminal so the terminal sits directly above the soft keyboard).
- **Touch Terminal Input (No Hardware Keyboard Assumed)**:
  - Native soft keyboard input capture via sentinel-diffed `TextInput` bridge (supports single characters, IME/swipe commits, Backspace, Return, and Bluetooth/hardware keyboard shortcuts when attached).
  - Special Key Toolbar docked above the soft keyboard: `Kb`, `ESC`, `TAB`, sticky `CTRL` (Off / One-Shot / Locked), sticky `ALT` (Off / One-Shot / Locked), `^C`, `^D`, `↑`, `↓`, `←`, `→`, plus expandable `Copy`, `Paste`, `Sel`, `|`, `/`, `-`, `~`, `Home`, `End`, `PgUp`, `PgDn`, `Clear`.
  - Dynamic viewport resizing when `Window.virtual-keyboard-size` or native IME/UIKit keyboard height changes (automatically sends SSH PTY `window-change`).
  - Smooth vertical touch scrolling through bounded scrollback history + floating **Jump to bottom** button.
  - Touch text selection mode (`Sel`) with cell-accurate drag selection and floating **Copy** / **Paste** bar.

---

## Build Requirements

### Common Prerequisites
- **Rust toolchain**: Rust `>= 1.95` (Edition 2024, matching root `Cargo.toml`) with `rustup`, `clippy`, and `rustfmt`.
- **Desktop checks remain required**: Always verify `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.

### Android Build Requirements
- **Android SDK** (API 35 compile/target SDK, minSdk 26 / Android 8.0+).
- **Android NDK**: the newest stable release (CI installs it automatically; `ANDROID_NDK_HOME` set). It must be at least as new as the NDK used for the prebuilt Skia binaries; otherwise the app crashes at launch with `cannot locate symbol "_ZNSt6__ndk1..."`; `android/check_native_libs.sh` detects this.
- **Java JDK 17** and Gradle 8.x (or Android Studio Ladybug+).
- **Rust Android targets**:
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
  ```
- **`cargo-ndk`** (for Gradle project) or **`cargo-apk`**:
  ```bash
  cargo install cargo-ndk
  # Optional alternative for quick debug APKs:
  cargo install cargo-apk
  ```

### iOS Build Requirements
- **macOS host** (Apple Silicon or Intel) with **Xcode 15.4+** and iOS 15+ SDK.
- **`xcodegen`** (`brew install xcodegen`) to generate `TerbaxMobile.xcodeproj` from `apps/mobile/ios/project.yml`.
- **Rust iOS targets**:
  ```bash
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  ```

---

## Building & Installing

### 1. Android (Build & Test First)

#### Option A — Full Gradle + `cargo-ndk` Build (Recommended; includes SAF picker, Share Sheet, Network/Memory/IME bridges)
```bash
# Build native .so for arm64-v8a and assemble debug APK
./apps/mobile/android/build_android.sh debug arm64-v8a

# Build multi-ABI release APK (requires release keystore env vars for signing)
./apps/mobile/android/build_android.sh release arm64-v8a armeabi-v7a x86_64
```
Install on a connected Android device or emulator via ADB:
```bash
adb devices
adb install -r apps/mobile/android/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n dev.terbax.mobile.debug/dev.terbax.mobile.MainActivity
```

#### Option B — Fast `cargo-apk` Debug Run
```bash
cargo apk run -p terbax-mobile --target aarch64-linux-android --lib
```

#### Option C — Native Library Cross-Compile Verification Only (CI / Linux without Gradle)
```bash
cargo ndk -t arm64-v8a --platform 26 build -p terbax-mobile --lib
```

### 2. iOS (Requires macOS + Xcode)

1. Generate the Xcode project from `apps/mobile/ios/project.yml`:
   ```bash
   cd apps/mobile/ios
   xcodegen generate
   ```
2. Open `TerbaxMobile.xcodeproj` in Xcode:
   - Select the **TerbaxMobile** target -> **Signing & Capabilities**.
   - Choose your **Apple Developer Team** and confirm **Keychain Sharing** (`$(AppIdentifierPrefix)dev.terbax.mobile`) is enabled.
   - Verify `TerbaxBridge.shared.start()` is invoked during app initialization before the Rust UI runs (or link `TerbaxBridge.swift` in the app target).
3. Build & run on **iOS Simulator** (`aarch64-apple-ios-sim`) or a **physical iPhone/iPad** (`aarch64-apple-ios`):
   ```bash
   # CLI Simulator build example
   xcodebuild -project TerbaxMobile.xcodeproj \
     -scheme TerbaxMobile \
     -destination 'platform=iOS Simulator,name=iPhone 16' \
     build
   ```

### 3. Desktop Mobile-Layout Preview (Linux / macOS / Windows)
You can preview and interact with the 390×844 mobile UI directly on desktop:
```bash
cargo run -p terbax-mobile --bin terbax-mobile
```

---

## Signing Requirements

### Android Signing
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
- For Google Play distribution, build an AAB (`./gradlew bundleRelease`) and enroll in Play App Signing.

### iOS Signing
- **Apple Developer Program** account (free personal team works for 7-day local device testing; paid membership required for TestFlight / App Store).
- **Provisioning Profile & Entitlements**: `apps/mobile/ios/Terbax.entitlements` declares `keychain-access-groups`. Without valid code signing + Keychain entitlement, Apple's Data Protection Keychain (`IosKeychainStore`) refuses access with `errSecMissingEntitlement` (`-34018`), and Terbax will explicitly prompt for the passphrase-protected `EncryptedFileSecretStore` fallback instead of storing plaintext keys.
- **App Store Distribution**: Archive in Xcode (`Product -> Archive`) and upload to App Store Connect / TestFlight with Export Compliance declared (`ITSAppUsesNonExemptEncryption` — SSH uses standard encryption).

---

## Platform Limitations & Honest Behavioral Guarantees

1. **No Guaranteed Persistent Background SSH Sessions**:
   - Both Android (Doze / App Standby / background socket freezing) and iOS (app suspension within ~5–30 seconds of backgrounding) suspend background processes and terminate idle TCP sockets.
   - Terbax **does not** promise persistent SSH connections while suspended. Instead, `MobileLifecycleCoordinator` pauses screen redraws on backgrounding/screen lock, prunes unused disconnected tabs, detects interrupted connections upon foregrounding or network changes, clearly displays the interruption reason (`Interrupted: Session interrupted while app was backgrounded` / `Network offline`), and provides a safe one-tap **Reconnect** button.
2. **No External `ProxyCommand` Subprocesses on Mobile**:
   - iOS strictly forbids spawning arbitrary shell subprocesses (`fork`/`exec`), and Android sandboxes lack desktop CLI binaries (`cloudflared`, `nc`, OpenSSH). `crates/ssh-core` returns a clear error if a host has `ProxyCommand` configured on mobile and recommends **ProxyJump** (built into `ssh-core` over pure Rust `direct-tcpip` channels, which works identically on desktop, Android, and iOS).
3. **Mobile Memory & Scrollback Limits**:
   - Default mobile scrollback is capped at **1,000 lines** (max **2,000 lines**, vs 5,000 on desktop).
   - Under OS memory warnings (`onTrimMemory` / `didReceiveMemoryWarning`), Terbax trims scrollback (`250–500` lines on moderate pressure; `100` lines on critical pressure) and prunes inactive disconnected tabs.
   - Concurrent mobile sessions default to a soft cap of **4 live tabs**; Tokio worker threads are capped at **1–2 threads** on mobile.
4. **Cloud Auto-Backup Disabled on Android**:
   - `AndroidManifest.xml` sets `android:allowBackup="false"` and excludes all databases/files/preferences in `data_extraction_rules.xml` so private data is never silently uploaded to cloud backup services. Move data between devices strictly via password-encrypted `.sshx` backups.
5. **Single-Window Mobile Focus**:
   - SFTP dual-pane file browser and advanced multi-pane port forwarding editor remain desktop-focused for now; mobile focuses on fast Hosts, Groups, Keys, Terminal, and Settings (including `.sshx` import/export).

---

## Device Testing Checklist

Verify on a real Android device first, then on a real iOS device:
- [ ] Cold launch -> verify `Settings -> Secure Storage` displays `Android Keystore` / `iOS Keychain`.
- [ ] Generate Ed25519 key -> copy public key -> verify clipboard sensitivity/expiration.
- [ ] Add host -> connect -> verify TOFU host key fingerprint prompt -> confirm trust -> verify interactive shell output.
- [ ] Tap terminal -> confirm native soft keyboard opens and terminal rows resize cleanly above the special-key toolbar.
- [ ] Test special keys: `ESC`, `TAB`, `CTRL` (sticky + `l` clears screen), `ALT` (sticky), `^C` interrupts `ping`/`sleep`, `^D` exits subshell, arrow keys cycle bash history.
- [ ] Test touch scroll up into scrollback and tap **↓ Bottom** chip; toggle `Sel` mode, drag-select text, tap **Copy**, tap **Paste**.
- [ ] Background app for >30s and lock screen -> unlock & return -> verify interrupted session displays honest status banner and one-tap **Reconnect** restores a fresh shell.
- [ ] Toggle Airplane Mode / switch Wi-Fi <-> Cellular -> verify offline/network-change notice and clean reconnect once online.
- [ ] Export encrypted `.sshx` backup via System Document Picker AND via Share Sheet; import `.sshx` back via System Document Picker and confirm hosts/groups/keys restore cleanly.
