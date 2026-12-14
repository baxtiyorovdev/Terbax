# Terbax Release & Packaging Guide

GitHub Actions (`.github/workflows/release.yml`) automatically builds and publishes a new GitHub Release after every push/merge to `main` (and on `v*` tag pushes or manual `workflow_dispatch` runs).

## Versioning & Tag Convention

- On every merge into `main`, the workflow reads `version` from `[workspace.package]` in the root `Cargo.toml` and creates a tag:
  `v<version>-build.<github.run_number>` (for example, `v0.1.0-build.12`).
- Pushing an explicit tag like `v1.0.0` publishes a release directly under that tag.

## Release Matrix

### Desktop (active now)

| Platform | Architecture | Artifacts |
| --- | --- | --- |
| Windows | `x64`, `arm64` | `.zip` (portable), `.msi` (WiX v5 installer) |
| macOS | `arm64` (Apple Silicon), `x64` (Intel) | `.dmg` (disk image), `.tar.gz` (`Terbax.app` bundle) |
| Linux | `x64` (`amd64`), `arm64` | `.tar.gz` (portable), `.deb` (Debian/Ubuntu package), `.AppImage` |
| All | — | `SHA256SUMS.txt` |

### Mobile (auto-activates when app shells are added)

- **Android (`build-android`)**: activates automatically once `apps/android/Cargo.toml` exists.
  - Supports Gradle (`apps/android/gradlew`) or `cargo-apk` (`cargo apk build --release`).
  - Optional release signing secrets:
    - `ANDROID_KEYSTORE_BASE64`
    - `ANDROID_KEYSTORE_PASSWORD`
    - `ANDROID_KEY_ALIAS`
    - `ANDROID_KEY_PASSWORD`
- **iOS (`build-ios`)**: activates automatically once `apps/ios` (`Cargo.toml`, `project.yml`, or `*.xcodeproj`) exists.
  - Builds an unsigned `.ipa` (or `.xcarchive.tar.gz` fallback) ready for signing/distribution.
