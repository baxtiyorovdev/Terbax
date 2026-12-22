# Terbax Release & Packaging Guide

GitHub Actions (`.github/workflows/release.yml`) automatically builds and publishes a new GitHub Release after every push/merge to `main` (and on `v*` tag pushes or manual `workflow_dispatch` runs).

## Versioning & Tag Convention

- Every merge into `main` adds `0.0.1` to the newest published version: `v0.1.1`, `v0.1.2`, `v0.1.3`… `packaging/release_version.py` works out the tag.
- To start a new series, raise `version` in `[workspace.package]` in the root `Cargo.toml` (for example to `0.2.0`). The next release gets that version, and later ones count on from it.
- Pushing an explicit tag like `v1.0.0` publishes a release directly under that tag. Tags with `-alpha`, `-beta` or `-rc.N` become pre-releases.

## In-App Updates

Release builds offer the newest non-prerelease version at startup. On Android the app downloads and verifies the APK, and the system asks before installing it. This relies on:

- `TERBAX_RELEASE_TAG`, set by `release.yml` when compiling, so the app knows its own version.
- The file names produced by `release.yml` (`terbax-<tag>-<os>-<arch>.<ext>` and `terbax-<tag>-android.apk`).
- `SHA256SUMS.txt.asc`, signed with the release key in `packaging/linux/terbax-release-public.asc`. Without `LINUX_GPG_PRIVATE_KEY` the app only links to the release page.

**Changing the release key:** installed copies trust only the key they were built with. Ship a release that contains the new key in `crates/updater/src/signature.rs` but is still signed with the old one, then switch the secret. Copies that skip that release must be updated by hand.

## Release Matrix

### Desktop (active now)

| Platform | Architecture | Artifacts |
| --- | --- | --- |
| Windows | `x64`, `arm64` | `.zip` (portable), `.msi` (WiX v5 installer) |
| macOS | `arm64` (Apple Silicon), `x64` (Intel) | `.dmg` (disk image), `.tar.gz` (`Terbax.app` bundle) |
| Linux | `x64` (`amd64`), `arm64` | `.tar.gz` (portable + `install-desktop.sh`), `.deb` (Debian/Ubuntu package), `.AppImage`, optional `.asc` GPG signatures |
| All | — | `SHA256SUMS.txt`, optional `SHA256SUMS.txt.asc` & `terbax-release-key.asc` |

### Android

`build-android` publishes one `terbax-<tag>-android.apk` for `arm64-v8a`, `armeabi-v7a` and `x86_64`. It is signed with the key from these secrets:

- `ANDROID_KEYSTORE_BASE64`
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

Without them the APK gets a new debug key each time, and Android refuses to install it over an existing copy. Always use the same key: updates depend on it.

---

## Application Icons & Logos

All platform icons are derived from `apps/desktop/assets/icons/` (`app-icon.svg` and `terbax-{16,32,48,64,128,256,512,1024}.png`).

### Windows

- `apps/desktop/assets/icons/terbax.ico` contains multi-resolution PNG frames (`16`, `32`, `48`, `64`, `128`, `256` px).
- `apps/desktop/build.rs` embeds `terbax.ico` and Windows PE version metadata (`ProductName`, `FileDescription`, `CompanyName`, etc.) directly into `terbax.exe` via `winresource`.
- `packaging/windows/terbax.wxs` uses `terbax.ico` for the MSI Add/Remove Programs entry, Start Menu shortcut, and Desktop shortcut.
- If the PNG icon assets are updated, regenerate `terbax.ico` on Windows with:
  ```powershell
  ./packaging/windows/make_ico.ps1 -IconsDir apps/desktop/assets/icons -OutputPath apps/desktop/assets/icons/terbax.ico
  ```

### Android

- `apps/mobile/android/app/src/main/res/drawable/ic_launcher_foreground.xml` and `ic_launcher_monochrome.xml` are vector copies of the logo for the adaptive and themed icons, `ic_notification.xml` is the status bar icon.
- `mipmap-*/ic_launcher.png` are the raster versions for launchers that do not draw adaptive icons.

### Linux

- `apps/desktop/src/main.rs` sets `slint::set_xdg_app_id("terbax")` so Wayland and X11 docks/taskbars match `terbax.desktop` (`StartupWMClass=terbax`).
- `.deb` packages install icons into `/usr/share/icons/hicolor/{16..512}x{16..512}/apps/terbax.png`, `/usr/share/icons/hicolor/scalable/apps/terbax.svg`, and `/usr/share/pixmaps/terbax.png`, plus `DEBIAN/postinst` & `DEBIAN/postrm` hooks to refresh `gtk-update-icon-cache` and `update-desktop-database`.
- `.AppImage` bundles `terbax.png`, `.DirIcon`, all `hicolor` PNG sizes, and the scalable SVG.
- Portable `.tar.gz` archives include `icons/`, `terbax.desktop`, and `install-desktop.sh` so users can register the app launcher entry and icon locally:
  ```sh
  ./install-desktop.sh
  ```

---

## Code Signing & Certificates

Signing is **optional and secret-driven**: releases build normally without secrets, and automatically sign Windows and Linux artifacts once the corresponding GitHub Actions secrets are configured. Never commit `.pfx`, `.p12`, `.key`, or private `.asc` files to git (ignored in `.gitignore`).

### Windows (Authenticode `.exe` & `.msi`)

#### GitHub Actions Secrets

| Secret | Required | Description |
| --- | --- | --- |
| `WINDOWS_CERT_PFX_BASE64` | Yes (to enable signing) | Single-line Base64-encoded PKCS#12 (`.pfx`) code-signing certificate |
| `WINDOWS_CERT_PASSWORD` | Yes (when PFX is set) | Password protecting the `.pfx` file |
| `WINDOWS_TIMESTAMP_URL` | Optional | RFC 3161 TSA URL (defaults to `http://timestamp.digicert.com`, falls back to `http://timestamp.sectigo.com`) |

When configured, `build-windows` signs `terbax.exe` (before bundling into `.zip` and `.msi`) and the final `.msi` installer with SHA-256 + RFC 3161 timestamping via `packaging/windows/sign.ps1`.

#### Generating a Self-Signed Certificate (Dev / Internal Use)

- **On Windows (PowerShell):**
  ```powershell
  ./packaging/windows/generate_cert.ps1
  ```
- **On Linux / macOS (OpenSSL):**
  ```sh
  ./packaging/windows/generate_cert.sh
  ```

Both scripts output `packaging/certs/windows/terbax-codesign.pfx` (private key for GitHub Secrets) and `terbax-codesign.cer` (public certificate). For public distribution without Windows SmartScreen warnings, use a CA-issued Authenticode certificate (or Azure Trusted Signing / OV/EV certificate).

#### Public Certificate (Self-Signed Releases)

The public certificate for Terbax's configured Authenticode signing key is committed at `packaging/windows/terbax-codesign.cer`:
- **Subject:** `CN=Terbax, O=Terbax, C=US`
- **SHA-256 Fingerprint:** `ED:E1:2E:D2:CF:17:D5:F1:DD:C9:91:47:C0:89:F2:96:5B:7D:08:87:52:A4:BD:19:DB:45:F7:75:61:5B:7C:0A`

#### Verifying a Windows Signature

```powershell
Get-AuthenticodeSignature .\terbax.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
```

### Linux (GPG Artifact & Checksum Signing)

#### GitHub Actions Secrets

| Secret | Required | Description |
| --- | --- | --- |
| `LINUX_GPG_PRIVATE_KEY` | Yes (to enable signing) | ASCII-armored (or Base64-encoded) GPG private key block |
| `LINUX_GPG_PASSPHRASE` | Optional | Passphrase protecting the GPG private key |

When configured:
- `build-linux` creates detached SHA-512 ASCII-armored signatures (`.asc`) for `.tar.gz`, `.deb`, and `.AppImage` via `packaging/linux/sign_artifacts.sh`.
- `publish-release` signs `SHA256SUMS.txt` (`SHA256SUMS.txt.asc`) and publishes the matching public key as `terbax-release-key.asc`.

#### Generating a Dedicated GPG Release Key

```sh
./packaging/linux/generate_gpg_key.sh
```

This creates an Ed25519 signing key in an isolated temporary `GNUPGHOME` and writes `packaging/certs/linux/terbax-release-public.asc` and `terbax-release-private.asc`. Paste the contents of `terbax-release-private.asc` into `LINUX_GPG_PRIVATE_KEY` and your passphrase into `LINUX_GPG_PASSPHRASE`.

#### Public Release Key

The public GPG key matching the configured GitHub Actions signing secret is committed at `packaging/linux/terbax-release-public.asc` (and attached to signed releases as `terbax-release-key.asc`):
- **UID:** `Terbax Release Signing <releases@terbax.dev>`
- **Fingerprint:** `8B62 FEC6 BF00 4C40 0897 53CD 8A78 3C8D 9FD0 0196`

#### Verifying Linux Signatures

```sh
gpg --import terbax-release-key.asc
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
# Or verify an individual Linux package directly:
gpg --verify terbax-v0.1.0-linux-amd64.deb.asc terbax-v0.1.0-linux-amd64.deb
```
