# Third-Party Notices

Terbax is © baxtiyorov.dev and is dual-licensed under either the
[MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE),
at your option.

Terbax binaries (desktop and Android APK) include the third-party
components listed below. Their license terms apply to those components.

## Slint UI toolkit

- Project: https://slint.dev — © SixtyFPS GmbH
- License used by Terbax: **Slint Royalty-free Desktop, Mobile, and Web
  Applications License 2.0** (`LicenseRef-Slint-Royalty-free-2.0`).
- Attribution (section 2a of that license): the `AboutSlint` widget is shown in
  *Settings → About* on desktop and in *Settings → About Terbax* on Android.

[![Made with Slint](https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png)](https://slint.dev)

Full license text: <https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md>

## Fonts

- **Inter** — © The Inter Project Authors, SIL Open Font License 1.1
  (`apps/desktop/ui/fonts/Inter-LICENSE.txt`).
- **JetBrains Mono** — © The JetBrains Mono Project Authors, SIL Open Font
  License 1.1 (`apps/desktop/ui/fonts/JetBrainsMono-LICENSE.txt`).

## Rust crates

Terbax is built from Rust crates published on crates.io, including `russh`,
`russh-sftp`, `ssh-key`, `rusqlite` (with bundled SQLite, public domain),
`tokio`, `ring`, `rustls`, `ureq`, `argon2`, `chacha20poly1305`, `serde`, `zip`, `vte` and
`keyring-core`. They are distributed under permissive licenses (MIT,
Apache-2.0, BSD, ISC, Zlib, Unicode-3.0 or public domain). The exact list of
crates and versions is recorded in [`Cargo.lock`](Cargo.lock); each crate's
license is published with its source on crates.io.

## Website libraries

Used only by the landing page in `website/`, not by the app: three.js (MIT, see
`website/vendor/three-LICENSE.txt`) and GSAP with ScrollTrigger (© GreenSock, under the
[GSAP Standard License](https://gsap.com/standard-license)).

## Android libraries

`androidx.core` and `androidx.security:security-crypto` — © The Android Open
Source Project, Apache License 2.0.

The Android app checks update downloads against Mozilla's list of certificate
authorities from the `webpki-roots` crate, CDLA-Permissive-2.0.
