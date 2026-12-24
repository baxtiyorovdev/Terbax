# Terbax Security Architecture & Decisions

This document records the cryptographic design, secret-storage boundaries, platform provider behavior, known limitations, and threat-model decisions for **Terbax** on desktop and Android: SSH keys and the vault, connections and server keys, SFTP, forwarding, backups and the terminal.

It has been reviewed by the project itself, most recently in December 2026 (section 10). An independent review has not been done.

---

## 1. Threat Model & Scope

### In Scope
- Generating, importing, validating, fingerprinting, renaming, associating, exporting, and deleting SSH keys locally without ever writing plaintext private keys to SQLite.
- Protecting private key material at rest using OS-managed secure storage where available, or an explicit passphrase-protected authenticated encrypted vault where unavailable.
- Creating and restoring portable offline encrypted SSH key backups with authenticated encryption.
- Connecting only to servers whose host key the user has accepted, directly and through jump hosts, and blocking a changed key.
- Keeping data from a server (file names, terminal output) from reaching local files or running commands by itself.
- Preventing accidental exposure of private key material in logs, `Debug` output, database tables, or default UI views.

### Out of Scope / Deferred
- **Hardware security keys** (FIDO2/U2F `sk-ssh-ed25519`, PKCS#11, PIV/YubiKey) are not supported yet.
- **OS biometric gating** (Windows Hello / Touch ID / Android BiometricPrompt per-operation prompts) is not integrated.
- **Compromised OS user session / root / kernel attacker**: Once the user's OS session is unlocked and an attacker can run arbitrary code as the same OS user, any local desktop credential store accessible to that user can be queried. Passphrase-protected private keys provide defense-in-depth against offline credential extraction.

---

## 2. Cryptographic Primitives & Key Policies

All cryptographic code is written in 100% safe Rust (`unsafe_code = "deny"` at workspace level) using maintained RustCrypto crates:

| Purpose | Algorithm / Format | Crate | Rationale |
| --- | --- | --- | --- |
| Default key generation | **Ed25519** (256-bit) | `ssh-key` + `ed25519-dalek` | Fast, constant-time, immune to weak-RNG nonce reuse, universally supported by modern OpenSSH servers. |
| Key import | Ed25519, ECDSA (NIST P-256, P-384), RSA (≥ 2048-bit) | `ssh-key` (`0.7`) | Supports migrating existing secure keys while explicitly rejecting deprecated/weak algorithms (**DSA `ssh-dss`** and **RSA < 2048-bit**). |
| Public key fingerprint | **SHA-256** (`SHA256:<base64-no-pad>`) | `ssh-key` (`HashAlg::Sha256`) | Matches OpenSSH `ssh-keygen -lf` canonical fingerprint representation. Legacy MD5 fingerprints are not used. |
| OpenSSH private key passphrase encryption | OpenSSH `bcrypt-pbkdf` + symmetric cipher (`aes256-ctr`) | `ssh-key` (`encryption` feature) | Standard OpenSSH encrypted private key PEM format, interoperable with `ssh` and `ssh-keygen`. |
| Vault & portable backup KDF | **Argon2id v1.3** (default: 64 MiB memory, 3 iterations, 1 lane) | `argon2` (`0.6`, `zeroize`) | Memory-hard KDF resistant to GPU/ASIC brute-force attacks. Parameters are bounds-checked on open (`<= 1 GiB`, `<= 100` iterations, `<= 16` lanes) to prevent OOM DoS from untrusted files. |
| Vault & portable backup AEAD | **XChaCha20-Poly1305** (256-bit key, 192-bit random nonce, 128-bit Poly1305 tag) | `chacha20poly1305` (`0.11`, `zeroize`) | Fast in software across desktop & mobile CPUs without requiring hardware AES-NI; 192-bit nonces eliminate random nonce-collision risk. |
| Entropy source | OS CSPRNG (`BCryptGenRandom`, `getrandom`, `SecRandomCopyBytes`) | `getrandom` (`0.4`) | Direct OS cryptographic RNG; no custom PRNG seeding. |

### `TBX1` Authenticated Envelope Format (`crates/crypto`)
Both `EncryptedFileSecretStore` and portable encrypted SSH key backups share the versioned `TBX1` binary envelope:

```text
Offset  Size   Field
0       4      Magic: "TBX1"
4       1      Version: 1
5       1      Cipher suite: 1 (XChaCha20-Poly1305)
6       1      KDF algorithm: 1 (Argon2id v1.3)
7       1      Reserved: 0
8       4      Argon2id memory_kib (big-endian u32)
12      4      Argon2id iterations (big-endian u32)
16      4      Argon2id parallelism (big-endian u32)
20      32     Random Argon2id salt (256-bit OS CSPRNG)
52      24     Random XChaCha20 nonce (192-bit OS CSPRNG)
76      N+16   XChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag
```

**Domain Separation & Header Authentication:**
The AEAD Associated Data (AAD) is `header[0..76] || purpose_context`:
- Encrypted local vault files use `b"terbax.encrypted-secret-store.v1"`.
- Portable encrypted SSH key backups use `b"terbax.ssh-key-backup.v1"` and are ASCII-armored between `-----BEGIN TERBAX ENCRYPTED SSH KEY BACKUP-----` and `-----END TERBAX ENCRYPTED SSH KEY BACKUP-----`.

Modifying any single bit of the version, cipher ID, KDF parameters, salt, nonce, ciphertext, or swapping an envelope between vault and backup contexts causes Poly1305 authentication to fail immediately.

---

## 3. SQLite Boundary & Zero-Plaintext-Private-Key Guarantee

Private keys are **never** stored in SQLite—neither as plaintext nor as base64 blobs:

1. **Schema Separation (`crates/storage`):** The `ssh_keys` table stores **only** public metadata:
   `id`, `name`, `key_type`, `fingerprint`, `public_key`, `comment`, `key_bits`, `has_private_key`, `passphrase_protected`, `created_at`.
2. **Defense-in-Depth Validation:** `SshKeyMetadata::validate()` rejects any record whose `public_key`, `name`, `fingerprint`, or `comment` contains `PRIVATE KEY` or `-----BEGIN` markers.
3. **Referential Integrity:** `hosts.key_id` references `ssh_keys(id) ON DELETE SET NULL`, so deleting a key cleanly dissociates linked hosts without leaving dangling references.
4. **Atomic Rollback Across Stores (`crates/ssh-keys`):**
   - When generating or importing a private key, `SshKeyManager` validates the key and checks for duplicate fingerprints first, writes the private key to `SecureSecretStore`, and then inserts public metadata into SQLite. If the SQLite write fails, `SshKeyManager` executes a compensating `delete_secret` on `SecureSecretStore` so no orphaned private key remains.
   - When deleting a key, `SshKeyManager` removes the private key from `SecureSecretStore` **first**; if secure storage deletion fails, SQLite metadata is preserved and the error is surfaced to the user so a dangling private key is never silently abandoned.

---

## 4. `SecureSecretStore` Abstraction & Platform Providers

All private key storage goes through `platform::SecureSecretStore` (`crates/platform/src/secret_store.rs`), under service namespace `"terbax.ssh-keys"` and account key `"ssh-key:<key-id>"`.

### Platform Providers & Documented Limitations

| Platform | Provider Struct | Underlying Mechanism | Honest Limitations & Runtime Requirements |
| --- | --- | --- | --- |
| **Windows** | `WindowsCredentialManagerStore` | Win32 Credential Manager (`windows-native-keyring-store`) | Windows caps `CRED_MAX_CREDENTIAL_BLOB_SIZE` at **2,560 bytes**. Keys ≤ 1,800 bytes (Ed25519, ECDSA) are stored in a single generic credential; larger keys (e.g. RSA-4096) are transparently split into 1,536-byte chunks (`<account>::chunk::N`) with a manifest at `<account>`. If replacing a value fails halfway, the previous value is written back. Credentials are protected by Windows DPAPI tied to the logged-in Windows user account; another process running as the same Windows user can read generic credentials unless the SSH key itself is also passphrase-protected. |
| **Linux** | `LinuxSecretServiceStore` | FreeDesktop Secret Service over D-Bus (`zbus-secret-service-keyring-store`, pure-Rust crypto) | Requires a running, unlocked D-Bus Secret Service daemon (e.g., `gnome-keyring-daemon` or KWallet's Secret Service bridge). On headless servers, minimal window managers, or SSH sessions without a Secret Service daemon, `platform_secure_secret_store()` returns `PlatformError::SecretStoreUnavailable` and Terbax prompts the user to unlock/initialize the explicit `EncryptedFileSecretStore` fallback. |
| **Android** | `AndroidKeystoreStore` | Android Keystore + Encrypted SharedPreferences (`android-native-keyring-store`) | **Cannot run in desktop builds or unit tests.** Requires the Android host app (`apps/mobile`), whose activity initializes `ndk-context`. Hardware-backed TEE / StrongBox backing depends on device OEM support. |

### Explicit Passphrase-Protected Encrypted-File Fallback (`EncryptedFileSecretStore`)
When `platform_secure_secret_store()` returns `PlatformError::SecretStoreUnavailable`:
- **Terbax NEVER silently falls back to plaintext storage.**
- Terbax wires `EncryptedFileSecretStore` pointing to `<data_dir>/secrets.tbxvault` in a **locked** state.
- Any attempt to store, read, or delete private keys while locked returns `PlatformError::SecretStoreLocked`.
- The user must explicitly supply a passphrase via the UI (`UnlockVaultDialog`) or API (`initialize` / `unlock` / `unlock_or_initialize`).
- Every write re-encrypts the entire vault with a fresh 256-bit salt and fresh 192-bit nonce using Argon2id + XChaCha20-Poly1305 (`TBX1` envelope), writes to a unique temporary file with `0600` permissions on Unix, calls `sync_all()`, atomically renames over the target vault file, and syncs the directory on Unix.
- The serialized vault contents are zeroed after every read and write.
- Calling `lock()` drops and zeroes the cached decrypted secrets and vault passphrase from memory.

---

## 5. Passphrase-Protected Private Keys

- **Generation:** Users may optionally supply a passphrase when generating Ed25519 keys. The OpenSSH private key is encrypted using `ssh_key::PrivateKey::encrypt` (`bcrypt-pbkdf`) **before** being handed to `SecureSecretStore`, providing double protection (passphrase encryption + OS credential store).
- **Import:**
  - Importing an encrypted OpenSSH private key **requires** the correct passphrase. Missing passphrase returns `SshKeyError::PassphraseRequired`; wrong passphrase returns `SshKeyError::InvalidPassphrase`.
  - Terbax decrypts the key in memory solely to verify the passphrase and validate the algorithm/key size, and then persists the **encrypted** OpenSSH PEM in `SecureSecretStore` so passphrase protection is preserved.
  - Importing an unencrypted private key with an optional passphrase encrypts it before storage.
- **Export & Rotation:** Exporting a passphrase-protected key (raw PEM or encrypted backup) or changing its passphrase always verifies the current passphrase first.

---

## 6. Memory Handling & Known Rust/UI Limitations

- `crypto::SecretBytes` implements `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop` so heap buffers holding passphrases, derived keys, and private key PEMs are scrubbed when dropped.
- `SecretBytes` redacts its `Debug` implementation (`SecretBytes([REDACTED])`), preventing accidental secret leakage via `{:?}` formatting or error chains.
- `ssh-key`'s `PrivateKey::to_openssh` returns `Zeroizing<String>`.
- **Honest UI / OS Memory Limitations:**
  - Slint `SharedString` values passed from UI text fields are immutable reference-counted strings and cannot be deterministically zeroed in place by Slint itself. To minimize exposure windows, Terbax immediately clears passphrase and import-key UI properties (`""`) right after callback submission and immediately moves secrets into `SecretBytes`.
  - Process memory is not currently locked with `mlock`/`VirtualLock`, so OS swap/hibernation files could retain transient pages on systems without full-disk/swap encryption.

---

## 7. UI Security Controls

- **Never Display Private Keys by Default:** Neither the Key List nor the Key Details screen displays private key material. Only public metadata (`SHA256:...` fingerprint, algorithm, bit size, comment, public `.pub` key, protection badges, and associated hosts) is shown.
- **Explicit Private Key Export Confirmation:**
  - Enforced in **both** the UI (`ExportKeyDialog`) and the domain API (`PrivateKeyExportConfirmation::ExplicitlyConfirmed`).
  - The UI requires acknowledging a red security warning checkbox, typing `EXPORT` in uppercase, and verifying the key's passphrase (if protected).
  - Exported private keys are written directly to the chosen file path (with `0600` permissions on Unix). An existing file is never replaced. Keys are never printed to the UI or toast notifications.
- **Masked Inputs:** All passphrase inputs use `InputType.password`.
- **Clipboard Hygiene:** Only public keys and SHA-256 fingerprints offer clipboard copy actions; private keys are never copied to the system clipboard.
- **Destructive Delete Confirmation:** Deleting a key requires confirmation via `ConfirmationDialog`, showing the key name, SHA-256 fingerprint, storage backend, and count of hosts that will be unlinked.

---

## 8. SFTP File Manager (`crates/sftp-core`)

The SFTP client runs `russh-sftp` (v4) over a `sftp` subsystem channel of an existing, already host-key-verified and authenticated `ssh-core` session. It never opens its own TCP connection or performs its own authentication.

- **Session reuse:** `SftpManager` caches one SFTP channel per live SSH session (keyed by session id and connection generation). Opening the file manager for a host with a live terminal session reuses that connection; a new SSH connection is only created when the host has none, and it is closed again together with the file manager.
- **Remote path validation:** All remote paths are `RemotePath` values — absolute, normalized, at most 4096 bytes, without NUL or control characters, and `..` can never climb above `/`. New entry names (`validate_file_name`) must be a single component: no `/`, no `.`/`..`, no NUL/control characters, no leading/trailing whitespace, at most 255 bytes. Server-supplied listing names that violate the structural rules are dropped instead of being joined into paths.
- **Symbolic links:** Listings use `lstat` and report link targets separately. Destructive operations never follow links: deleting a link removes only the link, recursive deletes walk the tree with `lstat` and never descend through links, `chmod` refuses links, uploads refuse a symlink destination, and downloads follow a remote link only if it resolves to a regular file. Recursive deletes are bounded by depth (64) and entry count (50 000) and are planned completely before anything is removed; `/` can never be deleted.
- **No silent overwrites:** Every transfer defaults to `OverwritePolicy::Fail`. Create-directory and rename never replace an existing entry. Overwriting an existing file requires an explicit confirmation dialog in the UI, which passes `OverwritePolicy::Overwrite` only for that one transfer.
- **Safe temporary files:** Uploads stream into an exclusively created (`CREATE|EXCLUDE`, mode `0600`) hidden temp file next to the destination (`.<name>.terbax-<random>.part`), verify the written size, then rename it into place (`posix-rename@openssh.com` when available). Downloads stream into a `tempfile` in the destination directory, `fsync` it, and atomically persist it (no-clobber unless overwrite was confirmed). Cancelled, failed, or interrupted transfers remove their temp files and never leave a truncated destination.
- **Bounded memory:** Transfers stream in fixed-size chunks (64 KiB by default) with a bounded number of in-flight SFTP requests; files are never loaded into memory whole. Concurrent transfers are limited (3 by default), and listings are capped.
- **Local path traversal:** Download destinations are built with `safe_local_child`, which accepts only a single normal path component (no separators, `..`, absolute paths, control characters, or reserved Windows device names). An existing local symlink destination is refused.
- **Errors:** Permission, not-found, and connection-loss errors are mapped to typed `SftpError` variants and surfaced in the UI; a lost SSH connection invalidates the cached SFTP channel so the next operation reopens it after reconnecting.

---

## 9. Advanced SSH Features (Phase 10)

Port forwarding, jump hosts, command snippets and connection profiles are all opt-in. Nothing in this section runs in the background: a forward exists only after the user starts it (or connects to a server whose rule they marked *auto-start*), forward statistics are refreshed only on request, and snippets run only when the user clicks *Run*.

### 9.1 Port forwarding (`crates/ssh-core/src/forwarding.rs`)

- **Loopback by default:** Every forward (local, remote and dynamic) binds to `127.0.0.1` unless the user sets another address. `ForwardSpec::validate` rejects a non-loopback bind address (`0.0.0.0`, `::`, a LAN IP) unless `allow_non_loopback` is set explicitly; the UI shows that option as a red warning ("Other devices on your network could use this forward"). Bind addresses must be IP literals or `localhost`, and destination hosts are validated as hostname/IP tokens (no whitespace, control characters or option-like values).
- **Dynamic SOCKS5 has no authentication.** Anyone who can reach the SOCKS listener can open connections from the SSH server to any destination the server can reach. Keep SOCKS forwards on loopback. The server side implements only RFC 1928 *no-auth* + `CONNECT`; `BIND`, `UDP ASSOCIATE` and other auth methods are refused, and the handshake times out after 10 seconds.
- **Remote forwards** ask the server to listen; whether a non-loopback remote bind is honoured is ultimately decided by the server's `GatewayPorts` setting. Connections arriving through a remote forward are made *from this computer* to the configured destination, so anyone who can reach the server-side port can reach that local destination. Incoming `forwarded-tcpip` channels are only accepted for ports this session registered; any other channel is closed immediately.
- **Port conflicts** are detected before and during binding: a port already used by another Terbax forward (on the same or a wildcard address) or by another program is reported as a `PortConflict` instead of being silently replaced.
- **Bounded resources:** each forward accepts at most 128 concurrent connections; extra connections are rejected and counted. Stopping a forward closes its listener (the port is free once `stop` returns), aborts its in-flight tunnels and cancels remote forwards on the server (`cancel-tcpip-forward`). Disconnecting a session stops all of its forwards; after a reconnect, remote forwards must be started again.
- **Saved rules** (`connection_profiles.forwarding_rules_json` in SQLite) contain only addresses and ports, never credentials. They are validated with the same `ssh-core` policy when saved and when started.

### 9.2 Jump hosts (`crates/ssh-core/src/jump.rs`)

- **Host keys are verified at every hop.** Each jump host and the final target perform their own SSH handshake, checked against `known_hosts` for that hop's own `host:port`. An unknown key prompts the user as usual; a changed key aborts the whole chain. Errors name the failing hop (for example `jump host 1 of 2 (bastion:22) failed: …`).
- **End-to-end encryption to the target:** the target's SSH session runs inside a `direct-tcpip` channel of the previous hop, so a jump host relays ciphertext. It still learns the target address, connection timing and traffic volume, and it can refuse or drop the tunnel.
- **Credentials:** jump hosts reuse identities already saved in Terbax: a saved password (from the secure secret store) or a managed SSH key without a passphrase. They can also use the SSH agent on this computer, or ask their questions (keyboard-interactive) in a dialog that names the host asking. Passphrase-protected keys are not used for jump hosts, and **agent forwarding is never enabled**, so a compromised jump host cannot use your agent.
- **Limits:** at most 4 jump hosts; a chain may not repeat a hop or include the target itself. Each hop gets its own connection timeout, and cancelling a connection (including while a host-key prompt is open) tears down every hop already established.

### 9.3 Command snippets (`crates/app-core/src/snippets.rs`)

- **Never automatic:** snippets are never executed when a server or terminal tab opens. They are sent only to the active, connected terminal tab after an explicit *Run* click.
- **Destructive-command confirmation:** before sending, the command is checked by a best-effort heuristic (for example `rm -r`/`-f`, `mkfs`, `dd of=`, `shutdown`/`reboot`, recursive `chmod`/`chown`, `kill -1`, `git push --force`, `git reset --hard`, `kubectl delete`, `terraform destroy`, `DROP`/`TRUNCATE`, writes to block devices or system files, `curl … | sh`), including after wrappers such as `sudo`, `env` and `timeout`. Matching commands need a confirmation dialog that shows the full command, the reasons and the target terminal. **The heuristic cannot recognise every dangerous command** (aliases, scripts, obfuscated input); review commands before running them.
- **What you confirm is what runs:** at execution time the command is re-read from storage and must equal the previewed text; if the snippet changed in between, execution is refused.
- **Storage:** snippets are stored unencrypted in the local SQLite database. Do not put passwords, tokens or other secrets in snippet commands. *Copy* places the command on the system clipboard, where other applications can read it.

### 9.4 Connection profiles (`connection_profiles` table)

- Profiles hold only non-secret options: connection timeout, keepalive interval, preferred authentication method, terminal type, environment variables, compression, forwarding rules and jump-host references. Deleting a server cascades to its profile.
- **Environment variables** are sent to the server inside the encrypted SSH channel, but they are stored unencrypted locally, may be logged or visible to other users on the server, and are only accepted for names allowed by the server's `AcceptEnv`. Names must be POSIX identifiers (at most 32 variables); values may not contain NUL or newlines. Do not put secrets in them.
- **Compression** is off by default. Compressing before encryption can, in theory, leak information about the data through ciphertext length when attacker-controlled and secret data share a stream; enable it only on slow links where it helps.
- Profiles, snippets and forwarding rules are included in `.sshx` backups. Encrypt the backup if they are private.

---

## 10. Connections, Host Keys and Terminal

- **Host keys** are compared with the ones saved in the local database for the exact `host:port`. An unknown key needs the user's decision, a changed key ends the connection. If the records cannot be read, the connection fails instead of continuing unchecked.
- **A second key is not a changed key.** Terbax asks a known server for the type of key it already has, so a server that adds another key type does not show a false warning that teaches people to ignore real ones.
- **Time to check the fingerprint.** Waiting for the user's answer does not count toward the connection timeout.
- **SSH agent:** private keys stay in the agent, Terbax only asks it for signatures. The server learns the public keys that are offered until one is accepted, as with OpenSSH. The agent is never forwarded to a server.
- **Questions from the server** (keyboard-interactive) come from outside. The dialog always has the same title and names the host that asks, texts of the server are marked as such, cut to a sane length and freed of control characters. Answers are never saved or logged. A server that has a trusted host key can still ask for anything, so type only what belongs to that server. The answers are copied by `russh` and the UI toolkit, and these copies are not zeroized (section 6).
- **`ssh-rsa` (SHA-1) signatures** are still accepted from servers for compatibility with old systems. Prefer Ed25519 host keys.
- **Pasting** in bracketed mode removes `ESC`, `Ctrl+C` and the 8-bit `CSI` character. Otherwise copied text could end the paste early and have its remainder run as a command. Programs without bracketed paste run pasted lines as typed, so check what you copy.
- **Mouse reports:** a program on the server that turns on mouse mode learns the cells you click, scroll and move over in its terminal, and nothing outside it. `Shift` keeps the mouse local. The mode ends when the connection does, so a new shell never receives clicks as typed text.
- **The database** is readable only by its owner on Unix (`0600`). It holds host names, user names, notes, snippets and environment variables without encryption.
- **Automatic reconnection** repeats only failures of the network: refused or lost connections, timeouts and name lookups. A rejected login or a changed host key ends it at once, and every attempt checks the host key again. Keys pressed while there is no connection are dropped, so they do not run in the new shell. After 20 failed attempts, or when a server keeps dropping new sessions, Terbax stops and waits for the user. The login data stays in memory for as long as the tab is open, as with a manual reconnect.
- **Keyboard shortcuts** never take `Ctrl+letter` or `Alt+key` from a focused terminal, and none of them works while a dialog waits for an answer. The focus of a delete confirmation starts on *Cancel*, and host key questions have no default button.
