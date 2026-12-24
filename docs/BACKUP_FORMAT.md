# Terbax backup format (`.sshx`)

Terbax has no server, account or cloud sync. To move configuration between
devices you export a **`.sshx` backup file** on one device and restore it on
another. The whole pipeline is offline: nothing is fetched or sent over the
network at any point.

This document specifies **format version 1**. Implementation:
`crates/backup` (`format.rs`, `container.rs`, `export.rs`, `archive.rs`,
`restore.rs`).

---

## 1. Container

An `.sshx` file is a ZIP archive with a fixed layout. The ZIP container is an
implementation detail. Readers must not accept arbitrary ZIP files: every
rule below is enforced before any content is trusted.

| Rule | Detail |
|---|---|
| File extension | `.sshx` (case-insensitive). Other names are rejected before the file is read. |
| Magic | The file starts with `PK\x03\x04`. |
| First entry | `mimetype`, **stored** (not compressed), content exactly `application/vnd.terbax.sshx` with no trailing newline. |
| Manifest | `manifest.json` must be present. Writers place it second; readers accept it at any position after `mimetype`. |
| Compression | Only `Stored` and `Deflate`. Any other method is rejected. |
| ZIP encryption | Rejected. Confidentiality comes from the `TBX1` envelope (§4), never from ZIP's own encryption. |
| Symlinks | Rejected. |
| Timestamps | Writers use the fixed DOS epoch (1980-01-01) so exports do not leak creation times through entry metadata. |
| Permissions | Writers set `0600` on entries. The backup file itself is created with mode `0600` (Unix). |

### 1.1 Entry names

Entry paths must pass all of these checks. This is how ZIP path traversal
("zip-slip") is prevented. Entries are never extracted to disk. They are read
into memory and dispatched by exact name, but the names are validated anyway.

- not empty, at most 200 bytes;
- relative: no leading `/`, no drive letter (`:` is rejected), no `\`;
- only `[A-Za-z0-9._-]` and `/` separators;
- no empty, `.` or `..` components;
- no duplicate names (exact duplicates are rejected).

### 1.2 Logical layout (plaintext archive)

```
mimetype                    application/vnd.terbax.sshx (stored, first)
manifest.json               format/version metadata, entry list + SHA-256
hosts.json                  saved servers
groups.json                 server groups
preferences.json            application settings
keys/index.json             SSH key metadata (public keys, fingerprints)
keys/private/0001.key       OpenSSH private key (only with explicit consent; encrypted archives only)
metadata/known_hosts.json   trusted host keys
extensions/profiles.json    per-host connection profiles (forward-compatible v1 extension)
extensions/snippets.json    reusable command snippets (forward-compatible v1 extension)
extensions/...              reserved for future, optional data (ignored by v1 readers)
```

Every data entry is optional. A "selected servers" export contains only
`hosts.json` and whatever groups and keys those servers reference. Any other
entry name is rejected as `InvalidArchive`, except names under `extensions/`,
which v1 readers ignore with a warning.

### 1.3 Encrypted layout

A password-protected backup wraps the **entire plaintext archive above** as an
encrypted payload inside a minimal outer archive:

```
mimetype         application/vnd.terbax.sshx (stored, first)
manifest.json    outer manifest: version + encryption descriptor, no content summary
payload.enc      TBX1 envelope (§4) whose plaintext is an inner .sshx ZIP
```

The outer manifest deliberately omits `contents`, so the number of servers,
keys and so on is not visible without the password. The inner archive must
itself be unencrypted: nested encryption is rejected.

---

## 2. `manifest.json`

```json
{
  "format": "terbax-sshx",
  "format_version": 1,
  "min_reader_version": 1,
  "created_at": 1797189991,
  "generator": "Terbax 0.1.0",
  "encrypted": false,
  "contents": {
    "kind": "full",
    "hosts": 4,
    "groups": 2,
    "keys": 1,
    "private_keys": 0,
    "known_hosts": 1,
    "preferences": true,
    "profiles": 1,
    "snippets": 2
  },
  "entries": [
    { "path": "hosts.json", "size": 1673,
      "sha256": "318a3a0bd6ee0a802258824352755cee0f7d158ffbd6764b8f6c824d9635652d" },
    { "path": "groups.json", "size": 265,
      "sha256": "3a010e4fa0e9dfededca0efb4ea476936367b19371199d355f5e453425d8f147" }
  ]
}
```

| Field | Meaning |
|---|---|
| `format` | Always `terbax-sshx`. Anything else means "not a Terbax backup" (`NotABackup`). |
| `format_version` | Version of the format the writer produced. Must be ≥ `min_reader_version`. |
| `min_reader_version` | Oldest reader version that can safely read this file. A reader whose own version (currently `1`) is lower refuses the file with `UnsupportedVersion`. Writers bump this only for incompatible changes. |
| `created_at` | Unix seconds (informational). |
| `generator` | Free text, e.g. `Terbax 0.1.0` (informational). |
| `encrypted` | `true` if and only if `encryption` is present. A mismatch is rejected. |
| `encryption` | Encryption descriptor (§4), encrypted archives only. |
| `contents` | Summary shown in the preview. It is cross-checked against the decoded entries, and a mismatch is rejected. Omitted in the outer manifest of encrypted files. |
| `contents.kind` | `full`, `all_servers`, `selected_servers`, `groups`, `ssh_keys`, `settings`, `snippets` or `custom`. Unknown values decode as `unknown`. Informational only. |
| `entries` | Every file in the archive except `mimetype` and `manifest.json`, with exact byte `size` and lowercase hex `sha256`. The list must match the archive's files **exactly**: missing, extra or mismatched entries fail with `IntegrityCheckFailed`. In the outer manifest of an encrypted archive the only entry is `payload.enc`, whose integrity comes from the AEAD tag. |

### 2.1 Versioning and extensibility

- **Additive changes** need no version bump. Examples: new optional JSON fields
  or new files under `extensions/`. Readers ignore JSON fields they don't know.
- **Per-entry schema**: every JSON entry carries `"schema_version": 1`. A
  reader rejects entries whose schema version is newer than it understands.
- **Incompatible changes** raise `format_version` and `min_reader_version`.
  Old readers then refuse the file cleanly instead of misreading it.
- **Encryption changes** use `encryption.scheme_version` and the envelope's
  own version byte.

---

## 3. Data entries

All JSON is UTF-8. Text fields are validated on import: length limits, no
control characters, and the same domain validation as the app's own editors
(hostname, port, username and so on).

### 3.1 `hosts.json`

```json
{
  "schema_version": 1,
  "hosts": [
    {
      "id": "host-api",
      "name": "api-1",
      "hostname": "api.example.com",
      "port": 22,
      "username": "deploy",
      "auth_method": "public_key",
      "key_id": "key-laptop-ed25519",
      "group_id": "grp-prod",
      "notes": "",
      "tags": [],
      "favorite": false,
      "last_connected_at": null,
      "created_at": 1765000000,
      "updated_at": 1765000000
    }
  ]
}
```

`auth_method` is one of `password`, `public_key`, `agent` or
`keyboard_interactive`. **Server passwords are never exported.** Terbax never
stores them, so there is nothing to export. `key_id` and `group_id` refer to
entries in `keys/index.json` and `groups.json`. On import, references to items
that are not being restored are cleared, and the user is warned.

### 3.2 `groups.json`

```json
{ "schema_version": 1,
  "groups": [ { "id": "grp-prod", "name": "Production", "description": "", "created_at": 1 } ] }
```

### 3.3 `keys/index.json`

```json
{
  "schema_version": 1,
  "keys": [
    {
      "id": "key-laptop-ed25519",
      "name": "laptop-ed25519",
      "key_type": "ssh-ed25519",
      "fingerprint": "SHA256:wHspGi81yiipU0RxwHl7SufuIYEyqnilTrZVbJs/40Q",
      "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDMM1nQ5CgrMjW8JVy5fYpdx4NCVq8f5Um/LW7RURqfB me@laptop",
      "comment": "me@laptop",
      "key_bits": 256,
      "has_private_key": true,
      "passphrase_protected": false,
      "created_at": 1797189989,
      "private_key_file": "keys/private/0001.key"
    }
  ]
}
```

- `key_type` is one of `ssh-ed25519`, `ecdsa-sha2-nistp256`,
  `ecdsa-sha2-nistp384`, `ssh-rsa-2048` or `ssh-rsa-4096`.
- The importer parses `public_key` and recomputes its SHA-256 fingerprint,
  which must equal `fingerprint`.
- `has_private_key` describes the *source* device.
- `private_key_file` is present only when the private key was exported (§5).
  If it is absent, the restored key is marked as having no private key on this
  device.

### 3.4 `keys/private/NNNN.key`

These files are OpenSSH private keys
(`-----BEGIN OPENSSH PRIVATE KEY-----`), exactly as Terbax stores them in the
OS secret store. A key that had a passphrase keeps it: the file stays
encrypted with that key passphrase, in addition to the backup password.

Validation on import, without ever decrypting the key:

- the name matches `keys/private/<1–6 digits>.key`;
- size ≤ 64 KiB;
- it is referenced by exactly one key record, and files nobody references are
  rejected;
- it parses as an OpenSSH private key;
- its embedded public key's fingerprint equals the record's `fingerprint`;
- its encryption state equals the record's `passphrase_protected`.

### 3.5 `metadata/known_hosts.json`

```json
{ "schema_version": 1,
  "known_hosts": [ { "host_pattern": "api.example.com", "algorithm": "ssh-ed25519", "fingerprint": "SHA256:..." } ] }
```

`host_pattern` uses the same convention as Terbax's trust store: `hostname`
for port 22, `[hostname]:port` otherwise.

### 3.6 `preferences.json`

```json
{
  "schema_version": 1,
  "settings": {
    "theme": "dark",
    "terminal_font": "JetBrains Mono",
    "terminal_font_size": 15,
    "scrollback_limit": 5000,
    "default_port": 22,
    "default_connection_timeout": 15,
    "keepalive_interval_secs": 30,
    "confirm_before_close": true,
    "copy_on_select": false,
    "bell_enabled": false,
    "auto_reconnect": true,
    "shortcuts": { "search": "Mod+Shift+K", "new_server": "" }
  }
}
```

`theme` is `dark`, `light` or `system`. Values are range-checked by the same
validation used by the Settings page.

### 3.7 `extensions/profiles.json`

Optional v1-compatible extension entry storing per-host connection profiles
(timeouts, keepalive, preferred auth, terminal type, environment variables,
compression, saved port-forwarding rules, jump host chains, and `ProxyCommand`).
Older v1 readers ignore unknown entries under `extensions/` with a warning;
current readers validate and restore profiles atomically alongside hosts,
remapping `host_id` and `jump_host_ids` when hosts are imported under fresh IDs.

### 3.8 `extensions/snippets.json`

Optional v1-compatible extension entry storing saved command snippets (`id`,
`name`, `description`, `command`, `category`, `tags`, timestamps). Snippets
never store secrets and support `Skip`, `Overwrite`, and `Keep both` conflict
resolutions on restore.

### 3.9 Duplicate detection inside an archive

An archive is rejected with `DuplicateId` if it contains any of the following:

- two hosts with the same `id`;
- two groups with the same `id` or the same name;
- two keys with the same `id` or `fingerprint`;
- two known-host entries for the same `host_pattern` and `algorithm`;
- two connection profiles for the same `host_id`;
- two command snippets with the same `id`.

---

## 4. Encryption

Terbax uses only audited RustCrypto primitives through its `crypto` crate. No
custom cryptography is implemented.

| Component | Choice |
|---|---|
| AEAD | **XChaCha20-Poly1305**: 256-bit key, 192-bit nonce, 128-bit tag |
| KDF | **Argon2id v1.3** (`kdf_version` 19) |
| Default KDF cost | 64 MiB memory, 3 iterations, 1 lane |
| Salt | 32 bytes from the OS CSPRNG, fresh for every export |
| Nonce | 24 bytes from the OS CSPRNG, fresh for every export. A random 192-bit nonce cannot realistically repeat. |
| Password | At least 8 characters, not blank. It is entered twice; the two entries are compared in constant time before anything is written. |

### 4.1 `encryption` descriptor (outer manifest)

```json
"encryption": {
  "scheme_version": 1,
  "envelope": "TBX1",
  "cipher": "xchacha20-poly1305",
  "kdf": "argon2id",
  "kdf_version": 19,
  "kdf_memory_kib": 65536,
  "kdf_iterations": 3,
  "kdf_parallelism": 1,
  "salt_len": 32,
  "nonce_len": 24,
  "payload": "payload.enc"
}
```

Readers check that every field has a supported value. They also check that the
KDF parameters equal those in the envelope header, and that they are within
the reader's anti-DoS limits (memory ≤ 256 MiB, iterations ≤ 16,
lanes ≤ 8). All of this happens **before** running Argon2. A malicious file
therefore cannot make the importer allocate gigabytes or spin for minutes.

### 4.2 `payload.enc`: the `TBX1` envelope

```
offset  size  field
0       4     magic "TBX1"
4       1     envelope version = 1
5       1     cipher id: 1 = XChaCha20-Poly1305
6       1     kdf id:    1 = Argon2id v1.3
7       1     reserved = 0
8       4     Argon2 memory KiB   (u32, big-endian)
12      4     Argon2 iterations   (u32, big-endian)
16      4     Argon2 parallelism  (u32, big-endian)
20      32    salt
52      24    nonce
76      n+16  ciphertext ‖ Poly1305 tag
```

```
key        = Argon2id(password, salt, m, t, p) → 32 bytes
AAD        = header[0..76] ‖ "terbax.sshx.payload.v1\0" ‖ <exact bytes of the outer manifest.json>
ciphertext = XChaCha20-Poly1305-Encrypt(key, nonce, inner_zip, AAD)
```

Binding the header and the **outer manifest bytes** into the AAD means that
editing any of the following makes decryption fail:

- KDF parameters;
- cipher ids;
- the encryption descriptor;
- version numbers;
- `payload.enc` itself.

Size checks happen before decryption: `payload.enc` must be exactly the size
recorded in the manifest, and the envelope's declared length must match.

### 4.3 Wrong passwords and tampering

AEAD cannot tell a wrong password from a modified ciphertext. Both are
reported as `WrongPassword`: "incorrect password, or the encrypted backup has
been modified". The derived key and plaintext buffers are zeroized after use.
No partial plaintext is ever exposed, because decryption is all-or-nothing.

---

## 5. Private key policy

Private keys must never be included without explicit consent. The exporter
enforces this in code, not only in the UI:

1. The default for every export preset is `PrivateKeyPolicy::Exclude`.
2. Including keys requires an explicit
   `PrivateKeyExportConfirmation::ExplicitlyConfirmed` value. In the UI that
   is a separate "I understand…" checkbox, shown only after "Include private
   SSH keys" is ticked, and reset after each export. If it is missing, the
   export fails with `PrivateKeyConsentRequired`.
3. Private keys can **only** be written into an **encrypted** backup.
   Otherwise the export fails with `PrivateKeysRequireEncryption`.
4. Before writing, each key's PEM is re-read from the OS secret store and
   checked against the stored fingerprint.
5. On import, the restore of private keys is a separate opt-in. The keys are
   written to the OS secret store, never to the database.

A backup made without private keys still carries the public key metadata.
The restored key then shows as "no private key on this device", and servers
that use it keep their reference.

---

## 6. Import pipeline

1. **File checks:** the extension must be `.sshx` and the size at most the
   archive limit. The file size is checked *before* the file is read.
2. **Container validation** (§1): magic, entry count, names, methods, the
   `mimetype` entry, per-entry and total decompressed sizes, manifest parse,
   format id, versions, the `entries` list and SHA-256 digests.
   Decompression is bounded: each entry is read through `take(limit + 1)`, so a
   ZIP bomb stops at the limit regardless of the sizes the file declares.
3. **Decryption** (encrypted files): password required → descriptor checks →
   AEAD open → the inner archive goes through step 2 again.
4. **JSON validation:** schema versions, field validation, referential checks,
   duplicate detection, summary cross-check.
5. **SSH key validation:** public key fingerprints, private key files (§3.4).
6. **Preview:** what will be imported, and every conflict with local data.
   Nothing has been written yet.
7. **Restore** (§7) of the user's selection.

### 6.1 Limits (defaults, `ArchiveLimits`)

| Limit | Default |
|---|---|
| Archive file size | 64 MiB |
| Total decompressed size | 128 MiB |
| Single entry, decompressed | 32 MiB |
| `manifest.json` | 1 MiB |
| Private key file | 64 KiB |
| Number of entries | 4096 |
| Argon2id memory / iterations / lanes | 256 MiB / 16 / 8 |

---

## 7. Conflicts and restore semantics

The preview lists every conflict between the archive and local data:

| Item | Conflict | Detected when |
|---|---|---|
| Server | Duplicate ID | A local server has the same `id`. Marked "already present" if all fields are identical. |
| Server | Duplicate server | A local server has the same hostname (case-insensitive, trimmed), port and username under a different `id`. |
| Group | Duplicate ID | A local group has the same `id`. |
| Group | Same name | A local group with a different `id` has the same name. Group names are unique, as in the database. |
| SSH key | Same key | A local key has the same fingerprint. |
| SSH key | ID clash | A local key has the same `id` but a different fingerprint. |
| Known host | Different fingerprint | A local entry for the same pattern and algorithm trusts a different fingerprint. |
| Settings | Differ | The archive's settings differ from the current ones. |

Each conflicting item gets one resolution:

- **Skip** (default): keep the local item and do not import this one. A
  skipped group or key still counts as present. Imported servers that
  reference it are linked to the local copy (the "Same name · merged" badge).
- **Overwrite:** replace the local item with the imported one, keeping the
  local `id` and creation time.
- **Keep both:** import under a fresh random `id`. Name clashes get an
  " (imported)" suffix. This is not offered where it would create an invalid
  state, such as two keys with the same fingerprint.

### 7.1 Safety guarantees

- **Nothing is overwritten without confirmation.** If the plan replaces any
  existing item (Overwrite, conflicting known-host fingerprints, or settings
  that differ), `restore` fails with `ConfirmationRequired(<list>)` unless the
  caller set `overwrite_confirmed`. The UI shows the list and an explicit
  "Overwrite & restore" button.
- **One transaction.** All database changes (groups, keys, hosts, known hosts,
  settings) are applied inside a single SQLite transaction. Any error commits
  nothing, and so does cancelling through the progress callback.
- **Private keys are compensated.** Private keys live in the OS secret store,
  which cannot join the SQLite transaction. They are written first, and the
  previous value (or its absence) is recorded for every account touched. If a
  later key write or the database transaction fails, every touched secret is
  restored to its previous state. In-memory copies are zeroized.
- **No partial restores.** A malformed archive, wrong password, invalid
  selection, unavailable secret store or failed write leaves the configuration
  exactly as it was. The UI reports "Nothing was changed: …".
- **Export never clobbers files.** Exports are written to a temporary file
  created with `O_EXCL` and mode `0600`, then renamed into place. An existing
  file is replaced only after the user confirms.

---

## 8. Compatibility notes for implementers

- Generate archives with any ZIP library, but follow §1 exactly:
  - `mimetype` first and stored;
  - the manifest second;
  - the manifest `entries` list must be complete and correct.
- The SHA-256 digests in `entries` are computed over the **uncompressed**
  entry bytes.
- To read an encrypted backup:
  1. Verify the outer container.
  2. Derive the key with the header's Argon2id parameters.
  3. Open `payload.enc` with AAD = header ‖ `terbax.sshx.payload.v1\0` ‖ the raw
     outer `manifest.json` bytes.
  4. Parse the plaintext as a complete, unencrypted `.sshx` archive.
