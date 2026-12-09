# Plugging this into the MicroBin fork

Status: text pastes and attachments both go through `util::crypto`; `magic-crypt` is no longer a
dependency and no legacy cipher path remains. The browser side is next.

## 1. Storage format — markers in the existing fields

No schema change: `Pasta.content` and `Pasta.encrypted_key` are already `String`/`Option<String>`,
so they carry a three-character marker instead of new columns. A row without one is treated
as corrupt: there is no legacy cipher path any more.

Container (`MBX3`): `magic(4) kdf(1) cipher(1) m_kib(4) t(1) p(1) salt(16)`, then
`nonce(24 | 12) ciphertext tag(16)`. `cipher` is `1` (XChaCha20-Poly1305, written by Rust) or
`2` (AES-256-GCM, written by a browser: WebCrypto has no XChaCha and shipping no wasm is worth
more than one shared cipher). Both readers accept both.

| field | marker | holds |
|---|---|---|
| `content` | `v3:` | base64 of an `MBX3` blob, sealed with the paste's DEK |
| `encrypted_key` | `v3k:` | base64 of an `MBX3` blob: the DEK wrapped under the password (HKDF-SHA256 by default, Argon2id if the blob says so) |
| `encrypted_key` | `v3p:` | Argon2id PHC string — a verifier for read-only pastes, never a key |

Why markers instead of new columns: `db_json` and `db_sqlite` both persist `Pasta` by serde, so a
new field means a migration in two backends for a value that is derivable from the row. Markers are
ugly but they are one place (`util::crypto`) and they make mixed-version data explicit instead of
implicit. A later commit can move to real columns once the browser side is done and the old rows
are gone.

Password protection is now:

* **read-only** — body stays plaintext; `encrypted_key = v2p:…` guards edits/deletes.
* **private** — `dek = new_dek()`, `content = v3:…` sealed with it, `encrypted_key = v3k:…`. A
  password change rewraps the DEK and does not touch the body.
* **secret (client-side)** — the browser seals the body with a key it never sends (URL fragment);
  the server stores the `v3:` blob verbatim and adds no layer of its own.

## 2. Rust call sites

| current | replacement |
|---|---|
| `misc::encrypt/decrypt` in `create.rs`, `pasta.rs`, `edit.rs`, `remove.rs` | `crypto::seal_body` / `open_body` / `reseal_body` / `password_ok` |
| `decrypt(encrypted_key, pw) == id` as the password check | `crypto::password_ok` (Argon2id verifier, or an AEAD unwrap that authenticates) |
| `misc::encrypt_file` / `decrypt_file` | `crypto::seal_file_in_place` / `open_bytes` |

Fixes that came with it, because the old code could not be ported faithfully:

* `edit.rs` used to persist the **decrypted** body to the database after rendering the edit form
  (`update()` inside the "decrypt temporarily" block).
* Editing a private paste used to overwrite the body with **plaintext** while leaving
  `encrypt_server = true`, so the paste became unreadable. It now re-seals with the existing DEK.
* Read-only pastes used to get their body **encrypted** on edit, which made them unreadable,
  since read-only pastes are served without a password.
* `post_edit` now finds the paste with `iter().position()` instead of mutating through
  `pastas[i]` while `pastas.iter()` is live.

## 3. Browser side — link key, WebCrypto only

`secret` pastes carry the key in the URL fragment (`#k=<base64url(32 bytes)>`), which the browser
never sends to the server. `templates/assets/linkkey.js` (~120 lines, no dependencies, no wasm)
does the sealing with `crypto.subtle`:

* container `MBX3`, `kdf = 0` (key supplied out of band), `cipher = 2` (AES-256-GCM), 12-byte
  random nonce, header cost fields zeroed;
* plaintext `[0x00][payload]` — an id length of 0 means *unbound*. The browser cannot know the
  paste id before upload (`create.rs` assigns it), and it does not need to: the key is unique per
  paste, so a blob served at another paste's URL fails at the tag. Server-side pastes keep the id
  bound, which is what protects a *shared password* across pastes.
* create (`index.html`): seal, post, then `<redirect>#k=…`
* read (`upload.html`): parse the fragment, decrypt on load; a link without a fragment says so
  instead of showing a password box.

Consequences worth knowing: `aes-js` and `assets/aes.js` are gone; `auth_upload.html` lost its
client-side branch (secret pastes never hit `/auth`); and attachments on `secret` pastes are
refused until they are sealed with the same key, because storing them in the clear would be worse
than the missing feature.

The read page is fragment-aware: *Copy URL* appends `location.hash` at click time (a shared link
without it is undecryptable), while the self-link, *QR*, *Copy Redirect* and *Edit* affordances are
suppressed for link-key pastes — each of them would hand out or navigate to a URL without the key.
The raw link stays, labelled *Raw Ciphertext*, because it is the entry point for a CLI decryptor.

## 4. What this does not fix

* The operator still controls the JS that does the crypto; a CLI decryptor or the fragment-key
  mode is the only way out of that.
* Metadata (ids, sizes, timestamps, read counts) is untouched.
