# Plugging this into the MicroBin fork

Status: `util::crypto` is in the tree and **text pastes** go through it (commit 2). Attachments,
`archive.rs` and the browser side are still on v1 (`magic_crypt`) — commit 3 and 4.

## 1. Storage format — markers in the existing fields

No schema change: `Pasta.content` and `Pasta.encrypted_key` are already `String`/`Option<String>`,
so they carry a three-character marker and a v1 row (no marker) keeps the old code path.

| field | marker | holds |
|---|---|---|
| `content` | `v2:` | base64 of an `MBX2` blob, sealed with the paste's DEK |
| `encrypted_key` | `v2k:` | base64 of an `MBX2` blob: the DEK wrapped under the password |
| `encrypted_key` | `v2p:` | Argon2id PHC string — a verifier for read-only pastes, never a key |
| `encrypted_key` | none | v1: `magic_crypt(id, password)`, i.e. the id under the password key |
| `content` | none | v1: `magic_crypt(body, password)`, or client-side hex, or plaintext |

Why markers instead of new columns: `db_json` and `db_sqlite` both persist `Pasta` by serde, so a
new field means a migration in two backends for a value that is derivable from the row. Markers are
ugly but they are one place (`util::crypto`) and they make mixed-version data explicit instead of
implicit. A later commit can move to real columns once the browser side is done and the old rows
are gone.

Password protection is now:

* **read-only** — body stays plaintext; `encrypted_key = v2p:…` guards edits/deletes.
* **private** — `dek = new_dek()`, `content = v2:…` sealed with it, `encrypted_key = v2k:…`. A
  password change rewraps the DEK and does not touch the body.
* **secret (client-side)** — untouched in this commit: the browser still encrypts with
  `padStart(32,'#')` + AES-CTR and the server still adds its `magic_crypt` layer with the random
  key it was handed.

## 2. Rust call sites

| current | replacement |
|---|---|
| `misc::encrypt/decrypt` in `create.rs`, `pasta.rs`, `edit.rs`, `remove.rs` | `crypto::seal_body` / `open_body` / `reseal_body` / `password_ok` |
| `decrypt(encrypted_key, pw) == id` as the password check | `crypto::password_ok` (Argon2id verifier, or an AEAD unwrap that authenticates) |
| `misc::encrypt_file` / `decrypt_file` | still v1 — next commit switches to `seal_chunk`/`open_chunk` |

Fixes that came with it, because the old code could not be ported faithfully:

* `edit.rs` used to persist the **decrypted** body to the database after rendering the edit form
  (`update()` inside the "decrypt temporarily" block).
* Editing a private paste used to overwrite the body with **plaintext** while leaving
  `encrypt_server = true`, so the paste became unreadable. It now re-seals with the existing DEK.
* Read-only pastes used to get their body **encrypted** on edit, which made them unreadable,
  since read-only pastes are served without a password.
* `post_edit` now finds the paste with `iter().position()` instead of mutating through
  `pastas[i]` while `pastas.iter()` is live.

## 3. Migration of existing pastes

1. v1 rows still open (`crypto::open_body` falls through to `magic_crypt`); `password_ok` keeps
   the old comparison (`decrypt(encrypted_key, pw)` equals the **numeric** id, recovered from the
   slug with `legacy_numeric_id`).
2. On a successful legacy read, re-seal with `seal_body`/`wrap_field` and update the row. No
   offline job, no downtime.
3. Customer-facing client-side pastes cannot be re-sealed server-side (the server has no key):
   the browser decrypts and re-uploads as a DEK paste on first open. Until then they stay
   read-only.

## 4. Browser side (libsodium.js)

Same wire format, so nothing security-relevant is re-implemented:

```js
const key = sodium.crypto_pwhash(32, password, salt, 2, 64 * 1024 * 1024,
                                 sodium.crypto_pwhash_ALG_ARGON2ID13);
const ct  = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, blob, null, nonce, key);
```

`check_libsodium.py` proves a Rust-produced blob opens with exactly those calls. Argon2id default is 19 MiB / t=2 (OWASP's floor): 26 ms measured natively, and the stance is
that users pick strong passphrases, so the KDF is a floor rather than the main defence.

Replace `padStart(32,"#")` (which makes `"abc"` and `"abc#####"` the same key and throws for any
password over 32 UTF-8 bytes) and drop the `"!0K"` tag, which is 3 bytes of known plaintext at a
fixed offset. Add CSP, SRI on the bundle and `Cache-Control: no-store`; without them the E2E
promise is one compromised response away from being void.

## 5. What this does not fix

* The operator still controls the JS that does the crypto; a CLI decryptor or the fragment-key
  mode is the only way out of that.
* Metadata (ids, sizes, timestamps, read counts) is untouched.
