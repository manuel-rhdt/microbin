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

## 3. Browser side (libsodium.js)

Same wire format, so nothing security-relevant is re-implemented:

```js
const key = sodium.crypto_pwhash(32, password, salt, 2, 64 * 1024 * 1024,
                                 sodium.crypto_pwhash_ALG_ARGON2ID13);
const ct  = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, blob, null, nonce, key);
```

`check_libsodium.py` proves a Rust-produced blob opens with exactly those calls. The private path derives its wrapping key with HKDF-SHA256 (~2 us) rather than Argon2id: the
deployment stance is a single trusted operator with strong passphrases, so memory-hardness buys
nothing here and 26 ms per open does not fit. The header records which KDF wrote a blob
(`1` = Argon2id, `2` = HKDF), so both open, and `wrap_field_kdf` can switch per paste without a
migration. The read-only verifier stays Argon2id — it is a stored hash, the one value that must
resist offline guessing no matter what.

Replace `padStart(32,"#")` (which makes `"abc"` and `"abc#####"` the same key and throws for any
password over 32 UTF-8 bytes) and drop the `"!0K"` tag, which is 3 bytes of known plaintext at a
fixed offset. Add CSP, SRI on the bundle and `Cache-Control: no-store`; without them the E2E
promise is one compromised response away from being void.

## 4. What this does not fix

* The operator still controls the JS that does the crypto; a CLI decryptor or the fragment-key
  mode is the only way out of that.
* Metadata (ids, sizes, timestamps, read counts) is untouched.
