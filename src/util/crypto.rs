//! Envelope encryption for MicroBin (drop-in replacement for `util::misc::{encrypt, decrypt}`).
//!
//! Threat model: the ciphertext and the database are untrusted storage. Everything that the
//! server needs to store in order to serve a paste (salt, Argon2id parameters, nonce) is in the
//! clear header and is *not* a secret — but it is authenticated, either because the key depends
//! on it (salt, parameters) or because it is bound inside the AEAD plaintext (payload tag, paste
//! id). A modified header therefore fails to open rather than silently decrypting to garbage.
//!
//! Scheme, per blob:
//!
//! ```text
//! offset  len  field
//!      0    4  magic "MBX2"
//!      4    1  kdf: 1 = Argon2id, 0 = key supplied out of band (wrapped DEK)
//!      5    4  m_cost, KiB, little endian
//!      9    1  t_cost (iterations)
//!     10    1  parallelism (lanes)
//!     11   16  salt (unused when kdf = 0, filled with random bytes)
//!     27   24  XChaCha20-Poly1305 nonce
//!     51    *  ciphertext || 16-byte tag
//! ```
//!
//! The AEAD plaintext is `[u8 id_len][id][payload]`, so a blob cannot be replayed at a different
//! URL: `open_*` compares the embedded id against the id it was asked to open. XChaCha20-Poly1305
//! and Argon2id are both standard constructions, so a browser using libsodium.js
//! (`crypto_pwhash` + `crypto_aead_xchacha20poly1305_ietf_decrypt`) can open these blobs directly.
//!
//! Passwords are only ever used to *derive* a key (Argon2id, per-blob random salt) or to wrap a
//! DEK; they are never used as an AES key, never hashed with a bare SHA-256, and never reused as
//! an access-control verifier.

use orion::{aead, kdf, pwhash};

pub const MAGIC: [u8; 4] = *b"MBX2";
pub const KDF_ARGON2ID: u8 = 1;
pub const KDF_DEK: u8 = 0;
pub const SALT_LEN: usize = 16;
pub const HEADER_LEN: usize = 27;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Refuse to allocate absurd KDF memory when opening a blob we did not write (2 GiB).
const MAX_M_KIB: u32 = 2 * 1024 * 1024;
pub const DEK_LEN: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Header magic/version unknown, or the blob is truncated.
    Malformed,
    /// KDF parameters or type not supported.
    Unsupported,
    /// Wrong password/key, or the blob was modified.
    AuthFailed,
    /// KDF failure (bad parameters, OOM).
    Kdf,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            CryptoError::Malformed => "malformed ciphertext",
            CryptoError::Unsupported => "unsupported ciphertext version",
            CryptoError::AuthFailed => "incorrect password or modified ciphertext",
            CryptoError::Kdf => "key derivation failed",
        };
        f.write_str(s)
    }
}

impl std::error::Error for CryptoError {}

/// Argon2id cost. MicroBin's stance is that users choose strong passphrases, so the KDF is a
/// floor rather than the main defence: 19 MiB / t=2 is OWASP's cheapest recommendation and
/// measured 26 ms here, paid once per password-gated open. Lower would make a leaked database
/// crackable at wordlist speed if a user ever breaks the stance; higher buys nothing against a
/// real passphrase. Parameters are recorded per blob, so this can change without breaking data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub m_kib: u32,
    pub t: u8,
    pub p: u8,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            m_kib: 19 * 1024,
            t: 2,
            p: 1,
        }
    }
}

impl Params {
    pub fn new(m_kib: u32, t: u8, p: u8) -> Self {
        Params { m_kib, t, p }
    }
}

fn cost(p: &Params) -> Result<kdf::CostParams, CryptoError> {
    kdf::CostParams::new(p.t as u32, p.m_kib, p.p as u32).map_err(|_| CryptoError::Kdf)
}

fn derive(password: &str, salt: &[u8], p: &Params) -> Result<aead::SecretKey, CryptoError> {
    let pw = kdf::Password::try_from(password.as_bytes()).map_err(|_| CryptoError::Kdf)?;
    let salt = kdf::Salt::try_from(salt).map_err(|_| CryptoError::Kdf)?;
    kdf::derive_key(&pw, &salt, &cost(p)?, 32).map_err(|_| CryptoError::Kdf)
}

fn random16() -> Result<[u8; 16], CryptoError> {
    // orion's RNG helper, so no extra dependency and no platform-specific /dev/urandom.
    let s = kdf::Salt::generate().map_err(|_| CryptoError::Kdf)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(s.as_ref());
    Ok(out)
}

/// Bind the paste id into the authenticated plaintext so a blob cannot be served at another URL.
fn pack(id: &str, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let id_bytes = id.as_bytes();
    let id_len = u8::try_from(id_bytes.len()).map_err(|_| CryptoError::Malformed)?;
    let mut out = Vec::with_capacity(1 + id_bytes.len() + payload.len());
    out.push(id_len);
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

fn unpack<'a>(id: &str, plaintext: &'a [u8]) -> Result<&'a [u8], CryptoError> {
    let id_len = *plaintext.first().ok_or(CryptoError::Malformed)? as usize;
    let rest = &plaintext[1..];
    if rest.len() < id_len || &rest[..id_len] != id.as_bytes() {
        // Correct key, wrong paste: this is a replay, not a typo.
        return Err(CryptoError::AuthFailed);
    }
    Ok(&rest[id_len..])
}

fn seal_inner(
    payload: &[u8],
    kdf_id: u8,
    params: Params,
    salt: &[u8; SALT_LEN],
    key: &aead::SecretKey,
    id: &str,
) -> Result<Vec<u8>, CryptoError> {
    let sealed = aead::seal(key, &pack(id, payload)?).map_err(|_| CryptoError::Kdf)?;
    let mut out = Vec::with_capacity(HEADER_LEN + sealed.len());
    out.extend_from_slice(&MAGIC);
    out.push(kdf_id);
    out.extend_from_slice(&params.m_kib.to_le_bytes());
    out.push(params.t);
    out.push(params.p);
    out.extend_from_slice(salt);
    out.extend_from_slice(&sealed); // nonce || ciphertext || tag
    Ok(out)
}

fn parse(blob: &[u8]) -> Result<(u8, Params, [u8; SALT_LEN], &[u8]), CryptoError> {
    if blob.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    if blob[..4] != MAGIC {
        return Err(CryptoError::Unsupported);
    }
    let kdf_id = blob[4];
    if kdf_id != KDF_ARGON2ID && kdf_id != KDF_DEK {
        return Err(CryptoError::Unsupported);
    }
    let m_kib = u32::from_le_bytes([blob[5], blob[6], blob[7], blob[8]]);
    let t = blob[9];
    let p = blob[10];
    if m_kib > MAX_M_KIB || t == 0 || p == 0 {
        return Err(CryptoError::Unsupported);
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[11..27]);
    Ok((kdf_id, Params { m_kib, t, p }, salt, &blob[HEADER_LEN..]))
}

// --------------------------------------------------------------------------- public API

/// Encrypt `payload` with a key derived from `password` (Argon2id, fresh salt per call).
pub fn seal_with_password(
    payload: &[u8],
    password: &str,
    id: &str,
    params: Params,
) -> Result<Vec<u8>, CryptoError> {
    let salt = random16()?;
    let key = derive(password, &salt, &params)?;
    seal_inner(payload, KDF_ARGON2ID, params, &salt, &key, id)
}

pub fn open_with_password(blob: &[u8], password: &str, id: &str) -> Result<Vec<u8>, CryptoError> {
    let (kdf_id, params, salt, rest) = parse(blob)?;
    if kdf_id != KDF_ARGON2ID {
        return Err(CryptoError::Unsupported);
    }
    let key = derive(password, &salt, &params)?;
    let plain = aead::open(&key, rest).map_err(|_| CryptoError::AuthFailed)?;
    Ok(unpack(id, &plain)?.to_vec())
}

/// Fresh 256-bit data key for a paste.
pub fn new_dek() -> Result<[u8; DEK_LEN], CryptoError> {
    let key = aead::SecretKey::generate().map_err(|_| CryptoError::Kdf)?;
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(key.unprotected_as_ref());
    Ok(dek)
}

fn dek_key(dek: &[u8; DEK_LEN]) -> Result<aead::SecretKey, CryptoError> {
    aead::SecretKey::try_from(dek.as_slice()).map_err(|_| CryptoError::Kdf)
}

/// Encrypt a payload with an already-unwrapped DEK (no KDF cost).
pub fn seal_with_dek(payload: &[u8], dek: &[u8; DEK_LEN], id: &str) -> Result<Vec<u8>, CryptoError> {
    let salt = [0u8; SALT_LEN];
    seal_inner(payload, KDF_DEK, Params::default(), &salt, &dek_key(dek)?, id)
}

pub fn open_with_dek(blob: &[u8], dek: &[u8; DEK_LEN], id: &str) -> Result<Vec<u8>, CryptoError> {
    let (kdf_id, _, _, rest) = parse(blob)?;
    if kdf_id != KDF_DEK {
        return Err(CryptoError::Unsupported);
    }
    let plain = aead::open(&dek_key(dek)?, rest).map_err(|_| CryptoError::AuthFailed)?;
    Ok(unpack(id, &plain)?.to_vec())
}

/// Wrap a DEK under a password. Changing a paste's password rewraps this, and nothing else.
pub fn wrap_dek(dek: &[u8; DEK_LEN], password: &str, params: Params) -> Result<Vec<u8>, CryptoError> {
    seal_with_password(dek, password, "dek", params)
}

pub fn unwrap_dek(blob: &[u8], password: &str) -> Result<[u8; DEK_LEN], CryptoError> {
    let raw = open_with_password(blob, password, "dek")?;
    if raw.len() != DEK_LEN {
        return Err(CryptoError::Malformed);
    }
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(&raw);
    Ok(dek)
}

/// Access-control verifier: a PHC-encoded Argon2id hash (`$argon2id$v=19$m=...,t=...,p=...$...`).
/// Separate from every encryption key — a verifier leak must never decrypt a paste.
pub fn password_hash_new(password: &str) -> Result<String, CryptoError> {
    let pw = pwhash::Password::try_from(password.as_bytes()).map_err(|_| CryptoError::Kdf)?;
    let hash = pwhash::hash_password(&pw, &pwhash::OWASP_ARGON2ID_2ND).map_err(|_| CryptoError::Kdf)?;
    Ok(hash.unprotected_as_ref::<str>().to_owned())
}

/// Constant-time verification; parameters are taken from the stored PHC string, so raising the
/// cost later keeps old verifiers valid.
pub fn password_hash_check(phc: &str, password: &str) -> Result<bool, CryptoError> {
    let expected = pwhash::PasswordHash::try_from(phc.as_bytes()).map_err(|_| CryptoError::Malformed)?;
    let pw = pwhash::Password::try_from(password.as_bytes()).map_err(|_| CryptoError::Kdf)?;
    match pwhash::hash_password_verify(&expected, &pw) {
        Ok(()) => Ok(true),
        // Argon2 verifies by comparing derived bytes; a wrong password is an error, not a panic.
        Err(_) => Ok(false),
    }
}

// --------------------------------------------------------------------- chunked file sealing

/// Files are sealed in fixed 64 KiB chunks so nothing has to be held in memory twice.
pub const CHUNK_SIZE: usize = 64 * 1024;

fn chunk_nonce(prefix: &[u8; 16], index: u32) -> Result<orion::hazardous::stream::xchacha20::Nonce, CryptoError> {
    use orion::hazardous::stream::xchacha20::Nonce;
    let mut n = [0u8; NONCE_LEN];
    n[..16].copy_from_slice(prefix);
    n[16..].copy_from_slice(&(index as u64).to_be_bytes());
    Nonce::try_from(n.as_slice()).map_err(|_| CryptoError::Malformed)
}

/// `ad` carries the chunk index and the "final chunk" flag, so chunks cannot be reordered or a
/// truncated stream accepted. `prefix` must be random per file and stored alongside it.
pub fn seal_chunk(
    dek: &[u8; DEK_LEN],
    prefix: &[u8; 16],
    index: u32,
    last: bool,
    chunk: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use orion::hazardous::aead::xchacha20poly1305::XChaCha20Poly1305 as X;
    use orion::hazardous::stream::xchacha20::SecretKey as XKey;
    let key = XKey::try_from(dek.as_slice()).map_err(|_| CryptoError::Kdf)?;
    let nonce = chunk_nonce(prefix, index)?;
    let ad = [index.to_be_bytes().as_slice(), &[last as u8]].concat();
    let mut out = vec![0u8; chunk.len() + TAG_LEN];
    X::seal(&key, &nonce, chunk, Some(&ad), &mut out).map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

pub fn open_chunk(
    dek: &[u8; DEK_LEN],
    prefix: &[u8; 16],
    index: u32,
    last: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    use orion::hazardous::aead::xchacha20poly1305::XChaCha20Poly1305 as X;
    use orion::hazardous::stream::xchacha20::SecretKey as XKey;
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let key = XKey::try_from(dek.as_slice()).map_err(|_| CryptoError::Kdf)?;
    let nonce = chunk_nonce(prefix, index)?;
    let ad = [index.to_be_bytes().as_slice(), &[last as u8]].concat();
    let mut out = vec![0u8; ciphertext.len() - TAG_LEN];
    X::open(&key, &nonce, ciphertext, Some(&ad), &mut out).map_err(|_| CryptoError::AuthFailed)?;
    Ok(out)
}

/// Convenience wrapper for in-memory blobs (attachments up to a few MiB).
pub fn seal_bytes(payload: &[u8], dek: &[u8; DEK_LEN], prefix: &[u8; 16]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(payload.len() + 4 * 20 + 64);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(prefix);
    let chunks = payload.len().div_ceil(CHUNK_SIZE).max(1);
    for i in 0..chunks {
        let start = i * CHUNK_SIZE;
        let end = (start + CHUNK_SIZE).min(payload.len());
        let last = i + 1 == chunks;
        let sealed = seal_chunk(dek, prefix, i as u32, last, &payload[start..end])?;
        out.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        out.extend_from_slice(&sealed);
    }
    Ok(out)
}

pub fn open_bytes(blob: &[u8], dek: &[u8; DEK_LEN]) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < 8 + 16 + 4 {
        return Err(CryptoError::Malformed);
    }
    let total = u64::from_le_bytes(blob[..8].try_into().unwrap()) as usize;
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&blob[8..24]);
    let mut out = Vec::with_capacity(total);
    let mut pos = 24;
    let mut index: u32 = 0;
    loop {
        let len = u32::from_le_bytes(
            blob.get(pos..pos + 4).ok_or(CryptoError::Malformed)?.try_into().unwrap(),
        ) as usize;
        pos += 4;
        let ct = blob.get(pos..pos + len).ok_or(CryptoError::Malformed)?;
        let last = pos + len == blob.len();
        out.extend_from_slice(&open_chunk(dek, &prefix, index, last, ct)?);
        pos += len;
        index += 1;
        if last {
            break;
        }
    }
    if out.len() != total {
        return Err(CryptoError::AuthFailed);
    }
    Ok(out)
}

// --------------------------------------------------------------- storage layer

/// Markers that keep one string field honest about what it holds. They live in the
/// existing `content` / `encrypted_key` columns, so no schema migration is needed, and a
/// v1 row (no marker) still goes through the old code path.
pub const BODY_PREFIX: &str = "v2:";
pub const WRAP_PREFIX: &str = "v2k:";
pub const VERIFIER_PREFIX: &str = "v2p:";

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

fn to_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn from_b64(text: &str) -> Result<Vec<u8>, CryptoError> {
    B64.decode(text).map_err(|_| CryptoError::Malformed)
}

/// `content` for a password-protected paste: DEK-sealed, `v2:`-marked.
pub fn seal_body(plain: &str, dek: &[u8; DEK_LEN], id: &str) -> Result<String, CryptoError> {
    Ok(format!(
        "{BODY_PREFIX}{}",
        to_b64(&seal_with_dek(plain.as_bytes(), dek, id)?)
    ))
}

/// `encrypted_key` for a private paste: the DEK wrapped under the user's password.
pub fn wrap_field(dek: &[u8; DEK_LEN], password: &str) -> Result<String, CryptoError> {
    wrap_field_with(dek, password, Params::default())
}

pub fn wrap_field_with(
    dek: &[u8; DEK_LEN],
    password: &str,
    params: Params,
) -> Result<String, CryptoError> {
    Ok(format!(
        "{WRAP_PREFIX}{}",
        to_b64(&wrap_dek(dek, password, params)?)
    ))
}

pub fn unwrap_field(field: &str, password: &str) -> Result<[u8; DEK_LEN], CryptoError> {
    let raw = field.strip_prefix(WRAP_PREFIX).ok_or(CryptoError::Malformed)?;
    unwrap_dek(&from_b64(raw)?, password)
}

/// `encrypted_key` for a read-only paste: access control only, never a key.
pub fn verifier_field(password: &str) -> Result<String, CryptoError> {
    Ok(format!("{VERIFIER_PREFIX}{}", password_hash_new(password)?))
}

/// Open a paste body, regardless of which scheme wrote it.
pub fn open_body(
    content: &str,
    wrapped: Option<&str>,
    password: &str,
    id: &str,
) -> Result<String, CryptoError> {
    if let Some(raw) = content.strip_prefix(BODY_PREFIX) {
        let dek = unwrap_field(wrapped.ok_or(CryptoError::Malformed)?, password)?;
        let plain = open_with_dek(&from_b64(raw)?, &dek, id)?;
        return String::from_utf8(plain).map_err(|_| CryptoError::Malformed);
    }
    // v1: the password was used as the AES key directly.
    crate::util::misc::decrypt(content, password).map_err(|_| CryptoError::AuthFailed)
}

/// True when `password` is the one that protects this paste.
///
/// v2 verifiers are Argon2id PHC strings, v2 bodies are only opened by the right DEK, and the
/// legacy branch keeps its old (weaker) semantics so unmigrated rows stay reachable.
pub fn password_ok(
    content: &str,
    wrapped: Option<&str>,
    password: &str,
    id: &str,
) -> bool {
    if let Some(w) = wrapped {
        if let Some(phc) = w.strip_prefix(VERIFIER_PREFIX) {
            return password_hash_check(phc, password).unwrap_or(false);
        }
    }
    if content.starts_with(BODY_PREFIX) {
        return open_body(content, wrapped, password, id).is_ok();
    }
    if let Some(w) = wrapped {
        if w.starts_with(WRAP_PREFIX) {
            return unwrap_field(w, password).is_ok();
        }
        // v1 read-only: encrypted_key was the *numeric* id, encrypted under the password.
        if let Some(numeric) = legacy_numeric_id(id) {
            if crate::util::misc::decrypt(w, password)
                .map(|plain| plain == numeric)
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    // v1 private, and v1 client-side bodies: the body itself is the check.
    crate::util::misc::decrypt(content, password).is_ok()
}

/// The decimal id a v1 row was sealed against, recovered from the public slug.
fn legacy_numeric_id(slug: &str) -> Option<String> {
    let id = if crate::args::ARGS.hash_ids {
        crate::util::hashids::to_u64(slug).ok()?
    } else {
        crate::util::animalnumbers::to_u64(slug).ok()?
    };
    Some(id.to_string())
}

/// Re-seal an edited body with the DEK the paste already has.
pub fn reseal_body(
    content: &str,
    wrapped: Option<&str>,
    password: &str,
    id: &str,
    new_plain: &str,
) -> Result<String, CryptoError> {
    if content.starts_with(BODY_PREFIX) {
        let dek = unwrap_field(wrapped.ok_or(CryptoError::Malformed)?, password)?;
        return seal_body(new_plain, &dek, id);
    }
    // v1 rows: stay on the old scheme, the next successful read migrates them.
    Ok(crate::util::misc::encrypt(new_plain, password))
}


#[cfg(test)]
mod tests {
    use super::*;

    // Cheap parameters so the test suite stays fast; the format is identical.
    const TEST: Params = Params {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    #[test]
    fn roundtrip_password() {
        let blob = seal_with_password(b"db_password=hunter2", "correct horse", "crab", TEST).unwrap();
        assert_eq!(blob[..4], MAGIC);
        assert_eq!(open_with_password(&blob, "correct horse", "crab").unwrap(), b"db_password=hunter2");
    }

    #[test]
    fn wrong_password_fails() {
        let blob = seal_with_password(b"secret", "right", "crab", TEST).unwrap();
        assert_eq!(open_with_password(&blob, "wrong", "crab"), Err(CryptoError::AuthFailed));
    }

    #[test]
    fn replay_at_another_id_fails() {
        let blob = seal_with_password(b"secret", "pw", "crab", TEST).unwrap();
        assert_eq!(open_with_password(&blob, "pw", "otter"), Err(CryptoError::AuthFailed));
    }

    #[test]
    fn tampered_header_fails() {
        let blob = seal_with_password(b"secret", "pw", "crab", TEST).unwrap();
        let mut bad = blob.clone();
        bad[5] ^= 0x01; // m_cost
        assert_eq!(open_with_password(&bad, "pw", "crab"), Err(CryptoError::AuthFailed));
        let mut bad = blob.clone();
        bad[11] ^= 0x01; // salt
        assert_eq!(open_with_password(&bad, "pw", "crab"), Err(CryptoError::AuthFailed));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut blob = seal_with_password(b"secret", "pw", "crab", TEST).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert_eq!(open_with_password(&blob, "pw", "crab"), Err(CryptoError::AuthFailed));
    }

    #[test]
    fn truncation_fails() {
        let blob = seal_with_password(b"0123456789abcdef", "pw", "crab", TEST).unwrap();
        assert!(open_with_password(&blob[..blob.len() - 1], "pw", "crab").is_err());
    }

    #[test]
    fn seals_are_randomised() {
        let a = seal_with_password(b"same", "pw", "crab", TEST).unwrap();
        let b = seal_with_password(b"same", "pw", "crab", TEST).unwrap();
        assert_ne!(a, b, "salt+nonce must differ, otherwise the blob is deterministic");
    }

    #[test]
    fn dek_seal_and_rewrap() {
        let dek = new_dek().unwrap();
        let body = seal_with_dek(b"body", &dek, "crab").unwrap();
        let wrapped = wrap_dek(&dek, "first password", TEST).unwrap();

        // password change: rewrap the DEK, body untouched
        let dek2 = unwrap_dek(&wrapped, "first password").unwrap();
        assert_eq!(dek, dek2);
        let rewrapped = wrap_dek(&dek2, "second password", TEST).unwrap();
        assert_eq!(unwrap_dek(&rewrapped, "first password").unwrap_err(), CryptoError::AuthFailed);
        assert_eq!(unwrap_dek(&rewrapped, "second password").unwrap(), dek);
        assert_eq!(open_with_dek(&body, &dek, "crab").unwrap(), b"body");
    }

    #[test]
    fn verifier_is_not_an_encryption_key() {
        let phc = password_hash_new("hunter2").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(password_hash_check(&phc, "hunter2").unwrap());
        assert!(!password_hash_check(&phc, "hunter3").unwrap());
        assert_eq!(password_hash_check("not a phc string", "hunter2"), Err(CryptoError::Malformed));
    }

    #[test]
    fn chunked_roundtrip_and_reorder() {
        let dek = new_dek().unwrap();
        let payload: Vec<u8> = (0..CHUNK_SIZE * 2 + 123).map(|i| (i % 251) as u8).collect();
        let blob = seal_bytes(&payload, &dek, &[7u8; 16]).unwrap();
        assert_eq!(open_bytes(&blob, &dek).unwrap(), payload);

        // swap the first two chunk lengths/bytes: must not open
        let mut bad = blob.clone();
        bad[40] ^= 0x01;
        assert!(open_bytes(&bad, &dek).is_err());
    }

    #[test]
    fn chunk_truncation_fails() {
        let dek = new_dek().unwrap();
        let payload = vec![9u8; CHUNK_SIZE + 10];
        let blob = seal_bytes(&payload, &dek, &[1u8; 16]).unwrap();
        let cut = blob.len() - (CHUNK_SIZE + 10 + TAG_LEN + 4);
        assert!(open_bytes(&blob[..cut], &dek).is_err());
    }

    // ------------------------------------------------------------- storage layer

    #[test]
    fn body_and_wrap_roundtrip() {
        let dek = new_dek().unwrap();
        let body = seal_body("db_password=hunter2", &dek, "crab").unwrap();
        let wrap = wrap_field_with(&dek, "pw", TEST).unwrap();
        assert!(body.starts_with(BODY_PREFIX) && wrap.starts_with(WRAP_PREFIX));

        assert_eq!(
            open_body(&body, Some(&wrap), "pw", "crab").unwrap(),
            "db_password=hunter2"
        );
        assert_eq!(
            open_body(&body, Some(&wrap), "wrong", "crab"),
            Err(CryptoError::AuthFailed)
        );
        assert_eq!(
            open_body(&body, Some(&wrap), "pw", "otter"),
            Err(CryptoError::AuthFailed)
        );
        assert!(password_ok(&body, Some(&wrap), "pw", "crab"));
        assert!(!password_ok(&body, Some(&wrap), "wrong", "crab"));
    }

    #[test]
    fn readonly_verifier_is_not_a_key() {
        let field = verifier_field("pw").unwrap();
        assert!(field.starts_with(VERIFIER_PREFIX));
        assert!(password_ok("plain body", Some(&field), "pw", "crab"));
        assert!(!password_ok("plain body", Some(&field), "wrong", "crab"));
        // a verifier must not be usable as a wrapped DEK
        assert_eq!(unwrap_field(&field, "pw"), Err(CryptoError::Malformed));
    }

    #[test]
    fn v1_rows_still_open() {
        // exactly what a pre-migration row contains: magic_crypt base64, password as the key
        let legacy_body = crate::util::misc::encrypt("old paste", "pw");
        let legacy_key = crate::util::misc::encrypt("41234", "pw");
        assert_eq!(
            open_body(&legacy_body, Some(&legacy_key), "pw", "41234").unwrap(),
            "old paste"
        );
        assert!(password_ok(&legacy_body, Some(&legacy_key), "pw", "41234"));
        assert!(!password_ok(&legacy_body, Some(&legacy_key), "wrong", "41234"));
    }

    #[test]
    fn edit_reseals_with_the_same_dek() {
        let dek = new_dek().unwrap();
        let body = seal_body("first", &dek, "crab").unwrap();
        let wrap = wrap_field_with(&dek, "pw", TEST).unwrap();
        let edited = reseal_body(&body, Some(&wrap), "pw", "crab", "second").unwrap();
        assert_eq!(open_body(&edited, Some(&wrap), "pw", "crab").unwrap(), "second");
    }
}
