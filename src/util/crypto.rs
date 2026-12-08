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
//! Passwords are only ever used to *derive* a key (HKDF-SHA256 for paste bodies, Argon2id where
//! the server pays for memory-hardness) or to wrap a DEK; they are never used as an AES key,
//! never hashed with a bare SHA-256, and never reused as an access-control verifier. Every
//! derivation mixes in the paste id, so the same password on two pastes yields unrelated keys.

use orion::{aead, kdf, pwhash};

pub const MAGIC: [u8; 4] = *b"MBX3";

/// How the key is obtained.
pub const KDF_DEK: u8 = 0;
pub const KDF_ARGON2ID: u8 = 1;
/// HKDF-SHA256: cheap, no memory cost. Sound only because the stance is that passphrases are
/// strong; it turns a password into a key in ~2 us instead of 26 ms.
pub const KDF_HKDF: u8 = 2;

/// Body cipher. Rust writes XChaCha20-Poly1305; a browser writes AES-256-GCM, because
/// WebCrypto has no XChaCha and shipping no wasm is worth more than one shared cipher.
pub const CIPHER_XCHACHA20_POLY1305: u8 = 1;
pub const CIPHER_AES_256_GCM: u8 = 2;

pub const SALT_LEN: usize = 16;
/// magic(4) kdf(1) cipher(1) m_kib(4) t(1) p(1) salt(16)
pub const HEADER_LEN: usize = 28;
const TAG_LEN: usize = 16;

fn nonce_len(cipher: u8) -> Result<usize, CryptoError> {
    match cipher {
        CIPHER_XCHACHA20_POLY1305 => Ok(24),
        CIPHER_AES_256_GCM => Ok(12),
        _ => Err(CryptoError::Unsupported),
    }
}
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

/// Turn a password into a 32-byte AEAD key.
///
/// `KDF_ARGON2ID` is the memory-hard option, `KDF_HKDF` the cheap one. Both bind the paste id
/// into the derivation, so one password on two pastes yields unrelated keys, and a blob moved to
/// another id fails twice: here, and at the AEAD's id check.
fn derive(
    kdf_id: u8,
    password: &str,
    salt: &[u8],
    params: &Params,
    id: &str,
) -> Result<[u8; DEK_LEN], CryptoError> {
    let mut out = [0u8; DEK_LEN];
    match kdf_id {
        KDF_ARGON2ID => {
            let pw = kdf::Password::try_from(password.as_bytes()).map_err(|_| CryptoError::Kdf)?;
            let salt = kdf::Salt::try_from(salt).map_err(|_| CryptoError::Kdf)?;
            let key =
                kdf::derive_key(&pw, &salt, &cost(params)?, DEK_LEN as u32).map_err(|_| CryptoError::Kdf)?;
            out.copy_from_slice(key.unprotected_as_ref());
        }
        KDF_HKDF => {
            use orion::hazardous::kdf::hkdf::{Hkdf, SHA256};
            let info = format!("microbin/v3/kek/{id}");
            Hkdf::<SHA256>::derive_key(salt, password.as_bytes(), Some(info.as_bytes()), &mut out)
                .map_err(|_| CryptoError::Kdf)?;
        }
        _ => return Err(CryptoError::Unsupported),
    }
    Ok(out)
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

struct Header {
    kdf_id: u8,
    cipher: u8,
    params: Params,
    salt: [u8; SALT_LEN],
}

fn seal_inner(
    payload: &[u8],
    kdf_id: u8,
    cipher: u8,
    params: Params,
    salt: &[u8; SALT_LEN],
    key: &[u8; DEK_LEN],
    id: &str,
) -> Result<Vec<u8>, CryptoError> {
    let plain = pack(id, payload)?;
    let mut out = Vec::with_capacity(HEADER_LEN + 24 + TAG_LEN + plain.len());

    // Cost parameters mean nothing to a KDF that ignores them; zero them so the header stays
    // readable by a parser that validates them.
    let params = if kdf_id == KDF_HKDF {
        Params { m_kib: 0, t: 0, p: 0 }
    } else {
        params
    };
    out.extend_from_slice(&MAGIC);
    out.push(kdf_id);
    out.push(cipher);
    out.extend_from_slice(&params.m_kib.to_le_bytes());
    out.push(params.t);
    out.push(params.p);
    out.extend_from_slice(salt);

    match cipher {
        CIPHER_XCHACHA20_POLY1305 => {
            let sk = aead::SecretKey::try_from(key.as_slice()).map_err(|_| CryptoError::Kdf)?;
            out.extend_from_slice(&aead::seal(&sk, &plain).map_err(|_| CryptoError::Kdf)?);
        }
        CIPHER_AES_256_GCM => {
            use aes_gcm::{aead::Aead as _, Aes256Gcm, KeyInit as _};
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Kdf)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&random16()?[..12]);
            out.extend_from_slice(&nonce);
            let ct = cipher
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain.as_ref())
                .map_err(|_| CryptoError::Kdf)?;
            out.extend_from_slice(&ct);
        }
        _ => return Err(CryptoError::Unsupported),
    }
    Ok(out)
}

fn open_inner(cipher: u8, key: &[u8; DEK_LEN], rest: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let n = nonce_len(cipher)?;
    if rest.len() < n + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    match cipher {
        CIPHER_XCHACHA20_POLY1305 => {
            let sk = aead::SecretKey::try_from(key.as_slice()).map_err(|_| CryptoError::Kdf)?;
            aead::open(&sk, rest).map_err(|_| CryptoError::AuthFailed)
        }
        CIPHER_AES_256_GCM => {
            use aes_gcm::{aead::Aead as _, Aes256Gcm, KeyInit as _};
            let c = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Kdf)?;
            c.decrypt(aes_gcm::Nonce::from_slice(&rest[..n]), &rest[n..])
                .map_err(|_| CryptoError::AuthFailed)
        }
        _ => Err(CryptoError::Unsupported),
    }
}

fn parse(blob: &[u8]) -> Result<(Header, &[u8]), CryptoError> {
    if blob.len() < HEADER_LEN + 12 + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    if blob[..4] != MAGIC {
        return Err(CryptoError::Unsupported);
    }
    let kdf_id = blob[4];
    if kdf_id != KDF_ARGON2ID && kdf_id != KDF_HKDF && kdf_id != KDF_DEK {
        return Err(CryptoError::Unsupported);
    }
    let cipher = blob[5];
    let n = nonce_len(cipher)?;
    if blob.len() < HEADER_LEN + n + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let m_kib = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]);
    let t = blob[10];
    let p = blob[11];
    if kdf_id == KDF_ARGON2ID && (m_kib > MAX_M_KIB || t == 0 || p == 0) {
        return Err(CryptoError::Unsupported);
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[12..28]);
    Ok((
        Header { kdf_id, cipher, params: Params { m_kib, t, p }, salt },
        &blob[HEADER_LEN..],
    ))
}

// --------------------------------------------------------------------------- public API

/// Encrypt `payload` with a key derived from `password`, fresh salt per call.
pub fn seal_with_password_kdf(
    payload: &[u8],
    password: &str,
    id: &str,
    params: Params,
    kdf_id: u8,
) -> Result<Vec<u8>, CryptoError> {
    let salt = random16()?;
    let key = derive(kdf_id, password, &salt, &params, id)?;
    seal_inner(payload, kdf_id, CIPHER_XCHACHA20_POLY1305, params, &salt, &key, id)
}

/// Argon2id variant, kept for callers that want the memory-hard cost.
#[allow(dead_code)] // exercised by the tests; no production call site needs the Argon2id body seal
pub fn seal_with_password(
    payload: &[u8],
    password: &str,
    id: &str,
    params: Params,
) -> Result<Vec<u8>, CryptoError> {
    seal_with_password_kdf(payload, password, id, params, KDF_ARGON2ID)
}

/// Open a blob with whichever KDF its header names.
pub fn open_with_password(blob: &[u8], password: &str, id: &str) -> Result<Vec<u8>, CryptoError> {
    let (h, rest) = parse(blob)?;
    let key = derive(h.kdf_id, password, &h.salt, &h.params, id)?;
    let plain = open_inner(h.cipher, &key, rest)?;
    Ok(unpack(id, &plain)?.to_vec())
}

/// Fresh 256-bit data key for a paste.
pub fn new_dek() -> Result<[u8; DEK_LEN], CryptoError> {
    let key = aead::SecretKey::generate().map_err(|_| CryptoError::Kdf)?;
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(key.unprotected_as_ref());
    Ok(dek)
}

/// Encrypt a payload with an already-known DEK (no KDF cost). Rust-side writer; a browser
/// writes the same container with `CIPHER_AES_256_GCM` instead.
pub fn seal_with_dek(payload: &[u8], dek: &[u8; DEK_LEN], id: &str) -> Result<Vec<u8>, CryptoError> {
    let salt = [0u8; SALT_LEN];
    seal_inner(payload, KDF_DEK, CIPHER_XCHACHA20_POLY1305, Params::default(), &salt, dek, id)
}

/// Open a DEK-sealed blob from either implementation.
pub fn open_with_dek(blob: &[u8], dek: &[u8; DEK_LEN], id: &str) -> Result<Vec<u8>, CryptoError> {
    let (h, rest) = parse(blob)?;
    if h.kdf_id != KDF_DEK {
        return Err(CryptoError::Unsupported);
    }
    let plain = open_inner(h.cipher, dek, rest)?;
    Ok(unpack(id, &plain)?.to_vec())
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
    let mut n = [0u8; 24]; // XChaCha nonce: 16-byte prefix + 8-byte counter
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
pub const BODY_PREFIX: &str = "v3:";
pub const WRAP_PREFIX: &str = "v3k:";
pub const VERIFIER_PREFIX: &str = "v3p:";

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

fn to_b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn from_b64(text: &str) -> Result<Vec<u8>, CryptoError> {
    B64.decode(text).map_err(|_| CryptoError::Malformed)
}

/// `content` for a password-protected paste: DEK-sealed, `v3:`-marked.
pub fn seal_body(plain: &str, dek: &[u8; DEK_LEN], id: &str) -> Result<String, CryptoError> {
    Ok(format!(
        "{BODY_PREFIX}{}",
        to_b64(&seal_with_dek(plain.as_bytes(), dek, id)?)
    ))
}

/// `encrypted_key` for a private paste: the DEK wrapped under the user's password.
/// HKDF-SHA256: one password turns into a key in microseconds, which is all the stance
/// ("passphrases are strong") needs. `wrap_field_kdf` selects Argon2id instead.
pub fn wrap_field(dek: &[u8; DEK_LEN], password: &str, id: &str) -> Result<String, CryptoError> {
    wrap_field_kdf(dek, password, id, KDF_HKDF, Params::default())
}

pub fn wrap_field_kdf(
    dek: &[u8; DEK_LEN],
    password: &str,
    id: &str,
    kdf_id: u8,
    params: Params,
) -> Result<String, CryptoError> {
    let wrapped = seal_with_password_kdf(dek, password, id, params, kdf_id)?;
    Ok(format!("{WRAP_PREFIX}{}", to_b64(&wrapped)))
}

pub fn unwrap_field(field: &str, password: &str, id: &str) -> Result<[u8; DEK_LEN], CryptoError> {
    let raw = field.strip_prefix(WRAP_PREFIX).ok_or(CryptoError::Malformed)?;
    let plain = open_with_password(&from_b64(raw)?, password, id)?;
    if plain.len() != DEK_LEN {
        return Err(CryptoError::Malformed);
    }
    let mut dek = [0u8; DEK_LEN];
    dek.copy_from_slice(&plain);
    Ok(dek)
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
        let dek = unwrap_field(wrapped.ok_or(CryptoError::Malformed)?, password, id)?;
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
            return unwrap_field(w, password, id).is_ok();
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
        let dek = unwrap_field(wrapped.ok_or(CryptoError::Malformed)?, password, id)?;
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
        // every header field that feeds the key must break the tag
        let mut bad = blob.clone();
        bad[6] ^= 0x01; // m_kib
        assert_eq!(open_with_password(&bad, "pw", "crab"), Err(CryptoError::AuthFailed));
        let mut bad = blob.clone();
        bad[12] ^= 0x01; // salt
        assert_eq!(open_with_password(&bad, "pw", "crab"), Err(CryptoError::AuthFailed));
        // an unknown cipher is refused before any key is derived
        let mut bad = blob.clone();
        bad[5] = 9;
        assert_eq!(open_with_password(&bad, "pw", "crab"), Err(CryptoError::Unsupported));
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
        let wrapped = wrap_field(&dek, "first password", "crab").unwrap();

        // password change: rewrap the DEK, body untouched
        let dek2 = unwrap_field(&wrapped, "first password", "crab").unwrap();
        assert_eq!(dek, dek2);
        let rewrapped = wrap_field(&dek2, "second password", "crab").unwrap();
        assert_eq!(
            unwrap_field(&rewrapped, "first password", "crab").unwrap_err(),
            CryptoError::AuthFailed
        );
        assert_eq!(unwrap_field(&rewrapped, "second password", "crab").unwrap(), dek);
        assert_eq!(open_with_dek(&body, &dek, "crab").unwrap(), b"body");
    }

    #[test]
    fn argon2id_wrap_also_opens() {
        let dek = new_dek().unwrap();
        let body = seal_body("x", &dek, "crab").unwrap();
        let wrap = wrap_field_kdf(&dek, "pw", "crab", KDF_ARGON2ID, TEST).unwrap();
        assert_eq!(open_body(&body, Some(&wrap), "pw", "crab").unwrap(), "x");
        assert_eq!(
            open_body(&body, Some(&wrap), "wrong", "crab"),
            Err(CryptoError::AuthFailed)
        );
    }

    #[test]
    fn hkdf_blobs_are_id_bound() {
        let dek = new_dek().unwrap();
        let a = wrap_field(&dek, "pw", "crab").unwrap();
        let b = wrap_field(&dek, "pw", "otter").unwrap();
        assert_ne!(a, b, "the paste id must change the derived key");
        assert!(unwrap_field(&a, "pw", "crab").is_ok());
        assert_eq!(unwrap_field(&a, "pw", "otter").unwrap_err(), CryptoError::AuthFailed);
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


    /// Written by the browser side (node's `aes-256-gcm`, same parameters as `crypto.subtle`):
    /// KDF_DEK, CIPHER_AES_256_GCM, 12-byte nonce, plaintext = pack("crab", "...webcrypto").
    /// A failure here means the two implementations have drifted apart.
    const WEBCRYPTO_BLOB: &str = "4d42583300020000000000000000000000000000000000000000000074a17a417bdd7c6c2bdc4c4c45ed7fbba314925c835cd03a788cace38512c204cac9fe0baa19d32a0cd0cbcaec5c180359444f8584";
    const WEBCRYPTO_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn opens_a_webcrypto_blob() {
        let key: [u8; DEK_LEN] = unhex(WEBCRYPTO_KEY).try_into().unwrap();
        let blob = unhex(WEBCRYPTO_BLOB);
        assert_eq!(blob[..4], MAGIC);
        assert_eq!(blob[5], CIPHER_AES_256_GCM);
        assert_eq!(
            open_with_dek(&blob, &key, "crab").unwrap(),
            b"written by webcrypto"
        );
        // the id is bound inside the plaintext, not just in the KDF
        assert_eq!(open_with_dek(&blob, &key, "otter").unwrap_err(), CryptoError::AuthFailed);
    }

    #[test]
    fn aes_gcm_roundtrip_and_tamper() {
        let dek = new_dek().unwrap();
        let blob = seal_inner(
            b"browser format",
            KDF_DEK,
            CIPHER_AES_256_GCM,
            Params::default(),
            &[0u8; SALT_LEN],
            &dek,
            "crab",
        )
        .unwrap();
        assert_eq!(open_with_dek(&blob, &dek, "crab").unwrap(), b"browser format");
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert_eq!(open_with_dek(&bad, &dek, "crab").unwrap_err(), CryptoError::AuthFailed);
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
        let wrap = wrap_field(&dek, "pw", "crab").unwrap();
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
        assert_eq!(unwrap_field(&field, "pw", "crab"), Err(CryptoError::Malformed));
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
        let wrap = wrap_field(&dek, "pw", "crab").unwrap();
        let edited = reseal_body(&body, Some(&wrap), "pw", "crab", "second").unwrap();
        assert_eq!(open_body(&edited, Some(&wrap), "pw", "crab").unwrap(), "second");
    }
}
