/* Link-key pastes: the key lives in the URL fragment and is never sent to the server.
 *
 * Container: MBX3 | kdf=0 (key supplied out of band) | cipher=2 (AES-256-GCM)
 *            m_kib(4)=0 t=0 p=0 | salt(16)=0 | nonce(12) | ciphertext | tag(16)
 * Plaintext: [0x00][payload]  — id length 0 means "unbound": the key is the capability,
 *            so a blob moved to another paste simply fails to decrypt.
 *
 * Uses only WebCrypto: no wasm, no vendored crypto library.
 */
(function (root) {
  "use strict";

  var MAGIC = [0x4d, 0x42, 0x58, 0x33]; // "MBX3"
  var KDF_DEK = 0;
  var CIPHER_AES_256_GCM = 2;
  var HEADER_LEN = 28;
  var NONCE_LEN = 12;

  function subtle() {
    var c = root.crypto || root.msCrypto;
    if (!c || !c.subtle) throw new Error("WebCrypto is unavailable");
    return c;
  }

  function toU8(bytes) {
    if (bytes instanceof Uint8Array) return bytes;
    var out = new Uint8Array(bytes.length);
    out.set(bytes);
    return out;
  }

  function b64encode(bytes) {
    var s = "";
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return root.btoa(s);
  }

  function b64decode(str) {
    var s = root.atob(str);
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  function b64urlEncode(bytes) {
    return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64urlDecode(str) {
    var s = str.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return b64decode(s);
  }

  function utf8(str) {
    return new root.TextEncoder().encode(str);
  }

  function concat(parts) {
    var len = 0;
    parts.forEach(function (p) {
      len += p.length;
    });
    var out = new Uint8Array(len);
    var off = 0;
    parts.forEach(function (p) {
      out.set(p, off);
      off += p.length;
    });
    return out;
  }

  function keyFromBytes(raw) {
    if (raw.length !== 32) throw new Error("link key must be 32 bytes");
    return subtle().subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
  }

  function newKey() {
    var raw = new Uint8Array(32);
    subtle().getRandomValues(raw);
    return raw;
  }

  function header() {
    var h = new Uint8Array(HEADER_LEN);
    h.set(MAGIC, 0);
    h[4] = KDF_DEK;
    h[5] = CIPHER_AES_256_GCM;
    // bytes 6..12 (m_kib, t, p) and 12..28 (salt) stay zero: nothing is derived
    return h;
  }

  /** Seal a string; resolves to the "v3:<base64>" form the server stores. */
  function sealText(text, key) {
    return keyFromBytes(key)
      .then(function (k) {
        var nonce = new Uint8Array(NONCE_LEN);
        subtle().getRandomValues(nonce);
        var body = concat([new Uint8Array([0]), utf8(text)]);
        return subtle().subtle
          .encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, k, body)
          .then(function (ct) {
            return "v3:" + b64encode(concat([header(), nonce, new Uint8Array(ct)]));
          });
      });
  }

  /** Open a "v3:<base64>" body with the fragment key. */
  function openText(stored, key) {
    var raw = String(stored).trim();
    if (raw.indexOf("v3:") !== 0) throw new Error("not a link-key body");
    var blob = b64decode(raw.slice(3));
    if (blob.length < HEADER_LEN + NONCE_LEN + 16) throw new Error("truncated body");
    for (var i = 0; i < 4; i++) {
      if (blob[i] !== MAGIC[i]) throw new Error("bad magic");
    }
    if (blob[4] !== KDF_DEK || blob[5] !== CIPHER_AES_256_GCM) {
      throw new Error("unsupported body");
    }
    var nonce = blob.slice(HEADER_LEN, HEADER_LEN + NONCE_LEN);
    var ct = blob.slice(HEADER_LEN + NONCE_LEN);
    return keyFromBytes(key)
      .then(function (k) {
        return subtle().subtle.decrypt(
          { name: "AES-GCM", iv: nonce, tagLength: 128 },
          k,
          ct
        );
      })
      .then(function (plain) {
        var p = new Uint8Array(plain);
        var idLen = p[0];
        if (idLen !== 0) throw new Error("unexpected binding");
        return new root.TextDecoder().decode(p.slice(1));
      });
  }

  /** The fragment part of the URL, e.g. "#k=…" -> 32-byte key, or null. */
  function keyFromFragment(hash) {
    var m = /(?:^#|&)k=([A-Za-z0-9_-]+)$/.exec(hash || "");
    if (!m) return null;
    var key = b64urlDecode(m[1]);
    return key.length === 32 ? key : null;
  }

  root.MicrobinLink = {
    newKey: newKey,
    sealText: sealText,
    openText: openText,
    keyFromFragment: keyFromFragment,
    b64urlEncode: b64urlEncode,
    b64urlDecode: b64urlDecode,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
