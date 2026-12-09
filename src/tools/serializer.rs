// SPDX-License-Identifier: Apache-2.0
//! Wire-format serialisation and the client/server encryption pipeline.
//!
//! ## Envelope versions
//!
//! Three request envelopes are on the wire. All are the same MessagePack map; v2 adds `v` and
//! `ctx` and changes what the AEAD tags cover; v3 replaces the X25519 key exchange with X-Wing
//! (X25519 + ML-KEM-768), so recorded traffic stays confidential even against an attacker who
//! later breaks elliptic curves.
//!
//! | | v1 (legacy) | v2 (pre-quantum) | v3 (current) |
//! |---|---|---|---|
//! | `v` field | absent | `2` | `3` |
//! | key exchange | X25519, `client_pk` | X25519, `client_pk` | X-Wing, `kem_ct` (1120 B) |
//! | wrap key | HKDF(ss, salt = pks) | same as v1 | HKDF(ss, salt = SHA-256(`kem_ct` \|\| server pk), `"alterion-wrap-v3"`) |
//! | `kx` tag covers | the wrapped key only | `key_id`, `client_pk`, `ts`, `ctx` | `key_id`, `kem_ct`, `ts`, `ctx` |
//! | `data` tag covers | the body only | `key_id`, `client_pk`, `kx`, `ts`, `ctx` | `key_id`, `kem_ct`, `kx`, `ts`, `ctx` |
//! | body key | `enc_key` directly | HKDF(`enc_key`, `"alterion-v2-request"`) | same as v2 |
//! | response key | `enc_key` directly | HKDF(`enc_key`, `"alterion-v2-response"`), AAD `"alterion-resp-v2"` | same as v2 |
//! | stream frame key | `enc_key` directly | response key, AAD `"alterion-stream-v2" || seq` | same as v2 |
//! | stream end | none | a final frame with `"fin": true` | same as v2 |
//!
//! v3 answers with a v2 response: only the key exchange was quantum-vulnerable. The AEAD and MAC
//! layers (AES-256-GCM, HMAC-SHA256, HKDF-SHA256) keep at least 128-bit security against
//! Grover's algorithm.
//!
//! In v1 nothing authenticates `ts`, so a captured static-key packet can be resent with a fresh
//! timestamp once the replay store has forgotten it. v2 closes that: the timestamp is under the
//! `kx` tag, so a rewritten `ts` fails before any key is touched. Request, response and stream
//! keys are distinct, so a response cannot be fed back as a request and a frame cannot stand in
//! for a whole response.
//!
//! The server decodes v3 and v2, and v1 while the `legacy_envelope` feature is on (default).
//! [`build_request_packet`] emits v3; [`build_request_packet_v2`] exists for clients that have
//! not moved yet, and the v1 encoder only behind the feature, for migration tests.
//!
//! ## Request pipeline (client to server)
//!
//! ```text
//! T (Serialize)
//!   -> serde_json::to_vec
//!   -> deflate compress
//!   -> msgpack encode (ByteBuf)
//!   -> AES-256-GCM encrypt  (request key, aad = envelope fields)
//!   -> KEM wrap enc_key     (X-Wing encapsulation + HKDF-SHA256 wrap key, aad = key_id|kem_ct|ts|ctx)
//!   -> Request { v: 3, data, kx, kem_ct, key_id, ts, ctx }
//!   -> msgpack encode
//! ```
//!
//! On the server side [`Interceptor`](crate::interceptor::Interceptor) calls
//! [`deserialize_packet`] -> X-Wing decapsulation -> [`derive_wrap_key_v3`] -> [`unwrap_session_key`] ->
//! [`open_request_data`] and injects [`DecryptedBody`](crate::interceptor::DecryptedBody).
//! Handlers then call [`decode_request_payload`] to finish the deserialisation.
//!
//! ## Response pipeline (server to client)
//!
//! ```text
//! raw JSON bytes
//!   -> deflate compress
//!   -> msgpack encode
//!   -> AES-256-GCM encrypt  (response key, aad = "alterion-resp-v2")
//!   -> HMAC-SHA256          (mac key, over aad || ciphertext)
//!   -> Response { v, payload, hmac }
//!   -> msgpack encode
//! ```
//!
//! Clients call [`decode_response_packet`], which verifies the HMAC before decrypting.
//!
//! ## Replay protection
//! Every [`Request`] carries a Unix timestamp (`ts`). [`deserialize_packet`] rejects packets whose
//! `ts` deviates more than [`REPLAY_WINDOW_SECS`] from the server clock. The interceptor's replay
//! store remembers each `kx` for [`REPLAY_STORE_TTL_SECS`], which is longer than the whole
//! acceptance span, so with a v2 envelope a packet is either inside the window and remembered, or
//! outside it and refused.
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_bytes::ByteBuf;
use flate2::write::DeflateEncoder;
use flate2::read::DeflateDecoder;
use flate2::Compression;
use std::io::{Write, Read};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;
use crate::tools::helper::hmac;
use crate::tools::crypt::{aes_encrypt_aad, aes_decrypt_aad};
#[cfg(feature = "legacy_envelope")]
use crate::tools::crypt::{aes_encrypt, aes_decrypt};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use rand_core::{RngCore, OsRng};

/// Maximum acceptable timestamp skew (seconds) between client and server for replay protection.
pub const REPLAY_WINDOW_SECS: i64 = 30;

/// How long the replay store remembers a `kx`. Must exceed the full acceptance span
/// (`2 * REPLAY_WINDOW_SECS + 1`), otherwise a packet captured at one edge of the window is
/// forgotten while still acceptable at the other.
pub const REPLAY_STORE_TTL_SECS: u64 = (2 * REPLAY_WINDOW_SECS as u64) + 30;

/// Default cap on decompressed payload size used by [`decode_request_payload`] and [`decode_response_packet`].
/// The [`crate::interceptor::Interceptor`] exposes `max_decompressed_bytes` so operators can set
/// a higher (or lower) limit per deployment without recompiling.
pub const MAX_DECOMPRESSED_SIZE: usize = 10 * 1024 * 1024; // 10 MiB

/// The pre-quantum authenticated envelope: X25519 key exchange. Still accepted during the
/// migration unless the interceptor's `require_post_quantum` is on.
pub const ENVELOPE_V2: u8 = 2;
/// The envelope version this crate emits: X-Wing (X25519 + ML-KEM-768) key exchange.
pub const ENVELOPE_V3: u8 = 3;
/// Marker for a packet with no `v` field.
pub const ENVELOPE_LEGACY: u8 = 0;
pub use super::v4::ENVELOPE_V4;

const LABEL_REQUEST:      &[u8] = b"alterion-v2-request";
const LABEL_RESPONSE:     &[u8] = b"alterion-v2-response";
const LABEL_RESPONSE_MAC: &[u8] = b"alterion-v2-response-mac";
const AAD_KX:             &[u8] = b"alterion-kx-v2";
const AAD_REQUEST:        &[u8] = b"alterion-req-v2";
/// Associated data of a single (non-stream) v2 response.
pub const RESPONSE_AAD:   &[u8] = b"alterion-resp-v2";
const AAD_STREAM:         &[u8] = b"alterion-stream-v2";
const AAD_KX_V3:          &[u8] = b"alterion-kx-v3";
const AAD_REQUEST_V3:     &[u8] = b"alterion-req-v3";
const WRAP_INFO_V3:       &[u8] = b"alterion-wrap-v3";
const AAD_HEADERS_V3:     &[u8] = b"alterion-hdr-v3";

/// Most sealed headers one packet may carry, and the largest sealed `hdr` field in bytes.
pub const MAX_SEALED_HEADERS: usize = 16;
pub const MAX_SEALED_HEADER_BYTES: usize = 16 * 1024;

/// Associated data of the sealed header block. Bound to `kx`, which is unique to the packet and
/// itself bound to the key id, key exchange, timestamp and context, so a header block cannot be
/// moved to another packet.
pub fn headers_aad_v3(kx: &[u8]) -> Vec<u8> {
    let mut out = AAD_HEADERS_V3.to_vec();
    put_len_prefixed(&mut out, kx);
    out
}

fn seal_headers(headers: &[(&str, &str)], req_key: &[u8; 32], kx: &[u8]) -> Result<Vec<u8>, SerializerError> {
    if headers.is_empty() {
        return Ok(Vec::new());
    }
    if headers.len() > MAX_SEALED_HEADERS {
        return Err(SerializerError::Serialize("too many sealed headers".into()));
    }
    let mut map = std::collections::BTreeMap::new();
    for (name, value) in headers {
        if name.is_empty() || map.insert(name.to_ascii_lowercase(), (*value).to_owned()).is_some() {
            return Err(SerializerError::Serialize("empty or repeated sealed header name".into()));
        }
    }
    let plain = Zeroizing::new(serialize(&map)?);
    let sealed = aes_encrypt_aad(&plain, req_key, &headers_aad_v3(kx))
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    if sealed.len() > MAX_SEALED_HEADER_BYTES {
        return Err(SerializerError::Serialize("sealed headers too large".into()));
    }
    Ok(sealed)
}

/// Server side: opens the sealed header block of a v3 packet with the session key from
/// [`unwrap_session_key`]. Returns `(lower-case name, value)` pairs; empty when the packet has
/// none. A block on any other envelope version, a bad tag, an oversized block or a name that is
/// not lower case is an authentication failure.
pub fn open_request_headers(packet: &Request, enc_key: &[u8; 32]) -> Result<Vec<(String, String)>, SerializerError> {
    if packet.hdr.is_empty() {
        return Ok(Vec::new());
    }
    if !matches!(packet.v, ENVELOPE_V3 | ENVELOPE_V4) || packet.hdr.len() > MAX_SEALED_HEADER_BYTES {
        return Err(SerializerError::Authentication);
    }
    let plain = if packet.v == ENVELOPE_V4 {
        super::v4::open_request_headers_v4(packet, enc_key).map_err(|_| SerializerError::Authentication)?
    } else {
        let req_key = derive_request_key(enc_key);
        Zeroizing::new(
            aes_decrypt_aad(&packet.hdr, &req_key, &headers_aad_v3(&packet.kx)).map_err(|_| SerializerError::Authentication)?,
        )
    };
    let map: std::collections::BTreeMap<String, String> =
        deserialize_exact(&plain).map_err(|_| SerializerError::Authentication)?;
    if map.len() > MAX_SEALED_HEADERS || map.keys().any(|k| k.is_empty() || k.chars().any(|c| c.is_ascii_uppercase())) {
        return Err(SerializerError::Authentication);
    }
    Ok(map.into_iter().collect())
}

/// Derives a 32-byte AES wrapping key from the ECDH shared secret via HKDF-SHA256,
/// binding both parties' public keys into the derivation via the salt.
///
/// Used server-side to unwrap the client's randomly-generated AES key from the `Request`.
pub fn derive_wrap_key(
    shared_secret: &[u8; 32],
    client_pk:     &[u8; 32],
    server_pk:     &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_pk);
    salt[32..].copy_from_slice(server_pk);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"alterion-wrap", key.as_mut()).expect("HKDF expand failed");
    key
}

/// v3 wrap key: HKDF-SHA256 over the X-Wing shared secret, salted with
/// `SHA-256(kem_ct || server_xwing_pk)` so the derivation is bound to this exact exchange.
///
/// The X-Wing combiner already binds `ct_X` and `pk_X`; the salt adds the ML-KEM halves, and
/// the `kx` tag additionally covers `kem_ct` (see [`kx_aad_v3`]).
pub fn derive_wrap_key_v3(
    shared_secret: &[u8; 32],
    kem_ct:        &[u8],
    server_pk:     &[u8],
) -> Zeroizing<[u8; 32]> {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(kem_ct);
    h.update(server_pk);
    let salt = h.finalize();
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(WRAP_INFO_V3, key.as_mut()).expect("HKDF expand failed");
    key
}

fn hkdf_label(master: &[u8; 32], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(label, key.as_mut()).expect("HKDF expand failed");
    key
}

/// v2 key schedule. All three are derived from the one `enc_key` the client wrapped in `kx`.
pub fn derive_request_key(master: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf_label(master, LABEL_REQUEST) }
pub fn derive_response_key(master: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf_label(master, LABEL_RESPONSE) }
pub fn derive_response_mac_key_v2(master: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf_label(master, LABEL_RESPONSE_MAC) }

/// v1 response MAC key: HKDF(enc_key, "alterion-response-mac"), no salt.
#[cfg(feature = "legacy_envelope")]
fn derive_response_mac_key_v1(enc_key: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf_label(enc_key, b"alterion-response-mac") }

pub(crate) fn put_len_prefixed(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// Associated data under which `kx` is sealed in v2. Covers everything an attacker could
/// otherwise rewrite on a captured packet, `ts` above all.
pub fn kx_aad(key_id: &str, client_pk: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    kx_aad_labelled(AAD_KX, key_id, client_pk, ts, ctx)
}

/// v3 counterpart of [`kx_aad`]: the key exchange bytes are the X-Wing ciphertext, and the
/// label differs so a v2 tag can never verify as v3 or the reverse.
pub fn kx_aad_v3(key_id: &str, kem_ct: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    kx_aad_labelled(AAD_KX_V3, key_id, kem_ct, ts, ctx)
}

pub(crate) fn kx_aad_labelled(label: &[u8], key_id: &str, client_pk: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    let mut out = label.to_vec();
    put_len_prefixed(&mut out, key_id.as_bytes());
    put_len_prefixed(&mut out, client_pk);
    out.extend_from_slice(&ts.to_be_bytes());
    put_len_prefixed(&mut out, ctx.as_bytes());
    out
}

/// Associated data under which `data` is sealed in v2. Includes `kx`, so a body and a wrapped
/// key from two different packets cannot be combined.
pub fn request_aad(key_id: &str, client_pk: &[u8], kx: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    request_aad_labelled(AAD_REQUEST, key_id, client_pk, kx, ts, ctx)
}

/// v3 counterpart of [`request_aad`], over the X-Wing ciphertext.
pub fn request_aad_v3(key_id: &str, kem_ct: &[u8], kx: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    request_aad_labelled(AAD_REQUEST_V3, key_id, kem_ct, kx, ts, ctx)
}

pub(crate) fn request_aad_labelled(label: &[u8], key_id: &str, client_pk: &[u8], kx: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    let mut out = label.to_vec();
    put_len_prefixed(&mut out, key_id.as_bytes());
    put_len_prefixed(&mut out, client_pk);
    put_len_prefixed(&mut out, kx);
    out.extend_from_slice(&ts.to_be_bytes());
    put_len_prefixed(&mut out, ctx.as_bytes());
    out
}

/// Associated data of stream frame number `seq` (counting from 1).
pub fn stream_frame_aad(seq: u64) -> Vec<u8> {
    let mut out = AAD_STREAM.to_vec();
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

/// Outgoing encrypted request packet produced by [`build_request_packet`].
///
/// `data` holds the AES-256-GCM ciphertext. `kx` is the session key material encrypted under the
/// key-exchange-derived wrap key; the server recovers it to decrypt `data`.
///
/// - v3: `kem_ct` is the X-Wing ciphertext (1120 bytes) and `client_pk` is empty.
/// - v2 and legacy: `client_pk` is the ephemeral X25519 public key and `kem_ct` is empty.
///
/// `v` is [`ENVELOPE_V3`], [`ENVELOPE_V2`], or absent on a legacy packet. `ctx` is an optional
/// request context (`"METHOD /path"`) the server compares against the request it actually
/// arrived on; empty means unbound.
///
/// Empty `client_pk` / `kem_ct` are not serialised, so a v2 packet is byte-identical to what
/// 1.x emitted.
///
/// Unknown fields are refused. Tolerating them made the envelope malleable: corrupting the
/// NAME of an optional field (`ctx` into `ctz`) turned it into an ignored unknown field, the
/// real one took its default, and a different byte string parsed to the same packet.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub data:      ByteBuf,
    pub kx:        ByteBuf,
    #[serde(default, skip_serializing_if = "is_empty_buf")]
    pub client_pk: ByteBuf,
    pub key_id:    String,
    pub ts:        i64,
    #[serde(default)]
    pub v:         u8,
    #[serde(default)]
    pub ctx:       String,
    #[serde(default, skip_serializing_if = "is_empty_buf")]
    pub kem_ct:    ByteBuf,
    /// Sealed request headers (v3 only, optional): a MessagePack map of lower-case header name
    /// to value, sealed under the request key with associated data
    /// `"alterion-hdr-v3" || lp(kx)`. Carries credentials that would otherwise travel as plain
    /// HTTP headers, where whoever terminates TLS can read them and reuse them in a sealed
    /// request of their own. See [`build_request_packet_with_headers`].
    #[serde(default, skip_serializing_if = "is_empty_buf")]
    pub hdr:       ByteBuf,
}

fn is_empty_buf(b: &ByteBuf) -> bool { b.is_empty() }

/// Byte-exact legacy envelope, emitted only by [`build_request_packet_v1`].
#[cfg(feature = "legacy_envelope")]
#[derive(Serialize)]
struct RequestV1 {
    data:      ByteBuf,
    kx:        ByteBuf,
    client_pk: ByteBuf,
    key_id:    String,
    ts:        i64,
}

fn is_legacy(v: &u8) -> bool { *v == ENVELOPE_LEGACY }

/// Encrypted response packet produced by [`build_signed_response_raw`].
///
/// `payload` is the AES-256-GCM-encrypted response body. `hmac` is HMAC-SHA256 over the
/// ciphertext (v2: over `aad || ciphertext`), keyed with a mac key derived from `enc_key`, and
/// verified by the client before decrypting via [`decode_response_packet`]. `v` is absent on a
/// legacy response so old clients see exactly the bytes they always did.
#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    pub payload: ByteBuf,
    pub hmac:    ByteBuf,
    #[serde(default, skip_serializing_if = "is_legacy")]
    pub v:       u8,
}

#[derive(Debug, thiserror::Error)]
pub enum SerializerError {
    #[error("serialize error: {0}")]
    Serialize(String),
    #[error("deserialize error: {0}")]
    Deserialize(String),
    #[error("compress error: {0}")]
    Compress(String),
    #[error("decompress error: {0}")]
    Decompress(String),
    #[error("decompressed payload exceeds size limit")]
    TooLarge,
    /// The packet parsed but its timestamp is outside the window. Carries no skew on purpose.
    #[error("timestamp out of window")]
    TimestampOutOfWindow,
    #[error("unsupported envelope version")]
    UnsupportedVersion(u8),
    /// The bytes ARE a packet, but its key exchange fields do not match its version (wrong
    /// length, both kinds present, or none). Distinct from `Deserialize` so it is refused like
    /// any other bad packet and never mistaken for a plaintext body.
    #[error("malformed key exchange fields")]
    Malformed,
    /// Any key unwrap, tag or MAC failure. Deliberately one variant for every stage.
    #[error("authentication failed")]
    Authentication,
}

impl From<SerializerError> for actix_web::Error {
    fn from(e: SerializerError) -> Self {
        tracing::debug!(error = %e, "alterion-encrypt: serializer error");
        actix_web::error::ErrorInternalServerError("request processing failed")
    }
}

/// Encodes a value to MessagePack bytes using named fields.
pub fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>, SerializerError> {
    rmp_serde::to_vec_named(value)
        .map_err(|e| SerializerError::Serialize(e.to_string()))
}

/// Decodes MessagePack bytes into the target type.
pub fn deserialize<T: DeserializeOwned>(data: &[u8]) -> Result<T, SerializerError> {
    rmp_serde::from_slice(data)
        .map_err(|e| SerializerError::Deserialize(e.to_string()))
}

/// Like [`deserialize`] but refuses trailing bytes. Envelopes are decoded with this so a
/// packet is exactly one MessagePack value and nothing else; fields with defaults could
/// otherwise be silently shed by a damaged map header.
pub(crate) fn deserialize_exact<T: DeserializeOwned>(data: &[u8]) -> Result<T, SerializerError> {
    let mut de = rmp_serde::Deserializer::new(std::io::Cursor::new(data));
    let value = T::deserialize(&mut de)
        .map_err(|e| SerializerError::Deserialize(e.to_string()))?;
    if de.position() != data.len() as u64 {
        return Err(SerializerError::Deserialize("trailing bytes after packet".into()));
    }
    Ok(value)
}

/// True when `data` is a MessagePack MAP with string keys from the packet's field set, each
/// value of the exact type the specification gives it, and every length and integer in its
/// shortest encoding. Re-encoding the parsed value and comparing bytes checks the last part.
fn is_canonical_packet(data: &[u8]) -> bool {
    use rmpv::Value;
    let mut cursor = std::io::Cursor::new(data);
    let Ok(value) = rmpv::decode::read_value(&mut cursor) else { return false };
    if cursor.position() != data.len() as u64 {
        return false;
    }
    let Value::Map(entries) = &value else { return false };
    let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let Value::String(k) = k else { return false };
        let Some(k) = k.as_str() else { return false };
        let type_ok = match k {
            "data" | "kx" | "client_pk" | "kem_ct" | "hdr" => matches!(v, Value::Binary(_)),
            "key_id" | "ctx"                       => matches!(v, Value::String(s) if s.is_str()),
            "ts" | "v"                             => matches!(v, Value::Integer(_)),
            _                                      => false,
        };
        if !type_ok || seen.contains(&k) {
            return false;
        }
        seen.push(k);
    }
    let mut again = Vec::with_capacity(data.len());
    rmpv::encode::write_value(&mut again, &value).is_ok() && again == data
}

/// Deflate-compresses `data` and returns the compressed bytes.
pub fn compress(data: &[u8]) -> Result<Vec<u8>, SerializerError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data)
        .map_err(|e: std::io::Error| SerializerError::Compress(e.to_string()))?;
    encoder.finish()
        .map_err(|e: std::io::Error| SerializerError::Compress(e.to_string()))
}

/// Deflate-decompresses `data`, rejecting output that exceeds `max_size` bytes with
/// [`SerializerError::TooLarge`].
///
/// Pass [`MAX_DECOMPRESSED_SIZE`] for the standard limit, or a deployment-specific value
/// when called from the [`crate::interceptor::Interceptor`].
pub fn decompress(data: &[u8], max_size: usize) -> Result<Vec<u8>, SerializerError> {
    let mut decoder = DeflateDecoder::new(data);
    let mut out     = Vec::new();
    decoder
        .by_ref()
        .take((max_size as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e: std::io::Error| SerializerError::Decompress(e.to_string()))?;
    if out.len() > max_size {
        return Err(SerializerError::TooLarge);
    }
    Ok(out)
}

fn now_unix() -> Result<i64, SerializerError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| SerializerError::Serialize(format!("system clock error: {e}")))
        .map(|d| d.as_secs() as i64)
}

/// Deserialises and timestamp-validates a [`Request`].
///
/// Returns [`SerializerError::Deserialize`] when the bytes are not a packet at all,
/// [`SerializerError::UnsupportedVersion`] for a `v` this build does not know,
/// [`SerializerError::Malformed`] for a packet whose key exchange fields do not match its
/// version, and
/// [`SerializerError::TimestampOutOfWindow`] when `ts` deviates more than
/// [`REPLAY_WINDOW_SECS`] from the server clock. A legacy packet (`v` absent) is returned with
/// `v == ENVELOPE_LEGACY`; the caller decides whether to accept it.
/// Parses and shape-checks a request packet WITHOUT judging its timestamp: exact length, the
/// canonical encoding for v2 and v3, and exactly one kind of key exchange material per version.
/// [`deserialize_packet`] is this plus the timestamp window; use that on a server. This exists
/// for tools and tests that work on packets made at another time.
pub fn parse_packet(data: &[u8]) -> Result<Request, SerializerError> {
    let packet = deserialize_exact::<Request>(data)?;
    // serde accepts more than one byte string for the same packet: a positional array in place
    // of the map, a string where bytes are expected, a wider integer than needed. The tags
    // cover the VALUES, so none of that changes what the packet says, but it means the bytes on
    // the wire are not unique. Authenticated envelopes (v2, v3) must be in the one canonical
    // form; the legacy envelope is left alone because pre-1.5 clients are not being changed.
    if packet.v != ENVELOPE_LEGACY && !is_canonical_packet(data) {
        return Err(SerializerError::Malformed);
    }
    // Each version carries exactly one kind of key exchange material. A packet with both, or
    // the wrong one, is malformed rather than something to guess at.
    let well_formed = match packet.v {
        ENVELOPE_V3                    => packet.client_pk.is_empty() && packet.kem_ct.len() == alterion_ecdh::XWING_CT_LEN,
        ENVELOPE_V4                    => packet.client_pk.is_empty() && packet.kem_ct.len() == alterion_ecdh::CNSA_KEM_CT_LEN,
        ENVELOPE_V2 | ENVELOPE_LEGACY  => packet.kem_ct.is_empty() && packet.client_pk.len() == 32 && packet.hdr.is_empty(),
        other                          => return Err(SerializerError::UnsupportedVersion(other)),
    };
    if !well_formed {
        return Err(SerializerError::Malformed);
    }
    Ok(packet)
}

/// Server side: [`parse_packet`], then the timestamp window.
pub fn deserialize_packet(data: &[u8]) -> Result<Request, SerializerError> {
    let packet = parse_packet(data)?;
    // `ts` is attacker-chosen at this point: plain `-` and `abs()` overflow at the extremes
    // (a panic with overflow checks on, a wrapped value that PASSES the window without).
    let in_window = packet.ts
        .checked_sub(now_unix()?)
        .is_some_and(|skew| skew.unsigned_abs() <= REPLAY_WINDOW_SECS as u64);
    if !in_window {
        return Err(SerializerError::TimestampOutOfWindow);
    }
    Ok(packet)
}

/// Server side: recovers the client's `enc_key` from `kx` under the ECDH wrap key.
///
/// For a v3 packet the unwrap is bound to `key_id`, `kem_ct`, `ts` and `ctx`; for v2 to `key_id`,
/// `client_pk`, `ts` and `ctx`. Any of them
/// having been rewritten since the client sealed the packet fails here. Legacy packets are only
/// opened when the `legacy_envelope` feature is on.
pub fn unwrap_session_key(packet: &Request, wrap_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, SerializerError> {
    let bytes = match packet.v {
        ENVELOPE_V4 => super::v4::unwrap_session_key_v4(packet, wrap_key).map(|k| k.to_vec()).map_err(|_| crate::tools::crypt::CryptError::DecryptionError("authentication failed".into())),
        ENVELOPE_V3 => {
            let aad = kx_aad_v3(&packet.key_id, &packet.kem_ct, packet.ts, &packet.ctx);
            aes_decrypt_aad(&packet.kx, wrap_key, &aad)
        }
        ENVELOPE_V2 => {
            let aad = kx_aad(&packet.key_id, &packet.client_pk, packet.ts, &packet.ctx);
            aes_decrypt_aad(&packet.kx, wrap_key, &aad)
        }
        #[cfg(feature = "legacy_envelope")]
        ENVELOPE_LEGACY => aes_decrypt(&packet.kx, wrap_key),
        other => return Err(SerializerError::UnsupportedVersion(other)),
    }
    .map_err(|_| SerializerError::Authentication)?;
    let bytes = Zeroizing::new(bytes);
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(SerializerError::Authentication);
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Server side: decrypts `data` with the session key from [`unwrap_session_key`]. Returns the
/// plaintext the client packed (msgpack `ByteBuf` of deflate-compressed JSON).
pub fn open_request_data(packet: &Request, enc_key: &[u8; 32]) -> Result<Vec<u8>, SerializerError> {
    match packet.v {
        ENVELOPE_V4 => super::v4::open_request_data_v4(packet, enc_key).map_err(|_| crate::tools::crypt::CryptError::DecryptionError("authentication failed".into())),
        ENVELOPE_V3 => {
            let aad = request_aad_v3(&packet.key_id, &packet.kem_ct, &packet.kx, packet.ts, &packet.ctx);
            let req_key = derive_request_key(enc_key);
            aes_decrypt_aad(&packet.data, &req_key, &aad)
        }
        ENVELOPE_V2 => {
            let aad = request_aad(&packet.key_id, &packet.client_pk, &packet.kx, packet.ts, &packet.ctx);
            let req_key = derive_request_key(enc_key);
            aes_decrypt_aad(&packet.data, &req_key, &aad)
        }
        #[cfg(feature = "legacy_envelope")]
        ENVELOPE_LEGACY => aes_decrypt(&packet.data, enc_key),
        other => return Err(SerializerError::UnsupportedVersion(other)),
    }
    .map_err(|_| SerializerError::Authentication)
}

/// Decodes a request payload from AES-decrypted bytes:
/// msgpack decode -> deflate decompress -> JSON deserialise.
pub fn decode_request_payload<T: DeserializeOwned>(
    decrypted_data: &[u8],
) -> Result<T, SerializerError> {
    let compressed: ByteBuf = deserialize(decrypted_data)?;
    let json_bytes          = decompress(&compressed, MAX_DECOMPRESSED_SIZE)?;
    serde_json::from_slice(&json_bytes)
        .map_err(|e| SerializerError::Deserialize(e.to_string()))
}

/// Serialises `value` to JSON then passes it through `build_signed_response_raw`.
pub fn build_signed_response<T: Serialize>(
    value:   &T,
    enc_key: &[u8; 32],
) -> Result<Vec<u8>, SerializerError> {
    let json_bytes = serde_json::to_vec(value)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    build_signed_response_raw(&json_bytes, enc_key)
}

/// Builds a v2 signed response from raw JSON bytes:
/// deflate compress -> msgpack -> AES-256-GCM (response key, aad) -> HMAC-SHA256 -> `Response` -> msgpack.
pub fn build_signed_response_raw(
    json_bytes: &[u8],
    enc_key:    &[u8; 32],
) -> Result<Vec<u8>, SerializerError> {
    seal_v2(json_bytes, enc_key, RESPONSE_AAD)
}

/// Builds a response in the envelope version the request arrived with. The interceptor uses
/// this so a legacy client gets a legacy response and a v2 client a v2 one.
///
/// A v3 request is answered with a v2 response: v3 changes only the key exchange, and the
/// response path is symmetric (AES-256-GCM, HMAC-SHA256), which is already quantum-safe.
pub fn build_signed_response_versioned(
    json_bytes: &[u8],
    enc_key:    &[u8; 32],
    version:    u8,
) -> Result<Vec<u8>, SerializerError> {
    match version {
        ENVELOPE_V2 | ENVELOPE_V3 => seal_v2(json_bytes, enc_key, RESPONSE_AAD),
        ENVELOPE_V4 => super::v4::seal_v4(json_bytes, enc_key, super::v4::RESPONSE_AAD_V4),
        #[cfg(feature = "legacy_envelope")]
        ENVELOPE_LEGACY => build_signed_response_raw_v1(json_bytes, enc_key),
        other => Err(SerializerError::UnsupportedVersion(other)),
    }
}

/// One sealed stream frame (without the u32 length prefix) in the given envelope version.
/// `fin` marks the last frame of a v2 stream; a v2 client refuses a stream that ends without it.
pub fn build_stream_frame(
    seq:     u64,
    data:    &str,
    fin:     bool,
    enc_key: &[u8; 32],
    version: u8,
) -> Result<Vec<u8>, SerializerError> {
    let frame = if fin {
        serde_json::json!({ "seq": seq, "data": data, "fin": true })
    } else {
        serde_json::json!({ "seq": seq, "data": data })
    };
    let frame_bytes = serde_json::to_vec(&frame)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    match version {
        ENVELOPE_V2 | ENVELOPE_V3 => seal_v2(&frame_bytes, enc_key, &stream_frame_aad(seq)),
        ENVELOPE_V4 => super::v4::seal_v4(&frame_bytes, enc_key, &super::v4::stream_frame_aad_v4(seq)),
        #[cfg(feature = "legacy_envelope")]
        ENVELOPE_LEGACY => build_signed_response_raw_v1(&frame_bytes, enc_key),
        other => Err(SerializerError::UnsupportedVersion(other)),
    }
}

fn seal_v2(json_bytes: &[u8], master: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, SerializerError> {
    let compressed = compress(json_bytes)?;
    let msgpacked  = serialize(&ByteBuf::from(compressed))?;
    let resp_key   = derive_response_key(master);
    let encrypted  = aes_encrypt_aad(&msgpacked, &resp_key, aad)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let mac_key    = derive_response_mac_key_v2(master);
    let mut signed = aad.to_vec();
    signed.extend_from_slice(&encrypted);
    let sig        = hmac::sign(&signed, mac_key.as_ref());
    serialize(&Response {
        payload: ByteBuf::from(encrypted),
        hmac:    ByteBuf::from(sig),
        v:       ENVELOPE_V2,
    })
}

fn open_v2(data: &[u8], master: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, SerializerError> {
    let signed: Response = deserialize_exact(data)?;
    if signed.v != ENVELOPE_V2 {
        return Err(SerializerError::Authentication);
    }
    let mac_key = derive_response_mac_key_v2(master);
    let mut macd = aad.to_vec();
    macd.extend_from_slice(&signed.payload);
    if !hmac::verify(&macd, mac_key.as_ref(), &signed.hmac) {
        return Err(SerializerError::Authentication);
    }
    let resp_key  = derive_response_key(master);
    let decrypted = aes_decrypt_aad(&signed.payload, &resp_key, aad)
        .map_err(|_| SerializerError::Authentication)?;
    let compressed: ByteBuf = deserialize(&decrypted)?;
    decompress(&compressed, MAX_DECOMPRESSED_SIZE)
}

/// Legacy response: AES-GCM under `enc_key` directly, HMAC over the ciphertext, no `v` field.
#[cfg(feature = "legacy_envelope")]
pub fn build_signed_response_raw_v1(
    json_bytes: &[u8],
    enc_key:    &[u8; 32],
) -> Result<Vec<u8>, SerializerError> {
    let compressed = compress(json_bytes)?;
    let msgpacked  = serialize(&ByteBuf::from(compressed))?;
    let encrypted  = aes_encrypt(&msgpacked, enc_key)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let mac_key    = derive_response_mac_key_v1(enc_key);
    let sig        = hmac::sign(&encrypted, mac_key.as_ref());
    serialize(&Response {
        payload: ByteBuf::from(encrypted),
        hmac:    ByteBuf::from(sig),
        v:       ENVELOPE_LEGACY,
    })
}

fn build_request_inner<T: Serialize>(
    value:     &T,
    server_pk: &[u8; 32],
    key_id:    String,
    ctx:       &str,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    let json_bytes = serde_json::to_vec(value)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let compressed = compress(&json_bytes)?;
    let msgpacked  = serialize(&ByteBuf::from(compressed))?;

    let mut enc_key = [0u8; 32];
    OsRng.fill_bytes(&mut enc_key);

    let client_sk       = EphemeralSecret::random_from_rng(OsRng);
    let client_pk       = X25519PublicKey::from(&client_sk);
    let server_pub      = X25519PublicKey::from(*server_pk);
    let shared          = client_sk.diffie_hellman(&server_pub);
    let client_pk_bytes = client_pk.to_bytes();
    let wrap_key        = derive_wrap_key(shared.as_bytes(), &client_pk_bytes, server_pk);
    let ts              = now_unix()?;

    let kx = aes_encrypt_aad(&enc_key, &wrap_key, &kx_aad(&key_id, &client_pk_bytes, ts, ctx))
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let req_key   = derive_request_key(&enc_key);
    let encrypted = aes_encrypt_aad(
        &msgpacked, &req_key,
        &request_aad(&key_id, &client_pk_bytes, &kx, ts, ctx),
    ).map_err(|e| SerializerError::Serialize(e.to_string()))?;

    let packet = Request {
        data:      ByteBuf::from(encrypted),
        kx:        ByteBuf::from(kx),
        client_pk: ByteBuf::from(client_pk_bytes.to_vec()),
        key_id,
        ts,
        v:         ENVELOPE_V2,
        ctx:       ctx.to_owned(),
        kem_ct:    ByteBuf::new(),
        hdr:       ByteBuf::new(),
    };
    Ok((serialize(&packet)?, enc_key))
}

fn build_request_inner_v3<T: Serialize>(
    value:     &T,
    server_pk: &[u8],
    key_id:    String,
    ctx:       &str,
    headers:   &[(&str, &str)],
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    let json_bytes = serde_json::to_vec(value)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let compressed = compress(&json_bytes)?;
    let msgpacked  = serialize(&ByteBuf::from(compressed))?;

    let mut enc_key = [0u8; 32];
    OsRng.fill_bytes(&mut enc_key);

    let (kem_ct, shared) = alterion_ecdh::xwing_encapsulate(server_pk)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let wrap_key = derive_wrap_key_v3(&shared, &kem_ct, server_pk);
    drop(shared);
    let ts = now_unix()?;

    let kx = aes_encrypt_aad(&enc_key, &wrap_key, &kx_aad_v3(&key_id, &kem_ct, ts, ctx))
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let req_key   = derive_request_key(&enc_key);
    let encrypted = aes_encrypt_aad(
        &msgpacked, &req_key,
        &request_aad_v3(&key_id, &kem_ct, &kx, ts, ctx),
    ).map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let hdr = seal_headers(headers, &req_key, &kx)?;

    let packet = Request {
        data:      ByteBuf::from(encrypted),
        kx:        ByteBuf::from(kx),
        client_pk: ByteBuf::new(),
        key_id,
        ts,
        v:         ENVELOPE_V3,
        ctx:       ctx.to_owned(),
        kem_ct:    ByteBuf::from(kem_ct),
        hdr:       ByteBuf::from(hdr),
    };
    Ok((serialize(&packet)?, enc_key))
}

/// Builds a v3 (post-quantum hybrid) encrypted request packet ready to send to the server.
///
/// A fresh random AES-256 key is generated per call and wrapped under a key derived from an
/// X-Wing encapsulation to `server_pk`, so only the holder of the server's X-Wing private key
/// can recover it, and recovering it needs BOTH X25519 and ML-KEM-768 broken. The `kx` tag
/// covers `key_id`, `kem_ct`, `ts` and `ctx`; the `data` tag additionally covers `kx`.
///
/// Verify `server_pk` against the identity key ([`alterion_ecdh::verify_served_key`]) before
/// calling this. An unauthenticated KEM key protects against nothing but passive capture.
///
/// # Arguments
/// * `value`     - Any `serde::Serialize` payload.
/// * `server_pk` - Server's 1216-byte X-Wing public key (`xwing_public_key` from the key endpoint).
/// * `key_id`    - Key identifier returned alongside the server's public key.
///
/// # Returns
/// `(wire_bytes, enc_key)`: keep `enc_key` client-side indexed by request ID and pass it to
/// [`decode_response_packet`] when the server's reply arrives. It is returned bare by contract;
/// the caller owns wiping it.
pub fn build_request_packet<T: Serialize>(
    value:     &T,
    server_pk: &[u8],
    key_id:    String,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    build_request_inner_v3(value, server_pk, key_id, "", &[])
}

/// Same as [`build_request_packet`] but binds the packet to the request it will travel on.
/// `ctx` is `"METHOD /path"`, e.g. `"POST /api/thing"`; the server refuses the packet on any
/// other method or path.
pub fn build_request_packet_with_context<T: Serialize>(
    value:     &T,
    server_pk: &[u8],
    key_id:    String,
    ctx:       &str,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    build_request_inner_v3(value, server_pk, key_id, ctx, &[])
}

/// Same as [`build_request_packet_with_context`], and additionally seals `headers` into the
/// packet (`(name, value)` pairs; names are lower-cased).
///
/// Put credentials here, not in plain HTTP headers. A plain `Authorization` header is readable
/// by whoever terminates TLS (a CDN, a proxy), and sealing a request needs no secret, so that
/// party can attach the stolen credential to a sealed request of its own and read the sealed
/// reply. A sealed header is readable only by the server. The server accepts the names listed
/// in the interceptor's `sealed_headers`, and with `require_sealed_credentials` refuses the
/// same names when they arrive in the clear.
pub fn build_request_packet_with_headers<T: Serialize>(
    value:     &T,
    server_pk: &[u8],
    key_id:    String,
    ctx:       &str,
    headers:   &[(&str, &str)],
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    build_request_inner_v3(value, server_pk, key_id, ctx, headers)
}

/// Builds a v2 (PRE-QUANTUM, X25519 only) request packet.
///
/// Exists for the migration: clients that cannot do ML-KEM yet, and tests. Anything captured
/// from a v2 exchange is recoverable by whoever can break X25519 later. New code uses
/// [`build_request_packet`].
pub fn build_request_packet_v2<T: Serialize>(
    value:     &T,
    server_pk: &[u8; 32],
    key_id:    String,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    build_request_inner(value, server_pk, key_id, "")
}

/// [`build_request_packet_v2`] bound to a request context. PRE-QUANTUM; see there.
pub fn build_request_packet_v2_with_context<T: Serialize>(
    value:     &T,
    server_pk: &[u8; 32],
    key_id:    String,
    ctx:       &str,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    build_request_inner(value, server_pk, key_id, ctx)
}

/// The exact context string the server derives from an incoming request.
pub fn request_context(method: &str, path: &str) -> String {
    format!("{} {path}", method.to_ascii_uppercase())
}

/// Builds a LEGACY (v1) request packet: no `v`, no AAD, body under `enc_key` directly.
///
/// Exists so the migration can be tested from this crate. It must not be used by new clients:
/// nothing in a v1 packet authenticates `ts`.
#[cfg(feature = "legacy_envelope")]
pub fn build_request_packet_v1<T: Serialize>(
    value:     &T,
    server_pk: &[u8; 32],
    key_id:    String,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    let json_bytes = serde_json::to_vec(value)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let compressed = compress(&json_bytes)?;
    let msgpacked  = serialize(&ByteBuf::from(compressed))?;

    let mut enc_key = [0u8; 32];
    OsRng.fill_bytes(&mut enc_key);
    let encrypted = aes_encrypt(&msgpacked, &enc_key)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;

    let client_sk       = EphemeralSecret::random_from_rng(OsRng);
    let client_pk       = X25519PublicKey::from(&client_sk);
    let server_pub      = X25519PublicKey::from(*server_pk);
    let shared          = client_sk.diffie_hellman(&server_pub);
    let client_pk_bytes = client_pk.to_bytes();
    let wrap_key        = derive_wrap_key(shared.as_bytes(), &client_pk_bytes, server_pk);
    let kx = aes_encrypt(&enc_key, &wrap_key)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;

    let packet = RequestV1 {
        data:      ByteBuf::from(encrypted),
        kx:        ByteBuf::from(kx),
        client_pk: ByteBuf::from(client_pk_bytes.to_vec()),
        key_id,
        ts:        now_unix()?,
    };
    Ok((serialize(&packet)?, enc_key))
}

/// Decodes and verifies a v2 server [`Response`] using the AES key returned by [`build_request_packet`].
///
/// Pipeline: msgpack -> [`Response`] -> HMAC-SHA256 verify -> AES-256-GCM decrypt (response key,
/// aad `"alterion-resp-v2"`) -> msgpack -> deflate decompress -> JSON -> `T`.
///
/// Returns `Err` if the HMAC is invalid, decryption fails, or deserialization fails.
pub fn decode_response_packet<T: DeserializeOwned>(
    data:    &[u8],
    enc_key: &[u8; 32],
) -> Result<T, SerializerError> {
    let json_bytes = open_v2(data, enc_key, RESPONSE_AAD)?;
    serde_json::from_slice(&json_bytes)
        .map_err(|e| SerializerError::Deserialize(e.to_string()))
}

/// Decodes one v2 stream frame. `seq` is the frame number the client EXPECTS (previous + 1);
/// a frame sealed under any other number fails to open, so reordering is caught by the tag
/// before the JSON is even parsed.
pub fn decode_stream_frame<T: DeserializeOwned>(
    data:    &[u8],
    enc_key: &[u8; 32],
    seq:     u64,
) -> Result<T, SerializerError> {
    let json_bytes = open_v2(data, enc_key, &stream_frame_aad(seq))?;
    serde_json::from_slice(&json_bytes)
        .map_err(|e| SerializerError::Deserialize(e.to_string()))
}

/// Decodes a LEGACY (v1) response. Kept for clients that still talk to a server which has
/// not been upgraded; new code uses [`decode_response_packet`].
#[cfg(feature = "legacy_envelope")]
pub fn decode_response_packet_v1<T: DeserializeOwned>(
    data:    &[u8],
    enc_key: &[u8; 32],
) -> Result<T, SerializerError> {
    let signed:  Response = deserialize_exact(data)?;
    let mac_key = derive_response_mac_key_v1(enc_key);
    if !hmac::verify(signed.payload.as_ref(), mac_key.as_ref(), signed.hmac.as_ref()) {
        return Err(SerializerError::Authentication);
    }
    let decrypted           = aes_decrypt(signed.payload.as_ref(), enc_key)
        .map_err(|_| SerializerError::Authentication)?;
    let compressed: ByteBuf = deserialize(&decrypted)?;
    let json_bytes          = decompress(&compressed, MAX_DECOMPRESSED_SIZE)?;
    serde_json::from_slice(&json_bytes)
        .map_err(|e| SerializerError::Deserialize(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct TestPayload { id: u32, name: String, flag: bool }

    fn sample() -> TestPayload { TestPayload { id: 42, name: "alterion".into(), flag: true } }

    fn test_enc_key() -> [u8; 32] { [0x42u8; 32] }

    /// Plaintext, session key and parsed packet, as the interceptor ends up holding them.
    type Opened = Result<(Vec<u8>, Zeroizing<[u8; 32]>, Request), SerializerError>;

    struct Server { sk: x25519_dalek::StaticSecret, pk: [u8; 32] }
    fn server() -> Server {
        let sk = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let pk = X25519PublicKey::from(&sk).to_bytes();
        Server { sk, pk }
    }
    /// What the interceptor does after ECDH, in one place.
    fn server_open(s: &Server, wire: &[u8]) -> Opened {
        let packet = deserialize_packet(wire)?;
        let cpk: [u8; 32] = packet.client_pk.as_ref().try_into().unwrap();
        let shared = s.sk.diffie_hellman(&X25519PublicKey::from(cpk));
        let wrap   = derive_wrap_key(shared.as_bytes(), &cpk, &s.pk);
        let key    = unwrap_session_key(&packet, &wrap)?;
        let plain  = open_request_data(&packet, &key)?;
        Ok((plain, key, packet))
    }

    /// A real X-Wing server: the same key store the interceptor uses.
    struct PqServer {
        store:  std::sync::Arc<tokio::sync::RwLock<alterion_ecdh::KeyStore>>,
        key_id: String,
        pk:     Vec<u8>,
    }
    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().build().unwrap()
    }
    fn pq_server() -> PqServer {
        let store = alterion_ecdh::init_key_store(3600);
        let k = rt().block_on(alterion_ecdh::get_current_public_key_raw(&store));
        PqServer { store, key_id: k.key_id, pk: k.xwing_pk.to_vec() }
    }
    /// What the interceptor does for a v3 packet, in one place.
    fn pq_open(s: &PqServer, wire: &[u8]) -> Opened {
        let packet = deserialize_packet(wire)?;
        let (ss, spk) = rt()
            .block_on(alterion_ecdh::decapsulate(&s.store, &packet.key_id, &packet.kem_ct))
            .map_err(|_| SerializerError::Authentication)?;
        let wrap  = derive_wrap_key_v3(&ss, &packet.kem_ct, &spk[..]);
        let key   = unwrap_session_key(&packet, &wrap)?;
        let plain = open_request_data(&packet, &key)?;
        Ok((plain, key, packet))
    }
    fn keys_of(wire: &[u8]) -> Vec<String> {
        let raw: rmpv::Value = rmpv::decode::read_value(&mut &wire[..]).unwrap();
        raw.as_map().unwrap().iter().map(|(k, _)| k.as_str().unwrap().to_owned()).collect()
    }

    /// Full v3 client -> server -> client round trip over a real X-Wing exchange.
    #[test]
    fn v3_request_response_full_roundtrip() {
        let s = pq_server();
        let (wire, client_key) = build_request_packet(&sample(), &s.pk, s.key_id.clone()).unwrap();
        assert_eq!(keys_of(&wire), ["data", "kx", "key_id", "ts", "v", "ctx", "kem_ct"]);
        let (plain, srv_key, packet) = pq_open(&s, &wire).unwrap();
        assert_eq!(packet.v, ENVELOPE_V3);
        assert_eq!(packet.kem_ct.len(), alterion_ecdh::XWING_CT_LEN);
        assert_eq!(client_key, *srv_key);
        let decrypted: TestPayload = decode_request_payload(&plain).unwrap();
        assert_eq!(decrypted, sample());

        // v3 is answered in the v2 response format.
        let response = build_signed_response_versioned(
            &serde_json::to_vec(&sample()).unwrap(), &srv_key, packet.v,
        ).unwrap();
        let decoded: TestPayload = decode_response_packet(&response, &client_key).unwrap();
        assert_eq!(decoded, sample());
        let f = build_stream_frame(1, "x", true, &srv_key, packet.v).unwrap();
        assert!(decode_stream_frame::<serde_json::Value>(&f, &client_key, 1).is_ok());
    }

    /// ATTACK: rewrite any bound field of a captured v3 packet. Must fail before the body opens.
    #[test]
    fn v3_rewritten_fields_are_refused() {
        let s = pq_server();
        let (wire, _) = build_request_packet_with_context(&sample(), &s.pk, s.key_id.clone(), "POST /a").unwrap();
        assert!(pq_open(&s, &wire).is_ok());

        let mut p: Request = deserialize(&wire).unwrap();
        p.ts += 5;
        assert!(matches!(pq_open(&s, &serialize(&p).unwrap()), Err(SerializerError::Authentication)));
        let mut p: Request = deserialize(&wire).unwrap();
        p.ctx = "POST /elsewhere".into();
        assert!(pq_open(&s, &serialize(&p).unwrap()).is_err());
        let mut p: Request = deserialize(&wire).unwrap();
        p.kem_ct[3] ^= 1;
        assert!(pq_open(&s, &serialize(&p).unwrap()).is_err());
        let mut p: Request = deserialize(&wire).unwrap();
        let last = p.kem_ct.len() - 1;
        p.kem_ct[last] ^= 1;
        assert!(pq_open(&s, &serialize(&p).unwrap()).is_err());
    }

    /// ATTACK: splice the `kx` and `kem_ct` of one v3 packet onto the body of another.
    #[test]
    fn v3_parts_from_different_packets_cannot_be_combined() {
        let s = pq_server();
        let (w1, _) = build_request_packet(&sample(), &s.pk, s.key_id.clone()).unwrap();
        let (w2, _) = build_request_packet(&sample(), &s.pk, s.key_id.clone()).unwrap();
        let p1: Request = deserialize(&w1).unwrap();
        let mut p2: Request = deserialize(&w2).unwrap();
        p2.data = p1.data;
        assert!(pq_open(&s, &serialize(&p2).unwrap()).is_err());
        let p1: Request = deserialize(&w1).unwrap();
        let mut p2: Request = deserialize(&w2).unwrap();
        p2.kem_ct = p1.kem_ct;
        assert!(pq_open(&s, &serialize(&p2).unwrap()).is_err());
    }

    /// ATTACK (downgrade): relabel a v3 packet as v2 or a v2 packet as v3. The version decides
    /// which key exchange field is read, so a mismatch is malformed, not reinterpreted.
    #[test]
    fn versions_cannot_be_relabelled() {
        let s = pq_server();
        let (w3, _) = build_request_packet(&sample(), &s.pk, s.key_id.clone()).unwrap();
        let mut p: Request = deserialize(&w3).unwrap();
        p.v = ENVELOPE_V2;
        assert!(matches!(deserialize_packet(&serialize(&p).unwrap()), Err(SerializerError::Malformed)));

        let v2 = server();
        let (w2, _) = build_request_packet_v2(&sample(), &v2.pk, "k".into()).unwrap();
        let mut p: Request = deserialize(&w2).unwrap();
        p.v = ENVELOPE_V3;
        assert!(matches!(deserialize_packet(&serialize(&p).unwrap()), Err(SerializerError::Malformed)));

        // Both kinds of material at once is refused too.
        let mut p: Request = deserialize(&w3).unwrap();
        p.client_pk = ByteBuf::from(vec![9u8; 32]);
        assert!(matches!(deserialize_packet(&serialize(&p).unwrap()), Err(SerializerError::Malformed)));
    }

    #[test]
    fn v3_builder_refuses_a_malformed_server_key() {
        let s = pq_server();
        assert!(build_request_packet(&sample(), &s.pk[..32], s.key_id.clone()).is_err());
        let x25519_only = server();
        assert!(build_request_packet(&sample(), &x25519_only.pk, "k".into()).is_err());
    }

    /// A v2 packet is byte-compatible with what 1.x clients and servers expect: no `kem_ct`.
    #[test]
    fn v2_wire_shape_is_unchanged() {
        let s = server();
        let (wire, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        assert_eq!(keys_of(&wire), ["data", "kx", "client_pk", "key_id", "ts", "v", "ctx"]);
    }

    #[test]
    fn compress_decompress_roundtrip() {
        let data = b"hello alterion enc pipeline payload";
        assert_eq!(decompress(&compress(data).unwrap(), MAX_DECOMPRESSED_SIZE).unwrap(), data);
    }

    #[test]
    fn decompress_reports_oversize_distinctly() {
        let big = vec![0u8; 4096];
        assert!(matches!(decompress(&compress(&big).unwrap(), 1024), Err(SerializerError::TooLarge)));
    }

    #[test]
    fn decode_request_payload_roundtrip() {
        let original   = sample();
        let json_bytes = serde_json::to_vec(&original).unwrap();
        let compressed = compress(&json_bytes).unwrap();
        let msgpacked  = serialize(&ByteBuf::from(compressed)).unwrap();
        let decoded: TestPayload = decode_request_payload(&msgpacked).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn derive_wrap_key_bound_to_public_keys() {
        let shared    = [0x42u8; 32];
        let client_pk = [0x01u8; 32];
        let server_pk = [0x02u8; 32];
        let k1 = derive_wrap_key(&shared, &client_pk, &server_pk);
        let k2 = derive_wrap_key(&shared, &server_pk, &client_pk);
        assert_ne!(k1, k2);
    }

    #[test]
    fn v2_key_schedule_is_separated() {
        let m = test_enc_key();
        assert_ne!(derive_request_key(&m), derive_response_key(&m));
        assert_ne!(derive_response_key(&m), derive_response_mac_key_v2(&m));
        assert_ne!(*derive_request_key(&m), m);
    }

    #[test]
    fn build_signed_response_roundtrip() {
        let enc_key = test_enc_key();
        let bytes   = build_signed_response(&sample(), &enc_key).unwrap();
        let signed: Response = deserialize(&bytes).unwrap();
        assert_eq!(signed.v, ENVELOPE_V2);
        let decoded: TestPayload = decode_response_packet(&bytes, &enc_key).unwrap();
        assert_eq!(decoded, sample());
    }

    #[test]
    fn decompress_garbage_returns_error() {
        assert!(decompress(b"not compressed", MAX_DECOMPRESSED_SIZE).is_err());
    }

    /// Full v2 client -> server -> client round trip with actual ephemeral ECDH and key wrapping.
    #[test]
    fn v2_request_response_full_roundtrip() {
        let s = server();
        let (wire, client_key) = build_request_packet_v2(&sample(), &s.pk, "test-key".into()).unwrap();
        let (plain, srv_key, packet) = server_open(&s, &wire).unwrap();
        assert_eq!(packet.v, ENVELOPE_V2);
        assert_eq!(client_key, *srv_key);
        let decrypted: TestPayload = decode_request_payload(&plain).unwrap();
        assert_eq!(decrypted, sample());

        let response = build_signed_response_versioned(
            &serde_json::to_vec(&sample()).unwrap(), &srv_key, packet.v,
        ).unwrap();
        let decoded: TestPayload = decode_response_packet(&response, &client_key).unwrap();
        assert_eq!(decoded, sample());
    }

    /// ATTACK (CJ-01): rewrite `ts` on a captured v2 packet. Must fail at the unwrap.
    #[test]
    fn v2_rewritten_timestamp_is_refused() {
        let s = server();
        let (wire, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let mut packet: Request = deserialize(&wire).unwrap();
        packet.ts += 5;
        let rewritten = serialize(&packet).unwrap();
        assert!(matches!(server_open(&s, &rewritten), Err(SerializerError::Authentication)));

        // And the same for key_id and ctx.
        let mut p2: Request = deserialize(&wire).unwrap();
        p2.key_id = "other".into();
        assert!(server_open(&s, &serialize(&p2).unwrap()).is_err());
        let mut p3: Request = deserialize(&wire).unwrap();
        p3.ctx = "POST /elsewhere".into();
        assert!(server_open(&s, &serialize(&p3).unwrap()).is_err());
    }

    /// ATTACK (CJ-02): combine the `kx` of one packet with the `data` of another.
    #[test]
    fn v2_kx_and_data_from_different_packets_cannot_be_combined() {
        let s = server();
        let (w1, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let (w2, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let p1: Request = deserialize(&w1).unwrap();
        let mut p2: Request = deserialize(&w2).unwrap();
        p2.data = p1.data;
        assert!(server_open(&s, &serialize(&p2).unwrap()).is_err());
    }

    /// ATTACK (CJ-02): feed a captured response `payload` back as the `data` of a request.
    #[test]
    fn v2_response_cannot_be_reflected_as_a_request_body() {
        let s = server();
        let (wire, key) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let response = build_signed_response(&sample(), &key).unwrap();
        let r: Response = deserialize(&response).unwrap();
        let mut p: Request = deserialize(&wire).unwrap();
        p.data = r.payload;
        assert!(server_open(&s, &serialize(&p).unwrap()).is_err());
    }

    /// ATTACK (CJ-02): present a request `data` field to the client as a response.
    #[test]
    fn v2_request_body_cannot_be_presented_as_a_response() {
        let s = server();
        let (wire, key) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let p: Request = deserialize(&wire).unwrap();
        let mac_key = derive_response_mac_key_v2(&key);
        let mut macd = RESPONSE_AAD.to_vec();
        macd.extend_from_slice(&p.data);
        let forged = serialize(&Response {
            hmac: ByteBuf::from(hmac::sign(&macd, mac_key.as_ref())),
            payload: p.data,
            v: ENVELOPE_V2,
        }).unwrap();
        assert!(decode_response_packet::<TestPayload>(&forged, &key).is_err());
    }

    /// ATTACK (CJ-02): a stream frame opens only at its own sequence number, and never as a
    /// whole response.
    #[test]
    fn v2_stream_frames_are_bound_to_their_sequence_number() {
        let key = test_enc_key();
        let f2 = build_stream_frame(2, "two", false, &key, ENVELOPE_V2).unwrap();
        assert!(decode_stream_frame::<serde_json::Value>(&f2, &key, 2).is_ok());
        assert!(decode_stream_frame::<serde_json::Value>(&f2, &key, 1).is_err());
        assert!(decode_stream_frame::<serde_json::Value>(&f2, &key, 3).is_err());
        assert!(decode_response_packet::<serde_json::Value>(&f2, &key).is_err());
        let whole = build_signed_response(&sample(), &key).unwrap();
        assert!(decode_stream_frame::<serde_json::Value>(&whole, &key, 1).is_err());
    }

    #[test]
    fn v2_fin_frame_carries_the_marker() {
        let key = test_enc_key();
        let f = build_stream_frame(3, "", true, &key, ENVELOPE_V2).unwrap();
        let v: serde_json::Value = decode_stream_frame(&f, &key, 3).unwrap();
        assert_eq!(v["fin"], serde_json::json!(true));
        assert_eq!(v["seq"], serde_json::json!(3));
    }

    /// A corrupted field NAME must not silently become an ignored field whose real counterpart
    /// takes its default. Found when the replay store stopped masking it (audit 2026-12).
    #[test]
    fn unknown_fields_are_refused() {
        let s = pq_server();
        let (wire, _) = build_request_packet(&sample(), &s.pk, s.key_id.clone()).unwrap();
        let at = wire.windows(4).position(|w| w == [0xa3, b'c', b't', b'x']).expect("ctx key") + 3;
        let mut m = wire.clone();
        m[at] ^= 0x02; // "ctx" -> "ctz"
        assert!(matches!(deserialize_packet(&m), Err(SerializerError::Deserialize(_))));
        assert!(deserialize_packet(&wire).is_ok());
    }

    #[test]
    fn trailing_bytes_after_a_packet_are_refused() {
        let s = server();
        let (mut wire, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        assert!(deserialize_packet(&wire).is_ok());
        wire.push(0xC0);
        assert!(matches!(deserialize_packet(&wire), Err(SerializerError::Deserialize(_))));
    }

    #[test]
    fn unknown_envelope_version_is_refused() {
        let s = server();
        let (wire, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let mut p: Request = deserialize(&wire).unwrap();
        p.v = 7;
        assert!(matches!(
            deserialize_packet(&serialize(&p).unwrap()),
            Err(SerializerError::UnsupportedVersion(7))
        ));
    }

    /// ATTACK: `ts` at the integer extremes. `i64::MIN + now` used to wrap `abs()` to a negative
    /// number that passed the window check in release builds, and panicked in debug builds.
    #[test]
    fn extreme_timestamps_are_refused_without_overflow() {
        let s = server();
        let (wire, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let now = now_unix().unwrap();
        for ts in [i64::MIN, i64::MIN + now, i64::MIN + now + 1, i64::MAX, -1, 0] {
            let mut p: Request = deserialize(&wire).unwrap();
            p.ts = ts;
            assert!(
                matches!(deserialize_packet(&serialize(&p).unwrap()), Err(SerializerError::TimestampOutOfWindow)),
                "ts {ts} was not refused"
            );
        }
    }

    #[test]
    fn stale_timestamp_is_refused_without_skew_detail() {
        let s = server();
        let (wire, _) = build_request_packet_v2(&sample(), &s.pk, "k".into()).unwrap();
        let mut p: Request = deserialize(&wire).unwrap();
        p.ts -= REPLAY_WINDOW_SECS + 1;
        let e = deserialize_packet(&serialize(&p).unwrap()).unwrap_err();
        assert!(matches!(e, SerializerError::TimestampOutOfWindow));
        assert!(!e.to_string().contains("skew"));
    }

    #[test]
    fn decode_response_packet_rejects_tampered_hmac() {
        let enc_key   = test_enc_key();
        let mut bytes = build_signed_response(&sample(), &enc_key).unwrap();
        let last      = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert!(decode_response_packet::<TestPayload>(&bytes, &enc_key).is_err());
    }

    #[test]
    fn decode_response_packet_rejects_wrong_key() {
        let enc_key   = test_enc_key();
        let bytes     = build_signed_response(&sample(), &enc_key).unwrap();
        let wrong_key = [0x00u8; 32];
        assert!(decode_response_packet::<TestPayload>(&bytes, &wrong_key).is_err());
    }

    /// LEGACY: a v1 packet (as every deployed 1.4.0 browser client still sends) is accepted and
    /// answered with a byte-compatible v1 response.
    #[cfg(feature = "legacy_envelope")]
    #[test]
    fn legacy_v1_request_and_response_still_round_trip() {
        let s = server();
        let (wire, client_key) = build_request_packet_v1(&sample(), &s.pk, "test-key".into()).unwrap();
        // The legacy encoder emits no `v` or `ctx`.
        let raw: rmpv::Value = rmpv::decode::read_value(&mut &wire[..]).unwrap();
        let keys: Vec<String> = raw.as_map().unwrap().iter().map(|(k, _)| k.as_str().unwrap().to_owned()).collect();
        assert_eq!(keys, ["data", "kx", "client_pk", "key_id", "ts"]);

        let (plain, srv_key, packet) = server_open(&s, &wire).unwrap();
        assert_eq!(packet.v, ENVELOPE_LEGACY);
        assert_eq!(client_key, *srv_key);
        let decrypted: TestPayload = decode_request_payload(&plain).unwrap();
        assert_eq!(decrypted, sample());

        let response = build_signed_response_versioned(
            &serde_json::to_vec(&sample()).unwrap(), &srv_key, packet.v,
        ).unwrap();
        let r: rmpv::Value = rmpv::decode::read_value(&mut &response[..]).unwrap();
        let keys: Vec<String> = r.as_map().unwrap().iter().map(|(k, _)| k.as_str().unwrap().to_owned()).collect();
        assert_eq!(keys, ["payload", "hmac"], "a legacy response must not grow a field");
        let decoded: TestPayload = decode_response_packet_v1(&response, &client_key).unwrap();
        assert_eq!(decoded, sample());
        // A legacy response is not a v2 response.
        assert!(decode_response_packet::<TestPayload>(&response, &client_key).is_err());
    }

    /// LEGACY, pinned on purpose: a v1 packet with a rewritten `ts` still opens, because nothing
    /// in v1 authenticates it. This is the gap that makes `accept_legacy_envelope` something to
    /// turn OFF once clients have moved; the replay store is the only control while it is on.
    #[cfg(feature = "legacy_envelope")]
    #[test]
    fn legacy_v1_rewritten_timestamp_is_not_detected_by_the_envelope() {
        let s = server();
        let (wire, _) = build_request_packet_v1(&sample(), &s.pk, "k".into()).unwrap();
        let mut p: Request = deserialize(&wire).unwrap();
        p.ts += 5;
        assert!(server_open(&s, &serialize(&p).unwrap()).is_ok());
    }
}
