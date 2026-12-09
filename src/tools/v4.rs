// SPDX-License-Identifier: Apache-2.0
//! Envelope v4: the CNSA 2.0 parameter profile.
//!
//! Same shape as v3, with every component moved to the algorithm set of the NSA's CNSA 2.0
//! list and its classical companion for the hybrid:
//!
//! | Purpose | v3 | v4 |
//! |---|---|---|
//! | Key exchange | X-Wing (ML-KEM-768 + X25519) | `MLKEM1024-P384` (ML-KEM-1024 + ECDH P-384) |
//! | Key derivation | HKDF-SHA256 | HKDF-SHA384 |
//! | Response MAC | HMAC-SHA256 | HMAC-SHA384 (48-byte tag) |
//! | Bulk cipher | AES-256-GCM | AES-256-GCM |
//!
//! Every primitive in this file is called through aws-lc-rs, and nothing here uses the
//! RustCrypto crates the older envelopes use. That is what lets the crate's `fips` feature put
//! the whole v4 request path inside one cryptographic module; `COMPLIANCE.md` says exactly
//! what that does and does not amount to.
//!
//! The wire layout is specified in `SPEC.md`, section 10.
use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::{digest, hkdf, hmac};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_bytes::ByteBuf;
use zeroize::Zeroizing;

use super::serializer::{
    compress, decompress, deserialize, kx_aad_labelled, put_len_prefixed, request_aad_labelled,
    serialize, Request, Response, SerializerError, MAX_DECOMPRESSED_SIZE, MAX_SEALED_HEADERS,
    MAX_SEALED_HEADER_BYTES,
};

/// The CNSA 2.0 profile: `MLKEM1024-P384` key exchange, SHA-384 key schedule.
pub const ENVELOPE_V4: u8 = 4;

const WRAP_INFO:          &[u8] = b"alterion-wrap-v4";
const LABEL_REQUEST:      &[u8] = b"alterion-v4-request";
const LABEL_RESPONSE:     &[u8] = b"alterion-v4-response";
const LABEL_RESPONSE_MAC: &[u8] = b"alterion-v4-response-mac";
const AAD_KX:             &[u8] = b"alterion-kx-v4";
const AAD_REQUEST:        &[u8] = b"alterion-req-v4";
const AAD_HEADERS:        &[u8] = b"alterion-hdr-v4";
const AAD_STREAM:         &[u8] = b"alterion-stream-v4";
/// Associated data of a single (non-stream) v4 response.
pub const RESPONSE_AAD_V4: &[u8] = b"alterion-resp-v4";
/// Length of the HMAC-SHA384 tag on a v4 response.
pub const RESPONSE_MAC_LEN_V4: usize = 48;

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize { 32 }
}

fn hkdf384(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA384, salt)
        .extract(ikm)
        .expand(&[info], Len32)
        .and_then(|okm| okm.fill(out.as_mut()))
        .expect("HKDF-SHA384 expand of 32 bytes cannot fail");
    out
}

/// AES-256-GCM with a random 96-bit nonce. Output: `nonce (12) || ciphertext || tag (16)`.
/// Low level; exported so vectors and other implementations can be checked against it.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SerializerError> {
    let err = |_| SerializerError::Serialize("AES-256-GCM seal failed".into());
    let k = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(err)?;
    let mut body = plaintext.to_vec();
    let nonce = k.seal_in_place_append_tag(Aad::from(aad), &mut body).map_err(err)?;
    let mut out = Vec::with_capacity(NONCE_LEN + body.len());
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Inverse of [`seal`]. Every failure is the same opaque error.
pub fn open(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, SerializerError> {
    if data.len() < NONCE_LEN + 16 {
        return Err(SerializerError::Authentication);
    }
    let k = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| SerializerError::Authentication)?;
    let nonce = Nonce::try_assume_unique_for_key(&data[..NONCE_LEN]).map_err(|_| SerializerError::Authentication)?;
    let mut body = data[NONCE_LEN..].to_vec();
    let n = k.open_in_place(nonce, Aad::from(aad), &mut body).map_err(|_| SerializerError::Authentication)?.len();
    body.truncate(n);
    Ok(body)
}

/// v4 wrap key: HKDF-SHA384 over the `MLKEM1024-P384` shared secret, salted with
/// `SHA-384(kem_ct || server_pk)`, info `"alterion-wrap-v4"`.
pub fn derive_wrap_key_v4(shared_secret: &[u8; 32], kem_ct: &[u8], server_pk: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = digest::Context::new(&digest::SHA384);
    h.update(kem_ct);
    h.update(server_pk);
    hkdf384(shared_secret, h.finish().as_ref(), WRAP_INFO)
}

/// v4 key schedule: HKDF-SHA384 with an empty salt (48 zero bytes, per RFC 5869) and one label
/// per key.
pub fn derive_request_key_v4(master: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf384(master, &[], LABEL_REQUEST) }
pub fn derive_response_key_v4(master: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf384(master, &[], LABEL_RESPONSE) }
pub fn derive_response_mac_key_v4(master: &[u8; 32]) -> Zeroizing<[u8; 32]> { hkdf384(master, &[], LABEL_RESPONSE_MAC) }

/// Associated data under which `kx` is sealed in v4.
pub fn kx_aad_v4(key_id: &str, kem_ct: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    kx_aad_labelled(AAD_KX, key_id, kem_ct, ts, ctx)
}

/// Associated data under which `data` is sealed in v4.
pub fn request_aad_v4(key_id: &str, kem_ct: &[u8], kx: &[u8], ts: i64, ctx: &str) -> Vec<u8> {
    request_aad_labelled(AAD_REQUEST, key_id, kem_ct, kx, ts, ctx)
}

/// Associated data of the sealed header block in v4.
pub fn headers_aad_v4(kx: &[u8]) -> Vec<u8> {
    let mut out = AAD_HEADERS.to_vec();
    put_len_prefixed(&mut out, kx);
    out
}

/// Associated data of v4 stream frame number `seq` (counting from 1).
pub fn stream_frame_aad_v4(seq: u64) -> Vec<u8> {
    let mut out = AAD_STREAM.to_vec();
    out.extend_from_slice(&seq.to_be_bytes());
    out
}

fn mac(master: &[u8; 32], aad: &[u8], payload: &[u8]) -> hmac::Tag {
    let key = derive_response_mac_key_v4(master);
    let key = hmac::Key::new(hmac::HMAC_SHA384, key.as_ref());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(aad);
    ctx.update(payload);
    ctx.sign()
}

pub(crate) fn seal_v4(json_bytes: &[u8], master: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, SerializerError> {
    let msgpacked = serialize(&ByteBuf::from(compress(json_bytes)?))?;
    let encrypted = seal(&derive_response_key_v4(master), aad, &msgpacked)?;
    let tag = mac(master, aad, &encrypted);
    serialize(&Response { payload: ByteBuf::from(encrypted), hmac: ByteBuf::from(tag.as_ref().to_vec()), v: ENVELOPE_V4 })
}

pub(crate) fn open_v4(data: &[u8], master: &[u8; 32], aad: &[u8]) -> Result<Vec<u8>, SerializerError> {
    let signed: Response = super::serializer::deserialize_exact(data)?;
    if signed.v != ENVELOPE_V4 || signed.hmac.len() != RESPONSE_MAC_LEN_V4 {
        return Err(SerializerError::Authentication);
    }
    let key = derive_response_mac_key_v4(master);
    let key = hmac::Key::new(hmac::HMAC_SHA384, key.as_ref());
    let mut signed_bytes = aad.to_vec();
    signed_bytes.extend_from_slice(&signed.payload);
    // Constant time.
    hmac::verify(&key, &signed_bytes, &signed.hmac).map_err(|_| SerializerError::Authentication)?;
    let decrypted = open(&derive_response_key_v4(master), aad, &signed.payload)?;
    let compressed: ByteBuf = deserialize(&decrypted)?;
    decompress(&compressed, MAX_DECOMPRESSED_SIZE)
}

/// Builds a v4 response from raw JSON bytes.
pub fn build_signed_response_raw_v4(json_bytes: &[u8], enc_key: &[u8; 32]) -> Result<Vec<u8>, SerializerError> {
    seal_v4(json_bytes, enc_key, RESPONSE_AAD_V4)
}

/// Client side: verifies and decodes a v4 response.
pub fn decode_response_packet_v4<T: DeserializeOwned>(data: &[u8], enc_key: &[u8; 32]) -> Result<T, SerializerError> {
    let json = open_v4(data, enc_key, RESPONSE_AAD_V4)?;
    serde_json::from_slice(&json).map_err(|e| SerializerError::Deserialize(e.to_string()))
}

/// Client side: decodes one v4 stream frame. `seq` is the frame number the client EXPECTS.
pub fn decode_stream_frame_v4<T: DeserializeOwned>(data: &[u8], enc_key: &[u8; 32], seq: u64) -> Result<T, SerializerError> {
    let json = open_v4(data, enc_key, &stream_frame_aad_v4(seq))?;
    serde_json::from_slice(&json).map_err(|e| SerializerError::Deserialize(e.to_string()))
}

pub(crate) fn unwrap_session_key_v4(packet: &Request, wrap_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, SerializerError> {
    open(wrap_key, &kx_aad_v4(&packet.key_id, &packet.kem_ct, packet.ts, &packet.ctx), &packet.kx).map(Zeroizing::new)
}

pub(crate) fn open_request_data_v4(packet: &Request, enc_key: &[u8; 32]) -> Result<Vec<u8>, SerializerError> {
    let aad = request_aad_v4(&packet.key_id, &packet.kem_ct, &packet.kx, packet.ts, &packet.ctx);
    open(&derive_request_key_v4(enc_key), &aad, &packet.data)
}

pub(crate) fn open_request_headers_v4(packet: &Request, enc_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, SerializerError> {
    open(&derive_request_key_v4(enc_key), &headers_aad_v4(&packet.kx), &packet.hdr).map(Zeroizing::new)
}

fn seal_headers_v4(headers: &[(&str, &str)], req_key: &[u8; 32], kx: &[u8]) -> Result<Vec<u8>, SerializerError> {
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
    let sealed = seal(req_key, &headers_aad_v4(kx), &plain)?;
    if sealed.len() > MAX_SEALED_HEADER_BYTES {
        return Err(SerializerError::Serialize("sealed headers too large".into()));
    }
    Ok(sealed)
}

/// What a v4 packet is sealed with, besides the payload. `ts` is unix seconds; `None` uses this
/// machine's clock. Take it from the signed `issued_at` of a handshake key when the local clock
/// is not trusted.
#[derive(Debug, Clone, Copy, Default)]
pub struct PacketOptions<'a> {
    /// `"METHOD /path"`, or empty for an unbound packet.
    pub ctx:     &'a str,
    /// Header names and values to seal into the packet (see `SPEC.md` section 4.4).
    pub headers: &'a [(&'a str, &'a str)],
    pub ts:      Option<i64>,
}

/// Builds a v4 (CNSA 2.0 profile) request packet.
///
/// `server_pk` is the server's 1665-byte `MLKEM1024-P384` public key (`cnsa_public_key` from
/// the key endpoint). Verify it against the pinned identity with
/// [`alterion_ecdh::verify_served_key_v4`] first. Returns `(wire_bytes, enc_key)`.
pub fn build_request_packet_v4<T: Serialize>(
    value:     &T,
    server_pk: &[u8],
    key_id:    String,
    options:   PacketOptions<'_>,
) -> Result<(Vec<u8>, [u8; 32]), SerializerError> {
    let json_bytes = serde_json::to_vec(value).map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let msgpacked  = serialize(&ByteBuf::from(compress(&json_bytes)?))?;

    let mut enc_key = [0u8; 32];
    aws_lc_rs::rand::fill(&mut enc_key).map_err(|_| SerializerError::Serialize("random generation failed".into()))?;

    let (kem_ct, shared) = alterion_ecdh::cnsa_kem_encapsulate(server_pk)
        .map_err(|e| SerializerError::Serialize(e.to_string()))?;
    let wrap_key = derive_wrap_key_v4(&shared, &kem_ct, server_pk);
    drop(shared);
    let ts = match options.ts {
        Some(ts) => ts,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| SerializerError::Serialize(format!("system clock error: {e}")))?
            .as_secs() as i64,
    };

    let kx = seal(&wrap_key, &kx_aad_v4(&key_id, &kem_ct, ts, options.ctx), &enc_key)?;
    let req_key = derive_request_key_v4(&enc_key);
    let data = seal(&req_key, &request_aad_v4(&key_id, &kem_ct, &kx, ts, options.ctx), &msgpacked)?;
    let hdr = seal_headers_v4(options.headers, &req_key, &kx)?;

    let packet = Request {
        data:      ByteBuf::from(data),
        kx:        ByteBuf::from(kx),
        client_pk: ByteBuf::new(),
        key_id,
        ts,
        v:         ENVELOPE_V4,
        ctx:       options.ctx.to_owned(),
        kem_ct:    ByteBuf::from(kem_ct),
        hdr:       ByteBuf::from(hdr),
    };
    Ok((serialize(&packet)?, enc_key))
}
