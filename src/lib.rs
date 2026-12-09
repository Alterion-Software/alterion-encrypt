// SPDX-License-Identifier: Apache-2.0
//! # alterion-encrypt
//!
//! End-to-end encrypted request/response pipeline for Actix-web services.
//!
//! ## Architecture
//!
//! The library is built in three layers:
//!
//! | Layer | Crate path | Responsibility |
//! |-------|-----------|----------------|
//! | Key management | `alterion-ecdh` (re-exported) | Rotating X-Wing (X25519 + ML-KEM-768) key store, ephemeral handshakes, hybrid Ed25519 + ML-DSA-65 identity |
//! | Crypto primitives | `tools::crypt` | AES-256-GCM encrypt/decrypt, Argon2id password hashing, pepper store |
//! | Wire format | `tools::serializer` | JSON → deflate → msgpack → AES-GCM → X-Wing KEM wrap → [`Request`](tools::serializer::Request) |
//! | Middleware | `interceptor` | Actix-web [`Transform`](actix_web::dev::Transform) that applies the pipeline transparently |
//!
//! ## Security properties
//!
//! - **Forward secrecy, handshake path only.** A request built against a single-use handshake
//!   key (`hs_` id from [`init_handshake`]) is unrecoverable once the server has used that key,
//!   because the key is deleted on first use. The STATIC path ([`get_current_public_key`]) has
//!   no forward secrecy: the server side is a rotating static key that lives for
//!   `interval + 300` seconds, and whoever obtains it can decrypt every captured request made
//!   to it in that window. Only the client's encapsulation is ephemeral there.
//! - **Payload confidentiality.** AES-256-GCM with a randomly-generated per-request key; the key
//!   itself is wrapped with the KEM-derived wrap key so only the server can recover it.
//! - **Post-quantum key exchange (v3).** The wrap key comes from X-Wing (X25519 + ML-KEM-768),
//!   secure while EITHER half holds, so recorded traffic survives a later break of elliptic
//!   curves. v2 and legacy envelopes (X25519 only) are accepted until
//!   `Interceptor::require_post_quantum` is set.
//! - **Envelope authenticity (v2, v3).** The wrapped key's tag covers `key_id`, the key exchange bytes (`kem_ct` or `client_pk`), `ts`
//!   and the optional request context; the body's tag covers those plus `kx`. A captured packet
//!   cannot have its timestamp, key id or route rewritten.
//! - **Direction separation (v2).** Request, response and stream-frame keys are derived from the
//!   session key with distinct HKDF labels and distinct associated data, so a response cannot be
//!   replayed as a request and a stream frame cannot stand in for a response or another frame.
//! - **Response integrity.** HMAC-SHA256 over the ciphertext, keyed with a key domain-separated
//!   from the encryption key via HKDF-SHA256.
//! - **Replay protection.** Each packet carries a Unix timestamp validated within +/-30 seconds;
//!   the replay store (in-memory or Redis) remembers each `kx` for longer than that window. With a
//!   v2 envelope that is complete. With the legacy envelope the timestamp is unauthenticated and
//!   the replay store is the only control; see `Interceptor::accept_legacy_envelope`.
//! - **Password security.** Argon2id (65 536 KiB, 3 passes, 4 lanes) with a randomly-generated
//!   pepper stored in the OS keyring and rotatable without invalidating existing hashes.
//!
//! ## Typical server setup
//!
//! The primary entry point is [`interceptor::Interceptor`]: mount it as an Actix-web middleware
//! and every encrypted request is transparently decrypted, and every response re-encrypted,
//! using the X-Wing KEM + AES-256-GCM + HMAC-SHA256 pipeline.
//!
//! ## Example
//!
//! ```rust,no_run
//! use alterion_encrypt::{init_key_store, init_handshake_store, start_rotation};
//! use alterion_encrypt::interceptor::{Interceptor, DecryptedBody};
//! use actix_web::{web, App, HttpServer, HttpRequest, HttpMessage, HttpResponse, post, get};
//!
//! #[post("/api/example")]
//! async fn example_handler(req: HttpRequest) -> HttpResponse {
//!     let body = match req.extensions().get::<DecryptedBody>().cloned() {
//!         Some(b) => b,
//!         None    => return HttpResponse::BadRequest().body("missing encrypted body"),
//!     };
//!     // body.0 is the raw decrypted bytes: deserialise however you like
//!     HttpResponse::Ok().json(serde_json::json!({ "ok": true }))
//! }
//!
//! #[actix_web::main]
//! async fn main() -> std::io::Result<()> {
//!     // Rotate X-Wing keys every hour; keep the previous key live for 5 minutes.
//!     let store = init_key_store(3600);
//!     let hs    = init_handshake_store();
//!     start_rotation(store.clone(), 3600, hs.clone());
//!
//!     HttpServer::new(move || {
//!         App::new()
//!             .wrap(Interceptor::new_with_memory_replay(store.clone(), hs.clone()))
//!             .service(example_handler)
//!     })
//!     .bind("0.0.0.0:8080")?
//!     .run()
//!     .await
//! }
//! ```

pub mod interceptor;
pub mod key_endpoints;
pub mod ratelimit;
pub mod tools;

pub use alterion_ecdh::{
    KeyStore, KeyEntry, EcdhError, HandshakeStore, ServedKey,
    init_key_store, init_handshake_store, init_handshake_raw,
    start_rotation, get_current_public_key, get_current_public_key_raw,
    decapsulate, decapsulate_ephemeral_with,
    ecdh, init_handshake, ecdh_ephemeral_with, prune_handshakes,
    IdentityKey, IdentityError, KeyKind, key_kind, verify_served_key_kind, SignedServedKey, verify_served_key, verify_served_key_legacy,
    get_current_public_key_signed, init_handshake_signed,
    XWING_PK_LEN, XWING_CT_LEN, IDENTITY_PK_LEN, IDENTITY_SIG_LEN,
};
#[allow(deprecated)]
pub use alterion_ecdh::{decapsulate_ephemeral, ecdh_ephemeral};
pub use tools::helper::pstore::{load_or_generate_cnsa_identity, load_or_generate_identity};
pub use alterion_ecdh::{
    cnsa_kem_encapsulate, decapsulate_cnsa, decapsulate_cnsa_ephemeral_with, verify_served_key_v4,
    CnsaIdentityKey, CnsaSignedKey, CNSA_KEM_PK_LEN, CNSA_KEM_CT_LEN, CNSA_IDENTITY_PK_LEN, CNSA_IDENTITY_SIG_LEN,
};
pub use tools::v4::ENVELOPE_V4;
pub use key_endpoints::{HandshakeRefused, KeyEndpoints};
pub use ratelimit::{client_key, ClientLimiter, DEFAULT_HANDSHAKES_PER_MINUTE};
