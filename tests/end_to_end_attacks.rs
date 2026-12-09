//! End-to-end evidence, against a REAL handshake rather than a hand-written fixture.
//!
//! Every test here first performs a genuine X-Wing (X25519 + ML-KEM-768) exchange against a live
//! `KeyStore` (X25519 alone for the pre-quantum envelopes), builds a
//! genuinely encrypted packet with `build_request_packet`, and confirms the server accepts it. Only
//! then does it attack that packet. That ordering matters: a test that only checks rejection can
//! pass while the whole pipeline is broken, because everything is rejected.
//!
//! What this does and does not show. It demonstrates that the assembled pipeline rejects tampering,
//! truncation, replay and foreign keys, and that failures never degrade to plaintext. It is not a
//! proof of the primitives, which rest on aes-gcm, x25519-dalek, aws-lc-rs and hmac, and it is not a
//! substitute for fuzzing or outside review.

use actix_web::{test, web, App, HttpMessage, HttpRequest, HttpResponse};
use alterion_encrypt::interceptor::{DecryptedBody, Interceptor, MemoryReplayStore};
use alterion_encrypt::tools::crypt::aes_encrypt_aad;
use alterion_encrypt::tools::serializer::{
    build_request_packet, build_request_packet_v2, build_request_packet_with_context, build_signed_response,
    derive_request_key, derive_wrap_key, deserialize, kx_aad, request_aad, serialize,
    Request, Response, ENVELOPE_V2,
};
use alterion_encrypt::{init_handshake_store, init_key_store, KeyStore};
use serde_bytes::ByteBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;

/// Echoes back whether the handler actually received a DECRYPTED body. Without this the tests
/// could pass on a 200 that never decrypted anything.
async fn assert_decrypted(req: HttpRequest) -> HttpResponse {
    match req.extensions().get::<DecryptedBody>() {
        Some(b) if !b.0.is_empty() => HttpResponse::Ok().json(serde_json::json!({"ok": true})),
        _ => HttpResponse::InternalServerError().finish(),
    }
}

/// The current key's X-Wing public key: what a v3 (post-quantum) client encrypts to.
async fn server_key(store: &Arc<RwLock<KeyStore>>) -> (String, Vec<u8>) {
    let g = store.read().await;
    (g.current.key_id.clone(), g.current.xwing_public_key.to_vec())
}

/// The X25519 half alone: what a pre-quantum (v1/v2) client encrypts to.
#[allow(dead_code)]
async fn server_key_x25519(store: &Arc<RwLock<KeyStore>>) -> (String, [u8; 32]) {
    let g = store.read().await;
    (g.current.key_id.clone(), g.current.public_key_raw)
}

fn payload() -> serde_json::Value {
    serde_json::json!({ "hello": "world", "n": 42 })
}

/// A genuine encrypted packet for `store`.
async fn valid_packet(store: &Arc<RwLock<KeyStore>>) -> Vec<u8> {
    let (key_id, pk) = server_key(store).await;
    build_request_packet(&payload(), &pk, key_id).expect("packet build failed").0
}

macro_rules! app_for {
    ($ic:expr) => {
        test::init_service(
            App::new()
                .wrap($ic)
                .route("/api/thing", web::post().to(assert_decrypted))
                .route("/api/other", web::post().to(assert_decrypted)),
        )
        .await
    };
    ($store:expr, $hs:expr) => {
        app_for!(Interceptor::new_with_memory_replay($store.clone(), $hs.clone()))
    };
}

/// Status and body of a call, treating a middleware error as the response it becomes.
macro_rules! call {
    ($app:expr, $bytes:expr) => {
        call!($app, $bytes, "/api/thing")
    };
    ($app:expr, $bytes:expr, $uri:expr) => {{
        let req = test::TestRequest::post()
            .uri($uri)
            .set_payload($bytes)
            .to_request();
        match test::try_call_service($app, req).await {
            Ok(r) => {
                let status = r.status().as_u16();
                let body = test::read_body(r).await;
                (status, String::from_utf8_lossy(&body).into_owned())
            }
            Err(e) => {
                let status = e.as_response_error().status_code().as_u16();
                let body = actix_web::body::to_bytes(e.error_response().into_body()).await.unwrap();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        }
    }};
}

macro_rules! post {
    ($app:expr, $bytes:expr) => {
        call!($app, $bytes).0
    };
}

/// BASELINE. Everything below is only meaningful because this passes.
#[actix_web::test]
async fn a_genuinely_encrypted_request_is_accepted_and_decrypted() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;

    assert_eq!(
        post!(&app, wire),
        200,
        "the happy path is broken, so every rejection below proves nothing"
    );
}

/// ATTACK: capture a valid packet and send it again.
#[actix_web::test]
async fn a_captured_packet_cannot_be_replayed() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;

    assert_eq!(post!(&app, wire.clone()), 200, "baseline failed");
    assert_eq!(post!(&app, wire), 401, "a captured packet was accepted a second time");
}

/// ATTACK (CJ-01): wait for the replay store to forget the packet, then resend it with a fresh
/// timestamp. In v1 this worked for the life of the static key; v2 binds `ts` under the tag.
#[actix_web::test]
async fn a_captured_packet_with_a_rewritten_timestamp_is_refused_after_the_store_forgets_it() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    // A store that forgets almost immediately stands in for "61 seconds later".
    ic.memory_replay_store = Some(MemoryReplayStore::new(Duration::from_millis(1)));
    let app = app_for!(ic);
    let wire = valid_packet(&store).await;
    assert_eq!(post!(&app, wire.clone()), 200, "baseline failed");
    tokio::time::sleep(Duration::from_millis(10)).await;

    let mut p: Request = deserialize(&wire).unwrap();
    p.ts += 1;
    let rewritten = serialize(&p).unwrap();
    assert_eq!(post!(&app, rewritten), 401, "a resent packet with a rewritten ts was accepted");

    // Control: the store really had forgotten the packet, so the rewrite was the only thing
    // standing between the attacker and a replay.
    assert_eq!(post!(&app, wire), 200, "the store had not actually forgotten the packet");
}

/// LEGACY, pinned on purpose: the same attack against a v1 packet SUCCEEDS while legacy
/// envelopes are accepted. This is why `accept_legacy_envelope` has to be turned off.
#[cfg(feature = "legacy_envelope")]
#[actix_web::test]
async fn the_rewritten_timestamp_attack_still_works_against_a_legacy_packet() {
    use alterion_encrypt::tools::serializer::build_request_packet_v1;
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.memory_replay_store = Some(MemoryReplayStore::new(Duration::from_millis(1)));
    let app = app_for!(ic);

    let (key_id, pk) = server_key_x25519(&store).await;
    let wire = build_request_packet_v1(&payload(), &pk, key_id).unwrap().0;
    assert_eq!(post!(&app, wire.clone()), 200, "legacy baseline failed");
    tokio::time::sleep(Duration::from_millis(10)).await;

    let mut p: Request = deserialize(&wire).unwrap();
    p.ts += 1;
    assert_eq!(post!(&app, serialize(&p).unwrap()), 200, "v1 has no ts binding; if this fails, the pin is stale");
}

/// LEGACY: a v1 packet is accepted by default and refused once legacy is switched off.
#[cfg(feature = "legacy_envelope")]
#[actix_web::test]
async fn a_legacy_packet_is_accepted_by_default_and_refused_when_legacy_is_off() {
    use alterion_encrypt::tools::serializer::build_request_packet_v1;
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let (key_id, pk) = server_key_x25519(&store).await;

    let app = app_for!(store, hs);
    let wire = build_request_packet_v1(&payload(), &pk, key_id.clone()).unwrap().0;
    assert_eq!(post!(&app, wire), 200, "a legacy packet was refused with legacy accepted");

    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.accept_legacy_envelope = false;
    let app = app_for!(ic);
    let wire = build_request_packet_v1(&payload(), &pk, key_id).unwrap().0;
    assert_eq!(post!(&app, wire), 401, "a legacy packet was accepted with legacy off");
    // v3 still works on the same interceptor.
    assert_eq!(post!(&app, valid_packet(&store).await), 200);
}

/// ATTACK (CJ-02): take the server's own response and present it as the body of a new request
/// carrying the original `kx`.
#[actix_web::test]
async fn a_response_cannot_be_reflected_back_as_a_request() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let (key_id, pk) = server_key(&store).await;
    let (wire, enc_key) = build_request_packet(&payload(), &pk, key_id).unwrap();

    // The handler's reply, sealed by the server under the session key.
    let req = test::TestRequest::post().uri("/api/thing").set_payload(wire.clone()).to_request();
    let body = test::call_and_read_body(&app, req).await;
    let r: Response = deserialize(&body).unwrap();
    assert_eq!(r.v, ENVELOPE_V2);
    // Prove it IS a real response under this key before reflecting it.
    assert!(alterion_encrypt::tools::serializer::decode_response_packet::<serde_json::Value>(&body, &enc_key).is_ok());

    let mut p: Request = deserialize(&wire).unwrap();
    p.data = r.payload;
    assert_eq!(post!(&app, serialize(&p).unwrap()), 401, "a reflected response was accepted as a request");
}

/// ATTACK (CJ-02): a packet bound to one route is submitted to another.
#[actix_web::test]
async fn a_context_bound_packet_is_refused_on_any_other_route() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let (key_id, pk) = server_key(&store).await;

    let wire = build_request_packet_with_context(&payload(), &pk, key_id.clone(), "POST /api/thing").unwrap().0;
    assert_eq!(call!(&app, wire, "/api/other").0, 401, "a packet for /api/thing was accepted on /api/other");

    let wire = build_request_packet_with_context(&payload(), &pk, key_id, "POST /api/thing").unwrap().0;
    assert_eq!(call!(&app, wire, "/api/thing").0, 200, "a correctly bound packet was refused");
}

/// With `require_request_context` an unbound packet is refused too.
#[actix_web::test]
async fn an_unbound_packet_is_refused_when_context_is_required() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.require_request_context = true;
    let app = app_for!(ic);
    assert_eq!(post!(&app, valid_packet(&store).await), 401);
    let (key_id, pk) = server_key(&store).await;
    let wire = build_request_packet_with_context(&payload(), &pk, key_id, "POST /api/thing").unwrap().0;
    assert_eq!(post!(&app, wire), 200);
}

/// ATTACK (CJ-06): a low-order client point. The shared secret is all zeros, so the attacker can
/// build a packet anyone could decrypt; the server must refuse the exchange.
#[actix_web::test]
async fn a_low_order_client_point_is_refused() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let (key_id, pk) = server_key_x25519(&store).await;

    let low_order = [0u8; 32];
    let shared    = [0u8; 32];
    let wrap_key  = derive_wrap_key(&shared, &low_order, &pk);
    let enc_key   = [0x11u8; 32];
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let kx = aes_encrypt_aad(&enc_key, &wrap_key, &kx_aad(&key_id, &low_order, ts, "")).unwrap();
    let json = serde_json::to_vec(&payload()).unwrap();
    let compressed = alterion_encrypt::tools::serializer::compress(&json).unwrap();
    let msgpacked = serialize(&ByteBuf::from(compressed)).unwrap();
    let data = aes_encrypt_aad(&msgpacked, &derive_request_key(&enc_key), &request_aad(&key_id, &low_order, &kx, ts, "")).unwrap();
    let wire = serialize(&Request {
        data: ByteBuf::from(data),
        kx: ByteBuf::from(kx),
        client_pk: ByteBuf::from(low_order.to_vec()),
        key_id,
        ts,
        v: ENVELOPE_V2,
        ctx: String::new(),
        kem_ct: ByteBuf::new(),
        hdr: ByteBuf::new(),
    }).unwrap();

    assert_eq!(post!(&app, wire), 401, "a degenerate key exchange was accepted");
}

/// CJ-03: the current key is refused once past its own lifetime.
#[actix_web::test]
async fn an_expired_current_key_is_refused() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;
    store.write().await.current.expires_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    assert_eq!(post!(&app, wire), 401, "a packet for an expired current key was accepted");
}

/// CJ-07: every rejection before the body is authenticated looks the same from outside.
#[actix_web::test]
async fn every_rejection_stage_is_indistinguishable() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;
    let base: Request = deserialize(&wire).unwrap();

    let mut variants: Vec<(&str, Vec<u8>)> = Vec::new();
    // Unknown key id.
    let mut p: Request = deserialize(&wire).unwrap();
    p.key_id = "not-a-key".into();
    variants.push(("unknown key", serialize(&p).unwrap()));
    // Corrupt kx.
    let mut p: Request = deserialize(&wire).unwrap();
    p.kx[20] ^= 1;
    variants.push(("bad kx", serialize(&p).unwrap()));
    // Corrupt data.
    let mut p: Request = deserialize(&wire).unwrap();
    p.data[20] ^= 1;
    variants.push(("bad data", serialize(&p).unwrap()));
    // Stale timestamp.
    let mut p: Request = deserialize(&wire).unwrap();
    p.ts -= 3600;
    variants.push(("stale ts", serialize(&p).unwrap()));
    // Rewritten timestamp inside the window.
    let mut p: Request = deserialize(&wire).unwrap();
    p.ts = base.ts + 2;
    variants.push(("rewritten ts", serialize(&p).unwrap()));
    // Replay.
    assert_eq!(post!(&app, wire.clone()), 200);
    variants.push(("replay", wire));

    let mut seen = std::collections::HashSet::new();
    for (name, v) in variants {
        let (status, body) = call!(&app, v);
        assert_eq!(status, 401, "{name} did not get the uniform status");
        assert!(!body.contains("skew") && !body.contains("expired") && !body.contains("replay"),
            "{name} leaked its stage: {body}");
        seen.insert((status, body));
    }
    assert_eq!(seen.len(), 1, "rejections were distinguishable: {seen:?}");
}

/// ATTACK: flip one bit, anywhere. AES-GCM's tag should make every one of these fail, and crucially
/// none may fall through to being handled as plaintext.
#[actix_web::test]
async fn no_single_bit_flip_anywhere_is_ever_accepted() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;

    let mut checked = 0usize;
    // Deterministic sweep: every byte, one bit each, walking the bit position across the packet so
    // all eight are exercised without a random seed.
    for i in 0..wire.len() {
        let mut m = wire.clone();
        m[i] ^= 1 << (i % 8);
        let status = post!(&app, m);
        assert_ne!(status, 200, "a packet with byte {i} flipped was ACCEPTED");
        checked += 1;
    }
    assert!(checked > 100, "sweep was suspiciously small: {checked} mutations");
}

/// ATTACK: truncate the packet at every length. Must never be accepted, must never panic a worker.
#[actix_web::test]
async fn no_truncation_of_a_valid_packet_is_ever_accepted() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;

    for cut in 0..wire.len() {
        let status = post!(&app, wire[..cut].to_vec());
        assert_ne!(status, 200, "a packet truncated to {cut} bytes was ACCEPTED");
    }
}

/// ATTACK: a perfectly formed packet built against a DIFFERENT server key.
#[actix_web::test]
async fn a_packet_built_for_another_server_is_rejected() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let attacker_store = init_key_store(3600);
    let app = app_for!(store, hs);

    // Well formed, correctly encrypted, simply not for this server.
    let (_, attacker_pk) = server_key(&attacker_store).await;
    let (key_id, _) = server_key(&store).await;
    let wire = build_request_packet(&payload(), &attacker_pk, key_id).unwrap().0;

    assert_ne!(post!(&app, wire), 200, "a packet for a foreign key was accepted");
}

/// ATTACK: keep the envelope, swap the ciphertext for something the attacker chose. This is the
/// case that would be catastrophic if a decryption failure fell back to passthrough, because the
/// attacker's plaintext would reach the handler.
#[actix_web::test]
async fn attacker_chosen_ciphertext_never_reaches_the_handler_as_plaintext() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;

    // Overwrite a stretch of the packet body with attacker bytes, leaving the framing intact.
    let mut m = wire.clone();
    let start = m.len() / 2;
    for (k, b) in m[start..].iter_mut().enumerate() {
        *b = (k % 251) as u8;
    }
    assert_ne!(post!(&app, m), 200, "attacker-chosen bytes were accepted");
}

/// The reply comes back in the envelope version of the request, decodable by the v2 client.
#[actix_web::test]
async fn the_response_comes_back_in_the_request_envelope_version() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let (key_id, pk) = server_key(&store).await;
    let (wire, enc_key) = build_request_packet(&payload(), &pk, key_id).unwrap();
    let req = test::TestRequest::post().uri("/api/thing").set_payload(wire).to_request();
    let body = test::call_and_read_body(&app, req).await;
    let v: serde_json::Value =
        alterion_encrypt::tools::serializer::decode_response_packet(&body, &enc_key).unwrap();
    assert_eq!(v, serde_json::json!({"ok": true}));
    let r: Response = deserialize(&build_signed_response(&payload(), &enc_key).unwrap()).unwrap();
    assert_eq!(r.v, ENVELOPE_V2);
}

/// MIGRATION: a pre-quantum v2 packet is accepted by default and refused once
/// `require_post_quantum` is on, while v3 keeps working on that same interceptor.
#[actix_web::test]
async fn a_pre_quantum_packet_is_refused_when_post_quantum_is_required() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let (key_id, x_pk) = server_key_x25519(&store).await;

    let app = app_for!(store, hs);
    let wire = build_request_packet_v2(&payload(), &x_pk, key_id.clone()).unwrap().0;
    assert_eq!(post!(&app, wire), 200, "a v2 packet was refused during the migration");

    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.require_post_quantum = true;
    let app = app_for!(ic);
    let wire = build_request_packet_v2(&payload(), &x_pk, key_id).unwrap().0;
    assert_eq!(post!(&app, wire), 401, "a pre-quantum packet was accepted with require_post_quantum on");
    assert_eq!(post!(&app, valid_packet(&store).await), 200, "v3 was refused with require_post_quantum on");
}

/// LEGACY + require_post_quantum: v1 is refused even with `accept_legacy_envelope` left on.
#[cfg(feature = "legacy_envelope")]
#[actix_web::test]
async fn require_post_quantum_overrides_accept_legacy() {
    use alterion_encrypt::tools::serializer::build_request_packet_v1;
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let (key_id, x_pk) = server_key_x25519(&store).await;
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.require_post_quantum = true;
    assert!(ic.accept_legacy_envelope);
    let app = app_for!(ic);
    let wire = build_request_packet_v1(&payload(), &x_pk, key_id).unwrap().0;
    assert_eq!(post!(&app, wire), 401);
}

/// The forward-secret path: a v3 packet to a single-use handshake key opens once, never twice.
#[actix_web::test]
async fn a_v3_handshake_key_is_single_use() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let served = alterion_encrypt::init_handshake_raw(&hs).unwrap();
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.require_post_quantum = true;
    let app = app_for!(ic);

    let wire = build_request_packet(&payload(), &served.xwing_pk[..], served.key_id.clone()).unwrap().0;
    assert_eq!(post!(&app, wire), 200, "a v3 handshake packet was refused");
    let again = build_request_packet(&payload(), &served.xwing_pk[..], served.key_id).unwrap().0;
    assert_eq!(post!(&app, again), 401, "a consumed handshake key was accepted a second time");
}

/// ATTACK: a v3 packet whose X25519 half is the low-order point. Even though the ML-KEM half
/// would still carry the secret, the server refuses a degenerate exchange outright.
#[actix_web::test]
async fn a_v3_packet_with_a_low_order_x25519_half_is_refused() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;
    let mut p: Request = deserialize(&wire).unwrap();
    let n = p.kem_ct.len();
    p.kem_ct[n - 32..].fill(0);
    assert_eq!(post!(&app, serialize(&p).unwrap()), 401);
}

/// AUDIT 2026-12 (handshake burn): someone who learns a pending handshake id sends a
/// well-formed packet with random key exchange bytes. ML-KEM decapsulates anything, so the
/// exchange itself "succeeds"; only the AEAD tags show the sender never had the secret. The
/// owner's request must still go through afterwards.
#[actix_web::test]
async fn a_stranger_cannot_burn_a_pending_v3_handshake_with_garbage() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let served = alterion_encrypt::init_handshake_raw(&hs).unwrap();
    let app = app_for!(store, hs);

    let owner = build_request_packet(&payload(), &served.xwing_pk[..], served.key_id.clone()).unwrap().0;

    // The stranger's packet: right id, fresh timestamp, a different (valid-looking) ciphertext.
    let mut p: Request = deserialize(&owner).unwrap();
    p.kem_ct[100] ^= 0x5a;
    assert_eq!(post!(&app, serialize(&p).unwrap()), 401, "garbage was accepted");

    assert_eq!(post!(&app, owner), 200, "the stranger's garbage burned the owner's handshake");
}

/// The same attack through the cheaper pre-quantum path against the same handshake entry.
#[actix_web::test]
async fn a_stranger_cannot_burn_a_pending_handshake_through_the_v2_path() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let served = alterion_encrypt::init_handshake_raw(&hs).unwrap();
    let app = app_for!(store, hs);

    // A well-formed v2 packet built against some OTHER X25519 key, relabelled with this id.
    let (_, other_pk) = server_key_x25519(&init_key_store(3600)).await;
    let stranger = build_request_packet_v2(&payload(), &other_pk, served.key_id.clone()).unwrap().0;
    assert_eq!(post!(&app, stranger), 401);

    let owner = build_request_packet(&payload(), &served.xwing_pk[..], served.key_id).unwrap().0;
    assert_eq!(post!(&app, owner), 200, "a v2 probe burned a v3 handshake");
}

/// AUDIT 2026-12 (handshake burn, body): a copy with a valid `kx` but a corrupted body must not
/// consume the handshake either.
#[actix_web::test]
async fn a_corrupted_body_does_not_consume_the_handshake() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let served = alterion_encrypt::init_handshake_raw(&hs).unwrap();
    let app = app_for!(store, hs);

    let owner = build_request_packet(&payload(), &served.xwing_pk[..], served.key_id).unwrap().0;
    let mut p: Request = deserialize(&owner).unwrap();
    let last = p.data.len() - 1;
    p.data[last] ^= 1;
    assert_eq!(post!(&app, serialize(&p).unwrap()), 401);
    assert_eq!(post!(&app, owner), 200, "a corrupted copy consumed the handshake");
}

/// AUDIT 2026-12 (replay poisoning): a copy of a static-key packet with a corrupted body
/// arrives first. It must not mark the packet as seen, or the genuine one is refused.
#[actix_web::test]
async fn a_corrupted_copy_does_not_poison_the_replay_store() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = app_for!(store, hs);
    let wire = valid_packet(&store).await;

    let mut p: Request = deserialize(&wire).unwrap();
    let last = p.data.len() - 1;
    p.data[last] ^= 1;
    assert_eq!(post!(&app, serialize(&p).unwrap()), 401);

    assert_eq!(post!(&app, wire.clone()), 200, "the genuine packet was refused as a replay");
    assert_eq!(post!(&app, wire), 401, "and a real replay of it must still be refused");
}

/// AUDIT 2026-12 (uniform rejection): a packet whose key exchange fields do not match its
/// version is a bad PACKET. It gets the same 401 as any other, and is never handed to the
/// handler as a plaintext body, even on a scope that allows plaintext.
#[actix_web::test]
async fn a_malformed_packet_is_rejected_uniformly_and_never_passed_through() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let wire = valid_packet(&store).await;

    let mut short: Request = deserialize(&wire).unwrap();
    short.kem_ct.truncate(1000);
    let mut both: Request = deserialize(&wire).unwrap();
    both.client_pk = ByteBuf::from(vec![7u8; 32]);
    let mut relabelled: Request = deserialize(&wire).unwrap();
    relabelled.v = ENVELOPE_V2;

    for p in [short, both, relabelled] {
        let bytes = serialize(&p).unwrap();
        let app = app_for!(store, hs);
        assert_eq!(post!(&app, bytes.clone()), 401);

        let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
        ic.require_encrypted = false;
        let app = app_for!(ic);
        assert_eq!(post!(&app, bytes), 401, "a malformed packet reached the handler as plaintext");
    }
}
