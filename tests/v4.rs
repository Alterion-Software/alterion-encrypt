// SPDX-License-Identifier: Apache-2.0
//! Envelope v4 (the CNSA 2.0 parameter profile): frozen vectors and attack tests.
//!
//! The vectors (`vectors/alterion-v4.json`) start from the first official `MLKEM1024-P384`
//! vector of draft-irtf-cfrg-concrete-hybrid-kems-04, so every derived value follows from a
//! published answer. The JavaScript package checks the same file with its own code.
//!
//! Normal runs only VERIFY the frozen file. To rewrite it after a deliberate format change:
//!
//! ```text
//!   ALTERION_REGEN_VECTORS=1 cargo test --test v4
//! ```

use actix_web::{test, web, App, HttpRequest, HttpResponse};
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::tools::serializer::{
    build_request_packet, build_stream_frame, compress, decode_request_payload, open_request_data,
    open_request_headers, parse_packet, request_context, serialize, unwrap_session_key, Request,
};
use alterion_encrypt::tools::v4::{
    build_request_packet_v4, build_signed_response_raw_v4, decode_response_packet_v4,
    decode_stream_frame_v4, derive_request_key_v4, derive_response_key_v4,
    derive_response_mac_key_v4, derive_wrap_key_v4, headers_aad_v4, kx_aad_v4, request_aad_v4,
    seal, stream_frame_aad_v4, PacketOptions, ENVELOPE_V4, RESPONSE_AAD_V4,
};
use alterion_encrypt::{
    init_handshake_raw, init_handshake_store, init_key_store, verify_served_key_v4,
    CnsaIdentityKey, HandshakeStore, KeyEndpoints, KeyStore, CNSA_KEM_CT_LEN, CNSA_KEM_PK_LEN,
};
use alterion_ecdh::{served_key_message_v4, KeyKind};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::stream;
use serde_bytes::ByteBuf;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/alterion-v4.json");
const KEY_ID: &str = "kat-key-0004";
const TS: i64 = 1_796_000_000;
const CTX: &str = "POST /api/example";
const ISSUED_AT: i64 = 1_796_000_000;
/// 2100-01-01T00:00:00Z.
const EXPIRY: i64 = 4_102_444_800;
const ENC_KEY: [u8; 32] = [0x44; 32];

fn h(b: &[u8]) -> String { hex::encode(b) }
fn unhex(v: &Value) -> Vec<u8> { hex::decode(v.as_str().expect("hex string")).expect("hex") }
fn key32(v: &Value) -> [u8; 32] { unhex(v).try_into().expect("32 bytes") }

/// The first official `MLKEM1024-P384` vector: (public key, ciphertext, shared secret).
fn kem() -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let doc: Value = serde_json::from_str(include_str!("../vectors/mlkem1024-p384-draft04.json")).unwrap();
    let t = &doc["tests"][0];
    (unhex(&t["encapsulation_key"]), unhex(&t["ciphertext"]), key32(&t["shared_secret"]))
}

fn payload() -> Value { json!({ "hello": "world", "n": 42, "list": [1, 2, 3] }) }

fn identity_seed() -> [u8; 80] {
    let mut seed = [0u8; 80];
    seed.iter_mut().enumerate().for_each(|(i, b)| *b = (i as u8).wrapping_add(1));
    seed
}

fn generate() -> Value {
    let (server_pk, kem_ct, shared) = kem();
    let wrap_key = derive_wrap_key_v4(&shared, &kem_ct, &server_pk);
    let json_bytes = serde_json::to_vec(&payload()).unwrap();
    let msgpacked = serialize(&ByteBuf::from(compress(&json_bytes).unwrap())).unwrap();
    let kx_aad = kx_aad_v4(KEY_ID, &kem_ct, TS, CTX);
    let kx = seal(&wrap_key, &kx_aad, &ENC_KEY).unwrap();
    let req_aad = request_aad_v4(KEY_ID, &kem_ct, &kx, TS, CTX);
    let req_key = derive_request_key_v4(&ENC_KEY);
    let data = seal(&req_key, &req_aad, &msgpacked).unwrap();
    let headers: std::collections::BTreeMap<String, String> = [("authorization".to_owned(), "Bearer kat-token".to_owned())].into();
    let hdr = seal(&req_key, &headers_aad_v4(&kx), &serialize(&headers).unwrap()).unwrap();
    let packet = |hdr: Vec<u8>| serialize(&Request {
        data: ByteBuf::from(data.clone()), kx: ByteBuf::from(kx.clone()), client_pk: ByteBuf::new(),
        key_id: KEY_ID.into(), ts: TS, v: ENVELOPE_V4, ctx: CTX.into(),
        kem_ct: ByteBuf::from(kem_ct.clone()), hdr: ByteBuf::from(hdr),
    }).unwrap();

    let frames: Vec<Value> = [(1u64, "data: first\n\n", false), (2, "data: second\n\n", false), (3, "", true)]
        .into_iter()
        .map(|(seq, data, fin)| json!({
            "seq": seq, "data": data, "fin": fin,
            "aad": h(&stream_frame_aad_v4(seq)),
            "frame": h(&build_stream_frame(seq, data, fin, &ENC_KEY, ENVELOPE_V4).unwrap()),
        }))
        .collect();

    let identity = CnsaIdentityKey::from_bytes(&identity_seed()).unwrap();
    json!({
        "description": "Frozen vectors for the Alterion v4 envelope (CNSA 2.0 parameter profile). Hex is lowercase. See SPEC.md section 10.",
        "key_exchange": {
            "note": "pk, ct and ss are test vector 1 of draft-irtf-cfrg-concrete-hybrid-kems-04, MLKEM1024-P384",
            "server_pk": h(&server_pk), "kem_ct": h(&kem_ct), "shared_secret": h(&shared),
            "wrap_key": h(wrap_key.as_ref()),
        },
        "key_schedule": {
            "enc_key": h(&ENC_KEY),
            "request_key": h(req_key.as_ref()),
            "response_key": h(derive_response_key_v4(&ENC_KEY).as_ref()),
            "response_mac_key": h(derive_response_mac_key_v4(&ENC_KEY).as_ref()),
        },
        "request": {
            "key_id": KEY_ID, "ts": TS, "ctx": CTX,
            "kx": h(&kx), "kx_aad": h(&kx_aad), "request_aad": h(&req_aad),
            "payload": payload(), "packet": h(&packet(Vec::new())),
        },
        "sealed_headers": {
            "headers": { "authorization": "Bearer kat-token" },
            "aad": h(&headers_aad_v4(&kx)), "hdr": h(&hdr), "packet": h(&packet(hdr.clone())),
        },
        "response": {
            "aad": h(RESPONSE_AAD_V4), "payload": payload(),
            "packet": h(&build_signed_response_raw_v4(&json_bytes, &ENC_KEY).unwrap()),
        },
        "stream": frames,
        "served_key": {
            "identity_seed": h(&identity_seed()),
            "identity_pk": h(&identity.public_key_bytes()),
            "kem_pk_is": "key_exchange.server_pk",
            "key_id": KEY_ID, "kind": "static", "issued_at": ISSUED_AT, "expiry": EXPIRY,
            "message": h(&served_key_message_v4(&server_pk, KEY_ID, KeyKind::Static, ISSUED_AT, EXPIRY)),
            "signature": h(&identity.sign_served_key(&server_pk, KEY_ID, KeyKind::Static, ISSUED_AT, EXPIRY)),
        },
    })
}

fn frozen() -> Value {
    static REGEN: std::sync::Once = std::sync::Once::new();
    REGEN.call_once(|| {
        if std::env::var("ALTERION_REGEN_VECTORS").is_ok_and(|v| v == "1") {
            std::fs::write(FILE, serde_json::to_string_pretty(&generate()).unwrap() + "\n").expect("write vector file");
        }
    });
    serde_json::from_str(&std::fs::read_to_string(FILE).expect("vectors/alterion-v4.json is missing; run with ALTERION_REGEN_VECTORS=1 once")).unwrap()
}

#[core::prelude::v1::test]
fn key_exchange_key_schedule_and_associated_data_match_the_frozen_values() {
    let v = frozen();
    let (server_pk, kem_ct, shared) = kem();
    assert_eq!((server_pk.len(), kem_ct.len()), (CNSA_KEM_PK_LEN, CNSA_KEM_CT_LEN));
    assert_eq!(unhex(&v["key_exchange"]["server_pk"]), server_pk);
    assert_eq!(unhex(&v["key_exchange"]["kem_ct"]), kem_ct);
    assert_eq!(h(derive_wrap_key_v4(&shared, &kem_ct, &server_pk).as_ref()), v["key_exchange"]["wrap_key"]);
    let enc = key32(&v["key_schedule"]["enc_key"]);
    assert_eq!(h(derive_request_key_v4(&enc).as_ref()), v["key_schedule"]["request_key"]);
    assert_eq!(h(derive_response_key_v4(&enc).as_ref()), v["key_schedule"]["response_key"]);
    assert_eq!(h(derive_response_mac_key_v4(&enc).as_ref()), v["key_schedule"]["response_mac_key"]);
    let r = &v["request"];
    let (key_id, ts, ctx) = (r["key_id"].as_str().unwrap(), r["ts"].as_i64().unwrap(), r["ctx"].as_str().unwrap());
    assert_eq!(h(&kx_aad_v4(key_id, &kem_ct, ts, ctx)), r["kx_aad"]);
    assert_eq!(h(&request_aad_v4(key_id, &kem_ct, &unhex(&r["kx"]), ts, ctx)), r["request_aad"]);
    assert_eq!(h(&headers_aad_v4(&unhex(&r["kx"]))), v["sealed_headers"]["aad"]);
    assert_eq!(h(RESPONSE_AAD_V4), v["response"]["aad"]);
    for f in v["stream"].as_array().unwrap() {
        assert_eq!(h(&stream_frame_aad_v4(f["seq"].as_u64().unwrap())), f["aad"]);
    }
}

fn opens(bytes: &[u8], wrap_key: &[u8; 32]) -> bool {
    let Ok(p) = parse_packet(bytes) else { return false };
    unwrap_session_key(&p, wrap_key).and_then(|k| open_request_data(&p, &k).and(open_request_headers(&p, &k))).is_ok()
}

#[core::prelude::v1::test]
fn the_frozen_packets_open_and_no_single_byte_change_is_accepted() {
    let v = frozen();
    let wrap_key = key32(&v["key_exchange"]["wrap_key"]);
    let packet = unhex(&v["request"]["packet"]);
    let p = parse_packet(&packet).unwrap();
    assert_eq!(p.v, ENVELOPE_V4);
    let enc = unwrap_session_key(&p, &wrap_key).unwrap();
    assert_eq!(h(enc.as_ref()), v["key_schedule"]["enc_key"]);
    let body: Value = decode_request_payload(&open_request_data(&p, &enc).unwrap()).unwrap();
    assert_eq!(body, v["request"]["payload"]);

    let with_hdr = unhex(&v["sealed_headers"]["packet"]);
    let ph = parse_packet(&with_hdr).unwrap();
    let headers = open_request_headers(&ph, &unwrap_session_key(&ph, &wrap_key).unwrap()).unwrap();
    assert_eq!(headers, vec![("authorization".to_owned(), "Bearer kat-token".to_owned())]);

    // Exhaustive: every byte of both packets set to every other value.
    for original in [&packet, &with_hdr] {
        assert!(opens(original, &wrap_key));
        let mut accepted = Vec::new();
        for i in 0..original.len() {
            for value in 0..=255u8 {
                if value == original[i] { continue; }
                let mut m = original.clone();
                m[i] = value;
                if opens(&m, &wrap_key) { accepted.push((i, original[i], value)); }
            }
        }
        assert!(accepted.is_empty(), "accepted single-byte changes (offset, from, to): {accepted:02x?}");
        let mut trailing = original.clone();
        trailing.push(0xc0);
        assert!(!opens(&trailing, &wrap_key));
        assert!(!opens(&original[..original.len() - 1], &wrap_key));
    }
    // A packet relabelled to another version fails: the labels differ.
    let mut relabelled: Request = parse_packet(&packet).unwrap();
    relabelled.v = 3;
    assert!(!opens(&serialize(&relabelled).unwrap(), &wrap_key));
}

#[core::prelude::v1::test]
fn the_frozen_response_and_stream_frames_decode_and_do_not_cross_versions() {
    let v = frozen();
    let enc = key32(&v["key_schedule"]["enc_key"]);
    let reply = unhex(&v["response"]["packet"]);
    assert_eq!(decode_response_packet_v4::<Value>(&reply, &enc).unwrap(), v["response"]["payload"]);
    // A v4 reply is not a v3 reply, and not a stream frame.
    assert!(alterion_encrypt::tools::serializer::decode_response_packet::<Value>(&reply, &enc).is_err());
    assert!(decode_stream_frame_v4::<Value>(&reply, &enc, 1).is_err());
    let mut flipped = reply.clone();
    let n = flipped.len();
    flipped[n - 1] ^= 1;
    assert!(decode_response_packet_v4::<Value>(&flipped, &enc).is_err());
    for f in v["stream"].as_array().unwrap() {
        let seq = f["seq"].as_u64().unwrap();
        let frame: Value = decode_stream_frame_v4(&unhex(&f["frame"]), &enc, seq).unwrap();
        assert_eq!(frame["data"], f["data"]);
        assert_eq!(frame["fin"].as_bool().unwrap_or(false), f["fin"].as_bool().unwrap());
        assert!(decode_stream_frame_v4::<Value>(&unhex(&f["frame"]), &enc, seq + 1).is_err());
    }
}

#[core::prelude::v1::test]
fn the_frozen_served_key_signature_verifies_and_every_field_is_bound() {
    let v = frozen();
    let s = &v["served_key"];
    let kem_pk = unhex(&v["key_exchange"]["server_pk"]);
    let identity = CnsaIdentityKey::from_bytes(&unhex(&s["identity_seed"]).try_into().unwrap()).unwrap();
    let pk = unhex(&s["identity_pk"]);
    assert_eq!(identity.public_key_bytes(), pk);
    let (key_id, iat, exp) = (s["key_id"].as_str().unwrap(), s["issued_at"].as_i64().unwrap(), s["expiry"].as_i64().unwrap());
    assert_eq!(h(&served_key_message_v4(&kem_pk, key_id, KeyKind::Static, iat, exp)), s["message"]);
    let sig = unhex(&s["signature"]);
    let now = 1_800_000_000;
    assert!(verify_served_key_v4(&pk, &kem_pk, key_id, KeyKind::Static, iat, exp, &sig, now));
    assert!(!verify_served_key_v4(&pk, &kem_pk, key_id, KeyKind::Handshake, iat, exp, &sig, now));
    assert!(!verify_served_key_v4(&pk, &kem_pk, key_id, KeyKind::Static, iat + 1, exp, &sig, now));
    assert!(!verify_served_key_v4(&pk, &kem_pk, key_id, KeyKind::Static, iat, exp, &sig, exp + 1));
    for i in [0usize, 95, 96, 4000] {
        let mut bad = sig.clone();
        bad[i] ^= 1;
        assert!(!verify_served_key_v4(&pk, &kem_pk, key_id, KeyKind::Static, iat, exp, &bad, now), "byte {i}");
    }
}

// ---- through the real middleware ----

macro_rules! status_of {
    ($app:expr, $req:expr) => {
        match test::try_call_service($app, $req).await {
            Ok(r) => r.status().as_u16(),
            Err(e) => e.as_response_error().status_code().as_u16(),
        }
    };
}

async fn ok() -> HttpResponse { HttpResponse::Ok().json(json!({ "ok": true })) }
async fn whoami(req: HttpRequest) -> HttpResponse {
    HttpResponse::Ok().json(json!({ "auth": req.headers().get("authorization").and_then(|v| v.to_str().ok()) }))
}

async fn static_key(store: &Arc<RwLock<KeyStore>>) -> (String, Vec<u8>, Vec<u8>) {
    let g = store.read().await;
    (g.current.key_id.clone(), g.current.cnsa_public_key.to_vec(), g.current.xwing_public_key.to_vec())
}

fn stores() -> (Arc<RwLock<KeyStore>>, HandshakeStore) { (init_key_store(3600), init_handshake_store()) }

#[actix_web::test]
async fn a_v4_request_is_decrypted_answered_in_v4_and_cannot_be_replayed() {
    let (store, hs) = stores();
    let ic = Interceptor::new_with_memory_replay(store.clone(), hs);
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::post().to(whoami))).await;
    let (key_id, pk, _) = static_key(&store).await;
    let opts = PacketOptions { ctx: &request_context("POST", "/api/thing"), headers: &[("Authorization", "Bearer sealed")], ts: None };
    let (packet, enc_key) = build_request_packet_v4(&json!({ "n": 1 }), &pk, key_id, opts).unwrap();

    let res = test::call_service(&app, test::TestRequest::post().uri("/api/thing").set_payload(packet.clone()).to_request()).await;
    assert_eq!(res.status().as_u16(), 200);
    let body = test::read_body(res).await;
    let reply: Value = decode_response_packet_v4(&body, &enc_key).expect("the reply is a v4 packet");
    assert_eq!(reply["auth"], "Bearer sealed", "the sealed header did not reach the handler");
    // The reply is NOT readable as a v3 reply.
    assert!(alterion_encrypt::tools::serializer::decode_response_packet::<Value>(&body, &enc_key).is_err());

    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(packet.clone()).to_request()), 401, "replay");
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/other").set_payload(packet).to_request()), 401);
}

#[actix_web::test]
async fn a_context_bound_v4_packet_is_refused_on_another_route() {
    let (store, hs) = stores();
    let ic = Interceptor::new_with_memory_replay(store.clone(), hs);
    let app = test::init_service(App::new().wrap(ic).route("/api/a", web::post().to(ok)).route("/api/b", web::post().to(ok))).await;
    let (key_id, pk, _) = static_key(&store).await;
    let (packet, _) = build_request_packet_v4(&json!({}), &pk, key_id, PacketOptions { ctx: "POST /api/a", ..Default::default() }).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/b").set_payload(packet.clone()).to_request()), 401);
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/a").set_payload(packet).to_request()), 200);
}

#[actix_web::test]
async fn when_v4_is_required_a_v3_packet_is_refused_and_v4_still_passes_under_require_post_quantum() {
    let (store, hs) = stores();
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.min_envelope = ENVELOPE_V4;
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::post().to(ok))).await;
    let (key_id, cnsa_pk, xwing_pk) = static_key(&store).await;
    let (v3, _) = build_request_packet(&json!({}), &xwing_pk, key_id.clone()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(v3.clone()).to_request()), 401, "a v3 packet passed a v4 minimum");
    let (v4, _) = build_request_packet_v4(&json!({}), &cnsa_pk, key_id.clone(), PacketOptions::default()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(v4).to_request()), 200);

    // `require_post_quantum` alone is a minimum of v3: both pass.
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs);
    ic.require_post_quantum = true;
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::post().to(ok))).await;
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(v3).to_request()), 200);
    let (v4, _) = build_request_packet_v4(&json!({}), &cnsa_pk, key_id, PacketOptions::default()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(v4).to_request()), 200);
}

#[actix_web::test]
async fn a_v4_handshake_key_is_single_use_and_garbage_does_not_burn_it() {
    let (store, hs) = stores();
    let ic = Interceptor::new_with_memory_replay(store, hs.clone());
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::post().to(ok))).await;
    let k = init_handshake_raw(&hs).unwrap();
    let other = init_handshake_raw(&hs).unwrap();

    // A stranger who knows the id sends a well-formed packet sealed to ANOTHER key.
    let (garbage, _) = build_request_packet_v4(&json!({}), &other.cnsa_pk[..], k.key_id.clone(), PacketOptions::default()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(garbage).to_request()), 401);

    let (first, _) = build_request_packet_v4(&json!({}), &k.cnsa_pk[..], k.key_id.clone(), PacketOptions::default()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(first).to_request()), 200, "the garbage burned the handshake");
    let (second, _) = build_request_packet_v4(&json!({}), &k.cnsa_pk[..], k.key_id.clone(), PacketOptions::default()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(second).to_request()), 401, "a handshake key was used twice");
    // The X-Wing key of that handshake is spent as well.
    let (v3, _) = build_request_packet(&json!({}), &k.xwing_pk[..], k.key_id.clone()).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/thing").set_payload(v3).to_request()), 401);
}

#[actix_web::test]
async fn a_v4_stream_is_sealed_frame_by_frame_and_ends_with_fin() {
    async fn sse() -> HttpResponse {
        let chunks = ["data: one\n\n", "data: caf\u{e9}\n\n"].map(|c| Ok::<_, actix_web::Error>(web::Bytes::from_static(c.as_bytes())));
        HttpResponse::Ok().content_type("text/event-stream").streaming(stream::iter(chunks))
    }
    let (store, hs) = stores();
    let ic = Interceptor::new_with_memory_replay(store.clone(), hs);
    let app = test::init_service(App::new().wrap(ic).route("/events", web::post().to(sse))).await;
    let (key_id, pk, _) = static_key(&store).await;
    let (packet, enc_key) = build_request_packet_v4(&json!({}), &pk, key_id, PacketOptions::default()).unwrap();
    let body = test::read_body(test::call_service(&app, test::TestRequest::post().uri("/events").set_payload(packet).to_request()).await).await;
    let (mut text, mut i, mut seq, mut fin) = (String::new(), 0usize, 0u64, false);
    while i + 4 <= body.len() {
        let len = u32::from_be_bytes(body[i..i + 4].try_into().unwrap()) as usize;
        seq += 1;
        let frame: Value = decode_stream_frame_v4(&body[i + 4..i + 4 + len], &enc_key, seq).expect("v4 frame");
        text.push_str(frame["data"].as_str().unwrap());
        fin = frame["fin"].as_bool().unwrap_or(false);
        i += 4 + len;
    }
    assert!(fin, "no end marker");
    assert_eq!(text, "data: one\n\ndata: caf\u{e9}\n\n");
}

/// The key endpoints serve both key types under one id, each signed by its own identity, and
/// the v4 signature refuses a static key offered as a single-use key.
#[actix_web::test]
async fn the_key_endpoints_serve_signed_v4_keys_of_the_stated_kind() {
    let (store, hs) = stores();
    let v3_id = Arc::new(alterion_encrypt::IdentityKey::generate());
    let v4_id = Arc::new(CnsaIdentityKey::generate());
    let keys = KeyEndpoints::with_identities(store, hs, Some(v3_id.clone()), Some(v4_id.clone()));
    let b64 = |v: &Value| B64.decode(v.as_str().unwrap()).unwrap();
    let now = chrono::Utc::now().timestamp();
    let id_pk = b64(&keys.identity()["cnsa_identity_key"]);
    assert_eq!(id_pk, v4_id.public_key_bytes());

    let s = keys.static_key().await;
    let h = keys.handshake().unwrap();
    assert_eq!((s["kind"].as_str(), h["kind"].as_str()), (Some("static"), Some("handshake")));
    let check = |r: &Value, id: &str, kind| verify_served_key_v4(&id_pk, &b64(&r["cnsa_public_key"]), id, kind, r["issued_at"].as_i64().unwrap(), r["expiry"].as_i64().unwrap(), &b64(&r["cnsa_sig"]), now);
    let (sid, hid) = (s["key_id"].as_str().unwrap(), h["handshake_id"].as_str().unwrap());
    assert!(check(&s, sid, KeyKind::Static));
    assert!(check(&h, hid, KeyKind::Handshake));
    assert!(!check(&s, sid, KeyKind::Handshake), "the static key passed as a single-use key");
    assert!(!check(&h, hid, KeyKind::Static));
    assert!((now - h["issued_at"].as_i64().unwrap()).abs() <= 2, "a handshake key's issued_at is the server's clock");
    // The v3 fields are still there for v3 clients, with their own signature.
    assert!(alterion_encrypt::verify_served_key(&v3_id.public_key_bytes(), &b64(&h["xwing_public_key"]), hid, h["expiry"].as_i64().unwrap(), &b64(&h["pq_sig"]), now));
}
