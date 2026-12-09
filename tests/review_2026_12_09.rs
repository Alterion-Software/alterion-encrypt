// SPDX-License-Identifier: Apache-2.0
//! Regression tests for the findings of the 2026-12-09 review round (`reviews/2026-12-09/`).
//! Each test is named for what must hold and cites the finding it closes.

use actix_web::{test, web, App, HttpResponse};
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::tools::serializer::{build_request_packet, build_request_packet_v1, build_request_packet_with_headers, decode_response_packet, decode_stream_frame};
use alterion_encrypt::{init_handshake_store, init_key_store, KeyStore};
use futures_util::stream;
use std::sync::Arc;
use tokio::sync::RwLock;

macro_rules! status_of {
    ($app:expr, $req:expr) => {
        match test::try_call_service($app, $req).await {
            Ok(r) => r.status().as_u16(),
            Err(e) => e.as_response_error().status_code().as_u16(),
        }
    };
}

async fn echo(body: web::Bytes) -> HttpResponse { HttpResponse::Ok().body(body) }
async fn ok() -> HttpResponse { HttpResponse::Ok().body("{\"ok\":true}") }

async fn server_key(store: &Arc<RwLock<KeyStore>>) -> (String, Vec<u8>) {
    let g = store.read().await;
    (g.current.key_id.clone(), g.current.xwing_public_key.to_vec())
}

/// FX-1. An interceptor is built once per worker. Two interceptors over the same key store
/// stand in for two workers: a packet accepted by one must be refused by the other.
#[actix_web::test]
async fn a_packet_accepted_by_one_worker_is_a_replay_on_every_other_worker() {
    let store = init_key_store(3600);
    let hs = init_handshake_store();
    let worker = || Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    let a = test::init_service(App::new().wrap(worker()).route("/api/thing", web::post().to(ok))).await;
    let b = test::init_service(App::new().wrap(worker()).route("/api/thing", web::post().to(ok))).await;

    let (key_id, pk) = server_key(&store).await;
    let (packet, _) = build_request_packet(&serde_json::json!({ "n": 1 }), &pk, key_id).unwrap();
    let send = || test::TestRequest::post().uri("/api/thing").set_payload(packet.clone()).to_request();

    assert_eq!(status_of!(&a, send()), 200, "first delivery");
    assert_eq!(status_of!(&b, send()), 401, "the second worker accepted a replay");
    assert_eq!(status_of!(&a, send()), 401, "the first worker accepted a replay");
}

/// FX-2. Under enforcement a plaintext body must not reach a handler on ANY method.
#[actix_web::test]
async fn a_plaintext_body_on_head_or_options_is_refused_under_enforcement() {
    let ic = Interceptor::new_with_memory_replay(init_key_store(3600), init_handshake_store());
    // `web::route()` matches every method: the case the finding describes.
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::route().to(echo))).await;
    for method in [actix_web::http::Method::OPTIONS, actix_web::http::Method::HEAD] {
        let req = test::TestRequest::default().method(method.clone()).uri("/api/thing").set_payload(b"{\"plain\":true}".to_vec()).to_request();
        assert_eq!(status_of!(&app, req), 400, "{method} with a plaintext body reached the handler");
        // Without a body they still work.
        let req = test::TestRequest::default().method(method.clone()).uri("/api/thing").to_request();
        assert_eq!(status_of!(&app, req), 200, "bodyless {method} was refused");
    }
}

/// FX-6. A 204 has no body; sealing an empty one put bytes after a bodyless status line.
#[actix_web::test]
async fn a_bodyless_status_is_not_given_a_sealed_body() {
    async fn no_content() -> HttpResponse { HttpResponse::NoContent().finish() }
    async fn not_modified() -> HttpResponse { HttpResponse::NotModified().finish() }
    let store = init_key_store(3600);
    let ic = Interceptor::new_with_memory_replay(store.clone(), init_handshake_store());
    let app = test::init_service(App::new().wrap(ic).route("/a", web::post().to(no_content)).route("/b", web::post().to(not_modified))).await;
    for (path, status) in [("/a", 204), ("/b", 304)] {
        let (key_id, pk) = server_key(&store).await;
        let (packet, _) = build_request_packet(&serde_json::json!({}), &pk, key_id).unwrap();
        let res = test::call_service(&app, test::TestRequest::post().uri(path).set_payload(packet).to_request()).await;
        assert_eq!(res.status().as_u16(), status);
        assert!(test::read_body(res).await.is_empty(), "a {status} reply carried a body");
    }
}

/// FX-7, DS-6, JS-14. A multi-byte character cut by a chunk boundary must arrive intact.
#[actix_web::test]
async fn a_character_split_across_two_stream_chunks_survives() {
    const TEXT: &str = "data: caf\u{e9} \u{20ac} \u{1f512} done\n\n";
    async fn sse() -> HttpResponse {
        // One byte per chunk: every multi-byte character is cut at every possible place.
        let chunks: Vec<_> = TEXT.as_bytes().iter().map(|b| Ok::<_, actix_web::Error>(web::Bytes::copy_from_slice(&[*b]))).collect();
        HttpResponse::Ok().content_type("text/event-stream").streaming(stream::iter(chunks))
    }
    let store = init_key_store(3600);
    let ic = Interceptor::new_with_memory_replay(store.clone(), init_handshake_store());
    let app = test::init_service(App::new().wrap(ic).route("/events", web::post().to(sse))).await;
    let (key_id, pk) = server_key(&store).await;
    let (packet, enc_key) = build_request_packet(&serde_json::json!({}), &pk, key_id).unwrap();
    let res = test::call_service(&app, test::TestRequest::post().uri("/events").set_payload(packet).to_request()).await;
    let body = test::read_body(res).await;

    let (mut text, mut i, mut seq, mut fin) = (String::new(), 0usize, 0u64, false);
    while i + 4 <= body.len() {
        let len = u32::from_be_bytes(body[i..i + 4].try_into().unwrap()) as usize;
        seq += 1;
        let frame: serde_json::Value = decode_stream_frame(&body[i + 4..i + 4 + len], &enc_key, seq).unwrap();
        text.push_str(frame["data"].as_str().unwrap());
        fin = frame["fin"].as_bool().unwrap_or(false);
        i += 4 + len;
    }
    assert!(fin, "no end marker");
    assert_eq!(text, TEXT, "the stream text was altered in transit");
    assert!(!text.contains('\u{fffd}'));
}

/// FX-8. `require_request_context` cannot be satisfied by a legacy packet, which has no context.
#[cfg(feature = "legacy_envelope")]
#[actix_web::test]
async fn a_legacy_packet_is_refused_when_a_request_context_is_required() {
    let store = init_key_store(3600);
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), init_handshake_store());
    ic.require_request_context = true;
    ic.require_post_quantum = false;
    ic.accept_legacy_envelope = true;
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::post().to(ok))).await;
    let (key_id, pk) = { let g = store.read().await; (g.current.key_id.clone(), g.current.public_key_raw) };
    let (packet, _) = build_request_packet_v1(&serde_json::json!({}), &pk, key_id).unwrap();
    let req = test::TestRequest::post().uri("/api/thing").set_payload(packet).to_request();
    assert_eq!(status_of!(&app, req), 401);
}

/// DS-13. A positional array is another encoding of the same packet and is not the wire format.
#[actix_web::test]
async fn a_packet_re_encoded_as_an_array_is_refused() {
    use alterion_encrypt::tools::serializer::{parse_packet, Request};
    let store = init_key_store(3600);
    let ic = Interceptor::new_with_memory_replay(store.clone(), init_handshake_store());
    let app = test::init_service(App::new().wrap(ic).route("/api/thing", web::post().to(ok))).await;
    let (key_id, pk) = server_key(&store).await;
    let (packet, _) = build_request_packet(&serde_json::json!({}), &pk, key_id).unwrap();
    let p: Request = parse_packet(&packet).unwrap();
    let as_array = rmp_serde::to_vec(&(&p.data, &p.kx, &p.key_id, p.ts, p.v, &p.ctx, &p.kem_ct)).unwrap();
    let req = test::TestRequest::post().uri("/api/thing").set_payload(as_array).to_request();
    let status = status_of!(&app, req);
    assert!(status == 400 || status == 401, "the array form was accepted ({status})");
    // The genuine bytes are still fresh: the refused copy did not mark them as seen.
    let req = test::TestRequest::post().uri("/api/thing").set_payload(packet).to_request();
    assert_eq!(status_of!(&app, req), 200);
}

/// FX-12. A limit of `usize::MAX` must not overflow into "no limit checked".
#[core::prelude::v1::test]
fn decompress_with_the_largest_limit_does_not_overflow() {
    use alterion_encrypt::tools::serializer::{compress, decompress};
    let data = compress(b"hello").unwrap();
    assert_eq!(decompress(&data, usize::MAX).unwrap(), b"hello");
}

/// Returns the `Authorization` header the handler saw, as JSON.
async fn whoami(req: actix_web::HttpRequest) -> HttpResponse {
    let seen = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
    let extra = req.headers().get("x-injected").and_then(|v| v.to_str().ok()).unwrap_or("");
    HttpResponse::Ok().json(serde_json::json!({ "authorization": seen, "x_injected": extra }))
}

/// DS-1, FX-5. A credential sealed inside the packet reaches the handler as the header, and
/// only header names the server lists are taken from the packet.
#[actix_web::test]
async fn a_sealed_credential_reaches_the_handler_and_unlisted_names_are_ignored() {
    let store = init_key_store(3600);
    let ic = Interceptor::new_with_memory_replay(store.clone(), init_handshake_store());
    let app = test::init_service(App::new().wrap(ic).route("/api/me", web::post().to(whoami))).await;
    let (key_id, pk) = server_key(&store).await;
    let (packet, enc_key) = build_request_packet_with_headers(
        &serde_json::json!({}), &pk, key_id, "POST /api/me",
        &[("Authorization", "Bearer sealed-token"), ("X-Injected", "nope")],
    ).unwrap();
    // A plain header of the same name is REPLACED by the sealed one.
    let req = test::TestRequest::post().uri("/api/me").insert_header(("authorization", "Bearer plain-token")).set_payload(packet).to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status().as_u16(), 200);
    let reply: serde_json::Value = decode_response_packet(&test::read_body(res).await, &enc_key).unwrap();
    assert_eq!(reply["authorization"], "Bearer sealed-token");
    assert_eq!(reply["x_injected"], "", "a header name the server did not list was taken from the packet");
}

/// DS-1, FX-5. With `require_sealed_credentials`, a credential lifted from a plain header is
/// useless: the party that read it cannot present it, sealed request or not.
#[actix_web::test]
async fn a_credential_in_a_plain_header_is_refused_when_sealed_credentials_are_required() {
    let store = init_key_store(3600);
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), init_handshake_store());
    ic.require_sealed_credentials = true;
    let app = test::init_service(App::new().wrap(ic).route("/api/me", web::route().to(whoami))).await;

    // The attack: the proxy seals its own request and attaches the stolen header.
    let (key_id, pk) = server_key(&store).await;
    let (packet, _) = build_request_packet(&serde_json::json!({}), &pk, key_id).unwrap();
    let req = test::TestRequest::post().uri("/api/me").insert_header(("Authorization", "Bearer stolen")).set_payload(packet).to_request();
    assert_eq!(status_of!(&app, req), 401, "a stolen plain credential was accepted on a sealed request");
    // Bodyless, with the plain credential: refused too.
    let req = test::TestRequest::get().uri("/api/me").insert_header(("authorization", "Bearer stolen")).to_request();
    assert_eq!(status_of!(&app, req), 401);
    // The honest client: credential inside the packet.
    let (key_id, pk) = server_key(&store).await;
    let (packet, enc_key) = build_request_packet_with_headers(&serde_json::json!({}), &pk, key_id, "", &[("authorization", "Bearer real")]).unwrap();
    let res = test::call_service(&app, test::TestRequest::post().uri("/api/me").set_payload(packet).to_request()).await;
    assert_eq!(res.status().as_u16(), 200);
    let reply: serde_json::Value = decode_response_packet(&test::read_body(res).await, &enc_key).unwrap();
    assert_eq!(reply["authorization"], "Bearer real");
}

/// A tampered sealed header block is refused, and does not consume a single-use handshake key.
#[actix_web::test]
async fn a_tampered_sealed_header_block_is_refused_without_consuming_the_handshake() {
    use alterion_encrypt::tools::serializer::{parse_packet, serialize};
    let store = init_key_store(3600);
    let hs = init_handshake_store();
    let ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    let app = test::init_service(App::new().wrap(ic).route("/api/me", web::post().to(whoami))).await;
    let served = alterion_encrypt::init_handshake_raw(&hs).unwrap();
    let (packet, _) = build_request_packet_with_headers(&serde_json::json!({}), &served.xwing_pk[..], served.key_id.clone(), "", &[("authorization", "Bearer x")]).unwrap();
    let mut p = parse_packet(&packet).unwrap();
    let n = p.hdr.len();
    p.hdr[n - 1] ^= 1;
    let bad = serialize(&p).unwrap();
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/me").set_payload(bad).to_request()), 401);
    assert_eq!(status_of!(&app, test::TestRequest::post().uri("/api/me").set_payload(packet).to_request()), 200, "the handshake key was consumed by the tampered copy");
}
