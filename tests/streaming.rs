//! Encrypted `text/event-stream` responses, decoded the way a real client decodes them.
//!
//! The ordinary response path seals one complete body, which an event stream never becomes. These
//! tests pin the streaming path instead: each chunk is sealed on its own, bound to its sequence
//! number, the stream ends with an explicit end marker, and the concatenated plaintext of the
//! frames must reproduce the stream the handler actually wrote.

use actix_web::{test, web, App, HttpResponse};
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::tools::serializer::{build_request_packet, decode_stream_frame};
use alterion_encrypt::{init_handshake_store, init_key_store, KeyStore};
use futures_util::stream;
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Deserialize)]
struct StreamFrame {
    seq: u64,
    data: String,
    #[serde(default)]
    fin: bool,
}

/// Splits a body into its length-prefixed sealed frames without decoding them.
fn split_frames(body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= body.len() {
        let len = u32::from_be_bytes(body[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        out.push(body[i..i + len].to_vec());
        i += len;
    }
    assert_eq!(i, body.len(), "frames do not tile the body");
    out
}

/// Walks sealed frames the way a v2 client does: each frame must open at the sequence number
/// the client expects, and the stream must end with a `fin` frame. Returns the frames and
/// whether the end marker was seen.
fn read_frames(body: &[u8], enc_key: &[u8; 32]) -> (Vec<StreamFrame>, bool) {
    let mut out = Vec::new();
    let mut fin = false;
    for (i, sealed) in split_frames(body).into_iter().enumerate() {
        assert!(!fin, "a frame followed the end marker");
        let frame: StreamFrame = decode_stream_frame(&sealed, enc_key, i as u64 + 1)
            .expect("frame failed to decrypt or verify at its sequence number");
        assert_eq!(frame.seq, i as u64 + 1);
        fin = frame.fin;
        out.push(frame);
    }
    (out, fin)
}

/// The stream the handler writes. Deliberately split so that one SSE event is CUT ACROSS two
/// chunks, which is the case that a naive per-chunk scheme gets wrong.
const PIECES: [&str; 4] = ["event: tick\ndata: 1\n\n", "event: ti", "ck\ndata: 2\n\n", "event: done\ndata: 3\n\n"];

async fn sse() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/event-stream")
        .streaming(stream::iter(PIECES.iter().map(|p| {
            Ok::<_, actix_web::Error>(web::Bytes::from_static(p.as_bytes()))
        })))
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

async fn sealed_body(store: &Arc<RwLock<KeyStore>>, wire: Vec<u8>) -> web::Bytes {
    let hs = init_handshake_store();
    let app = test::init_service(
        App::new()
            .wrap(Interceptor::new_with_memory_replay(store.clone(), hs))
            .route("/api/stream", web::post().to(sse)),
    )
    .await;
    let req = test::TestRequest::post()
        .uri("/api/stream")
        .set_payload(wire)
        .to_request();
    test::call_and_read_body(&app, req).await
}

#[actix_web::test]
async fn an_encrypted_stream_round_trips_and_reassembles_exactly() {
    let store = init_key_store(3600);
    let (key_id, pk) = server_key(&store).await;
    let (wire, enc_key) =
        build_request_packet(&serde_json::json!({"go": true}), &pk, key_id).unwrap();
    let body = sealed_body(&store, wire).await;

    // No plaintext of the real stream may appear on the wire.
    let as_text = String::from_utf8_lossy(&body);
    assert!(!as_text.contains("event: tick"), "the stream leaked in plaintext");

    let (frames, fin) = read_frames(&body, &enc_key);
    assert!(fin, "the stream did not end with an end marker");
    assert_eq!(frames.len(), PIECES.len() + 1, "expected one frame per chunk plus the end marker");
    let reassembled: String = frames.iter().map(|f| f.data.as_str()).collect();
    assert_eq!(
        reassembled,
        PIECES.concat(),
        "the reassembled stream does not match what the handler wrote"
    );
    // The event split across two chunks must survive reassembly.
    assert!(reassembled.contains("event: tick\ndata: 2\n\n"), "a split event was corrupted");
}

/// CJ-11: a stream cut on a frame boundary is detectable, because the end marker is missing.
#[actix_web::test]
async fn a_stream_truncated_on_a_frame_boundary_has_no_end_marker() {
    let store = init_key_store(3600);
    let (key_id, pk) = server_key(&store).await;
    let (wire, enc_key) =
        build_request_packet(&serde_json::json!({"go": true}), &pk, key_id).unwrap();
    let body = sealed_body(&store, wire).await;

    let frames = split_frames(&body);
    let cut: Vec<u8> = frames[..frames.len() - 1].iter().flat_map(|f| {
        let mut v = (f.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(f);
        v
    }).collect();
    let (decoded, fin) = read_frames(&cut, &enc_key);
    assert_eq!(decoded.len(), PIECES.len(), "the cut removed more than the end marker");
    assert!(!fin, "a truncated stream looked complete");
}

/// CJ-02: a frame opens only at its own position; moving it fails before the JSON is parsed.
#[actix_web::test]
async fn a_reordered_stream_frame_does_not_verify() {
    let store = init_key_store(3600);
    let (key_id, pk) = server_key(&store).await;
    let (wire, enc_key) =
        build_request_packet(&serde_json::json!({"go": true}), &pk, key_id).unwrap();
    let body = sealed_body(&store, wire).await;
    let frames = split_frames(&body);

    assert!(decode_stream_frame::<StreamFrame>(&frames[1], &enc_key, 2).is_ok());
    assert!(decode_stream_frame::<StreamFrame>(&frames[1], &enc_key, 1).is_err(), "frame 2 opened as frame 1");
    assert!(decode_stream_frame::<StreamFrame>(&frames[0], &enc_key, 2).is_err(), "frame 1 opened as frame 2");
    // And a frame is not a whole response.
    assert!(alterion_encrypt::tools::serializer::decode_response_packet::<StreamFrame>(&frames[0], &enc_key).is_err());
}

#[actix_web::test]
async fn a_tampered_stream_frame_does_not_verify() {
    let store = init_key_store(3600);
    let (key_id, pk) = server_key(&store).await;
    let (wire, enc_key) =
        build_request_packet(&serde_json::json!({"go": true}), &pk, key_id).unwrap();
    let body = sealed_body(&store, wire).await;

    let mut sealed = split_frames(&body).remove(0);
    let mid = sealed.len() / 2;
    sealed[mid] ^= 0x01;

    let out: Result<StreamFrame, _> = decode_stream_frame(&sealed, &enc_key, 1);
    assert!(out.is_err(), "a tampered stream frame verified");
}

/// LEGACY: a v1 request gets v1 frames (no end marker, decodable by the old client decoder).
#[cfg(feature = "legacy_envelope")]
#[actix_web::test]
async fn a_legacy_request_gets_a_legacy_stream() {
    use alterion_encrypt::tools::serializer::{build_request_packet_v1, decode_response_packet_v1};
    let store = init_key_store(3600);
    let (key_id, pk) = server_key_x25519(&store).await;
    let (wire, enc_key) =
        build_request_packet_v1(&serde_json::json!({"go": true}), &pk, key_id).unwrap();
    let body = sealed_body(&store, wire).await;

    let frames = split_frames(&body);
    assert_eq!(frames.len(), PIECES.len(), "a legacy stream must not gain an end marker");
    let mut reassembled = String::new();
    for (i, sealed) in frames.iter().enumerate() {
        let f: StreamFrame = decode_response_packet_v1(sealed, &enc_key).expect("v1 frame failed");
        assert_eq!(f.seq, i as u64 + 1);
        assert!(!f.fin);
        reassembled.push_str(&f.data);
    }
    assert_eq!(reassembled, PIECES.concat());
}

#[actix_web::test]
async fn an_unencrypted_request_still_gets_an_ordinary_plain_stream_when_a_scope_opts_out() {
    // Passthrough must survive where an operator enables it: a client that never handshook gets
    // the stream as normal SSE, not sealed frames it has no key for.
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let mut ic = Interceptor::new_with_memory_replay(store.clone(), hs.clone());
    ic.require_encrypted = false;
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/stream", web::post().to(sse)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/stream")
        .set_payload(b"{\"go\":true}".to_vec())
        .to_request();
    let body = test::call_and_read_body(&app, req).await;
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(text, PIECES.concat(), "plaintext streaming was altered");
}
