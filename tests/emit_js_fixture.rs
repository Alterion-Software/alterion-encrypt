//! Emits a wire fixture for the JavaScript client to decode.
//!
//! This exists because the Rust server and the JS client were written by the same hand against the
//! same assumptions. A test on either side alone proves that side is self-consistent, not that the
//! two agree. Capturing a real response body from the real middleware and having the other language
//! decode it is the only check that catches a shared misunderstanding of the wire.
//!
//! Ignored by default so a normal `cargo test` does not write files. Run it deliberately:
//!
//! ```text
//!   cargo test -p alterion-encrypt --test emit_js_fixture -- --ignored
//! ```

use actix_web::{test, web, App, HttpResponse};
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::tools::serializer::build_request_packet;
use alterion_encrypt::{init_handshake_store, init_key_store};
use futures_util::stream;

/// Where the JS package keeps its fixtures. Relative so this works from a checkout of both repos
/// side by side; skipped with a clear message if the JS repo is not there.
const JS_FIXTURE: &str =
    "../../packages_js/alterion-encrypt/test/fixtures/sealed-stream.json";

const PIECES: [&str; 3] = [
    "event: tick\ndata: 1\n\n",
    "event: ti",
    "ck\ndata: 2\n\n",
];

async fn sse() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/event-stream")
        .streaming(stream::iter(PIECES.iter().map(|p| {
            Ok::<_, actix_web::Error>(web::Bytes::from_static(p.as_bytes()))
        })))
}

#[actix_web::test]
#[ignore = "writes a fixture file; run explicitly with --ignored"]
async fn emit_sealed_stream_fixture_for_the_js_client() {
    let (store, hs) = (init_key_store(3600), init_handshake_store());
    let app = test::init_service(
        App::new()
            .wrap(Interceptor::new_with_memory_replay(store.clone(), hs.clone()))
            .route("/api/stream", web::post().to(sse)),
    )
    .await;

    let (key_id, pk) = {
        let g = store.read().await;
        (g.current.key_id.clone(), g.current.xwing_public_key.to_vec())
    };
    let (wire, enc_key) =
        build_request_packet(&serde_json::json!({ "go": true }), &pk, key_id).unwrap();

    let req = test::TestRequest::post()
        .uri("/api/stream")
        .set_payload(wire)
        .to_request();
    let body = test::call_and_read_body(&app, req).await;

    assert!(!body.is_empty(), "the middleware produced no body to capture");

    let json = serde_json::json!({
        "note": "Captured from the real Actix middleware. Regenerate with \
                 `cargo test -p alterion-encrypt --test emit_js_fixture -- --ignored`.",
        "enc_key_hex": hex::encode(enc_key),
        "body_hex": hex::encode(&body),
        "expected_plaintext": PIECES.concat(),
        // Chunks the client yields: one per piece; the end marker yields nothing.
        "expected_frame_count": PIECES.len(),
        // Frames on the wire: one per piece plus the v2 end marker.
        "expected_wire_frames": PIECES.len() + 1,
    });

    let path = std::path::Path::new(JS_FIXTURE);
    if let Some(dir) = path.parent()
        && std::fs::create_dir_all(dir).is_err() {
            eprintln!("skipping: cannot write {}", dir.display());
            return;
        }
    std::fs::write(path, serde_json::to_string_pretty(&json).unwrap())
        .unwrap_or_else(|e| panic!("failed writing {JS_FIXTURE}: {e}"));
    eprintln!("wrote {JS_FIXTURE} ({} bytes of body)", body.len());
}
