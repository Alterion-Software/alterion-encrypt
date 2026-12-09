//! Adversarial tests for the request-gating controls.
//!
//! These are written to BREAK `exempt_paths` and `require_encrypted`, not to demonstrate them. The
//! gating controls decide whether a request is allowed to skip decryption, so a flaw in either is a
//! confidentiality bypass rather than a bug.

use actix_web::{test, web, App, HttpResponse};
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::{init_handshake_store, init_key_store};

fn interceptor() -> Interceptor {
    Interceptor::new_with_memory_replay(init_key_store(3600), init_handshake_store())
}

async fn sink() -> HttpResponse {
    HttpResponse::Ok().finish()
}

macro_rules! status_of {
    ($app:expr, $req:expr) => {
        match test::try_call_service($app, $req).await {
            Ok(r) => r.status().as_u16(),
            Err(e) => e.as_response_error().status_code().as_u16(),
        }
    };
}

/// ATTACK: reach a protected route by borrowing an exempt route's prefix.
///
/// A plain `starts_with` treats the exemption as a string prefix rather than a path prefix, so any
/// route whose path merely BEGINS with the exempt string inherits the exemption. `/upload` then
/// silently exempts `/uploadmanifest`, which is a different endpoint with different data.
#[actix_web::test]
async fn an_exempt_prefix_does_not_leak_onto_a_route_that_merely_starts_with_it() {
    let mut ic = interceptor();
    ic.exempt_paths = vec!["/api/upload".into()];
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/uploadmanifest", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/uploadmanifest")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    assert_eq!(
        status_of!(&app, req),
        400,
        "a neighbouring route inherited the exemption and accepted plaintext"
    );
}

/// The legitimate half: the exempt route itself, and its sub-paths, stay exempt.
#[actix_web::test]
async fn an_exempt_prefix_still_covers_the_route_and_its_children() {
    let mut ic = interceptor();
    ic.exempt_paths = vec!["/api/upload".into()];
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/upload", web::post().to(sink))
            .route("/api/upload/part/1", web::post().to(sink)),
    )
    .await;

    for uri in ["/api/upload", "/api/upload/part/1"] {
        let req = test::TestRequest::post()
            .uri(uri)
            .set_payload(b"raw multipart bytes".to_vec())
            .to_request();
        assert_eq!(status_of!(&app, req), 200, "exemption failed for {uri}");
    }
}

/// ATTACK: escape the exempt subtree with dot segments, so the router lands somewhere the
/// exemption was never meant to cover while the raw path still matches the prefix.
#[actix_web::test]
async fn dot_segments_cannot_walk_out_of_an_exempt_subtree() {
    let mut ic = interceptor();
    ic.exempt_paths = vec!["/api/upload".into()];
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/upload", web::post().to(sink))
            .route("/api/secret", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/upload/../secret")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    let s = status_of!(&app, req);
    assert!(
        s == 400 || s == 404,
        "dot segments reached {s}: a traversal either exempted a protected route or was routed"
    );
}

/// ATTACK: send a body on a method the middleware does not treat as body-carrying, so the
/// enforcement branch is never reached even though a handler can still read that body.
#[actix_web::test]
async fn a_body_on_a_get_cannot_slip_past_enforcement() {
    let mut ic = interceptor();
    ic.require_encrypted = true;
    // allow_encrypted_get stays false, which is the default and the interesting case.
    let app = test::init_service(
        App::new().wrap(ic).route("/api/thing", web::get().to(sink)),
    )
    .await;

    let req = test::TestRequest::get()
        .uri("/api/thing")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    assert_eq!(
        status_of!(&app, req),
        400,
        "a GET body bypassed enforcement, leaving any handler that reads one uncovered"
    );
}

/// Malformed input must fail closed, and must never panic a worker.
#[actix_web::test]
async fn malformed_packets_fail_without_panicking() {
    let mut ic = interceptor();
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new().wrap(ic).route("/api/thing", web::post().to(sink)),
    )
    .await;

    // Truncated msgpack, a lone map header, high bytes, and an empty-ish frame.
    let payloads: Vec<Vec<u8>> = vec![
        vec![0x82],
        vec![0x82, 0xA9],
        vec![0xFF; 64],
        vec![0x00],
        vec![0xC1, 0xC1, 0xC1, 0xC1],
    ];
    for (i, p) in payloads.into_iter().enumerate() {
        let req = test::TestRequest::post()
            .uri("/api/thing")
            .set_payload(p)
            .to_request();
        let s = status_of!(&app, req);
        assert_eq!(s, 400, "malformed payload {i} was not refused");
    }
}

/// An oversized body must be refused before any decryption work is attempted.
#[actix_web::test]
async fn an_oversized_body_is_refused_before_decryption() {
    let app = test::init_service(
        App::new().wrap(interceptor()).route("/api/thing", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/thing")
        .set_payload(vec![b'x'; 4 * 1024 * 1024])
        .to_request();
    assert_eq!(status_of!(&app, req), 413, "oversized body was accepted");
}

/// An empty exemption list must not accidentally match everything.
#[actix_web::test]
async fn an_empty_exemption_list_exempts_nothing() {
    let mut ic = interceptor();
    ic.exempt_paths = vec![];
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new().wrap(ic).route("/api/thing", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/thing")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    assert_eq!(status_of!(&app, req), 400, "an empty exemption list exempted everything");
}

/// An empty-string exemption must not become a wildcard, since every path starts with "".
#[actix_web::test]
async fn an_empty_string_exemption_is_not_a_wildcard() {
    let mut ic = interceptor();
    ic.exempt_paths = vec![String::new()];
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new().wrap(ic).route("/api/thing", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/thing")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    assert_eq!(
        status_of!(&app, req),
        400,
        "an empty exemption string disabled enforcement everywhere"
    );
}
