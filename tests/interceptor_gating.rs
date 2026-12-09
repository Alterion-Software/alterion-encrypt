//! Behaviour of the two request-gating controls: `exempt_paths` and `require_encrypted`.
//!
//! Both exist because an opportunistic interceptor is only a capability. It reads the whole body
//! before it can tell whether it is encrypted, which is incompatible with uploads, and if it
//! accepts plaintext, stripping the envelope downgrades silently. These tests pin the two escapes
//! from that, and pin that the DEFAULT is fail-closed: plaintext is refused unless an operator
//! opts a scope out while its clients migrate.

use actix_web::{test, web, App, HttpResponse};
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::{init_handshake_store, init_key_store};

fn interceptor() -> Interceptor {
    Interceptor::new_with_memory_replay(init_key_store(3600), init_handshake_store())
}

async fn echo(body: web::Bytes) -> HttpResponse {
    HttpResponse::Ok().body(body)
}

/// Status of a call, treating a middleware error as the response it becomes in production.
/// `test::call_service` panics on an `Err` return instead of surfacing its status.
macro_rules! status_of {
    ($app:expr, $req:expr) => {
        match test::try_call_service($app, $req).await {
            Ok(r) => r.status().as_u16(),
            Err(e) => e.as_response_error().status_code().as_u16(),
        }
    };
}

/// Returns without touching the payload. Needed for the large-body cases: `web::Bytes` imposes its
/// OWN 256 KiB extractor limit, so an echo handler would reject a big body for reasons that have
/// nothing to do with the middleware under test.
async fn sink() -> HttpResponse {
    HttpResponse::Ok().finish()
}

/// A body larger than `max_body_bytes`, which an un-exempt route rejects with 413.
fn big_body() -> Vec<u8> {
    vec![b'x'; 4 * 1024 * 1024]
}

#[actix_web::test]
async fn an_unencrypted_body_is_refused_by_default() {
    // Fail closed. A scope that still has plaintext clients must say so explicitly, so that the
    // downgrade is a decision someone made rather than the state everything starts in.
    let app = test::init_service(
        App::new()
            .wrap(interceptor())
            .route("/api/thing", web::post().to(echo)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/thing")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    assert_eq!(status_of!(&app, req), 400, "the default accepted a plaintext body");
}

#[actix_web::test]
async fn an_unencrypted_body_reaches_the_handler_when_a_scope_opts_out() {
    // The migration state: passthrough exists so existing plaintext clients keep working while
    // they move, and only when an operator asks for it.
    let mut ic = interceptor();
    ic.require_encrypted = false;
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/thing", web::post().to(echo)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/thing")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    let res = test::call_service(&app, req).await;
    assert!(res.status().is_success(), "opt-out passthrough was lost");
}

#[actix_web::test]
async fn requiring_encryption_refuses_a_plaintext_body() {
    // The downgrade this flag exists to stop: an envelope stripped off, plaintext sent instead.
    let mut ic = interceptor();
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new().wrap(ic).route("/api/thing", web::post().to(echo)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/thing")
        .set_payload(b"{\"plain\":true}".to_vec())
        .to_request();
    assert_eq!(status_of!(&app, req), 400, "a stripped envelope was accepted");
}

#[actix_web::test]
async fn requiring_encryption_still_allows_a_bodyless_request() {
    // A route carrying no body has no payload to protect, and rejecting it would break ordinary
    // bodyless POSTs. This is a documented limit of the flag, so it is pinned rather than assumed.
    let mut ic = interceptor();
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new().wrap(ic).route("/api/thing", web::post().to(echo)),
    )
    .await;

    let req = test::TestRequest::post().uri("/api/thing").to_request();
    let res = test::call_service(&app, req).await;
    assert!(res.status().is_success(), "a bodyless POST was refused");
}

#[actix_web::test]
async fn an_exempt_path_is_not_buffered_and_so_is_not_size_limited() {
    // The upload case. Without exemption, mounting the interceptor on a scope that also carries a
    // multipart route rejects every upload over max_body_bytes with a 413, and raising the limit
    // instead buffers the whole upload in memory.
    let mut ic = interceptor();
    ic.exempt_paths = vec!["/api/plugins/ducts/upload".into()];
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/plugins/ducts/upload", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/plugins/ducts/upload")
        .set_payload(big_body())
        .to_request();
    assert_eq!(status_of!(&app, req), 200, "an exempt upload was size limited");
}

#[actix_web::test]
async fn a_non_exempt_path_of_the_same_scope_is_still_size_limited() {
    // The converse, so exemption cannot quietly become "the limit is off everywhere".
    let mut ic = interceptor();
    ic.exempt_paths = vec!["/api/plugins/ducts/upload".into()];
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/plugins/ducts/bom", web::post().to(sink)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/plugins/ducts/bom")
        .set_payload(big_body())
        .to_request();
    assert_eq!(status_of!(&app, req), 413, "the size limit leaked past the exempt prefix");
}

#[actix_web::test]
async fn exemption_wins_over_requiring_encryption() {
    // Documented precedence. An upload route cannot satisfy require_encrypted (its body is never
    // read as a packet), so if the flag beat exemption the two could never be used together.
    let mut ic = interceptor();
    ic.exempt_paths = vec!["/api/plugins/ducts/upload".into()];
    ic.require_encrypted = true;
    let app = test::init_service(
        App::new()
            .wrap(ic)
            .route("/api/plugins/ducts/upload", web::post().to(echo)),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/api/plugins/ducts/upload")
        .set_payload(b"raw multipart bytes".to_vec())
        .to_request();
    let res = test::call_service(&app, req).await;
    assert!(res.status().is_success(), "exempt route was refused for being plaintext");
}
