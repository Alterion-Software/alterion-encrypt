// SPDX-License-Identifier: Apache-2.0
use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    web, Error, HttpMessage,
    body::{BoxBody, EitherBody, MessageBody},
};
use futures_util::future::{ready, LocalBoxFuture, Ready};
use futures_util::TryStreamExt;
use std::{
    collections::{HashSet, VecDeque},
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::RwLock;
use alterion_ecdh::{KeyStore, HandshakeStore, decapsulate, decapsulate_ephemeral_with, decapsulate_cnsa, decapsulate_cnsa_ephemeral_with, ecdh, ecdh_ephemeral_with};
use crate::tools::v4::{derive_wrap_key_v4, ENVELOPE_V4};
use redis::aio::ConnectionManager;
use serde_bytes::ByteBuf;
use crate::tools::helper::sha2;
use crate::tools::serializer::{
    deserialize_packet, deserialize, decompress,
    derive_wrap_key, derive_wrap_key_v3, unwrap_session_key, open_request_data, open_request_headers,
    build_signed_response_versioned, build_stream_frame, request_context,
    SerializerError, ENVELOPE_LEGACY, ENVELOPE_V3,
    MAX_DECOMPRESSED_SIZE, REPLAY_STORE_TTL_SECS,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default maximum raw request body size (1 MiB). Override via [`Interceptor::max_body_bytes`].
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// The one message every rejected packet gets. Which stage failed (unknown key, bad unwrap,
/// bad tag, replay, stale timestamp) is logged at debug level, never returned.
const REJECTED: &str = "encrypted request rejected";

/// Whether this build can decode the legacy (v1) envelope at all.
pub const LEGACY_ENVELOPE_COMPILED: bool = cfg!(feature = "legacy_envelope");

/// In-memory replay protection store for environments without Redis.
///
/// Remembers a SHA-256 of each `kx` for `ttl`. Entries are kept in insertion order, which is
/// also time order, so expiry only ever pops from the front: pruning costs the number of
/// EXPIRED entries, not the number of live ones. The lock is a plain mutex held for a few
/// hash-set operations, never across an await.
///
/// Per process. Two instances behind one load balancer do not share it, so a packet accepted by
/// one can be replayed to the other within the window. Multi-instance deployments want the
/// Redis `replay_store`.
pub struct MemoryReplayStore {
    inner: Mutex<ReplayInner>,
    ttl:   Duration,
}

struct ReplayInner {
    seen:  HashSet<[u8; 32]>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl MemoryReplayStore {
    /// The one store every [`Interceptor::new_with_memory_replay`] in this process shares.
    ///
    /// An `Interceptor` is built inside the `HttpServer::new` factory, which actix runs once
    /// PER WORKER THREAD. A store created there would be per worker, and a captured packet
    /// would be accepted once by each worker: with four workers, four times. Replay keys are
    /// digests of a per-packet random value, so one store can serve every scope and key store
    /// in the process without collisions.
    pub fn shared() -> Arc<Self> {
        static SHARED: std::sync::OnceLock<Arc<MemoryReplayStore>> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| Self::new(Duration::from_secs(REPLAY_STORE_TTL_SECS))).clone()
    }

    /// Creates an `Arc`-wrapped store whose entries expire after `ttl`. A store made here is
    /// separate from every other; build it ONCE, outside the server factory, and clone the
    /// `Arc` into each worker. Prefer [`shared`](Self::shared).
    pub fn new(ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ReplayInner { seen: HashSet::new(), order: VecDeque::new() }),
            ttl,
        })
    }

    /// Returns `true` if `key` is new (not seen within `ttl`), inserting it.
    /// Returns `false` on replay.
    pub async fn is_new(&self, key: &str) -> bool {
        self.is_new_hash(&sha2::hash(key.as_bytes()))
    }

    /// Same as [`is_new`](Self::is_new) for an already-hashed key.
    pub fn is_new_hash(&self, h: &[u8; 32]) -> bool {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        while let Some((k, at)) = g.order.front() {
            if now.duration_since(*at) < self.ttl {
                break;
            }
            let k = *k;
            g.order.pop_front();
            g.seen.remove(&k);
        }
        if !g.seen.insert(*h) {
            return false;
        }
        g.order.push_back((*h, now));
        true
    }
}

/// Raw decrypted request body, injected into Actix request extensions by [`Interceptor`] after a
/// packet is successfully validated and decrypted.
///
/// Retrieve it inside a handler with:
/// ```rust,ignore
/// let body = req.extensions().get::<DecryptedBody>().cloned();
/// ```
/// `body.0` contains the original plaintext bytes as sent by the client (post-AES-GCM decrypt,
/// before any application-level deserialisation). The bytes are in the same format the client
/// packed them: msgpack-encoded `ByteBuf` wrapping deflate-compressed JSON.
/// Use [`crate::tools::serializer::decode_request_payload`] to complete the decode.
#[derive(Clone)]
pub struct DecryptedBody(pub Vec<u8>);

/// Per-request AES-256 session key, injected alongside [`DecryptedBody`].
///
/// The interceptor stores this so the **response** can be encrypted with the exact same key that
/// the client generated for this request. The client holds the key in memory indexed by request
/// ID and passes it to [`crate::tools::serializer::decode_response_packet`] to decrypt the reply.
///
/// `version` is the envelope version the request arrived with; a handler that seals its own
/// response should call [`RequestSessionKeys::seal`] so a legacy client gets a legacy reply.
///
/// Zeroized on drop: the key material is cleared from memory as soon as the response has been
/// sent and this struct is dropped.
#[derive(Clone, ZeroizeOnDrop)]
pub struct RequestSessionKeys {
    pub enc_key: [u8; 32],
    #[zeroize(skip)]
    pub version: u8,
}

impl RequestSessionKeys {
    /// Seals `json_bytes` in the envelope version this request arrived with.
    pub fn seal(&self, json_bytes: &[u8]) -> Result<Vec<u8>, SerializerError> {
        build_signed_response_versioned(json_bytes, &self.enc_key, self.version)
    }
}

/// Actix-web middleware that transparently decrypts incoming request bodies and encrypts outgoing
/// response bodies using the X-Wing KEM + AES-256-GCM + HMAC-SHA256 pipeline (X25519 for v2).
///
/// # Usage
///
/// Prefer [`Interceptor::new_with_memory_replay`] for new deployments: it enables in-memory
/// replay protection and sensible body/decompression size limits without requiring Redis:
///
/// ```rust,no_run
/// use alterion_encrypt::interceptor::Interceptor;
/// use alterion_encrypt::{init_key_store, init_handshake_store, start_rotation};
///
/// let store = init_key_store(3600);
/// let hs    = init_handshake_store();
/// start_rotation(store.clone(), 3600, hs.clone());
/// // App::new().wrap(Interceptor::new_with_memory_replay(store, hs))
/// ```
///
/// To tune size limits or add Redis replay protection after construction:
/// ```rust,no_run
/// # use alterion_encrypt::interceptor::Interceptor;
/// # use alterion_encrypt::{init_key_store, init_handshake_store};
/// # let store = init_key_store(3600);
/// # let hs    = init_handshake_store();
/// let mut interceptor = Interceptor::new_with_memory_replay(store, hs);
/// interceptor.max_body_bytes        = 5 * 1024 * 1024;  // 5 MiB raw body
/// interceptor.max_decompressed_bytes = 50 * 1024 * 1024; // 50 MiB decompressed
/// // interceptor.replay_store = Some(redis_connection_manager);
/// ```
///
/// **Request path** (POST / PUT / PATCH, and GET when `allow_encrypted_get` is `true`):
/// 1. Collect raw body bytes up to `max_body_bytes`; reject 413 if exceeded.
/// 2. MessagePack-decode a [`Request`](crate::tools::serializer::Request) and validate timestamp.
/// 3. Key exchange -> wrap key -> AES-GCM unwrap `enc_key`. v3: X-Wing decapsulation of `kem_ct`,
///    unwrap bound to `key_id`, `kem_ct`, `ts`, `ctx`. v2: X25519, bound to `key_id`, `client_pk`,
///    `ts`, `ctx`.
/// 4. AES-256-GCM decrypt payload (v2, v3: bound to the whole envelope). A single-use handshake
///    key is consumed only once both the `kx` and the body tag have verified.
/// 5. Check the replay store (Redis, else in-memory). Fails closed on store error.
/// 6. Preflight decompress against `max_decompressed_bytes`; reject 413 if exceeded.
/// 7. Inject `DecryptedBody` and `RequestSessionKeys` into request extensions.
///
/// Every failure in steps 2 to 5 is answered with the same 401 and the same text. Which stage
/// refused the packet is logged, not returned, so a probe cannot map key liveness or clock skew.
///
/// Requests whose body is not a valid encrypted `Request` are REJECTED with 400 by default
/// (`require_encrypted` is on). Set it to `false` on a scope whose clients still send plaintext,
/// and treat that as a migration state, not a configuration: with it off, stripping the envelope
/// downgrades silently to plaintext and the request still succeeds.
///
/// **Response path** (only when `RequestSessionKeys` is present):
/// JSON -> deflate -> msgpack -> AES-256-GCM -> HMAC-SHA256 -> [`Response`](crate::tools::serializer::Response) -> msgpack,
/// in the envelope version the request used.
/// Content type of a sealed stream. A plain `text/event-stream` body has been replaced by
/// length-prefixed MessagePack frames, so it must not keep advertising itself as SSE.
pub const ENCRYPTED_STREAM_MIME: &str = "application/vnd.alterion.encrypted-stream";

/// Does `path` fall inside one of the exempt subtrees?
///
/// Matched on SEGMENT boundaries, not as a raw string prefix. A plain `starts_with` makes the
/// exemption a string prefix, so exempting `/api/upload` also exempts `/api/uploadmanifest`, which
/// is a different endpoint carrying different data. Because an exemption skips decryption entirely,
/// that is a confidentiality bypass rather than a routing curiosity.
///
/// An empty prefix is ignored for the same reason: every path starts with `""`, so one empty string
/// in the list would silently disable the middleware everywhere.
fn path_is_exempt(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| exempt_pattern_matches(path, p))
}

/// Does `path` fall inside the subtree named by `pat`?
///
/// Compared SEGMENT BY SEGMENT, never as a raw string prefix. A plain `starts_with` makes the
/// exemption a string prefix, so exempting `/api/upload` would also exempt `/api/uploadmanifest`,
/// a different endpoint carrying different data. Because an exemption skips decryption entirely,
/// that is a confidentiality bypass rather than a routing curiosity.
///
/// A `*` segment matches exactly one path segment, which is what lets a route with an id in the
/// MIDDLE be exempted: `/documents/*/summary/stream` reaches a streaming endpoint without having
/// to exempt the whole of `/documents` and every document body with it.
///
/// Matching is prefix-wise over segments, so a pattern also covers everything beneath it.
/// An empty pattern matches nothing: every path starts with `""`, so honouring one would silently
/// disable the middleware for the whole scope.
fn exempt_pattern_matches(path: &str, pat: &str) -> bool {
    let pat = pat.trim_end_matches('/');
    if pat.is_empty() {
        return false;
    }
    let pat_segs = pat.trim_start_matches('/').split('/');
    let path_segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    let mut n = 0usize;
    for (i, seg) in pat_segs.enumerate() {
        match path_segs.get(i) {
            Some(actual) if seg == "*" || seg == *actual => n += 1,
            _ => return false,
        }
    }
    n > 0
}

pub struct Interceptor {
    pub key_store:             Arc<RwLock<KeyStore>>,
    pub handshake_store:       HandshakeStore,
    /// Redis-backed replay store. Takes precedence over `memory_replay_store` when `Some`.
    pub replay_store:          Option<ConnectionManager>,
    /// In-memory replay store used when `replay_store` is `None`.
    /// Initialized automatically by [`Interceptor::new_with_memory_replay`].
    pub memory_replay_store:   Option<Arc<MemoryReplayStore>>,
    /// Maximum raw (compressed + encrypted) request body in bytes. Requests exceeding this are
    /// rejected with 413 before any decryption occurs. Default: [`DEFAULT_MAX_BODY_BYTES`] (1 MiB).
    pub max_body_bytes:        usize,
    /// Maximum decompressed payload size in bytes. Requests whose payload would expand beyond this
    /// are rejected with 413 after decryption but before the handler sees the body. Set this to
    /// whatever your largest valid request body is; there is no upper bound imposed by the library.
    /// Default: [`MAX_DECOMPRESSED_SIZE`] (10 MiB).
    pub max_decompressed_bytes: usize,
    /// When `true`, GET requests that carry a body are processed through the full encrypt/decrypt
    /// pipeline identically to POST/PUT/PATCH. The client sends the msgpack-encoded [`Request`]
    /// as the GET body using the same `buildRequestPacket` function. Default: `false`.
    pub allow_encrypted_get:   bool,
    /// Request paths, matched by PREFIX, that bypass this middleware completely: no body is
    /// buffered, nothing is decrypted, and the response is not encrypted.
    ///
    /// This exists because the middleware must read an entire request body into memory before it
    /// can tell whether it is an encrypted packet, and that is incompatible with streaming or
    /// multipart routes. Without an exemption, mounting the interceptor on a scope that also
    /// carries a file upload rejects every upload larger than `max_body_bytes` with a 413. Raising
    /// the limit instead is worse: it buffers the whole upload in memory.
    ///
    /// Exemption takes precedence over `require_encrypted`. Default: empty.
    pub exempt_paths:          Vec<String>,
    /// Encrypt `text/event-stream` responses CHUNK BY CHUNK instead of as one envelope.
    ///
    /// The ordinary response path encrypts one complete body, which an event stream never becomes:
    /// collecting it would buffer for the life of the stream and deliver nothing. Sending it in the
    /// clear instead is worse, because the client authenticated an encrypted request and cannot
    /// tell it was downgraded.
    ///
    /// With this enabled each chunk is sealed on its own and emitted as one length-prefixed
    /// MessagePack frame holding a standard signed response packet. The client decodes each frame
    /// and CONCATENATES the plaintext: the outer frames are transport, the inner byte stream is the
    /// real SSE feed, so a chunk boundary that splits an event is harmless.
    ///
    /// Each frame decodes to `{"seq": <u64>, "data": "<chunk text>"}`, and under the v2 envelope
    /// the frame's tag is bound to `seq` and the stream ends with a `{"fin": true}` frame, so a
    /// client detects dropped, reordered and truncated streams. Default: `true`.
    pub encrypt_streams:       bool,
    /// When `true`, a NON-EMPTY request body that is not a valid encrypted packet is rejected with
    /// 400 rather than passed through to the handler.
    ///
    /// Without this the middleware is opportunistic, so encryption is optional and therefore not a
    /// guarantee: stripping the envelope downgrades silently to plaintext and the request still
    /// succeeds. It is ON by default; turn it off per scope only while that scope still has
    /// plaintext clients.
    ///
    /// EMPTY bodies are still allowed through, because a route that carries no body has nothing to
    /// protect and rejecting them would break ordinary bodyless POSTs. A bodyless route therefore
    /// still needs its own authentication; this flag is about confidentiality of a payload, not
    /// about authenticating a request.
    ///
    /// Turning this on also makes a GET that carries a body an error, unless `allow_encrypted_get`
    /// is set. Otherwise a GET body would never reach the check at all, and any handler reading one
    /// would sit outside the guarantee. Default: `true`.
    pub require_encrypted:     bool,
    /// Accept the legacy (v1) envelope, the one every `alterion-encrypt` JS client before 1.5.0
    /// sends. Default: `true` when the crate is built with the `legacy_envelope` feature (the
    /// default), `false` and not changeable otherwise.
    ///
    /// Nothing in a v1 packet authenticates its timestamp, so while this is on a captured
    /// static-key packet can be replayed once the replay store has forgotten it. Turn it off as
    /// soon as every client sends v2; the switch is here so that needs no rebuild.
    pub accept_legacy_envelope: bool,
    /// Require every v2 packet to carry a `ctx` naming the method and path it was built for.
    /// A packet whose `ctx` is present but does not match the request it arrived on is ALWAYS
    /// refused; this flag additionally refuses packets that left `ctx` empty. Default: `false`,
    /// because clients bind context one call site at a time.
    pub require_request_context: bool,
    /// Refuse every envelope that is not post-quantum (v3). With this off, v2 and (if enabled)
    /// legacy packets are still accepted, and their key exchange is plain X25519: traffic
    /// recorded from those clients today is readable by whoever breaks elliptic curves later.
    ///
    /// Default: `false`, because clients move one release at a time. Turn it on as soon as every
    /// client sends v3; it overrides `accept_legacy_envelope`.
    pub require_post_quantum:  bool,
    /// The lowest envelope version accepted: `0` (no minimum), [`ENVELOPE_V3`] or
    /// [`ENVELOPE_V4`](crate::tools::v4::ENVELOPE_V4). Set it to `ENVELOPE_V4` to accept only
    /// the CNSA 2.0 profile (`MLKEM1024-P384`, SHA-384). `require_post_quantum` is the same as
    /// a minimum of `ENVELOPE_V3`; the higher of the two applies. Default: `0`.
    pub min_envelope:          u8,
    /// Header names (lower case) the server takes from a packet's SEALED header block and sets
    /// on the request before the handler runs, replacing any plain header of the same name.
    /// Names not listed here are ignored even when sealed, so a client cannot inject arbitrary
    /// headers. Default: `["authorization"]`.
    pub sealed_headers:        Vec<String>,
    /// Refuse any request on this scope that carries one of [`sealed_headers`](Self::sealed_headers)
    /// as a PLAIN header.
    ///
    /// Sealing a request needs no secret. So whoever terminates TLS in front of the server can
    /// read a plain `Authorization` header, build a sealed request of their own, attach the
    /// stolen credential and read the sealed reply. With this on, a credential is only accepted
    /// from inside the envelope, where that party cannot see it. Default: `false`, because
    /// clients have to move their credentials into the packet first.
    pub require_sealed_credentials: bool,
}

impl Interceptor {
    /// Creates an `Interceptor` with in-memory replay protection and default size limits
    /// (1 MiB raw body, 10 MiB decompressed).
    ///
    /// This is the recommended constructor for new deployments. Tune `max_body_bytes` and
    /// `max_decompressed_bytes` on the returned value for your workload, or assign `replay_store`
    /// to upgrade to Redis-backed replay detection for multi-instance deployments.
    pub fn new_with_memory_replay(
        key_store:       Arc<RwLock<KeyStore>>,
        handshake_store: HandshakeStore,
    ) -> Self {
        Self {
            key_store,
            handshake_store,
            replay_store:           None,
            memory_replay_store:    Some(MemoryReplayStore::shared()),
            max_body_bytes:         DEFAULT_MAX_BODY_BYTES,
            max_decompressed_bytes: MAX_DECOMPRESSED_SIZE,
            allow_encrypted_get:    false,
            exempt_paths:           Vec::new(),
            encrypt_streams:        true,
            require_encrypted:      true,
            accept_legacy_envelope: LEGACY_ENVELOPE_COMPILED,
            require_request_context: false,
            require_post_quantum:   false,
            min_envelope:           0,
            sealed_headers:         vec!["authorization".to_owned()],
            require_sealed_credentials: false,
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for Interceptor
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    type Response  = ServiceResponse<EitherBody<B>>;
    type Error     = Error;
    type Transform = InterceptorService<S>;
    type InitError = ();
    type Future    = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        if self.exempt_paths.iter().any(|p| p.trim_end_matches('/').is_empty()) {
            tracing::warn!(
                "alterion-encrypt: an empty exempt path was configured and is being IGNORED. \
                 Every path starts with an empty string, so honouring it would disable the \
                 interceptor for the whole scope."
            );
        }
        if self.replay_store.is_none() && self.memory_replay_store.is_none() {
            tracing::warn!(
                "alterion-encrypt: no replay_store configured. Replay attacks are possible \
                 within the timestamp window. Use Interceptor::new_with_memory_replay() \
                 or configure a Redis ConnectionManager for production deployments."
            );
        } else if self.replay_store.is_none() {
            tracing::info!(
                "alterion-encrypt: in-memory replay store is per process; a multi-instance \
                 deployment needs the Redis replay_store."
            );
        }
        let accept_legacy = self.accept_legacy_envelope && LEGACY_ENVELOPE_COMPILED;
        if self.accept_legacy_envelope && !LEGACY_ENVELOPE_COMPILED {
            tracing::warn!(
                "alterion-encrypt: accept_legacy_envelope is set but this build has no \
                 `legacy_envelope` feature; legacy packets will be refused."
            );
        }
        // `require_post_quantum` refuses legacy packets whatever this flag says, so warning about
        // them then would describe a door that is already shut.
        if accept_legacy && !self.require_post_quantum && self.min_envelope == 0 {
            tracing::warn!(
                "alterion-encrypt: legacy (v1) envelopes are accepted. Their timestamp is not \
                 authenticated, so static-key packets are replayable after the replay store TTL. \
                 Set accept_legacy_envelope = false once every client sends v2."
            );
        }
        {
            let min = self.min_envelope.max(if self.require_post_quantum { ENVELOPE_V3 } else { 0 });
            let mut accepted = vec!["v4 (MLKEM1024-P384)"];
            if min <= ENVELOPE_V3 { accepted.push("v3 (X-Wing)"); }
            if min <= 2 { accepted.push("v2 (X25519)"); }
            if min == 0 && accept_legacy { accepted.push("legacy"); }
            tracing::info!(accepted = %accepted.join(", "), "alterion-encrypt: envelope versions accepted on this scope");
        }
        if !self.require_post_quantum && self.min_envelope < ENVELOPE_V3 {
            tracing::warn!(
                "alterion-encrypt: pre-quantum (v2/legacy) envelopes are accepted. Their X25519 \
                 key exchange can be recorded now and decrypted once elliptic curves fall. Set \
                 require_post_quantum = true once every client sends v3."
            );
        }
        if !self.require_encrypted {
            tracing::warn!(
                "alterion-encrypt: require_encrypted is OFF; plaintext bodies pass through to \
                 handlers on this scope."
            );
        }
        ready(Ok(InterceptorService {
            service:               Rc::new(service),
            key_store:             self.key_store.clone(),
            handshake_store:       self.handshake_store.clone(),
            replay_store:          self.replay_store.clone(),
            memory_replay_store:   self.memory_replay_store.clone(),
            max_body_bytes:        self.max_body_bytes,
            max_decompressed_bytes: self.max_decompressed_bytes,
            allow_encrypted_get:   self.allow_encrypted_get,
            exempt_paths:          Rc::new(self.exempt_paths.clone()),
            encrypt_streams:       self.encrypt_streams,
            require_encrypted:     self.require_encrypted,
            accept_legacy_envelope: accept_legacy,
            require_request_context: self.require_request_context,
            min_envelope:          self.min_envelope.max(if self.require_post_quantum { ENVELOPE_V3 } else { 0 }),
            sealed_headers:        Rc::new(self.sealed_headers.iter().map(|h| h.to_ascii_lowercase()).collect()),
            require_sealed_credentials: self.require_sealed_credentials,
        }))
    }
}

/// The concrete [`Service`](actix_web::dev::Service) produced by [`Interceptor::new_transform`].
///
/// One instance is created per worker thread. Holds `Rc`-wrapped references to the inner service
/// and `Arc`-shared references to the key/handshake/replay stores. Not constructed directly;
/// Actix creates it automatically when the middleware is mounted.
pub struct InterceptorService<S> {
    service:               Rc<S>,
    key_store:             Arc<RwLock<KeyStore>>,
    handshake_store:       HandshakeStore,
    replay_store:          Option<ConnectionManager>,
    memory_replay_store:   Option<Arc<MemoryReplayStore>>,
    max_body_bytes:        usize,
    max_decompressed_bytes: usize,
    allow_encrypted_get:   bool,
    exempt_paths:          Rc<Vec<String>>,
    encrypt_streams:       bool,
    require_encrypted:     bool,
    accept_legacy_envelope: bool,
    require_request_context: bool,
    min_envelope:          u8,
    sealed_headers:        Rc<Vec<String>>,
    require_sealed_credentials: bool,
}

/// The uniform rejection. `why` goes to the log only.
fn rejected(why: &str) -> Error {
    tracing::debug!(reason = why, "alterion-encrypt: packet rejected");
    actix_web::error::ErrorUnauthorized(REJECTED)
}

impl<S, B> Service<ServiceRequest> for InterceptorService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error    = Error;
    type Future   = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let service               = self.service.clone();
        let key_store             = self.key_store.clone();
        let handshake_store       = self.handshake_store.clone();
        let replay_store          = self.replay_store.clone();
        let memory_replay_store   = self.memory_replay_store.clone();
        let max_body_bytes        = self.max_body_bytes;
        let max_decompressed_bytes = self.max_decompressed_bytes;
        let allow_encrypted_get   = self.allow_encrypted_get;
        let exempt_paths          = self.exempt_paths.clone();
        let encrypt_streams       = self.encrypt_streams;
        let require_encrypted     = self.require_encrypted;
        let accept_legacy         = self.accept_legacy_envelope;
        let require_ctx           = self.require_request_context;
        let min_envelope          = self.min_envelope;
        let sealed_headers        = self.sealed_headers.clone();
        let require_sealed_creds  = self.require_sealed_credentials;

        Box::pin(async move {
            // Exemption is decided BEFORE the payload is touched. The whole point is that an
            // exempt route never has its body buffered, so checking later would defeat it.
            if !exempt_paths.is_empty() && path_is_exempt(req.path(), &exempt_paths) {
                return Ok(service.call(req).await?.map_into_left_body());
            }

            // A credential in a plain header is visible to whoever terminates TLS, and that
            // party can seal a request of its own around it. Refused before anything else.
            if require_sealed_creds && sealed_headers.iter().any(|h| req.headers().contains_key(h.as_str())) {
                return Err(rejected("credential header sent in the clear"));
            }

            // Owned: the method is read again after `take_payload()`, which needs `&mut req`.
            let method = req.method().as_str().to_owned();
            let path   = req.path().to_owned();
            let has_body = match method.as_str() {
                // HEAD and OPTIONS carry no body in practice, but nothing stops a client sending
                // one, and a route registered for every method would then receive it in the
                // clear. Under enforcement they are read like a GET so that can be refused.
                "HEAD" | "OPTIONS" => require_encrypted,
                // A GET is not normally read as a packet. But when encryption is REQUIRED, a GET
                // that carries a body has to be inspected anyway: skipping it means the enforcement
                // branch is never reached, and a handler that reads a GET body is then completely
                // uncovered. That is a bypass of the guarantee, so an enforced scope reads it.
                "GET"              => allow_encrypted_get || require_encrypted,
                _                  => true,
            };

            if has_body {
                let mut payload = req.take_payload();
                let mut raw = web::BytesMut::new();
                while let Some(chunk) = payload
                    .try_next().await
                    .map_err(actix_web::error::ErrorBadRequest)?
                {
                    raw.extend_from_slice(&chunk);
                    if raw.len() > max_body_bytes {
                        return Err(actix_web::error::ErrorPayloadTooLarge(
                            "request body exceeds maximum allowed size",
                        ));
                    }
                }

                if !raw.is_empty() && require_encrypted && !allow_encrypted_get && method == "GET" {
                    return Err(actix_web::error::ErrorBadRequest(
                        "GET requests must not carry a body on an encrypted endpoint",
                    ));
                }
                if !raw.is_empty() && require_encrypted && matches!(method.as_str(), "HEAD" | "OPTIONS") {
                    return Err(actix_web::error::ErrorBadRequest(
                        "HEAD and OPTIONS requests must not carry a body on an encrypted endpoint",
                    ));
                }

                if !raw.is_empty() {
                    match deserialize_packet(&raw) {
                        Ok(packet) => {
                            // Versions are ordered by strength: legacy 0, v2 2, v3 3, v4 4.
                            if packet.v < min_envelope {
                                return Err(rejected("envelope version below the configured minimum"));
                            }
                            if packet.v == ENVELOPE_LEGACY && !accept_legacy {
                                return Err(rejected("legacy envelope not accepted"));
                            }
                            if packet.v == ENVELOPE_LEGACY && require_ctx {
                                // A legacy packet cannot carry a context at all, so accepting
                                // one here would make the requirement optional.
                                return Err(rejected("legacy envelope cannot be bound to a request"));
                            }
                            if packet.v != ENVELOPE_LEGACY {
                                // A bound packet must have been built for THIS request. A
                                // mismatch is a cross-endpoint replay or a client bug; both are
                                // refused. An unbound packet is allowed unless the operator
                                // requires binding.
                                if packet.ctx.is_empty() {
                                    if require_ctx {
                                        return Err(rejected("request context missing"));
                                    }
                                } else if packet.ctx != request_context(&method, &path) {
                                    return Err(rejected("request context mismatch"));
                                }
                            }

                            // Recover the session key and open the body under a candidate wrap key.
                            // BOTH tags must verify before anything is consumed or remembered:
                            //  - a handshake key is single-use, and a bare key exchange "succeeds"
                            //    for any well-formed input (ML-KEM rejects implicitly, X25519
                            //    accepts any non-low-order point), so consuming on the exchange
                            //    alone would let a stranger burn someone else's pending handshake;
                            //  - the replay marker must not be written for a packet whose body is
                            //    not authentic, or a corrupted copy that arrives first would get
                            //    the genuine packet refused as a replay.
                            type Opened = (Zeroizing<[u8; 32]>, Vec<u8>, Vec<(String, String)>);
                            let open = |wrap_key: Zeroizing<[u8; 32]>| -> Option<Opened> {
                                let enc_key = unwrap_session_key(&packet, &wrap_key).ok()?;
                                let plain   = open_request_data(&packet, &enc_key).ok()?;
                                // The sealed header block is part of the proof: a packet whose
                                // headers do not open is refused before anything is consumed.
                                let headers = open_request_headers(&packet, &enc_key).ok()?;
                                Some((enc_key, plain, headers))
                            };
                            let ephemeral = packet.key_id.starts_with("hs_");
                            let (enc_key, decrypted, opened_headers) = if packet.v == ENVELOPE_V4 {
                                if ephemeral {
                                    decapsulate_cnsa_ephemeral_with(
                                        &handshake_store, &packet.key_id, &packet.kem_ct,
                                        |ss, server_pk| open(derive_wrap_key_v4(ss, &packet.kem_ct, server_pk)),
                                    )
                                    .await
                                    .map_err(|e| rejected(&format!("handshake decapsulate (v4): {e}")))?
                                } else {
                                    let (ss, server_pk) = decapsulate_cnsa(&key_store, &packet.key_id, &packet.kem_ct)
                                        .await
                                        .map_err(|e| rejected(&format!("static decapsulate (v4): {e}")))?;
                                    open(derive_wrap_key_v4(&ss, &packet.kem_ct, &server_pk[..]))
                                        .ok_or_else(|| rejected("unwrap or body tag"))?
                                }
                            } else if packet.v == ENVELOPE_V3 {
                                if ephemeral {
                                    decapsulate_ephemeral_with(
                                        &handshake_store, &packet.key_id, &packet.kem_ct,
                                        |ss, server_pk| open(derive_wrap_key_v3(ss, &packet.kem_ct, server_pk)),
                                    )
                                    .await
                                    .map_err(|e| rejected(&format!("handshake decapsulate: {e}")))?
                                } else {
                                    let (ss, server_pk) = decapsulate(&key_store, &packet.key_id, &packet.kem_ct)
                                        .await
                                        .map_err(|e| rejected(&format!("static decapsulate: {e}")))?;
                                    open(derive_wrap_key_v3(&ss, &packet.kem_ct, &server_pk[..]))
                                        .ok_or_else(|| rejected("unwrap or body tag"))?
                                }
                            } else {
                                let client_pk_bytes: [u8; 32] = packet.client_pk.as_ref()
                                    .try_into()
                                    .map_err(|_| rejected("client_pk length"))?;
                                if ephemeral {
                                    ecdh_ephemeral_with(
                                        &handshake_store, &packet.key_id, &client_pk_bytes,
                                        |ss, server_pk| open(derive_wrap_key(ss, &client_pk_bytes, server_pk)),
                                    )
                                    .await
                                    .map_err(|e| rejected(&format!("handshake ecdh: {e}")))?
                                } else {
                                    let (ss, server_pk) = ecdh(&key_store, &packet.key_id, &client_pk_bytes)
                                        .await
                                        .map_err(|e| rejected(&format!("static ecdh: {e}")))?;
                                    open(derive_wrap_key(&ss, &client_pk_bytes, &server_pk))
                                        .ok_or_else(|| rejected("unwrap or body tag"))?
                                }
                            };

                            // Keyed on a digest of `kx`: fixed size, and the store never holds
                            // ciphertext. `kx` is unique per packet (random key, random nonce).
                            // Checked only now that the whole packet is authentic.
                            let kx_hash = sha2::hash(packet.kx.as_ref());
                            if let Some(mut redis) = replay_store {
                                let seen_key = format!("replay:seen:{}", hex::encode(kx_hash));
                                let is_new: bool = redis::cmd("SET")
                                    .arg(&seen_key).arg(1u8)
                                    .arg("NX").arg("EX").arg(REPLAY_STORE_TTL_SECS)
                                    .query_async::<Option<String>>(&mut redis)
                                    .await
                                    .map_err(|e| {
                                        tracing::error!("replay store unavailable: {e}");
                                        actix_web::error::ErrorInternalServerError("replay store unavailable")
                                    })?
                                    .is_some();
                                if !is_new {
                                    return Err(rejected("replay"));
                                }
                            } else if let Some(mem) = &memory_replay_store
                                && !mem.is_new_hash(&kx_hash) {
                                    return Err(rejected("replay"));
                                }

                            // From here the bytes are authenticated as the client's own, so a
                            // malformed payload is the client's bug and may be told apart.
                            let compressed: ByteBuf = deserialize(&decrypted)
                                .map_err(|_| actix_web::error::ErrorBadRequest("payload msgpack decode failed"))?;
                            match decompress(&compressed, max_decompressed_bytes) {
                                Ok(_) => {}
                                Err(SerializerError::TooLarge) => {
                                    return Err(actix_web::error::ErrorPayloadTooLarge("decompressed payload exceeds limit"));
                                }
                                Err(_) => {
                                    return Err(actix_web::error::ErrorBadRequest("payload decompress failed"));
                                }
                            }

                            for (name, value) in opened_headers {
                                if !sealed_headers.contains(&name) {
                                    continue;
                                }
                                let (Ok(n), Ok(v)) = (
                                    actix_web::http::header::HeaderName::from_bytes(name.as_bytes()),
                                    actix_web::http::header::HeaderValue::from_str(&value),
                                ) else {
                                    return Err(rejected("sealed header is not a valid HTTP header"));
                                };
                                req.headers_mut().insert(n, v);
                            }
                            req.extensions_mut().insert(DecryptedBody(decrypted));
                            req.extensions_mut().insert(RequestSessionKeys {
                                enc_key: *enc_key,
                                version: packet.v,
                            });
                        }
                        Err(SerializerError::Deserialize(_)) => {
                            if require_encrypted {
                                // The body is present and is not an encrypted packet. Passing it on
                                // would accept exactly the downgrade this flag exists to stop.
                                return Err(actix_web::error::ErrorBadRequest(
                                    "this endpoint requires an encrypted request body",
                                ));
                            }
                            let frozen: actix_web::web::Bytes = raw.freeze();
                            let (_, mut pl) = actix_http::h1::Payload::create(true);
                            pl.unread_data(frozen);
                            req.set_payload(actix_web::dev::Payload::from(pl));
                        }
                        // It IS a packet, just not an acceptable one (stale timestamp, unknown
                        // version). Never passed through: a stale packet reaching a handler as
                        // plaintext would be wrong even when passthrough is otherwise allowed.
                        Err(e) => return Err(rejected(&format!("envelope: {e}"))),
                    }
                }
            }

            let session_keys = req.extensions().get::<RequestSessionKeys>().cloned();
            let res          = service.call(req).await?;

            let session_keys = match session_keys {
                Some(k) => k,
                None    => return Ok(res.map_into_left_body()),
            };

            let (req, res)   = res.into_parts();
            let (head, body) = res.into_parts();

            // The response envelope is single-shot: it encrypts one complete body. An event stream
            // never completes, so collecting it would buffer for the life of the stream and the
            // client would receive nothing. Passing it through in the clear instead would be worse,
            // because the client authenticated an encrypted request and cannot tell it was
            // downgraded. Neither is acceptable, so this fails loudly and names the remedy.
            let is_stream = head
                .headers()
                .get(actix_web::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/event-stream"));
            if is_stream {
                if !encrypt_streams {
                    tracing::error!(
                        path = %req.path(),
                        "alterion-encrypt: refusing to encrypt a streaming response with \
                         encrypt_streams disabled. Enable it, or add this path to \
                         Interceptor::exempt_paths (a `*` segment matches one path segment, \
                         e.g. /documents/*/summary/stream)."
                    );
                    return Err(actix_web::error::ErrorInternalServerError(
                        "streaming responses cannot be encrypted; enable encrypt_streams or exempt this path",
                    ));
                }

                // Seal each chunk on its own. `poll_next` is driven directly rather than collecting,
                // which is the whole point: nothing is buffered and the first chunk reaches the
                // client immediately.
                let enc_key = Zeroizing::new(session_keys.enc_key);
                let version = session_keys.version;
                let mut body = Box::pin(body);
                let mut seq: u64 = 0;
                // Once the inner body has ended it is not polled again; polling a finished stream
                // is unspecified. v2 and v3 emit one more frame after it, the end marker.
                let mut inner_done = false;
                let mut fin_sent = false;
                // Bytes of a UTF-8 character whose remainder is in the next chunk. Converting
                // each chunk on its own turned a character split across two chunks into two
                // replacement characters, silently and under a valid tag.
                let mut tail: Vec<u8> = Vec::new();
                let stream = futures_util::stream::poll_fn(move |cx| {
                    use std::task::Poll;
                    let seal = |seq: u64, text: &str, fin: bool, key: &[u8; 32]| {
                        build_stream_frame(seq, text, fin, key, version).map(|sealed| {
                            // Length-prefixed MessagePack, NOT base64 in an SSE `data:` line.
                            // Every other packet on this wire is msgpack, and an encrypted
                            // request cannot use EventSource anyway (it carries a POST body), so
                            // the client is already reading the stream by hand and SSE text
                            // framing would only cost a third more bytes.
                            let mut out = Vec::with_capacity(4 + sealed.len());
                            out.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
                            out.extend_from_slice(&sealed);
                            actix_web::web::Bytes::from(out)
                        })
                    };
                    if inner_done {
                        if !tail.is_empty() {
                            // The stream ended inside a character: that is the handler's
                            // malformed output, and it is passed on as such.
                            let text = String::from_utf8_lossy(&tail).into_owned();
                            tail.clear();
                            seq = seq.saturating_add(1);
                            return match seal(seq, &text, false, &enc_key) {
                                Ok(b) => Poll::Ready(Some(Ok(b))),
                                Err(e) => {
                                    tracing::error!(error = %e, "alterion-encrypt: chunk seal failed");
                                    Poll::Ready(Some(Err(actix_web::error::ErrorInternalServerError(
                                        "stream chunk encryption failed",
                                    ))))
                                }
                            };
                        }
                        if version != ENVELOPE_LEGACY && !fin_sent {
                            fin_sent = true;
                            seq = seq.saturating_add(1);
                            return match seal(seq, "", true, &enc_key) {
                                Ok(b) => Poll::Ready(Some(Ok(b))),
                                Err(e) => {
                                    tracing::error!(error = %e, "alterion-encrypt: end-of-stream frame failed");
                                    Poll::Ready(Some(Err(actix_web::error::ErrorInternalServerError(
                                        "stream chunk encryption failed",
                                    ))))
                                }
                            };
                        }
                        return Poll::Ready(None);
                    }
                    match body.as_mut().poll_next(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(None) => {
                            inner_done = true;
                            // Re-enter immediately so the fin frame (or None) is produced now.
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                        Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(
                            actix_web::error::ErrorInternalServerError("stream body error"),
                        ))),
                        Poll::Ready(Some(Ok(chunk))) => {
                            // A JSON frame, so the ORDINARY client decoder handles it: the payload
                            // of every stream frame is a normal signed response packet. SSE is a
                            // text protocol, so the chunk goes in as a string rather than being
                            // base64-encoded a second time inside the envelope.
                            tail.extend_from_slice(&chunk);
                            let text = match std::str::from_utf8(&tail) {
                                Ok(t) => { let t = t.to_owned(); tail.clear(); t }
                                // Cut inside a character: send what is complete, keep the rest.
                                Err(e) if e.error_len().is_none() => {
                                    let rest = tail.split_off(e.valid_up_to());
                                    let t = String::from_utf8_lossy(&tail).into_owned();
                                    tail = rest;
                                    t
                                }
                                // Bytes that are not UTF-8 at all.
                                Err(_) => { let t = String::from_utf8_lossy(&tail).into_owned(); tail.clear(); t }
                            };
                            if text.is_empty() {
                                // Nothing complete yet; ask for the next chunk.
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                            seq = seq.saturating_add(1);
                            match seal(seq, &text, false, &enc_key) {
                                Ok(b) => Poll::Ready(Some(Ok(b))),
                                // Fail closed here too: a chunk that will not seal leaves as an
                                // error, never in the clear.
                                Err(e) => {
                                    tracing::error!(error = %e, "alterion-encrypt: chunk seal failed");
                                    Poll::Ready(Some(Err(
                                        actix_web::error::ErrorInternalServerError(
                                            "stream chunk encryption failed",
                                        ),
                                    )))
                                }
                            }
                        }
                    }
                });

                // The body is no longer SSE, so it must not still claim to be: a client keying
                // off Content-Type has to be able to tell sealed frames from a plain event stream.
                let mut head = head;
                head.headers_mut().insert(
                    actix_web::http::header::CONTENT_TYPE,
                    actix_web::http::header::HeaderValue::from_static(ENCRYPTED_STREAM_MIME),
                );
                return Ok(ServiceResponse::new(
                    req,
                    head.set_body(BoxBody::new(actix_web::body::BodyStream::new(stream)))
                        .map_into_right_body(),
                ));
            }

            // 1xx, 204 and 304 have no body by definition. Attaching a sealed packet to one puts
            // bytes on the connection that a proxy reads as the start of the NEXT response.
            let status = head.status();
            if status.is_informational()
                || status == actix_web::http::StatusCode::NO_CONTENT
                || status == actix_web::http::StatusCode::NOT_MODIFIED
            {
                return Ok(ServiceResponse::new(req, head.set_body(BoxBody::new(())).map_into_right_body()));
            }

            let body_bytes = actix_web::body::to_bytes(body)
                .await
                .map_err(|_| actix_web::error::ErrorInternalServerError("body collect failed"))?;

            // FAIL CLOSED. Returning the raw body here leaked plaintext to a client that had just
            // proved it wanted end-to-end encryption, silently and with no way for it to notice.
            let encrypted = match session_keys.seal(&body_bytes) {
                Ok(b) => b,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        path = %req.path(),
                        "alterion-encrypt: response encryption failed; refusing to send plaintext"
                    );
                    return Err(actix_web::error::ErrorInternalServerError(
                        "response encryption failed",
                    ));
                }
            };
            let mut session_keys = session_keys;
            session_keys.enc_key.zeroize();

            Ok(ServiceResponse::new(
                req,
                head.set_body(BoxBody::new(encrypted)).map_into_right_body(),
            ))
        })
    }
}
