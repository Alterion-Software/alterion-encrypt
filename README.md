<div align="center">
    <picture>
        <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
        <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.png">
        <img alt="Alterion Logo" src="assets/logo-dark.png" width="400">
    </picture>
</div>

<div align="center">

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/alterion-encrypt.svg)](https://crates.io/crates/alterion-encrypt)
[![Rust](https://img.shields.io/badge/Rust-2024-orange?style=flat&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Actix-web](https://img.shields.io/badge/Actix--web-4-green?style=flat)](https://actix.rs/)
[![AES-256-GCM](https://img.shields.io/badge/AES--256--GCM-Encrypted-blue?style=flat)](https://docs.rs/aes-gcm)
[![GitHub](https://img.shields.io/badge/GitHub-Alterion--Software-181717?style=flat&logo=github&logoColor=white)](https://github.com/Alterion-Software)
[![Socket Badge](https://badge.socket.dev/cargo/package/alterion-encrypt/2.0.0)](https://badge.socket.dev/cargo/package/alterion-encrypt/2.0.0)

_A full end-to-end encryption pipeline for Actix-web: hybrid post-quantum key exchange (X-Wing: X25519 + ML-KEM-768), AES-256-GCM session encryption, Argon2id password hashing, and a MessagePack + Deflate request/response pipeline, all behind a single middleware._

> **JavaScript/TypeScript client?** See [alterion-encrypt-js](https://github.com/Alterion-Software/alterion-encrypt-js): the framework-agnostic JS counterpart implementing the same wire protocol.

---

</div>

## What it does

Each request from the client is packaged as a `Request`:

```
Client → Request { v: 3, data: AES-256-GCM ciphertext, kx, kem_ct: X-Wing ciphertext, key_id, ts, ctx }
```

This is the **v3 envelope** (alterion-encrypt 2.0), the post-quantum one. The key exchange is
X-Wing (draft-connolly-cfrg-xwing-kem-06): X25519 and ML-KEM-768 combined, so the session key
stays secret as long as EITHER holds. Traffic recorded today stays confidential even against an
attacker who later breaks elliptic curves, by quantum computer or otherwise. The `kx` tag covers
`key_id`, `kem_ct`, `ts` and `ctx`; the `data` tag covers those plus `kx`. Request, response and
stream frames use three keys derived from the session key with distinct HKDF labels.

The pre-quantum v2 envelope (X25519 only) and the legacy v1 envelope are still decoded during the
migration; `Interceptor::require_post_quantum` refuses both. See **Envelope versions** below for
the rollout order.

The `Interceptor` middleware:

1. **Decrypts the request**: decapsulates the client's X-Wing ciphertext (X25519 ECDH for v2), derives a `wrap_key` via HKDF-SHA256, uses it to unwrap the client's randomly-generated `enc_key` from `kx`, then AES-GCM-decrypts the payload. The raw bytes are injected into request extensions as `DecryptedBody` for your handlers to read.
2. **Encrypts the response**: re-encrypts the JSON response body with the **same** `enc_key` the client generated. A separate HMAC key is derived from `enc_key` via HKDF and used to sign the ciphertext. The response is `Response { payload, hmac }`, so no second key exchange round-trip is needed.

`build_request_packet` and `decode_response_packet` in `tools::serializer` implement the matching client-side pipeline so Rust clients can participate in the same exchange without re-implementing the protocol.

The X-Wing key pair rotates automatically on a configurable interval with a 300-second grace window so in-flight requests using the previous key still succeed. Every key, the current one included, is refused once its lifetime (`interval + 300` s) has passed, so a deployment that never starts rotation fails closed instead of serving one key forever.

> **Forward secrecy applies to the handshake path only.** A request built against a single-use
> `hs_` key (`init_handshake`) cannot be decrypted after the fact. The static rotating key has
> no forward secrecy: whoever obtains it can read every captured request made to it during its
> lifetime. Browser clients use the handshake path by default.

---

## Crate layout

```
alterion_encrypt
├── interceptor    Actix-web middleware: the main public API
└── tools
    ├── crypt      AES-256-GCM encrypt/decrypt, Argon2id password hashing, Argon2id KDF
    ├── serializer MessagePack serialisation, Deflate compression, signed-response builder
    └── helper
        ├── hmac   HMAC-SHA256 sign / constant-time verify
        ├── sha2   SHA-256: raw bytes, hex string, file hash
        └── pstore Versioned pepper store via OS native keyring (cross-platform)
```

---

## Quick start

### 1. Add the dependency

```toml
[dependencies]
alterion-encrypt = "2.0"
alterion-ecdh    = "2.0"
```

### 2. Initialise the key store and mount the interceptor

```rust
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::{init_key_store, init_handshake_store, start_rotation};
use actix_web::{web, App, HttpServer};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Rotate X-Wing keys every hour; keep the previous key live for 5 minutes.
    let store = init_key_store(3600);
    let hs    = init_handshake_store();
    start_rotation(store.clone(), 3600, hs.clone());

    HttpServer::new(move || {
        App::new()
            .wrap(Interceptor::new_with_memory_replay(store.clone(), hs.clone()))
            // your routes here
    })
    .bind("0.0.0.0:8080")?
    .run()
    .await
}
```

### 2b. Exempting routes, and requiring encryption

By default the interceptor is **opportunistic**: a body that is not a valid encrypted packet is
passed through to the handler untouched. That is what allows a running deployment to adopt
encryption one client at a time. It also means encryption is optional, so on its own it is a
capability rather than a guarantee: strip the envelope and the request still succeeds.

Two controls turn it into a guarantee.

```rust
let mut interceptor = Interceptor::new_with_memory_replay(store.clone(), hs.clone());

// Routes that must NOT be intercepted, matched on path segments.
// The middleware has to read a whole body before it can tell whether it is encrypted, which is
// incompatible with streaming and multipart. Without an exemption, mounting it on a scope that
// also carries an upload rejects every upload over `max_body_bytes` with a 413, and raising that
// limit is worse because it buffers the entire upload in memory.
interceptor.exempt_paths = vec!["/api/plugins/ducts/upload".into()];

// Refuse plaintext on everything else in this scope. Turn this on once every client of the
// scope encrypts, otherwise you will lock out the ones that do not.
interceptor.require_encrypted = true;
```

`exempt_paths` matches on **segment boundaries**, so `/api/upload` covers `/api/upload` and
`/api/upload/part/1` but never `/api/uploadmanifest`. An empty string in the list is ignored and
logged: every path starts with `""`, so honouring one would silently disable the middleware for the
whole scope. Exemption takes precedence over `require_encrypted`.

Two limits of `require_encrypted` worth knowing:

* An **empty** body is still allowed through, because a route carrying no body has no payload to
  protect and rejecting it would break ordinary bodyless POSTs. Such a route still needs its own
  authentication. This flag is about the confidentiality of a payload, not about authenticating a
  request.
* A **GET carrying a body** is rejected outright unless `allow_encrypted_get` is also set. Without
  that rule a GET body would never reach the check, leaving any handler that reads one uncovered.

### 2c. Streaming responses

A `text/event-stream` response cannot go through the ordinary response path: that path seals ONE
complete body, and an event stream never completes, so collecting it would buffer for the life of
the stream and deliver nothing. Sending it in the clear instead is worse, because the client
authenticated an encrypted request and has no way to tell it was downgraded.

With `encrypt_streams` (default `true`) each chunk is sealed on its own and written as a
length-prefixed MessagePack frame:

```text
[ u32 big-endian length ][ msgpack Response { payload, hmac } ]
[ u32 big-endian length ][ msgpack Response { payload, hmac } ]
...
```

There is no base64 and no SSE text framing. Every other packet on this wire is MessagePack, and an
encrypted request cannot use `EventSource` anyway because it carries a POST body, so the client is
already reading the stream by hand and text framing would only cost a third more bytes.

The response `Content-Type` is rewritten to `application/vnd.alterion.encrypted-stream`, so a client
can tell sealed frames from a plain event stream.

Each frame decrypts to `{"seq": <u64>, "data": "<chunk text>"}` using the SAME
`decode_response_packet` a client already uses, so no new primitive is needed. Clients must
**concatenate** `data` across frames: the frames are transport, the inner byte stream is the real
SSE feed, so a chunk boundary that splits an event is harmless.

```js
// alterion-encrypt-js exposes this as decodeEncryptedStream
const len   = view.getUint32(offset);
const frame = decodeResponsePacket(bytes.subarray(offset + 4, offset + 4 + len), new Uint8Array(encKey));
if (frame.seq !== ++expected) throw new Error("stream frame dropped or reordered");
buffer += frame.data;   // parse SSE out of `buffer`
```

`seq` counts from 1. Per-frame sealing authenticates each frame but not the stream as a whole, so a
client that ignores `seq` gets no protection against a dropped or reordered frame.

A client that never handshook still receives the stream as ordinary plaintext SSE.

### 3. Read the decrypted body in a handler

```rust
use actix_web::{post, HttpRequest, HttpMessage, HttpResponse};
use alterion_encrypt::interceptor::DecryptedBody;

#[post("/api/example")]
async fn example_handler(req: HttpRequest) -> HttpResponse {
    let body = match req.extensions().get::<DecryptedBody>().cloned() {
        Some(b) => b,
        None    => return HttpResponse::BadRequest().body("missing encrypted body"),
    };
    // body.0 is the raw decrypted bytes: deserialise however you like
    HttpResponse::Ok().json(serde_json::json!({ "ok": true }))
}
```

### 4. Expose the current public key to clients

```rust
use actix_web::{get, web, HttpResponse};
use alterion_encrypt::{KeyStore, IdentityKey, get_current_public_key_signed};
use std::sync::Arc;
use tokio::sync::RwLock;

#[get("/api/pubkey")]
async fn public_key_handler(
    store:    web::Data<Arc<RwLock<KeyStore>>>,
    identity: web::Data<IdentityKey>,
) -> HttpResponse {
    HttpResponse::Ok().json(get_current_public_key_signed(&store, &identity).await)
}
```

`xwing_public_key` is the base64 1216-byte X-Wing public key a v3 client encapsulates to, and
`pq_sig` is the hybrid signature over it. `public_key` / `sig` are the X25519 half and its
Ed25519-only signature, kept for v2 clients until they move.

---

## Key store

| Function | Description |
|---|---|
| `init_key_store(interval_secs)` | Generates the initial X-Wing key pair and wraps it in an `Arc<RwLock<KeyStore>>` |
| `start_rotation(store, interval_secs, hs)` | Spawns background tasks that rotate the key every `interval_secs` seconds and prune handshakes |
| `get_current_public_key_raw(store)` | Returns a `ServedKey` (key id, X-Wing and X25519 public keys, expiry) for the active key |
| `decapsulate(store, key_id, kem_ct)` | X-Wing decapsulation, returns `(shared_secret, server_xwing_pk)` |
| `ecdh(store, key_id, client_pk)` | X25519 only, for v2 clients during the migration. Not quantum-safe |

The grace window is fixed at **300 seconds**, measured from the moment of rotation: the previous key remains valid for 5 minutes after it is retired, however long it waited pre-warmed in `next`. The current key is also checked against its own `expires_at` (`interval + 300` s from activation).

> **Frontend note:** Pre-fetch a new public key at `rotation_interval - 300` seconds so the cached key is never stale when a rotation occurs.

### Signed served keys (optional)

`IdentityKey` is hybrid Ed25519 + ML-DSA-65 and signs each served key as
`"alterion-served-key-v2\0" || xwing_pk || u64le(expiry) || key_id`. A signature is valid only
when BOTH halves verify, so it survives an elliptic curve break: without that, an attacker who can
forge Ed25519 could swap in their own X-Wing key and ML-KEM would protect nothing.
`get_current_public_key_signed` and `init_handshake_signed` return
`{ key_id, public_key, expiry, sig, xwing_public_key, pq_sig }`, which the JS `alterion-auth` key
loader verifies when `setServerIdentityKey` is configured. Upgrade a 1.x identity with
`IdentityKey::upgrade_from_ed25519(&old_seed)` so pinned Ed25519 keys keep verifying `sig`. On a
web client this is a mitigation against a poisoned key endpoint, not a second trust anchor: the
identity public key reaches the browser over the same TLS origin as the bundle.

---

## Envelope versions

| | v1 (legacy) | v2 (pre-quantum) | v3 (post-quantum) |
|---|---|---|---|
| Emitted by | JS `alterion-encrypt` <= 1.4, Rust <= 1.9 | JS >= 1.5, Rust 1.10 (`build_request_packet_v2` in 2.0) | Rust >= 2.0 |
| Key exchange | X25519 | X25519 | X-Wing (X25519 + ML-KEM-768) |
| Safe against a later elliptic curve break | no | no | yes |
| `ts`, `key_id`, key exchange bytes, `ctx` authenticated | no | yes (AAD of `kx` and `data`) | yes |
| Request / response / stream keys | one `enc_key` | HKDF labels `alterion-v2-request`, `-response`, `-response-mac` | same as v2 |
| Stream end marker | none | final frame `{"fin": true}` | same as v2 |
| Server accepts | while `legacy_envelope` feature on, `accept_legacy_envelope = true` and `require_post_quantum = false` | while `require_post_quantum = false` | always |

Post-quantum rollout: publish both crates at 2.0, deploy every server (v2 and legacy still
accepted by default, with a startup warning), ship the JS client that sends v3 and verifies
`pq_sig`, then set `require_post_quantum = true`. Until that last step, anything a v2 or v1 client
sends can be recorded now and decrypted by whoever breaks X25519 later.

Legacy rollout (unchanged): set `accept_legacy_envelope = false` (or build with
`default-features = false`) once no client sends v1.

### Signed keys with an auto-generated identity

`KeyEndpoints::new(store, hs)` loads the server's hybrid identity from the secret store,
generating it on first start, and signs every key it serves. It also builds the JSON for the
three key routes, so a host only forwards it:

```rust
let keys = alterion_encrypt::KeyEndpoints::new(store.clone(), hs.clone());
// GET  /api/auth/public-key  -> keys.static_key().await
// POST /api/ecdh/init        -> keys.handshake()   (None = 503)
// GET  /api/ecdh/identity    -> keys.identity()
```

- The identity lives where the pepper lives: the kernel keyring by default, or the file
  `alterion_identity_v1` in `ALTERION_PEPPER_DIR` (written with mode 0600).
- It must survive restarts once clients pin it. The kernel keyring does not survive a reboot,
  so a deployment with pinning clients should use `ALTERION_PEPPER_DIR` on durable storage.
- If the identity cannot be loaded or created, `KeyEndpoints::new` panics and the server does
  not start. It does not fall back to unsigned keys (`try_new` returns the error instead;
  `unsigned` runs without an identity on purpose). A stored identity that does not decode is an error, never regenerated.
- Clients verify with `verifyServedKey` (JS) or `verify_served_key` (Rust) against the identity
  public key, given to them at BUILD time. `/api/ecdh/identity` is for the operator to copy the
  key from; a client that fetches its anchor there at run time has verified nothing.

### Hardening in 2.0 (security review 2026-12)

- **A handshake key is consumed only by an authentic packet.** A bare key exchange "succeeds"
  for any well-formed input, so the interceptor now checks both the `kx` and the body tag before
  the single-use key is removed. A stranger who learns a pending `hs_` id can no longer burn it
  with random bytes.
- **The replay marker is written after the body is authenticated.** A corrupted copy that
  reaches the server first no longer gets the genuine packet refused as a replay.
- **The envelope is strict.** Unknown fields are refused, and a packet whose key exchange fields
  do not match its version gets the uniform 401 and is never passed to a handler as plaintext,
  even with `require_encrypted = false`.
- **Timestamps at the integer extremes** are refused without overflow.
- **Rate limit your key endpoints.** Each handshake costs post-quantum key generation, and the
  handshake store has a global cap; see the alterion-ecdh README.
While legacy is accepted, a captured v1 static-key packet can be resent with a fresh `ts` once
the replay store has forgotten it; the interceptor logs a warning at startup for that reason.

`require_encrypted` is now **on by default**. A scope that still has plaintext clients must set
it to `false` explicitly while they migrate.

---

## Tools

### `tools::crypt`

```rust
use alterion_encrypt::tools::crypt;

// AES-256-GCM (nonce prepended to output)
let ct = crypt::aes_encrypt(b"hello", &key)?;
let pt = crypt::aes_decrypt(&ct, &key)?;

// Argon2id password hashing with HMAC-pepper
let (hash, pepper_version) = crypt::hash_password("my-password")?;
let valid = crypt::verify_password("my-password", &hash, pepper_version)?;

// Argon2id KDF: encrypt/decrypt a secret string with a password
let blob   = crypt::key_encrypt("secret value", "master-password")?;
let secret = crypt::key_decrypt(&blob, "master-password")?;
```

### `tools::serializer`

```rust
use alterion_encrypt::tools::serializer;

// ── Server side ──────────────────────────────────────────────────────────────

// Decode an incoming request payload (msgpack → deflate decompress → JSON)
let payload: Request = serializer::decode_request_payload(&decrypted_bytes)?;

// Build an AES-encrypted, HMAC-signed response from any Serialize type
let bytes = serializer::build_signed_response(&response, &enc_key)?;

// ── Client side ──────────────────────────────────────────────────────────────

// Build an encrypted request packet (JSON → compress → msgpack → AES-256-GCM → Request).
// Returns wire bytes and the AES key: hold enc_key to decrypt the server's response.
let (wire_bytes, enc_key) =
    serializer::build_request_packet(&request, &server_pk, key_id)?;

// Decode and verify a server Response using the AES key from build_request_packet.
let decoded: MyResponse =
    serializer::decode_response_packet(&wire_bytes, &enc_key)?;
```

### `tools::helper`

```rust
use alterion_encrypt::tools::helper::{sha2, hmac, pstore};

// SHA-256
let hex  = sha2::hash_hex(b"some data");
let file = sha2::hash_file(Path::new("a.bin"))?;

// HMAC-SHA256 (constant-time verify)
let sig   = hmac::sign(b"data", &key);
let valid = hmac::verify(b"data", &key, &sig);

// OS keyring pepper store (Secret Service / Keychain / Credential Manager)
let (pepper, version) = pstore::get_current_pepper()?;
let new_version       = pstore::rotate_pepper()?;
```

---

## Pipelines

### Client request (`build_request_packet`)

```
Any Serialize value
        │
        ▼
  serde_json::to_vec
        │
        ▼
  Deflate compress
        │
        ▼
  MessagePack encode  ──→  ByteBuf
        │
        ▼
  X-Wing encapsulate(server_xwing_pk)  ──→  (kem_ct, ss)
        │                                   ss = SHA3-256(ss_MLKEM | ss_X25519 | ct_X | pk_X | label)
        ▼
  HKDF-SHA256(ss, salt = SHA-256(kem_ct | server_xwing_pk), "alterion-wrap-v3")  ──→  wrap_key
        │
        ▼
  AES-256-GCM wrap enc_key  (wrap_key, aad = key_id | kem_ct | ts | ctx)  ──→  kx
        │
        ▼
  AES-256-GCM encrypt  (HKDF(enc_key, "alterion-v2-request"), aad = key_id | kem_ct | kx | ts | ctx)
        │
        ▼
  Request { v: 3, data, kx, kem_ct, key_id, ts, ctx }
        │
        ▼
  MessagePack encode  ──→  wire bytes
```

`enc_key` is returned to the caller and must be stored client-side (e.g. keyed by request ID).
The `kx` lets the server recover `enc_key` via X-Wing decapsulation without it ever appearing in plain
text on the wire. The AES-GCM tags on `kx` and `data` cover the envelope fields, so a captured
packet cannot have its timestamp, key id or route rewritten. `build_request_packet_with_context`
sets `ctx` to `"METHOD /path"`; the server refuses the packet on any other route.

### Server response (`build_signed_response`)

```
Handler returns JSON bytes
        │
        ▼
  Deflate compress
        │
        ▼
  MessagePack encode  ──→  ByteBuf
        │
        ▼
  AES-256-GCM encrypt  (enc_key: same key the client generated for the request)
        │
        ▼
  HMAC-SHA256 sign  (mac_key derived from enc_key via HKDF, over the ciphertext)
        │
        ▼
  Response { payload: ByteBuf, hmac: ByteBuf }
        │
        ▼
  MessagePack encode  ──→  sent to client
```

The client uses `enc_key` (retrieved by request ID) to verify the HMAC and decrypt via
`decode_response_packet`. No second key exchange round-trip is needed. If HMAC verification fails
the response must be discarded.

---

## Changes in 3.0.0 (envelope v4, the CNSA 2.0 parameter profile)

3.0.0 adds a second post-quantum envelope beside v3. Nothing about v3 changes on the wire, and a
3.0.0 server keeps accepting v3 clients. [`COMPLIANCE.md`](COMPLIANCE.md) states precisely what
the new profile is and is not; it is NOT a compliance or certification status.

- **Envelope v4.** `MLKEM1024-P384` key exchange (ML-KEM-1024 + ECDH P-384,
  draft-irtf-cfrg-concrete-hybrid-kems-04), HKDF-SHA384, HMAC-SHA384, AES-256-GCM. Build packets
  with `tools::v4::build_request_packet_v4`; the interceptor accepts them with no configuration.
- **`min_envelope`.** Set `interceptor.min_envelope = ENVELOPE_V4` to refuse everything older.
  `require_post_quantum` still means "v3 or newer".
- **A second identity.** Served v4 keys are signed with ECDSA P-384 + ML-DSA-87. The seed is a
  separate secret, `alterion_identity_v2` (160 hex characters), created next to
  `alterion_identity_v1` on first start. **Back it up and pin its public key in v4 clients**; it
  is logged at WARN when created and served at the identity endpoint as `cnsa_identity_key`.
- **Key endpoint replies gain fields**: `cnsa_public_key`, `kind`, `issued_at`, `cnsa_sig`. The
  v4 signature covers the key kind and the issue time, so a signed static key cannot be passed
  off as a single-use key, and clients get server time from a signed field.
- **Every handshake now also generates an ML-KEM-1024 and a P-384 key pair**, and is signed
  twice. A handshake costs roughly twice what it did. One handshake id covers both key types
  and is good for one request in total.
- **`fips` Cargo feature** (off by default): builds aws-lc-rs against the AWS-LC FIPS module.
  Needs CMake and Go. Only the v4 path keeps every request-path primitive inside that module.
- **Breaking for Rust callers**: `ServedKey` has a new field `cnsa_pk`; `KeyEntry` a new public
  field `cnsa_public_key`; `KeyEndpoints::try_new` now also loads the v4 identity.
- **The v4 code is new and unreviewed.** See `SECURITY-REVIEW.md`.

## Changes in 2.1.0 (review fixes)

2.1.0 closes findings of the 2026-12-09 review; `SECURITY-REVIEW.md` lists every finding and
what was done. What a deployer will notice:

- **`KeyEndpoints::new` panics if the server identity cannot be loaded or created.** It used to
  start anyway and serve unsigned keys. Use `KeyEndpoints::try_new` to handle the error, or
  `KeyEndpoints::unsigned` to run without an identity on purpose.
- **Identity and pepper files are checked.** A file that group or others can read or write, a
  symlink, or a file owned by another user is refused: `chmod 600` it. New files are created
  exclusively, so several workers or replicas starting on an empty directory agree on one
  identity. A newly generated identity is logged at WARN.
- **One replay store per process.** `Interceptor::new_with_memory_replay` now shares one store
  across every worker. Before, each worker had its own and a captured packet was accepted once
  per worker.
- **Only the canonical packet encoding is accepted** for v2 and v3 (a MessagePack map, exact
  types, shortest lengths). Packets from this crate and from the npm package are canonical.
- **HEAD and OPTIONS with a body are refused** under `require_encrypted`, and replies with
  status 1xx, 204 or 304 are sent with no body.
- **Sealed headers.** `build_request_packet_with_headers` carries credentials inside the
  packet; the interceptor sets the names in `sealed_headers` (default `authorization`) on the
  request. Set `require_sealed_credentials = true` to refuse those names as plain headers.
  Without that, whoever terminates TLS can reuse a credential it read from a header.
- **`KeyEndpoints::handshake_for(client)`** applies a per-client limit (30 a minute by default,
  `with_handshake_limit`). Build the client key with `client_key(addr)`.
- **`require_request_context` now also refuses legacy packets**, which cannot carry a context.
- **`verify_served_key_kind`** checks that a served key is the kind that was asked for.
- `decapsulate_ephemeral` and `ecdh_ephemeral` are deprecated; use the `_with` forms.
- Stream text is no longer corrupted when a multi-byte character spans two chunks.
- An unknown key id now costs the same time as a live one.

## Security documents

- [`SPEC.md`](SPEC.md): the wire format, precise enough to write a second implementation.
- [`THREAT-MODEL.md`](THREAT-MODEL.md): what is defended, what is not, and what a deployer must do.
- [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md): the record of internal reviews, every finding and its disposition, and the open items. No independent audit has been done.
- [`COMPLIANCE.md`](COMPLIANCE.md): the CNSA 2.0 parameter profile (envelope v4), where each primitive runs, the FIPS 140-3 facts, and what can and cannot be claimed.
- [`reviews/`](reviews/): reviewer briefs and reports, verbatim.
- [`vectors/`](vectors/README.md): frozen vectors for the envelope, checked by this crate and by the npm package.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Open an issue before writing any code.

---

## License

Apache License 2.0, see [LICENSE](LICENSE).

---

<div align="center">

**Made with ❤️ by the Alterion Software team**

[![Discord](https://img.shields.io/badge/Discord-Join-5865F2?style=flat&logo=discord&logoColor=white)](https://discord.com/invite/3gy9gJyJY8)
[![Website](https://img.shields.io/badge/Website-alterion.dppdns.org%20/coraldune.org-blue?style=flat&logo=globe&logoColor=white)](https://alterion.dpdns.org)
[![GitHub](https://img.shields.io/badge/GitHub-Alterion--Software-181717?style=flat&logo=github&logoColor=white)](https://github.com/Alterion-Software)

</div>
