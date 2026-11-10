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
[![Socket Badge](https://badge.socket.dev/cargo/package/alterion-encrypt/1.10.0)](https://badge.socket.dev/cargo/package/alterion-encrypt/1.10.0)

_A full end-to-end encryption pipeline for Actix-web — X25519 ECDH key exchange, AES-256-GCM session encryption, Argon2id password hashing, and a MessagePack + Deflate request/response pipeline, all behind a single middleware._

> **JavaScript/TypeScript client?** See [alterion-encrypt-js](https://github.com/Alterion-Software/alterion-encrypt-js) — the framework-agnostic JS counterpart implementing the same wire protocol.

---

</div>

## What it does

Each request from the client is packaged as a `Request`:

```
Client → Request { v: 2, data: AES-256-GCM ciphertext, kx, client_pk: ephemeral X25519, key_id, ts, ctx }
```

This is the **v2 envelope** (alterion-encrypt 1.10 / JS 1.5). The `kx` tag covers `key_id`,
`client_pk`, `ts` and `ctx`; the `data` tag covers those plus `kx`. Request, response and stream
frames use three keys derived from the session key with distinct HKDF labels. The legacy v1
envelope (no `v`, no associated data) is still decoded while the `legacy_envelope` feature is on
and `Interceptor::accept_legacy_envelope` is `true`, both of which are the default for this
release. See **Envelope versions** below for the rollout order.

The `Interceptor` middleware:

1. **Decrypts the request** — performs X25519 ECDH with the client's ephemeral key, derives a `wrap_key` via HKDF-SHA256, uses it to unwrap the client's randomly-generated `enc_key` from `kx`, then AES-GCM-decrypts the payload. The raw bytes are injected into request extensions as `DecryptedBody` for your handlers to read.
2. **Encrypts the response** — re-encrypts the JSON response body with the **same** `enc_key` the client generated. A separate HMAC key is derived from `enc_key` via HKDF and used to sign the ciphertext. The response is `Response { payload, hmac }` — no second ECDH round-trip is needed.

`build_request_packet` and `decode_response_packet` in `tools::serializer` implement the matching client-side pipeline so Rust clients can participate in the same exchange without re-implementing the protocol.

The X25519 key pair rotates automatically on a configurable interval with a 300-second grace window so in-flight requests using the previous key still succeed. Every key, the current one included, is refused once its lifetime (`interval + 300` s) has passed, so a deployment that never starts rotation fails closed instead of serving one key forever.

> **Forward secrecy applies to the handshake path only.** A request built against a single-use
> `hs_` key (`init_handshake`) cannot be decrypted after the fact. The static rotating key has
> no forward secrecy: whoever obtains it can read every captured request made to it during its
> lifetime. Browser clients use the handshake path by default.

---

## Crate layout

```
alterion_encrypt
├── interceptor    Actix-web middleware — the main public API
└── tools
    ├── crypt      AES-256-GCM encrypt/decrypt, Argon2id password hashing, Argon2id KDF
    ├── serializer MessagePack serialisation, Deflate compression, signed-response builder
    └── helper
        ├── hmac   HMAC-SHA256 sign / constant-time verify
        ├── sha2   SHA-256 — raw bytes, hex string, file hash
        └── pstore Versioned pepper store via OS native keyring (cross-platform)
```

---

## Quick start

### 1. Add the dependency

```toml
[dependencies]
alterion-encrypt = "1.10"
alterion-ecdh    = "0.3"
```

### 2. Initialise the key store and mount the interceptor

```rust
use alterion_encrypt::interceptor::Interceptor;
use alterion_encrypt::{init_key_store, init_handshake_store, start_rotation};
use actix_web::{web, App, HttpServer};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Rotate X25519 keys every hour; keep the previous key live for 5 minutes.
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
    // body.0 is the raw decrypted bytes — deserialise however you like
    HttpResponse::Ok().json(serde_json::json!({ "ok": true }))
}
```

### 4. Expose the current public key to clients

```rust
use actix_web::{get, web, HttpResponse};
use alterion_encrypt::{KeyStore, get_current_public_key};
use std::sync::Arc;
use tokio::sync::RwLock;

#[get("/api/pubkey")]
async fn public_key_handler(
    store: web::Data<Arc<RwLock<KeyStore>>>,
) -> HttpResponse {
    let (key_id, public_key_b64) = get_current_public_key(&store).await;
    HttpResponse::Ok().json(serde_json::json!({ "key_id": key_id, "public_key": public_key_b64 }))
}
```

The `public_key` is a base64-encoded 32-byte X25519 public key for the client to use in ECDH.

---

## Key store

| Function | Description |
|---|---|
| `init_key_store(interval_secs)` | Generates the initial X25519 key pair and wraps it in an `Arc<RwLock<KeyStore>>` |
| `start_rotation(store, interval_secs)` | Spawns a background task that rotates the key every `interval_secs` seconds |
| `get_current_public_key(store)` | Returns `(key_id, base64_public_key)` for the active key |
| `ecdh(store, key_id, client_pk)` | Performs X25519 ECDH, returns `(shared_secret, server_pk_bytes)` |

The grace window is fixed at **300 seconds**, measured from the moment of rotation: the previous key remains valid for 5 minutes after it is retired, however long it waited pre-warmed in `next`. The current key is also checked against its own `expires_at` (`interval + 300` s from activation).

> **Frontend note:** Pre-fetch a new public key at `rotation_interval - 300` seconds so the cached key is never stale when a rotation occurs.

### Signed served keys (optional)

`IdentityKey` (Ed25519) signs each served key as `server_pk || key_id || u64le(expiry)`;
`get_current_public_key_signed` and `init_handshake_signed` return `{ key_id, public_key, expiry, sig }`,
which the JS `alterion-auth` key loader verifies when `setServerIdentityKey` is configured. On a
web client this is a mitigation against a poisoned key endpoint, not a second trust anchor: the
identity public key reaches the browser over the same TLS origin as the bundle.

---

## Envelope versions

| | v1 (legacy) | v2 |
|---|---|---|
| Emitted by | JS `alterion-encrypt` <= 1.4, Rust <= 1.9 | JS >= 1.5, Rust >= 1.10 |
| `ts`, `key_id`, `client_pk`, `ctx` authenticated | no | yes (AAD of `kx` and `data`) |
| Request / response / stream keys | one `enc_key` | HKDF labels `alterion-v2-request`, `-response`, `-response-mac` |
| Stream end marker | none | final frame `{"fin": true}` |
| Server accepts | while `legacy_envelope` feature on and `accept_legacy_envelope = true` | always |

Rollout: publish the crates, deploy every server with legacy accepted (default), ship the JS
client, then set `accept_legacy_envelope = false` (or build with `default-features = false`).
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

// Argon2id KDF — encrypt/decrypt a secret string with a password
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
// Returns wire bytes and the AES key — hold enc_key to decrypt the server's response.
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
  Ephemeral X25519 keygen  ──→  ECDH(client_sk, server_pk)  ──→  HKDF-SHA256  ──→  wrap_key
        │
        ▼
  AES-256-GCM wrap enc_key  (wrap_key, aad = key_id | client_pk | ts | ctx)  ──→  kx
        │
        ▼
  AES-256-GCM encrypt  (HKDF(enc_key, "alterion-v2-request"), aad = key_id | client_pk | kx | ts | ctx)
        │
        ▼
  Request { v: 2, data, kx, client_pk, key_id, ts, ctx }
        │
        ▼
  MessagePack encode  ──→  wire bytes
```

`enc_key` is returned to the caller and must be stored client-side (e.g. keyed by request ID).
The `kx` lets the server recover `enc_key` via ECDH without it ever appearing in plain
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
  AES-256-GCM encrypt  (enc_key — same key the client generated for the request)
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
`decode_response_packet`. No second ECDH round-trip is needed. If HMAC verification fails
the response must be discarded.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Open an issue before writing any code.

---

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

---

<div align="center">

**Made with ❤️ by the Alterion Software team**

[![Discord](https://img.shields.io/badge/Discord-Join-5865F2?style=flat&logo=discord&logoColor=white)](https://discord.com/invite/3gy9gJyJY8)
[![Website](https://img.shields.io/badge/Website-alterion.dppdns.org%20/coraldune.org-blue?style=flat&logo=globe&logoColor=white)](https://alterion.dpdns.org)
[![GitHub](https://img.shields.io/badge/GitHub-Alterion--Software-181717?style=flat&logo=github&logoColor=white)](https://github.com/Alterion-Software)

</div>
