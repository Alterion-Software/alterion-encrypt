# Alterion envelope, version 3: wire specification

This document describes the bytes on the wire precisely enough to write a second implementation.
Two exist today, this Rust crate and the `alterion-encrypt` npm package, and both are checked
against the frozen vectors in `vectors/` (see `vectors/README.md`). Where this text and the
vectors disagree, the vectors are right and this text has a bug.

Scope: the post-quantum envelope (`v = 3`) and the served-key signature. The X25519-only envelope
(`v = 2`) and the legacy envelope (no `v`) are accepted for migration only, are refused when
`require_post_quantum` is on, and are not specified here.

## 1. What it is and is not

The envelope encrypts one HTTP request body from a client to a server and the reply back, in
addition to TLS. It protects the body against anyone who can read or alter traffic between the two
ends of the envelope, including a TLS-terminating proxy, a CDN, or a logging middlebox.

It is not end-to-end encryption between users. The server decrypts every request and sees the
plaintext. It does not hide the URL, the method, headers, sizes, or timing.

## 2. Notation and primitives

| Name | Definition |
| ---- | ---------- |
| `a \|\| b` | concatenation |
| `u32be(n)`, `u64be(n)`, `i64be(n)`, `u64le(n)` | fixed-width integers, big or little endian |
| `lp(b)` | length-prefixed bytes: `u32be(len(b)) \|\| b` |
| `utf8(s)` | UTF-8 bytes of a string, no terminator |
| X-Wing | draft-connolly-cfrg-xwing-kem-06: ML-KEM-768 (FIPS 203) combined with X25519 (RFC 7748) |
| AES-GCM | AES-256-GCM (SP 800-38D), 96-bit nonce, 128-bit tag |
| HKDF | HKDF-SHA256 (RFC 5869), 32 bytes of output |
| HMAC | HMAC-SHA256 (RFC 2104) |
| ML-DSA-65 | FIPS 204, pure mode, empty context |
| Ed25519 | RFC 8032, strict verification (canonical encodings, no small-order keys) |
| MessagePack | the MessagePack format; maps use string keys |
| DEFLATE | raw DEFLATE (RFC 1951), no zlib or gzip header |

A sealed blob, written `seal(key, aad, plaintext)`, is always

```text
nonce (12 random bytes) || AES-GCM ciphertext || tag (16)
```

Sizes:

| Object | Bytes |
| ------ | ----- |
| X-Wing public key, `pk_M (1184) \|\| pk_X (32)` | 1216 |
| X-Wing ciphertext, `ct_M (1088) \|\| ct_X (32)` | 1120 |
| X-Wing shared secret | 32 |
| Identity public key, `ed25519_pk (32) \|\| ml_dsa_65_pk (1952)` | 1984 |
| Identity signature, `ed25519_sig (64) \|\| ml_dsa_65_sig (3309)` | 3373 |

## 3. Server keys

A server holds two kinds of X-Wing key:

- The static key. It rotates on a timer (default one hour) and stays valid for a grace period of
  300 seconds after it is replaced. Its `key_id` is opaque and does not start with `hs_`.
- Handshake keys. Each is generated for one client on request, lives 60 seconds, and decrypts
  exactly one request. Its id starts with `hs_`. A request to a handshake key has forward secrecy
  against later compromise of the server, because the private key is destroyed on use.

It also holds one long-lived identity key (section 7), which signs every key it serves.

### 3.1 Key endpoints

Both replies are JSON. Binary values are standard base64 with padding.

`GET` static key:

```json
{ "key_id": "...", "xwing_public_key": "<1216 bytes>", "expiry": 1796000000,
  "pq_sig": "<3373 bytes>", "public_key": "<32 bytes>", "sig": "<64 bytes>" }
```

`POST` handshake: the same object with `handshake_id` in place of `key_id`.

`expiry` is unix seconds. `public_key` and `sig` are the X25519 key and Ed25519 signature for v2
clients; a v3 client ignores them. `pq_sig` and `sig` are absent when the server runs without an
identity key, in which case the key is unauthenticated and a client that has a pinned identity
MUST refuse it.

`GET` identity returns `{ "identity_key": "<1984 bytes>" }`. This endpoint is a convenience for
operators. A client MUST NOT take its trust anchor from it at run time: whoever can replace the
served key can replace this reply too. The identity key is pinned into the client when it is
built or installed.

## 4. Request

### 4.1 Building

Inputs: a JSON value `payload`, the server X-Wing public key `server_pk` with its id `key_id`,
the current unix time `ts` in seconds, and a context string `ctx` (section 4.3, may be empty).

```text
1. body      = MessagePack-bin( DEFLATE( JSON(payload) ) )
2. enc_key   = 32 random bytes                       (the session key, one per request)
3. kem_ct, ss = X-Wing.Encapsulate(server_pk)
4. wrap_key  = HKDF(ikm = ss,
                    salt = SHA-256(kem_ct || server_pk),
                    info = "alterion-wrap-v3")
5. kx_aad    = "alterion-kx-v3"  || lp(utf8(key_id)) || lp(kem_ct) || i64be(ts) || lp(utf8(ctx))
6. kx        = seal(wrap_key, kx_aad, enc_key)
7. req_key   = HKDF(ikm = enc_key, salt = none, info = "alterion-v2-request")
8. req_aad   = "alterion-req-v3" || lp(utf8(key_id)) || lp(kem_ct) || lp(kx) || i64be(ts) || lp(utf8(ctx))
9. data      = seal(req_key, req_aad, body)
```

The labels in steps 5 and 8 are ASCII with no terminator and no length prefix.

The packet is a MessagePack map with exactly these keys:

| Key | Type | Value |
| --- | ---- | ----- |
| `data` | bin | step 9 |
| `kx` | bin | step 6 |
| `key_id` | str | as served |
| `ts` | int | unix seconds |
| `v` | int | `3` |
| `ctx` | str | context, or `""` |
| `kem_ct` | bin | step 3, 1120 bytes |

A v3 packet has no `client_pk` key. The client keeps `enc_key` until the reply arrives and then
erases it.

### 4.2 Opening (server)

The server MUST perform these checks. Every failure from step 3 on is answered with the same
status (401) and the same body, so a probe learns nothing about which check failed.

1. Parse the MessagePack map. Refuse unknown keys. Refuse trailing bytes.
2. `v` must be `3`, `kem_ct` must be 1120 bytes, `client_pk` must be absent or empty.
3. `|ts - now| <= 30` seconds, computed without integer overflow.
4. If `ctx` is not empty it must equal the context of the request the packet arrived on.
5. Look up `key_id`. Refuse an unknown or expired key.
6. Decapsulate `kem_ct`. Refuse an X25519 half that is a low-order point (non-contributory).
7. Derive `wrap_key`, open `kx`, derive `req_key`, open `data`. Both tags must verify.
8. Only now, for a handshake key: destroy it. A packet that fails step 7 MUST NOT consume the
   handshake key, otherwise anyone who learns a handshake id can cancel it with garbage.
9. Only now: look up `SHA-256(kx)` in the replay store and refuse a repeat. The store keeps
   entries for at least 90 seconds, longer than the whole acceptance window of step 3.
10. Decode `body`: MessagePack bin, then DEFLATE with a hard limit on the output size, then JSON.

`ts`, `key_id`, `kem_ct`, `ctx` and `kx` are all inside the associated data, so none can be
changed on a captured packet. In particular a client MUST choose `ts` before sealing and MUST NOT
edit the packet afterwards.

### 4.3 Request context

`ctx` binds a packet to the request it travels on:

```text
ctx = UPPERCASE(method) || " " || path          e.g. "POST /api/thing"
```

The path excludes the query string. A server MAY require a non-empty `ctx`
(`require_request_context`). A packet with a non-empty `ctx` that does not match is always
refused.

## 5. Response

The reply is sealed under keys derived from the request's `enc_key`, so it needs no key exchange.

```text
1. body     = MessagePack-bin( DEFLATE( JSON(reply) ) )
2. resp_key = HKDF(ikm = enc_key, salt = none, info = "alterion-v2-response")
3. mac_key  = HKDF(ikm = enc_key, salt = none, info = "alterion-v2-response-mac")
4. aad      = "alterion-resp-v2"
5. payload  = seal(resp_key, aad, body)
6. hmac     = HMAC(mac_key, aad || payload)
```

The packet is a MessagePack map: `payload` (bin), `hmac` (bin, 32 bytes), `v` (int, `2`). A v3
request is answered with a `v = 2` response on purpose: version 3 changed the key exchange only,
and the response path is symmetric cryptography that a quantum computer does not break.

The client verifies `hmac` in constant time first, then opens `payload`, then decodes `body`.
Request and response keys differ, so a response can never be replayed to the server as a request.

## 6. Streams

A `text/event-stream` reply to a sealed request is sent as frames, with content type
`application/vnd.alterion.encrypted-stream`:

```text
frame on the wire = u32be(len(packet)) || packet
```

Each `packet` is a response packet (section 5) with two differences. The plaintext JSON is

```json
{ "seq": 1, "data": "<chunk of the event stream>" }
```

and the associated data is `"alterion-stream-v2" || u64be(seq)`. `seq` starts at 1 and increases
by one. The last frame carries `"fin": true` and may have empty `data`.

The client concatenates `data` in order to recover the event stream. It MUST refuse a frame whose
`seq` is not the next expected one, and MUST treat a stream that ends without a `fin` frame as
truncated. Frame boundaries are transport only; an event may be split across frames.

## 7. Served-key signature

The identity key is a pair: an Ed25519 key and an ML-DSA-65 key, each derived from a 32-byte seed.
The signed message is

```text
msg = "alterion-served-key-v2" || 0x00 || xwing_pk (1216) || u64le(expiry) || utf8(key_id)
```

and `pq_sig = Ed25519.Sign(msg) || ML-DSA-65.Sign(msg)`.

A client accepts a served key only if all of these hold:

1. Lengths are exact: identity key 1984, signature 3373, X-Wing key 1216.
2. `expiry >= now`.
3. The Ed25519 half verifies under strict rules.
4. The ML-DSA-65 half verifies.

Both halves are required. Accepting either alone would let an attacker who breaks one algorithm
substitute their own X-Wing key, after which the KEM protects nothing.

## 8. Security properties claimed

Each claim names the test that holds it. Tests are in `tests/` unless a file is given.

| Property | Held by |
| -------- | ------- |
| Confidentiality holds if either X25519 or ML-KEM-768 holds | X-Wing combiner; `draft06_official_vectors` (alterion-ecdh) |
| No field of a request can be changed | `no_single_bit_flip_anywhere_is_ever_accepted`, `the_frozen_request_packet_opens_and_a_changed_field_does_not` |
| A captured request cannot be replayed | `a_captured_packet_cannot_be_replayed`, `a_captured_packet_with_a_rewritten_timestamp_is_refused_after_the_store_forgets_it` |
| A request cannot be moved to another route | `a_context_bound_packet_is_refused_on_any_other_route` |
| A response cannot be reflected as a request | `a_response_cannot_be_reflected_back_as_a_request` |
| A handshake key decrypts one request | `a_v3_handshake_key_is_single_use` |
| Garbage cannot cancel someone else's handshake | `a_stranger_cannot_burn_a_pending_v3_handshake_with_garbage` |
| Rejections are indistinguishable | `every_rejection_stage_is_indistinguishable` |
| Downgrade to X25519-only is refused when configured | `a_pre_quantum_packet_is_refused_when_post_quantum_is_required` |
| Plaintext is refused when configured | `requiring_encryption_refuses_a_plaintext_body` |
| Streams detect loss, reordering and truncation | `a_reordered_stream_frame_does_not_verify`, `a_stream_truncated_on_a_frame_boundary_has_no_end_marker` |
| A served key needs both signature halves | `the_frozen_served_key_signature_verifies_and_tampering_is_refused` |

What is deliberately not claimed is listed in `THREAT-MODEL.md`.

## 9. Constants

| Constant | Value |
| -------- | ----- |
| Timestamp window | 30 s either side |
| Replay store retention | 90 s |
| Handshake key lifetime | 60 s |
| Static key grace after rotation | 300 s |
| Pending handshakes, maximum | 10 000 |
| Default request body limit | 1 MiB |
| Default decompressed limit | 10 MiB |
