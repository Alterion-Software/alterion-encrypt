# Alterion envelope, versions 3 and 4: wire specification

This document describes the bytes on the wire precisely enough to write a second implementation.
Two exist today, this Rust crate and the `alterion-encrypt` npm package, and both are checked
against the frozen vectors in `vectors/` (see `vectors/README.md`). Where this text and the
vectors disagree, the vectors are right and this text has a bug.

Scope: the post-quantum envelope (`v = 3`, sections 2 to 9) and the CNSA 2.0 parameter profile
(`v = 4`, section 10), each with its served-key signature, as of 3.0.0. The X25519-only envelope
(`v = 2`) and the legacy envelope (no `v`) are accepted for migration only, are refused when
`require_post_quantum` is on, and are not specified here.

## 1. What it is and is not

The envelope encrypts one HTTP request body from a client to a server and the reply back, in
addition to TLS. It keeps the body confidential from, and unmodifiable by, anyone between the two
ends of the envelope, including a TLS-terminating proxy, a CDN, or a logging middlebox.

That protection is per packet, not per session. Sealing a request needs no secret, so the same
party can always send sealed requests of its own. What stops it acting as a user is that it does
not hold the user's credential, and that is only true when the credential travels inside the
packet (section 4.4) and not in a plain HTTP header.

It is not end-to-end encryption between users. The server decrypts every request and sees the
plaintext. It does not hide the URL, the method, plain headers, sizes, or timing, and it does not
authenticate the status line or the headers of a reply.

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
- Handshake keys. Each is generated for one client on request, is refused after 60 seconds, and
  decrypts exactly one request. Its id starts with `hs_`, and that prefix is how both ends tell
  the two kinds apart (section 7). A request to a handshake key has forward secrecy against later
  compromise of the server, because the private key is destroyed on use. An unused handshake key
  stays in memory until it is pruned, which can be up to 30 seconds after it expires.

The server generates the NEXT static key up to 600 seconds before it becomes current. A read of
server memory therefore exposes the current key, the previous key while in grace, the next key,
every pending handshake key, and the session keys of requests in flight.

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

`GET` identity returns `{ "identity_key": "<1984 bytes>" }`, or `{ "identity_key": null }` on a
server that runs without an identity. This endpoint is a convenience for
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

The packet is a MessagePack map with these keys and no others, each value of exactly the type
shown, and every length and integer in its shortest MessagePack encoding. A server MUST refuse
any other encoding of the same values (a positional array, a `str` where `bin` is specified, a
wider integer than needed, a repeated key): the tags cover the values, so without this rule one
packet would have many byte representations.

| Key | Type | Value |
| --- | ---- | ----- |
| `data` | bin | step 9 |
| `kx` | bin | step 6 |
| `key_id` | str | as served |
| `ts` | int | unix seconds |
| `v` | int | `3` |
| `ctx` | str | context, or `""` |
| `kem_ct` | bin | step 3, 1120 bytes |
| `hdr` | bin | optional sealed header block, section 4.4. Absent when there are none |

A v3 packet has no `client_pk` key. The client keeps `enc_key` until the reply arrives and then
erases it.

### 4.2 Opening (server)

The server MUST perform these checks. Failures of steps 2 to 9 are answered with the same status
(401) and the same body. That is a statement about status and body only:

- Step 1 fails with 400 (and, on a scope that accepts plaintext, the bytes are treated as a
  plaintext body, which is what they are).
- Step 10 fails with 400 or 413 and says which. By then the packet is authenticated as the
  client's own, so this tells the sender about its own mistake.
- A replay store that cannot be reached fails with 500. The request is refused, not accepted.
- Timing: an unknown or expired key id costs the same work as a live one (a decapsulation
  against a key nobody can address), so response time does not reveal whether a key id is live.
  No other stage is equalised: a stale timestamp or a context mismatch is refused before any
  key work and returns faster.

1. Parse the MessagePack map in its canonical encoding (section 4.1). Refuse unknown keys.
   Refuse trailing bytes.
2. `v` must be `3`, `kem_ct` must be 1120 bytes, `client_pk` must be absent or empty.
3. `|ts - now| <= 30` seconds, computed without integer overflow.
4. If `ctx` is not empty it must equal the context of the request the packet arrived on.
5. Look up `key_id`. Refuse an unknown or expired key.
6. Decapsulate `kem_ct`. Refuse an X25519 half that is a low-order point (non-contributory).
7. Derive `wrap_key`, open `kx`, derive `req_key`, open `data`, and open `hdr` if present. Every
   tag must verify.
8. Only now, for a handshake key: destroy it. A packet that fails step 7 MUST NOT consume the
   handshake key, otherwise anyone who learns a handshake id can cancel it with garbage.
9. Only now: look up `SHA-256(kx)` in the replay store and refuse a repeat. The store keeps
   entries for at least 90 seconds, longer than the whole acceptance window of step 3.
10. Decode `body`: MessagePack bin, then DEFLATE with a hard limit on the output size. The
    result is handed to the application, which parses the JSON.

`ts`, `key_id`, `kem_ct`, `ctx` and `kx` are all inside the associated data, so none can be
changed on a captured packet. In particular a client MUST choose `ts` before sealing and MUST NOT
edit the packet afterwards.

### 4.3 Request context

`ctx` binds a packet to the request it travels on:

```text
ctx = UPPERCASE(method) || " " || path          e.g. "POST /api/thing"
```

The path is the request path as sent, without normalisation, and excludes the query string.
The query string is therefore NOT bound: a party that can alter the request line can change it
on a bound packet. Do not carry anything that matters in the query string of a sealed request;
put it in the body. The host is not bound either.

Binding is optional for the client. A server MAY require a non-empty `ctx`
(`require_request_context`), and then also refuses legacy packets, which cannot carry one. A
packet with a non-empty `ctx` that does not match is always refused. Without `ctx`, a packet
that has been intercepted and not yet delivered can be delivered to any route on the same key.

### 4.4 Sealed headers

A v3 packet MAY carry headers inside the envelope:

```text
headers = MessagePack map of lower-case header name (str) to value (str), at most 16 entries
hdr_aad = "alterion-hdr-v3" || lp(kx)
hdr     = seal(req_key, hdr_aad, headers)          at most 16 KiB
```

`kx` is unique to the packet and bound to the key id, the key exchange, the timestamp and the
context, so a header block cannot be moved to another packet. `hdr` is not allowed on v2 or
legacy packets.

The server opens `hdr` in step 7. It then sets each header whose name it has been configured to
accept (`sealed_headers`, default `authorization`) on the request, replacing any plain header of
that name. Other names in the block are ignored.

This exists for credentials. A credential in a plain header is readable by whoever terminates
TLS, who can then seal a request of their own around it. A server configured with
`require_sealed_credentials` refuses, with the uniform 401, any request that carries one of the
`sealed_headers` names as a plain header, so a credential is accepted only from inside a packet.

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
It MUST check that `payload` and `hmac` are byte strings and `hmac` is 32 bytes before using
them.

Only the body is authenticated. The status line and the headers of the reply are not, and a
reply to a sealed request that carries no body by definition (1xx, 204, 304) is sent with no
body at all. Errors produced before the session key is known (the 401, 400, 413 and 500 above)
are plain. A client MUST NOT treat a plain reply to a sealed request as coming from the
application.

The reply is bound to its request only through `enc_key`, which the client chose at random for
that one request. Nothing else of the request (context, timestamp, body) is in the reply's tag.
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
by one. The last frame carries `"fin": true` and may have empty `data`. Every stream has a `fin`
frame, including one whose handler produced nothing.

`data` is text. The server cuts the handler's bytes only on UTF-8 character boundaries, holding
back an incomplete character until its remaining bytes arrive, so concatenating `data` in order
reproduces the handler's output exactly when that output is valid UTF-8.

The client concatenates `data` in order to recover the event stream. It MUST refuse a frame whose
`seq` is not the next expected one, MUST treat a stream that ends without a `fin` frame as
truncated (a body with no frames at all included), MUST stop reading at `fin`, and MUST refuse a
frame whose announced length exceeds its limit before buffering it: the length prefix is not
authenticated. Frame boundaries are transport only; an event may be split across frames.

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

5. The key is of the kind the client asked for. The signed message has no separate type field:
   the id carries it. An id that starts with `hs_` names a single-use handshake key, any other
   id names the static key, and the server routes on the same prefix. A client that asked for a
   handshake key MUST refuse an id without the prefix, and the reverse. Without this check a
   party in the path can answer a handshake request with the server's own static key reply,
   which is public and validly signed, and the client loses forward secrecy without noticing.

The signature does not cover an issue time, and there is no revocation: a signed key remains
acceptable to clients until its `expiry`, even if the server has rotated it away. The ML-DSA
half is a hedged (randomised) signature, so signing the same message twice gives different
bytes.

## 8. Security properties claimed

Each claim names the test that holds it. Tests are in `tests/` unless a file is given.

| Property | Held by |
| -------- | ------- |
| Confidentiality holds if either X25519 or ML-KEM-768 holds | X-Wing combiner; `draft06_official_vectors` (alterion-ecdh) |
| No field of a request can be changed | `no_single_bit_flip_anywhere_is_ever_accepted`, `the_frozen_request_packet_opens_and_a_changed_field_does_not` |
| A captured request cannot be replayed, on any worker of the process | `a_captured_packet_cannot_be_replayed`, `a_packet_accepted_by_one_worker_is_a_replay_on_every_other_worker`, `a_captured_packet_with_a_rewritten_timestamp_is_refused_after_the_store_forgets_it` |
| A request that carries a context cannot be moved to another path (query string excluded) | `a_context_bound_packet_is_refused_on_any_other_route` |
| A v2 or v3 response cannot be reflected as a request | `v2_response_cannot_be_reflected_as_a_request_body` (unit test in `serializer.rs`) |
| A packet has one byte encoding | `no_single_byte_change_to_a_request_packet_is_accepted`, `non_canonical_encodings_of_a_valid_packet_are_refused` |
| A sealed credential reaches the handler; a plain one is refused when required | `a_sealed_credential_reaches_the_handler_and_unlisted_names_are_ignored`, `a_credential_in_a_plain_header_is_refused_when_sealed_credentials_are_required` |
| A handshake key decrypts one request | `a_v3_handshake_key_is_single_use` |
| Garbage cannot cancel someone else's handshake | `a_stranger_cannot_burn_a_pending_v3_handshake_with_garbage` |
| Refusals of steps 2 to 9 share one status and body | `every_rejection_stage_is_indistinguishable` (six static-key stages; status and body only) |
| Key id liveness is not visible in timing | `tests/timing.rs` in alterion-ecdh (a measurement, run by hand) |
| Downgrade to X25519-only is refused when configured | `a_pre_quantum_packet_is_refused_when_post_quantum_is_required` |
| Plaintext is refused when configured, on every method | `requiring_encryption_refuses_a_plaintext_body`, `a_plaintext_body_on_head_or_options_is_refused_under_enforcement` |
| Streams detect loss, reordering and truncation | `a_reordered_stream_frame_does_not_verify`, `a_stream_truncated_on_a_frame_boundary_has_no_end_marker`; client side in the npm package `test/stream.test.ts` |
| Stream text survives chunk boundaries | `a_character_split_across_two_stream_chunks_survives` |
| A served key needs both signature halves | `the_frozen_served_key_signature_verifies_and_tampering_is_refused` |
| A static key is refused where a handshake key was asked for | `a_signed_static_key_is_refused_where_a_handshake_key_is_expected` (alterion-ecdh), npm `test/keyclient.test.ts` |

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
| Sealed headers per packet, maximum | 16 |
| Sealed header block, maximum | 16 KiB |
| Next static key generated ahead of rotation | up to 600 s |
| Default handshakes per client per minute (`handshake_for`) | 30 |

## 10. Envelope v4: the CNSA 2.0 parameter profile

Version 4 is version 3 with every component replaced by the corresponding entry of the NSA's
CNSA 2.0 algorithm list, plus ECDH and ECDSA on P-384 as the classical half of each hybrid.
Everything in sections 3 to 6 applies unchanged except what this section replaces. A server
serves both key types under one key id and accepts both versions unless configured otherwise
(`min_envelope`).

### 10.1 Primitives

| Purpose | v3 | v4 |
| ------- | -- | -- |
| Key exchange | X-Wing | `MLKEM1024-P384`: ML-KEM-1024 (FIPS 203) with ECDH on P-384, draft-irtf-cfrg-concrete-hybrid-kems-04 section 4.3 |
| Key derivation | HKDF-SHA256 | HKDF-SHA384 (RFC 5869), 32 bytes of output |
| Response MAC | HMAC-SHA256, 32-byte tag | HMAC-SHA384, 48-byte tag |
| Bulk cipher | AES-256-GCM | AES-256-GCM (unchanged) |
| Served-key signature | Ed25519 + ML-DSA-65 | ECDSA P-384 with SHA-384 (FIPS 186-5) + ML-DSA-87 (FIPS 204, pure, empty context) |

Sizes:

| Object | Bytes |
| ------ | ----- |
| KEM public key, `ek_PQ (1568) \|\| ek_T (97)` | 1665 |
| KEM ciphertext, `ct_PQ (1568) \|\| ct_T (97)` | 1665 |
| KEM shared secret | 32 |
| Identity public key, `ecdsa_p384_pk (97) \|\| ml_dsa_87_pk (2592)` | 2689 |
| Identity signature, `ecdsa_sig (96) \|\| ml_dsa_87_sig (4627)` | 4723 |

P-384 points are in the uncompressed SEC 1 form: `0x04 || X (48) || Y (48)`. An ECDSA signature
is the fixed-length form `r (48) || s (48)`, big endian, not DER.

### 10.2 Key exchange

`MLKEM1024-P384` exactly as the draft defines it (the "CG" framework with the C2PRI combiner):

```text
ss_PQ, ct_PQ = ML-KEM-1024.Encaps(ek_PQ)
sk_E         = random P-384 scalar;  ct_T = sk_E * G
ss_T         = X coordinate of sk_E * ek_T, 48 bytes
ss           = SHA3-256( ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384" )
kem_ct       = ct_PQ || ct_T
```

Both sides MUST refuse a P-384 point that is not a valid point on the curve (which excludes the
point at infinity) and any encoding other than the uncompressed one. The client MUST refuse an
ML-KEM encapsulation key that fails the FIPS 203 modulus check. A server holds its private key in
expanded form; only public keys and ciphertexts are on the wire.

### 10.3 Request

Section 4.1 with these replacements:

```text
3. kem_ct, ss = MLKEM1024-P384.Encapsulate(server_pk)
4. wrap_key  = HKDF-SHA384(ikm = ss,
                           salt = SHA-384(kem_ct || server_pk),
                           info = "alterion-wrap-v4")
5. kx_aad    = "alterion-kx-v4"  || lp(utf8(key_id)) || lp(kem_ct) || i64be(ts) || lp(utf8(ctx))
7. req_key   = HKDF-SHA384(ikm = enc_key, salt = none, info = "alterion-v4-request")
8. req_aad   = "alterion-req-v4" || lp(utf8(key_id)) || lp(kem_ct) || lp(kx) || i64be(ts) || lp(utf8(ctx))
```

"salt = none" is 48 zero bytes, per RFC 5869. The packet is the same MessagePack map as v3 with
`v = 4` and a 1665-byte `kem_ct`. The sealed header block (section 4.4) is
`seal(req_key, "alterion-hdr-v4" || lp(kx), headers)`.

Opening follows section 4.2 with `v = 4`, a 1665-byte `kem_ct`, and the derivations above.
Because every label differs from v3, a packet relabelled from one version to the other fails
its tags.

### 10.4 Response and streams

```text
resp_key = HKDF-SHA384(ikm = enc_key, salt = none, info = "alterion-v4-response")
mac_key  = HKDF-SHA384(ikm = enc_key, salt = none, info = "alterion-v4-response-mac")
aad      = "alterion-resp-v4"
payload  = seal(resp_key, aad, body)
hmac     = HMAC-SHA384(mac_key, aad || payload)          (48 bytes)
```

The packet is `payload`, `hmac`, `v = 4`. A v4 request is always answered with a v4 response.
Stream frames are v4 response packets under the associated data
`"alterion-stream-v4" || u64be(seq)`; framing, `seq` and `fin` are as in section 6.

### 10.5 Served-key signature

The v4 identity is an ECDSA P-384 key and an ML-DSA-87 key, separate from the v3 identity. The
signed message is

```text
msg = "alterion-served-key-v4" || 0x00
      || kind (1 byte: 0x01 static, 0x02 handshake)
      || u64be(issued_at) || u64be(expiry)
      || kem_pk (1665)
      || u32be(len(key_id)) || utf8(key_id)
```

and `cnsa_sig = ECDSA-P384-SHA384.Sign(msg) (96) || ML-DSA-87.Sign(msg) (4627)`.

Two fields are signed here that the v3 signature does not carry:

- `kind`. The verifier states the kind it asked for, and that byte is part of the message. A
  server's static key, validly signed, therefore cannot be presented as a single-use key.
- `issued_at`, unix seconds. For a handshake key it is the server's clock when the key was made,
  so a client can take authenticated server time from it. For the static key it is the time
  that key was first signed (the signature is cached per rotation) and is NOT the current time.

A client accepts a served v4 key only if all of these hold:

1. Lengths are exact: identity key 2689, signature 4723, KEM key 1665.
2. The key id names a key of the expected kind (ids of single-use keys start with `hs_`), and
   the message is built with that expected kind.
3. `expiry >= now`, `issued_at <= expiry`, and `issued_at` is not more than 300 seconds ahead
   of the verifier's clock when the verifier trusts its clock. (The JavaScript key helper, whose
   purpose is to correct a wrong device clock, checks expiry against the device clock with a
   tolerance and does not refuse a key for being issued "in the future".)
4. The ECDSA P-384 half verifies.
5. The ML-DSA-87 half verifies.

### 10.6 Key endpoints

The replies of section 3.1 gain these fields; the v3 fields are unchanged:

```json
{ "cnsa_public_key": "<1665 bytes>", "kind": "static" | "handshake",
  "issued_at": 1796000000, "cnsa_sig": "<4723 bytes>" }
```

`expiry` and the key id are shared with the v3 key of the same record. `issued_at` and
`cnsa_sig` are absent when the server has no v4 identity. The identity endpoint gains
`cnsa_identity_key` (2689 bytes, or null). One handshake id covers both key types and is good
for one request in total, in whichever version it is spent.

### 10.7 Vectors

`vectors/mlkem1024-p384-draft04.json` holds the draft's ten official vectors.
`vectors/alterion-v4.json` freezes the v4 key schedule, associated data, a sealed request (with
and without sealed headers), a response, stream frames and a signed served key, starting from
the first official vector. The Rust crate (`tests/v4.rs`) and the npm package
(`test/cnsa.test.ts`, on both its native and its JavaScript path) check the same file.
