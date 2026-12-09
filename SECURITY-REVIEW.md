# Security review record

## Status: internal review only

**No independent third party has audited this library.** Everything below was done by the
project's own maintainers, with automated assistance. An internal review finds the mistakes its
authors can imagine; it is not a substitute for an external audit, and it should not be read as
one. If you rely on this library for something that matters, read `SPEC.md` and
`THREAT-MODEL.md`, run the vectors, and form your own view.

An external review is wanted. If you are able to do one, the contact is in `SECURITY.md`.

## What exists to check the work

| Evidence | Where | What it shows |
| -------- | ----- | ------------- |
| Official X-Wing vectors | `vectors/xwing-draft06.json`, run in alterion-ecdh and in the npm package | The KEM matches draft-connolly-cfrg-xwing-kem-06 |
| NIST ACVP vectors, ML-KEM-768 | `vectors/mlkem768-acvp.json` (alterion-ecdh, npm package) | Decapsulation incl. implicit rejection, encapsulation, key checks match FIPS 203 |
| NIST ACVP vectors, ML-DSA-65 | `vectors/mldsa65-acvp.json` (alterion-ecdh, npm package) | Key generation and signature verification match FIPS 204 |
| Second X-Wing implementation | `matches_libcrux_xwing`, `libcrux_decapsulates_our_ciphertext` (alterion-ecdh) | Interoperates in both directions with libcrux |
| Frozen protocol vectors | `vectors/alterion-v3.json`, `tests/vectors.rs`, npm `test/vectors.test.ts` | Rust and JavaScript derive identical keys and associated data and open the same packets |
| Attack tests | `tests/end_to_end_attacks.rs`, `tests/interceptor_attacks.rs`, `tests/interceptor_gating.rs`, `tests/streaming.rs` | Each claimed property in `SPEC.md` section 8 has a test that tries to break it |
| Cross-language wire test | `tests/emit_js_fixture.rs` with npm `test/wire-fixture.test.ts` | A reply sealed by the real middleware is opened by the JavaScript client |

Run all of it:

```text
cargo test                      # in this crate and in alterion-ecdh
npm test                        # in the alterion-encrypt npm package
```

## Review rounds

### 2026-11: envelope v2 (released as 1.10.0)

Scope: the request and response envelope, the interceptor, stream sealing.

| Finding | Resolution |
| ------- | ---------- |
| Nothing authenticated the timestamp, so a captured packet could be replayed with a new `ts` once the replay store forgot it | `ts`, `key_id`, the key exchange value and `kx` moved into the associated data. Test: `a_captured_packet_with_a_rewritten_timestamp_is_refused_after_the_store_forgets_it` |
| One key served both directions, so a response could be sent back as a request | Separate request, response and MAC keys derived by label. Test: `a_response_cannot_be_reflected_back_as_a_request` |
| A stream could be reordered or cut short without detection | Sequence number in each frame's associated data, and a closing `fin` frame. Tests in `tests/streaming.rs` |
| Different failures returned different errors | One status and one body for every authenticated-stage refusal. Test: `every_rejection_stage_is_indistinguishable` |
| Expired keys were still usable in some paths | Expiry checked on every lookup. Test: `an_expired_current_key_is_refused` |
| Encryption was opportunistic by default | `require_encrypted` on by default. Tests in `tests/interceptor_gating.rs` |
| Key material lingered in memory | `zeroize` on session, wrap and shared secrets |

### 2026-12: envelope v3 and served-key signing (released as 2.0.0)

Scope: the X-Wing key exchange, the hybrid identity, key endpoints, and a second pass over the
interceptor.

| Finding | Resolution |
| ------- | ---------- |
| Key exchange was X25519 only, so recorded traffic falls to a future quantum computer | X-Wing (X25519 + ML-KEM-768) in envelope v3; `require_post_quantum` refuses anything older |
| Served keys were unauthenticated, or signed with Ed25519 only | Hybrid Ed25519 + ML-DSA-65 signature over the key, its id and its expiry; both halves required. Test: `either_half_alone_is_not_enough` (alterion-ecdh) |
| Unknown packet fields were ignored, which made the envelope malleable | Unknown fields refused |
| Anyone who learned a handshake id could cancel it by sending garbage | A handshake key is consumed only after both tags verify. Tests: `a_stranger_cannot_burn_a_pending_v3_handshake_with_garbage`, `a_corrupted_body_does_not_consume_the_handshake` |
| A forged packet could occupy a replay store entry | The replay store is consulted only after authentication. Test: `a_corrupted_copy_does_not_poison_the_replay_store` |
| A low-order X25519 point gave a predictable shared secret | Non-contributory exchanges refused on every path. Test: `a_v3_packet_with_a_low_order_x25519_half_is_refused` |
| Timestamp arithmetic could overflow on attacker-chosen values | Checked subtraction |
| An exempt path matched as a raw string prefix, so `/api/upload` also exempted `/api/uploadmanifest` | Matching on path segments; empty prefix ignored. Tests in `tests/interceptor_attacks.rs` |
| A GET with a body skipped enforcement | Refused when `require_encrypted` is on. Test: `a_body_on_a_get_cannot_slip_past_enforcement` |

### 2026-12-09: release check for 2.0.1

- Added the public vectors and frozen protocol vectors listed above.
- JavaScript client: packets are now exact-size buffers. Before, the returned view could sit on a
  larger pooled buffer, and an HTTP client that sends the whole underlying buffer transmitted
  trailing bytes that the server refuses.
- JavaScript client: a `now` option lets the caller stamp a packet with server time before
  sealing. Clients had been rewriting `ts` after sealing to correct for clock drift, which the
  server correctly refuses because `ts` is authenticated.

## Known limitations and open items

These are known and not fixed. Section 3 of `THREAT-MODEL.md` lists what is out of scope by
design; this list is what is in scope and still open.

1. **No independent audit.** See the top of this file.
2. **X-Wing is an IETF draft, not an RFC.** The implementation follows draft 06 and is pinned to
   its vectors. A later draft could change the construction.
3. **The JavaScript client cannot promise constant time or reliable erasure of secrets.**
4. **The legacy envelope is still compiled in by default** (`legacy_envelope` feature) for
   migration. It has no authenticated timestamp. Deployments that have finished migrating should
   set `require_post_quantum` and build with `default-features = false`.
5. **Key endpoints have no built-in rate limit.** Each handshake costs an ML-KEM key generation.
6. **The private key format differs from the X-Wing draft.** aws-lc-rs cannot expand the draft's
   32-byte seed, so private keys are held in expanded form. They never leave the process, and
   public keys and ciphertexts match the draft exactly.
7. **ML-KEM encapsulation and seeded key generation are not run against ACVP vectors in Rust**,
   because aws-lc-rs exposes neither deterministic entry point. They are covered in the other
   direction (the vector's key opens the vector's ciphertext) and directly in JavaScript.
   aws-lc itself has its own FIPS 203 validation; this project does not rely on that claim.
8. **ML-DSA verification with a non-empty context is not exercised in Rust.** aws-lc-rs verifies
   with an empty context only, which is the only mode this library uses.
