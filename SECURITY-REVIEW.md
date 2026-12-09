# Security review record

## Status: internal review only

**No independent third party has audited this library, and no human security specialist has
reviewed it.** The December 2026 review below was a single read-only pass by an AI model
(Claude, run as a review agent by the maintainer), and its findings were triaged by the
maintainer with the same tooling. The author and the reviewer are therefore not independent.
An internal review finds the mistakes its authors can imagine; it is not a substitute for an
external audit and should not be described as one. If you rely on this library for something
that matters, read `SPEC.md` and `THREAT-MODEL.md`, run the vectors, and form your own view.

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

No findings log was kept for this round. What follows is reconstructed from the commit that
closed it (`cf47980` here, `42d265d` in alterion-ecdh, `6f9d9a9` in the npm package) and from
the tests added with it. Who reviewed, what they were given and what they dismissed is not
recorded.

Changes made: the timestamp, key id, key exchange value and `kx` moved into the associated
data; separate request, response and MAC keys; stream sequence numbers and an end marker; one
uniform refusal; expiry checked on every lookup; `require_encrypted` on by default; low-order
and non-contributory X25519 points refused; key material zeroized.

### 2026-12-05: envelope v3 and the hybrid identity (released as 2.0.0)

**Reviewer.** One AI review agent (Claude), read-only, one pass.

**What it covered.** The uncommitted working tree of 2026-12-05 that became 2.0.0 (`fca429a`
here, `46dba7c` in alterion-ecdh). It was given the full Rust source of both crates, the diff
against the previous commit, the integration tests, and read access to dependency sources. In
scope: the X-Wing key exchange (`xwing.rs`), the key and handshake stores (`keystore.rs`), the
hybrid signature (`identity.rs`), the envelope and key schedule (`serializer.rs`), the
interceptor, and the AES-GCM helpers.

**What it did not cover.**
- The JavaScript client. Not in scope at all.
- `key_endpoints.rs` and the identity key storage (`pstore.rs`), written after the review.
- Everything in 2.0.1.
- Any application that uses the library.
- No fuzzing, no timing measurement, no formal analysis. The reviewer ran the existing unit
  tests and otherwise worked by reading.

**What it was asked.** A stated threat model (a passive recorder who later breaks elliptic
curves; an active attacker who can already forge Ed25519; a malicious client; a party holding a
handshake id that is not theirs) and eight areas: downgrade paths, hybrid correctness, secret
handling, input validation, the handshake store, replay protection, misuse of the aws-lc-rs
API, and timing. It was told not to report style, and not to report `require_post_quantum`
defaulting to off, which is a deliberate migration default.

**Result.** No critical or high finding. Eight findings, each marked by the reviewer as
confirmed (by reading code or running a test) or plausible:

| # | Severity | Finding | Reviewer status | Disposition |
| - | -------- | ------- | --------------- | ----------- |
| 1 | Medium | Well-formed garbage consumed another party's handshake key, because decapsulation succeeds on any input and the key was removed before the tags were checked | Confirmed | Fixed. The key is consumed only after both tags verify. Tests: `a_stranger_cannot_burn_a_pending_v3_handshake_with_garbage`, `a_stranger_cannot_burn_a_pending_handshake_through_the_v2_path` |
| 2 | Medium | The hybrid signature has no post-quantum trust anchor for a client that receives the identity key over TLS; and a client that falls back to the Ed25519-only signature can be downgraded by stripping fields | Plausible | Partly addressed. The JavaScript client reads only the hybrid signature and never falls back. The trust anchor is a deployment duty (pin the key at build time), documented in `THREAT-MODEL.md` section 4. Open wherever a client is not pinned |
| 3 | Medium/Low | The handshake endpoint is a cheap lockout (one global cap, no per-client accounting) and a CPU amplifier; the static key was re-signed on every request | Confirmed | Partly addressed. The signed static key is now cached until rotation. No rate limit was built; this is left to the deployer and listed as open below |
| 4 | Low | The replay marker was written before the body was authenticated, so a corrupted copy arriving first got the genuine packet refused | Confirmed | Fixed. Test: `a_corrupted_copy_does_not_poison_the_replay_store` |
| 5 | Low | Integer overflow on an attacker-chosen timestamp | Confirmed, not run | Fixed with checked arithmetic |
| 6 | Low | A comment claimed a uniform refusal that malformed packets did not get; such a packet could reach the handler as plaintext when `require_encrypted` was off | Confirmed | Fixed. Unknown fields refused; malformed packets get the uniform refusal. Test: `a_malformed_packet_is_rejected_uniformly_and_never_passed_through` |
| 7 | Low | Response time shows whether a static key id is live | Plausible, not measured | Accepted, not fixed. Static key ids are public, and handshake ids are 122-bit random |
| 8 | Low | Copies of secrets left unwiped: the identity seed on the stack, the client session key returned bare, HKDF internal state, the decrypted body | Confirmed | Partly addressed. The identity seed copy is now wiped. The rest is accepted: the session key is returned bare by contract, and the others are in dependencies or pre-existing |

Nothing was dismissed as wrong. Findings 7 and part of 8 were accepted without a fix, and
findings 2 and 3 remain partly open.

The fixes were made by the same maintainer tooling and were not re-reviewed by a second party.

### 2026-12-09: release check for 2.0.1

Not a review. Changes made while preparing the release:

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

1. **No independent audit, and no review of the JavaScript client.** See the top of this file.
2. **X-Wing is an IETF draft, not an RFC.** The implementation follows draft 06 and is pinned to
   its vectors. A later draft could change the construction.
3. **The JavaScript client cannot promise constant time or reliable erasure of secrets.**
4. **The legacy envelope is still compiled in by default** (`legacy_envelope` feature) for
   migration. It has no authenticated timestamp. Deployments that have finished migrating should
   set `require_post_quantum` and build with `default-features = false`.
5. **Key endpoints have no built-in rate limit** (finding 3 of 2026-12-05). Each handshake costs an ML-KEM key generation and two signatures, and the pending-handshake cap is global.
6. **The private key format differs from the X-Wing draft.** aws-lc-rs cannot expand the draft's
   32-byte seed, so private keys are held in expanded form. They never leave the process, and
   public keys and ciphertexts match the draft exactly.
7. **ML-KEM encapsulation and seeded key generation are not run against ACVP vectors in Rust**,
   because aws-lc-rs exposes neither deterministic entry point. They are covered in the other
   direction (the vector's key opens the vector's ciphertext) and directly in JavaScript.
   aws-lc itself has its own FIPS 203 validation; this project does not rely on that claim.
8. **ML-DSA verification with a non-empty context is not exercised in Rust.** aws-lc-rs verifies
   with an empty context only, which is the only mode this library uses.
