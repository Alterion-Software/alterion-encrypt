# Security review record

## Status: internal review only

**No independent third party has audited this library, and no human security specialist has
reviewed it.** The December 2026 reviews below were done by AI review agents (Claude, run by the
maintainer): one pass on 2026-12-05 and four on 2026-12-09. Their findings were triaged by the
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
| 3 | Medium/Low | The handshake endpoint is a cheap lockout (one global cap, no per-client accounting) and a CPU amplifier; the static key was re-signed on every request | Confirmed | Partly addressed in 2.0.0 (the signed static key is cached until rotation). Per-client limit added in 2.1.0: see KE-4 in the second round |
| 4 | Low | The replay marker was written before the body was authenticated, so a corrupted copy arriving first got the genuine packet refused | Confirmed | Fixed. Test: `a_corrupted_copy_does_not_poison_the_replay_store` |
| 5 | Low | Integer overflow on an attacker-chosen timestamp | Confirmed, not run | Fixed with checked arithmetic |
| 6 | Low | A comment claimed a uniform refusal that malformed packets did not get; such a packet could reach the handler as plaintext when `require_encrypted` was off | Confirmed | Fixed. Unknown fields refused; malformed packets get the uniform refusal. Test: `a_malformed_packet_is_rejected_uniformly_and_never_passed_through` |
| 7 | Low | Response time shows whether a static key id is live | Plausible, not measured | Accepted in 2.0.0. Fixed in 2.1.0: see DS-8 in the second round |
| 8 | Low | Copies of secrets left unwiped: the identity seed on the stack, the client session key returned bare, HKDF internal state, the decrypted body | Confirmed | Partly addressed. The identity seed copy is now wiped. The rest is accepted: the session key is returned bare by contract, and the others are in dependencies or pre-existing |

Nothing was dismissed as wrong. Findings 7 and part of 8 were accepted without a fix, and
findings 2 and 3 remain partly open.

The fixes were made by the same maintainer tooling and were not re-reviewed by a second party.

### 2026-12-09 (morning): release check for 2.0.1

Not a review. Changes made while preparing the release:

- Added the public vectors and frozen protocol vectors listed above.
- JavaScript client: packets are now exact-size buffers. Before, the returned view could sit on a
  larger pooled buffer, and an HTTP client that sends the whole underlying buffer transmitted
  trailing bytes that the server refuses.
- JavaScript client: a `now` option lets the caller stamp a packet with server time before
  sealing. Clients had been rewriting `ts` after sealing to correct for clock drift, which the
  server correctly refuses because `ts` is authenticated.

### 2026-12-09: second round (fixes released as 2.1.0)

The first round left most of the system unreviewed: the JavaScript client, the key endpoints,
identity storage, everything in 2.0.1, and its own fixes. This round covered those.

**Reviewers.** Four AI review agents (Claude), each started with a fresh context and no view of
the others, read-only, each on a fixed snapshot of the published 2.0.1 commits. They are not
human and not independent of the project: the same maintainer tooling wrote the code,
commissioned the reviews and wrote the fixes. This is a second internal round. It is not an
audit.

**Record.** The brief given to each reviewer and the report each returned are in
`reviews/2026-12-09/`, verbatim. The dispositions below were written afterwards and are the
maintainer's, not the reviewers'.

| Reviewer | File | Scope | Findings |
| -------- | ---- | ----- | -------- |
| JavaScript client | `js-client.md` | All of the npm package `src/` at `c917458`, including the 2.0.1 changes | 14 |
| Key endpoints and identity storage | `key-endpoints-identity-storage.md` | `key_endpoints.rs`, `pstore.rs`, and `identity.rs` and `keystore.rs` of alterion-ecdh | 12 |
| Protocol design | `protocol-design.md` | The construction as a whole against HPKE and the X-Wing draft, `SPEC.md` against the code, independent recomputation of the frozen vectors | 16 |
| Fix verification and interceptor | `fix-verification-interceptor.md` | Each 2026-12-05 fix, and the interceptor as a whole | 14 |

56 findings: none critical, 5 high (JS-1, KE-1, KE-2, DS-1, FX-1), the rest medium, low or
informational. The design reviewer's verdict was: acceptable as defence in depth behind TLS for
ordinary business data, with conditions; NOT acceptable as the sole protection of long-lived
sensitive data. That verdict stands after the fixes.

What the reviewers did beyond reading: ran the existing suites; wrote probe tests (a real
4-worker server accepted one packet 4 times out of 24 sends; 16 threads on an empty store
produced up to 16 identities); measured timing in process (about 1 microsecond for an unknown
key id against 66 for a live one); and recomputed the frozen vectors with independent tooling
(Python hashlib and OpenSSL, no code from this project): 31 checks, 0 mismatches.

**The fixes were verified by tests. They were not re-reviewed.** The first round's fixes went
unchecked until this round found one of them incomplete; the same may be true of these.

Disposition key. **Fixed**: changed, with a named test that fails without the change.
**Partly**: part fixed, the rest stated. **Accepted**: known and left, with the reason.
**Open**: not fixed. Open items are repeated in the list at the end of this file.

#### JavaScript client

| # | Severity | Finding | Disposition |
| - | -------- | ------- | ----------- |
| JS-1 | High | A stream body with no frames was accepted as a complete stream | Fixed. `a body with no frames at all is a truncated stream, not an empty one` |
| JS-2 | Medium | An unauthenticated frame length drove unbounded, quadratic buffering | Fixed. Length capped before buffering (16 MiB, `maxFrameBytes`); buffer is a chunk list. `an announced frame larger than the limit is refused before it is buffered` |
| JS-3 | Medium | The `now` option was documented to take the unsigned `Date` header, which lets a proxy post-date a packet | Fixed. `ServedKey.packetTime()` derives server time from the signed expiry of a handshake key; the `Date` advice is gone. `a key signed by the pinned identity is returned, with signed server time`. Residual: `now` still accepts whatever the caller passes |
| JS-4 | Medium | A clock value of `NaN` or `null` switched the expiry check off | Fixed. `JS-4: a clock value that is not a whole number never passes the expiry check` |
| JS-5 | Medium/Low | A signed static key was accepted where a handshake key was asked for | Partly. `fetchServedKey` enforces the kind (`a validly signed STATIC key is refused where a handshake key was asked for`). `verifyServedKey` on its own still does not; callers that use it directly must check `keyKind` |
| JS-6 | Low | Decoded responses and frames were cast, never type-checked | Partly. Field types are checked (`JS-6: ...`, stream frames via `isFrame`). Unknown extra keys and a float-encoded `v` are still tolerated |
| JS-7 | Low | `maxDecompressedBytes: NaN` turned the cap off | Fixed. `JS-7: ...`. No cap on total stream size: Open |
| JS-8 | Low | Ed25519 verification is not identical to the server's `verify_strict` | Accepted. Reachable only by the holder of the identity secret key. The comment now says what the check does and does not give |
| JS-9 | Low | Reading continued after the end marker; the body was never cancelled | Fixed. `reading stops at the end marker even if the connection stays open` |
| JS-10 | Low | Secrets left in memory on some paths | Partly. An abandoned stream now wipes its key (`abandoning a stream before reading it still wipes the key`); options are validated before any secret exists (`JS-10, JS-12: ...`). What JavaScript cannot wipe is unchanged |
| JS-11 | Low | No fetch-and-verify helper; README quick start read the pre-quantum key and never verified | Fixed. `fetchServedKey` (`test/keyclient.test.ts`, 16 tests); README rewritten. `decodeResponsePacket` still zeroes the key on failure, by design |
| JS-12 | Info | Spec edge cases | Partly. Query string dropped from the context, `legacy` with `context` refused, `preQuantum` must be a boolean (`JS-12: ...`). Lone surrogates in ids and a millisecond `now` still fail closed at the server only |
| JS-13 | Info | Silent software AES fallback on insecure origins | Accepted. Same wire output; documented in `THREAT-MODEL.md` section 3 |
| JS-14 | Info | Server corrupted non-ASCII stream text at chunk boundaries | Fixed (server). `a_character_split_across_two_stream_chunks_survives` |

#### Key endpoints and identity storage

| # | Severity | Finding | Disposition |
| - | -------- | ------- | ----------- |
| KE-1 | High | Any identity store error silently downgraded a signing server to unsigned keys | Fixed. `KeyEndpoints::new` panics; `try_new` returns the error; `unsigned` is the explicit opt-in. No automated test: the behaviour depends on the process-wide environment |
| KE-2 | High | Concurrent first starts generated different identities | Fixed for the file backend and within one process (`concurrent_first_starts_agree_on_one_identity`: exclusive create, loser re-reads). Partly for the keyring backends, which have no create-if-absent: two separate processes starting together on an empty keyring can still differ |
| KE-3 | Medium | Keyring backend: identity replaced after a reboot; readable by every process of the same user; possible read failure under systemd | Partly. A new identity is logged at WARN, with a second warning when the store is the keyring. The keyring is still the default, and behaviour under systemd `KeyringMode=private` has not been tested |
| KE-4 | Medium | Handshake table cheap to hold full; expired entries counted; no per-client limit | Fixed. Per-client limit in `handshake_for` (`handshake_for_enforces_the_per_client_limit_before_generating_a_key`, `src/ratelimit.rs` tests); expired entries pruned when at capacity (`a_store_full_of_expired_handshakes_serves_a_new_one`); the warning is logged at most every 10 s. A flood from many addresses is still possible |
| KE-5 | Medium | The signature does not bind the key type | Fixed by rule, not by format: the `hs_` prefix of the signed id is the kind, and `verify_served_key_kind` (Rust) and `fetchServedKey` (JS) enforce it. `a_signed_static_key_is_refused_where_a_handshake_key_is_expected`. The signed message itself is unchanged |
| KE-6 | Medium | File backend followed symlinks and accepted world-readable seed files; no crash-safe write | Fixed. `a_symlink_or_a_file_others_can_read_is_refused`, `a_created_secret_is_owner_only_and_an_empty_file_is_not_regenerated`. The directory's own ownership and mode are not checked |
| KE-7 | Low | Wall clock for expiry, monotonic timer for rotation; several lifetime mismatches | Open |
| KE-8 | Low | The legacy Ed25519-only signature is always served and cannot be turned off | Open |
| KE-9 | Low | Upgrade path from a 32-byte identity is not wired | Open |
| KE-10 | Low | Seed copies left unwiped | Partly. The file read is now into a wiped buffer. The keyring error path is unchanged |
| KE-11 | Low | A panic in a background task stops rotation with no recovery | Open |
| KE-12 | Info | Comments and documents that disagreed with the code | Partly. `THREAT-MODEL.md` and `SPEC.md` corrected; a regenerated pepper is now logged. Not every comment was revisited |

#### Protocol design

| # | Severity | Finding | Disposition |
| - | -------- | ------- | ----------- |
| DS-1 | High | A TLS-terminating party that reads a header credential can seal its own request and read the reply | Partly. Sealed headers and `require_sealed_credentials` close it for credentials a client can put in a packet (`a_sealed_credential_reaches_the_handler_and_unlisted_names_are_ignored`, `a_credential_in_a_plain_header_is_refused_when_sealed_credentials_are_required`). It is opt-in and off by default, does not cover cookies, and does not help a browser whose script comes through the same party. The documents no longer claim otherwise |
| DS-2 | Medium | Route binding is off by default and never covers the query string | Open. Now documented (`SPEC.md` 4.3, `THREAT-MODEL.md` section 2). The server does upper-case the method now |
| DS-3 | Medium | The signature does not say what kind of key it signs | Fixed. See KE-5 |
| DS-4 | Medium | Compression before encryption, no padding | Open. Documented |
| DS-5 | Medium | Defaults accept pre-quantum v2 and legacy v1 | Open. Deliberate migration default, logged at startup, documented as a deployer duty |
| DS-6 | Low/Medium | Stream frames corrupted non-ASCII text | Fixed. See JS-14 |
| DS-7 | Low | Compromise window understated; expired handshake secrets not freed without the rotation task | Partly. The pre-generated next key and the rest are now stated. Expired entries are pruned on demand only when the table is full |
| DS-8 | Low | Rejections are distinguishable | Partly. An unknown or expired key id now costs the same as a live one (measured, `tests/timing.rs` in alterion-ecdh: ratio 0.999 for both kinds of key, in process, release build). Other stages still differ in status or timing, and `SPEC.md` now claims only what holds |
| DS-9 | Low | Replay freshness mixes clocks | Open |
| DS-10 | Low | No issued-at, revocation or identity rotation | Open. Documented |
| DS-11 | Low | One X25519 secret serves X-Wing and the bare v2 exchange | Open. Documented; removed by `require_post_quantum` |
| DS-12 | Low | The reply is bound to its request only by the session key | Open. Documented |
| DS-13 | Info | Packet encoding was malleable | Fixed for requests. `no_single_byte_change_to_a_request_packet_is_accepted`, `non_canonical_encodings_of_a_valid_packet_are_refused`, `a_packet_re_encoded_as_an_array_is_refused`. The Rust response decoder still tolerates unknown keys |
| DS-14 | Info | Nonces, HMAC and key commitment: no defect | No action |
| DS-15 | Info | Hybrid signature details; `sign_served_key` does not check key length | Open (the verifier does check it) |
| DS-16 | Info | Parameters: category 3, not CNSA 2.0 | Accepted. Stated in `THREAT-MODEL.md` section 5 |

#### Fix verification and interceptor

Verdicts on the first round's fixes: findings 1, 4 and 5 hold. Finding 6 was only partly fixed:
a damaged packet that no longer parses gets 400, not the uniform 401, and on a scope that
accepts plaintext it is passed on as plaintext. That is now what `SPEC.md` says (accepted: the
sender could send plaintext to such a scope anyway). Findings 3 and 7 were open and are now
addressed (KE-4 and DS-8 above).

| # | Severity | Finding | Disposition |
| - | -------- | ------- | ----------- |
| FX-1 | High | The replay store was per worker thread: a captured packet was accepted once per worker | Fixed. One store per process. `a_packet_accepted_by_one_worker_is_a_replay_on_every_other_worker` |
| FX-2 | Medium | HEAD and OPTIONS bodies skipped `require_encrypted` | Fixed. `a_plaintext_body_on_head_or_options_is_refused_under_enforcement` |
| FX-3 | Medium | Only the body of a reply is authenticated; interceptor and inner-middleware errors are plain | Open. Documented |
| FX-4 | Medium | Route binding is opt-in and never covers the query string | Open. See DS-2 |
| FX-5 | Medium | The threat model's own advice ("in headers as usual") defeated its claim | Partly. See DS-1; the advice is withdrawn |
| FX-6 | Medium/Low | A sealed body was attached to a 204 | Fixed. `a_bodyless_status_is_not_given_a_sealed_body` (204 and 304) |
| FX-7 | Low | Stream chunks went through a lossy UTF-8 conversion | Fixed. See JS-14 |
| FX-8 | Low | `require_request_context` did not apply to legacy packets | Fixed. `a_legacy_packet_is_refused_when_a_request_context_is_required` |
| FX-9 | Low | Legacy replies can be reflected as requests; the cited end-to-end test could not tell | Open for legacy. `SPEC.md` now claims this for v2 and v3 only and cites the unit test that shows it |
| FX-10 | Low | Non-SSE streaming replies are buffered without limit | Open |
| FX-11 | Low | Handshake entry points that consume on garbage were public and documented as the path to use | Fixed. Deprecated in 2.1.0; documents point at the `_with` forms |
| FX-12 | Info | `decompress(.., usize::MAX)` overflowed | Fixed. `decompress_with_the_largest_limit_does_not_overflow` |
| FX-13 | Info | Bodies are always compressed before encryption | Open. See DS-4 |
| FX-14 | Info | A `*` exempt pattern gets no warning; in-memory store ages by monotonic clock; Redis key has no namespace | Open |

The reviewer also judged the tests that this file and `SPEC.md` cite. Several were weaker than
the claim they stood for (single instance only, status and body only, path change only).
`SPEC.md` section 8 now states each claim as narrowly as its test supports.

#### Found by the new tests, not by a reviewer

The mutation test added in this round (`tests/mutation.rs`) found that four single-byte changes
to a valid packet were accepted, because the parser took a `str` type tag where `bin` is
specified and a signed integer tag for the timestamp, and accepted a trailing byte in one path.
None changed the meaning of a packet. All are refused now (DS-13).

#### Testing added in this round

- `tests/mutation.rs`: randomised mutation of valid packets, replies, stream frames and served
  keys, plus an exhaustive single-byte pass over a request packet. This is NOT coverage-guided
  fuzzing. It explores near valid inputs and cannot find its way through a parser as a guided
  fuzzer can. No coverage-guided fuzzing has been done.
- `tests/review_2026_12_09.rs`: one regression test per fixed interceptor finding.
- `tests/timing.rs` (alterion-ecdh): a timing measurement, run by hand in release mode. One
  machine, in process, medians; it cannot see differences below scheduler noise.
- npm: `test/keyclient.test.ts`, `test/review-2026-12-09.test.ts`, additions to
  `test/stream.test.ts`.
- Sealed headers are checked across languages by the round-trip script (`test.mjs`, JavaScript
  seals, Rust opens) and by the frozen vector file.

### 2026-12-09 (later): envelope v4 added (3.0.0). NOT reviewed

Not a review. Version 3.0.0 adds the v4 envelope, the CNSA 2.0 parameter profile:
`MLKEM1024-P384`, SHA-384 key schedule, ECDSA P-384 + ML-DSA-87 served-key signature, a second
stored identity, new key endpoint fields, the `min_envelope` option, the `fips` Cargo feature,
and a WebCrypto-first provider layer in the JavaScript client.

**None of this code has been reviewed by anyone, human or AI.** It was written after the second
review round and is covered only by its own tests:

- the ten official `MLKEM1024-P384` vectors of draft-irtf-cfrg-concrete-hybrid-kems-04, in Rust
  and in JavaScript;
- NIST ACVP sample vectors for ML-KEM-1024 and ML-DSA-87, in Rust and in JavaScript (and
  through native WebCrypto where the runtime has it);
- frozen v4 vectors shared by both implementations (`vectors/alterion-v4.json`);
- v4 copies of the attack tests (`tests/v4.rs`): exhaustive single-byte mutation, replay, route
  binding, handshake single use and no-burn, refusal of v3 under a v4 minimum, a signed static
  key refused as a handshake key;
- a live cross-language run on both JavaScript crypto paths (`node test.mjs`);
- the timing measurement extended to the v4 key ids.

The v4 signature format closes three findings of the second round AT THE FORMAT LEVEL for v4
only: DS-3 / KE-5 / JS-5 (key kind is signed) and JS-3 / DS-10 in part (issue time is signed).
They remain as recorded above for v3. Every finding listed as open for the interceptor and the
design applies to v4 unchanged.

## Known limitations and open items

Known and not fixed as of 2.1.0. Section 3 of `THREAT-MODEL.md` lists what is out of scope by
design; this list is what is in scope and open, or accepted with a reason.

Process:

1. **No independent audit and no human security review.** Two rounds of AI-assisted internal
   review. The second round's fixes have not been re-reviewed.
2. **No coverage-guided fuzzing, no formal analysis, no timing measurement over a network.**
3. **Not reviewed at all:** the applications that use the library, the Windows credential
   backend, the password hashing helpers, the CommonJS build, and behaviour in a real browser
   (all JavaScript testing ran in Node).

Design (see the findings above for detail):

4. **A TLS-terminating party is only kept out if credentials are sealed** and
   `require_sealed_credentials` is on (DS-1). Cookies cannot be sealed. A browser receives its
   pinned identity through that same party.
5. **Reply status and headers are not authenticated; errors before the session key is known
   are plain** (FX-3).
6. **Route binding is opt-in and excludes the query string** (DS-2, FX-4).
7. **Compression before encryption leaks length** (DS-4, FX-13).
8. **The defaults accept pre-quantum and legacy packets** (DS-5). The legacy envelope has no
   authenticated timestamp and its replies can be reflected (FX-9). Set `require_post_quantum`
   and build with `default-features = false` once migrated.
9. **No revocation, no issue time, no identity rollover** (DS-10). The reply is bound to its
   request only by the session key (DS-12).
10. **X-Wing is an individual IETF draft, not an RFC**, pinned here to revision 06. Security
    level is NIST category 3 and does not meet CNSA 2.0 (DS-16).
11. **One X25519 key serves X-Wing and the bare v2 exchange** while v2 is accepted (DS-11).

Implementation:

12. **Key lifetimes mix wall and monotonic clocks**, the rotation interval is given in two
    places, and a panic in the rotation task stops rotation (KE-7, KE-11, DS-9).
13. **The keyring is the default identity store and does not survive a reboot** (KE-3). Two
    processes starting together on an empty keyring can create different identities (KE-2).
14. **The legacy Ed25519-only signature is always served** (KE-8); a 32-byte identity is not
    upgraded automatically (KE-9).
15. **Non-SSE streaming replies are buffered without a limit** (FX-10); a JavaScript stream has
    no cap on total size (JS-7).
16. **The handshake limit is per client address.** A flood from many addresses can still fill
    the table (KE-4).
17. **The JavaScript client cannot promise constant time or reliable erasure of secrets**, and
    its Ed25519 check is not identical to the server's (JS-8, JS-10, JS-13).
18. **The private key format differs from the X-Wing draft.** aws-lc-rs cannot expand the
    draft's 32-byte seed, so private keys are held in expanded form. They never leave the
    process, and public keys and ciphertexts match the draft exactly.
19. **ML-KEM encapsulation and seeded key generation are not run against ACVP vectors in Rust**,
    because aws-lc-rs exposes neither deterministic entry point. They are covered in the other
    direction and directly in JavaScript. ML-DSA verification with a non-empty context is not
    exercised in Rust either; this library uses the empty context only.
20. Smaller items left open: FX-14, DS-15, the remainder of JS-6, JS-12, KE-6, KE-10, KE-12.
21. **Envelope v4 is unreviewed.** All of the 3.0.0 additions (see the last entry under Review
   rounds). Treat v4 as less examined than v3, not more, until it has had a review.
22. **`MLKEM1024-P384` is an IETF draft (-04), not an RFC.** As for X-Wing.
