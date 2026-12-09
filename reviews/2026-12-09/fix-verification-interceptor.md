# Review: Re-review of the 2026-12-05 fixes and the interceptor (alterion-encrypt c919c8a, alterion-ecdh 8533800)

Date: 2026-12-09. Reviewer: one AI review agent (Claude), read-only, fresh context, working on a
fixed snapshot of the commit named above. Not a human and not independent of the project:
the same maintainer tooling wrote the code and commissioned the review.

The brief and the report are reproduced as written. Only the scratch directory path has been
shortened to `<review>`. Dispositions are in `SECURITY-REVIEW.md`, not here.

## Brief given to the reviewer

```text
Security re-review, READ-ONLY. Do not edit, create or delete any file in the repositories, and do not run git commands that change state. You may run `cargo test` / `cargo build` inside the two paths below, read dependency sources under ~/.cargo/registry/src, and write throwaway files ONLY under <review>/work-fixes (create it). Be adversarial: your job is to break the fixes, not to confirm them.

Targets, at fixed commits:
- <review>/encrypt  (crate `alterion-encrypt` 2.0.1, commit c919c8a): src/interceptor.rs, src/tools/serializer.rs, src/tools/crypt.rs, tests/
- <review>/ecdh  (crate `alterion-ecdh` 2.0.1, commit 8533800): src/keystore.rs, src/xwing.rs

Background: an earlier review of this code reported findings, and fixes were then written by the same author and never checked by anyone else. The record is encrypt/SECURITY-REVIEW.md (section "2026-12-05"); the wire format is encrypt/SPEC.md; the threat model is encrypt/THREAT-MODEL.md. Treat all three as claims to test.

Part A. Verify each fix independently. For each of these, decide FIXED, PARTLY FIXED or NOT FIXED, with file:line evidence, and try to find a variant the fix misses:
 A1. Finding 1: a well-formed garbage packet must not consume another party's single-use handshake key. Check BOTH the X-Wing (v3) path and the X25519 (v2) path, the legacy path, and every public function in ecdh/src/keystore.rs that consumes a handshake (some older entry points may still burn; who calls them?). Check for a race: two concurrent VALID uses of one handshake key (is single use still guaranteed, or can both succeed?), and one valid plus one garbage request racing. Check what is held locked while decapsulation runs.
 A2. Finding 4: the replay marker must be written only after the whole packet is authentic. Check the order in interceptor.rs for every version and for both replay stores (Redis and in-memory). Check the Redis path: is the check-and-set atomic, what happens on a Redis error (fail open or closed), what TTL. Check the in-memory store: bounded size? eviction that lets an attacker flush genuine entries and then replay?
 A3. Finding 5: timestamp arithmetic on attacker-chosen values must not overflow or panic. Check every use of ts, including on the response path and in any v1/v2 code.
 A4. Finding 6: a malformed packet must get the uniform refusal and must never reach the handler as plaintext, including when `require_encrypted` is false. Enumerate every way a body can reach the handler undecrypted and state for each whether it is intended.
 A5. Findings 7 and 3 were not fixed. Finding 7: does response time (or any other observable: status, body, headers, content length, whether the connection is kept) differ between an unknown static key id, an expired one, a live one with a bad ciphertext, an unknown handshake id, and a live handshake id with a bad ciphertext? SPEC.md section 4.2 says "a probe learns nothing about which check failed". List every observable difference you can find. If cheap, measure the timing with a small test and report numbers.

Part B. Look at the interceptor as a whole for anything the first review missed:
 B1. `require_post_quantum`, `require_encrypted`, `accept_legacy_envelope`, `require_request_context`, `exempt_paths`, `allow_encrypted_get`: any combination that yields a weaker result than the name promises. Path matching for exempt_paths (encoding, dot segments, double slashes, case, trailing slash, matched against the raw or the normalised path, and does the router see the same path).
 B2. Request context: how is the path derived for the comparison (raw, decoded, with query?), can two different routes yield the same context string, method override headers.
 B3. Bodyless requests and methods: what passes untouched; HEAD, OPTIONS, DELETE with body, chunked bodies, a Content-Length mismatch, body size limit enforced before or after buffering, decompression limit.
 B4. Response path: is every response to a sealed request sealed, including errors produced by the framework (404, 405, 413, panics/500), responses from middleware inside and outside, streaming responses, and what content-type and status the client sees. Any path where a sealed request gets a plaintext reply that the client would accept.
 B5. Stream sealing: sequence start, fin frame emission on every termination path (handler error, client disconnect, panic), frame size limits.
 B6. Panics reachable from attacker input anywhere in the request path.
 B7. Test quality: for each test that SECURITY-REVIEW.md or SPEC.md section 8 cites as evidence, say whether it actually exercises the claim (the first review found a test that used a 5-byte ciphertext and so never reached the real case). Name any claim whose test is weaker than the claim.

Method: read the code, run the existing tests, and where a suspicion is cheap to confirm write a small test in your work directory (you can copy a test file there and point a scratch Cargo project at the crate by path) and run it. Give exact file:line evidence. Do not report style or missing docs. Do not report `require_post_quantum` defaulting to false; that is a documented migration default.

Output: first the Part A table (finding, verdict, evidence, any variant found). Then a ranked list of new findings, most severe first, each with: an id (FX-1, FX-2, ...), severity (critical/high/medium/low/info), file:line, what is wrong, a concrete attack or failure scenario, CONFIRMED (say how) or PLAUSIBLE, and a one-line fix direction. Then what you checked and found sound, one line each, and what you did NOT check. Be direct. No em dash characters anywhere in your output.
```

## Report

Re-review done, read-only. Both repos untouched (`git status` clean). Existing suites pass (56 unit + 51 integration). The fixes for findings 1, 4 and 5 hold. Finding 6 is only partly fixed, and there is one new high finding: the README deployment pattern gives each actix worker its own replay store.

Roots (all file:line below are relative to these):
- E = <review>/encrypt
- K = <review>/ecdh
- Probes (T1..T10) ran on a copy of both crates: <review>/work-fixes/ws/alterion-encrypt/tests/review_fx.rs. Raw output is in `fx.out` and `t9.out` in the `work-fixes` directory.

## Part A

| # | Verdict | Evidence | Variant found |
|---|---|---|---|
| A1 (finding 1, handshake burn) | FIXED in the interceptor. PARTLY at crate level. | v3 path E/src/interceptor.rs:565-570; v2 and legacy share 583-588. Both tags are checked inside the `open` closure (557-561). K/src/keystore.rs:207-230 removes the entry only when `op` returns Ok. Version, legacy and ctx checks (528-546) run before any consumption. | (a) `decapsulate_ephemeral` and `ecdh_ephemeral` (K/src/keystore.rs:278-305) still burn on any well-formed input. No caller in E/src, only tests, but both are re-exported (K/src/lib.rs:64-65, E/src/lib.rs:95-96) and docs still name them as the handshake path (K/src/lib.rs:17, K/src/keystore.rs:432, K/README.md:30). (b) Race: single use holds. T8 ran 200 rounds of 8 concurrent valid uses and got exactly one success every round. `remove_if` holds the DashMap shard write lock, so valid plus garbage is serialised and garbage leaves the entry in place. (c) The shard lock is held across X-Wing decapsulation, HKDF and both GCM opens, including the whole body up to `max_body_bytes`. That is about 65 µs per garbage attempt. (d) Residual: the key endpoint returns id and public key together, so whoever saw that reply can burn the key with a valid packet. The fix only stops a party that knows the id alone. |
| A2 (finding 4, replay marker order) | FIXED | Marker is written at E/src/interceptor.rs:601-620, after `open` succeeded at 563-596, on one code path for v3, v2 and legacy. Redis uses one atomic `SET NX EX 90` (604-607). A Redis error returns 500 (609-612), so it fails closed. In-memory check is atomic under a mutex (75-91) and evicts by TTL only, so an attacker cannot flush genuine entries. TTL is 90 s against a 61 s acceptance span (E/src/tools/serializer.rs:98). | (a) FX-1: the in-memory store is per worker. (b) The in-memory store has no size cap, but only authentic packets add entries. (c) The Redis 500 comes after a handshake key is already consumed, and its body differs from the 401. (d) No test touches the Redis path. (e) With both stores `None` the interceptor only logs a warning (369-374). |
| A3 (finding 5, ts overflow) | FIXED | The only arithmetic on `ts` is `checked_sub` plus `unsigned_abs` at E/src/tools/serializer.rs:415-417. Other uses are `to_be_bytes` (201, 222). The response path has no `ts`. v2 and legacy go through the same function. `extreme_timestamps_are_refused_without_overflow` (1193) covers `i64::MIN + now` in a debug build. | None. |
| A4 (finding 6, uniform refusal, no plaintext passthrough) | PARTLY FIXED | Only `Malformed`, `UnsupportedVersion` and `TimestampOutOfWindow` get the 401 (E/src/interceptor.rs:658). Every parse-level failure is `Deserialize` (E/src/tools/serializer.rs:347-355) and takes the branch at 642-653. | T2: a real packet with `ctx` renamed to `ctz`, or with one trailing byte, gets 400 "this endpoint requires an encrypted request body" when `require_encrypted` is on. With it off, the bytes reach the handler as plaintext (200). SECURITY-REVIEW row 6 says such packets get the uniform refusal. Impact is low, because the sender could send plaintext there anyway. |
| A5 (findings 7 and 3) | NOT FIXED, as recorded | See timing and observables below. | Stale timestamp and ctx mismatch are also in the fast class. |

**A4: every way a body reaches the handler undecrypted**
1. Exempt path (E/src/interceptor.rs:487). Intended.
2. HEAD or OPTIONS with any body (495). Not intended. It contradicts the field doc at 282-283. See FX-2.
3. GET with a body when `require_encrypted` and `allow_encrypted_get` are both false (500). Intended and documented.
4. A body that does not parse as a packet when `require_encrypted` is false (642-653). Intended, but it includes damaged real packets.
5. Empty body (525). Intended and documented.

No crypto failure falls through to passthrough.

**A5: timing** (release build, in-process, 3000 samples each, median):

| Case | Median |
|---|---|
| Static, unknown key id | 1.25 µs |
| Static, expired key id | 1.14 µs |
| Stale timestamp | 1.25 µs |
| Handshake, unknown id | 1.37 µs |
| Static, live key, bad `kem_ct` | 66.4 µs |
| Static, live key, bad `kx` | 66.5 µs |
| Static, live key, bad `data` | 68.0 µs |
| Handshake, live id, bad ct | 66.4 µs |

- Live versus not-live differs by about 65 µs, a factor of 50. Unknown and expired are not separable from each other.
- This was measured in-process only, not over a network.

**A5: other observables**
- All the cases above return 401 with the same body, headers and content-length 26 (checked on the wire, T7e).
- Different replies exist for other stages:
  - 400 "this endpoint requires an encrypted request body" for a parse failure.
  - 400 "GET requests must not carry a body on an encrypted endpoint".
  - 413 before parsing, for an oversized body.
  - After authentication: 400 "payload msgpack decode failed", 400 "payload decompress failed", 413 "decompressed payload exceeds limit", 500 "replay store unavailable".
- A replayed handshake packet is refused fast (id gone). A replayed static packet is refused slow.
- An expired current key writes an error log line per request (K/src/keystore.rs:413).
- SPEC 4.2 "a probe learns nothing about which check failed" is true for status and body of steps 3 to 9 only. It is false for timing and for step 1.

## New findings, ranked

**FX-1, high. Replay store is per worker thread, not per process.**
- Where: E/src/interceptor.rs:328-336; E/README.md:102-104; E/src/lib.rs:76-79.
- What: `new_with_memory_replay` creates a fresh `MemoryReplayStore`. Every documented example calls it inside the `HttpServer::new` factory, which runs once per worker. `Interceptor` is not `Clone`, so this is the natural pattern.
- Attack: a TLS-terminating party captures one static-key packet and resends it on new connections within the window. It is accepted once per worker.
- CONFIRMED (T7): a real 4-worker server accepted the same packet 4 times out of 24 sends.
- This contradicts THREAT-MODEL 4.5 ("per process") and the SPEC section 8 replay claim. `a_captured_packet_cannot_be_replayed` uses a single service instance, so it cannot see this.
- Fix direction: build the store once outside the factory and pass it in, or hold one process-wide store per key store.

**FX-2, medium. HEAD and OPTIONS bodies skip `require_encrypted`.**
- Where: E/src/interceptor.rs:495.
- What: these methods are treated as bodyless, but the payload is left in place for the handler.
- Attack: any route registered for all methods (`web::route()`, `.to()`, `web::resource().to()`) can be sent a plaintext body.
- CONFIRMED (T1): OPTIONS and HEAD with a JSON body reached the handler as plaintext with status 200. POST and DELETE got 400.
- `a_body_on_a_get_cannot_slip_past_enforcement` describes this exact attack class and fixes GET only.
- Fix direction: when `require_encrypted` is on, refuse or drain a non-empty body on every method.

**FX-3, medium. The reply is authenticated only as a body.**
- Where: E/src/interceptor.rs:452-455, 513, 520, 611, 664, 693, 803, 811-814; E/src/tools/serializer.rs:547-562.
- What: status and headers are outside the envelope. Every error the interceptor produces is plaintext. The `?` at 664 forwards any `Err` from inner middleware as plaintext.
- Attack: a TLS-terminating party replaces a sealed reply with a plaintext error, or changes the status on a sealed body. The client cannot tell this from a genuine server reply. Inner error text also leaks in clear.
- CONFIRMED (T4): a sealed request answered by an inner-middleware `Err` came back as plaintext 403 "account 4711 is suspended". The status part is by reading.
- THREAT-MODEL section 2 row 2 says this party "cannot alter".
- Fix direction: seal error replies whenever the session key is known, and put the status inside the sealed body.

**FX-4, medium. Route binding is opt-in and never covers the query string.**
- Where: E/src/interceptor.rs:539-545; E/src/tools/serializer.rs:704-710, 748-750.
- What: `build_request_packet` emits an empty `ctx` and `require_request_context` defaults to false. The ctx comparison uses `req.path()`, so the query, host and headers are unbound.
- Attack: a TLS-terminating party blocks a packet and delivers it to another route, or to the same route with different query parameters.
- CONFIRMED (T6): a packet bound to "POST /api/thing" was accepted on `/api/thing?role=admin&dry_run=false` with `require_request_context` on. The unbound default is by reading.
- THREAT-MODEL row 2 claims no redirect, without condition. Section 4 does not list `require_request_context` as a deployer duty.
- Fix direction: bind ctx by default in the builders, include the query in ctx, and list the flag in section 4.

**FX-5, medium (design). The threat model's own guidance defeats its row 2.**
- Where: E/THREAT-MODEL.md:36-38 against line 18.
- What: it says to authenticate "in headers as usual". Sealing needs no secret, so a TLS-terminating party that reads a bearer token or cookie from headers can seal and send arbitrary requests as that user.
- PLAUSIBLE (by reading).
- Fix direction: require the credential inside the sealed body, or bind it into the associated data.

**FX-6, medium/low. Sealing a 204 writes body bytes after a bodyless status.**
- Where: E/src/interceptor.rs:789-814.
- What: an empty handler body is sealed into about 94 bytes and attached to the 204 head.
- CONFIRMED (T7b): the raw wire shows `HTTP/1.1 204 No Content`, no content-length, then the sealed bytes.
- Failure: on a keep-alive upstream connection, a proxy reads those bytes as the start of the next response. Not tested through a real proxy. 304 probably behaves the same; not tested.
- Fix direction: do not attach a body to 1xx, 204 or 304; carry the sealed status another way.

**FX-7, low. Stream chunks go through `from_utf8_lossy`.**
- Where: E/src/interceptor.rs:757.
- What: a multi-byte character split across two chunks is replaced by U+FFFD on both sides.
- CONFIRMED (T5): handler wrote `café`, the client reassembled a different string.
- SPEC section 6 says frame boundaries are transport only. The stream test uses ASCII only.
- Fix direction: carry chunk bytes (base64 or msgpack bin), or buffer incomplete UTF-8 tails.

**FX-8, low. `require_request_context` does not apply to legacy packets.**
- Where: E/src/interceptor.rs:534.
- What: legacy is accepted by default, so the flag is weaker than its name unless legacy is off. No startup warning covers this combination.
- CONFIRMED (T6): a legacy packet with no ctx was accepted on `/api/other` with the flag on.
- Fix direction: refuse legacy when the flag is on, or warn.

**FX-9, low. Legacy replies can be reflected as requests, and the cited e2e test cannot tell.**
- Where: E/src/tools/serializer.rs:469, 590; E/tests/end_to_end_attacks.rs:199-216.
- What: legacy uses `enc_key` in both directions with no associated data.
- CONFIRMED (T3): with a replay store that forgets, the server's own legacy reply was accepted as a request body (200).
- The e2e test reuses a `kx` that is already in the replay store, so it returns 401 even for legacy, where reflection works. The unit test `v2_response_cannot_be_reflected_as_a_request_body` is the real evidence, for v2 only.
- Fix direction: state the SPEC claim as v2/v3 only, and give the e2e test a forgetting store.

**FX-10, low. Non-SSE streaming replies are buffered without limit.**
- Where: E/src/interceptor.rs:679-683, 789.
- What: only a content type starting with exactly `text/event-stream` is streamed. Everything else goes through `to_bytes` with no cap, so a large or endless body to a sealed request grows memory.
- PLAUSIBLE (by reading).
- Fix direction: cap the buffered reply size, or frame any unsized body.

**FX-11, low. Burnable handshake entry points are still public and documented as the path to use.** See A1 variant (a). Fix direction: deprecate them or make them crate-private, and correct the three doc references.

**FX-12, info. `decompress(.., usize::MAX)` overflows.**
- Where: E/src/tools/serializer.rs:376. The doc at E/src/interceptor.rs:248 says the library imposes no upper bound.
- CONFIRMED (T10): panics in a debug build. In release, by reading, it wraps to `take(0)` and the preflight passes without checking anything.
- Fix direction: `saturating_add`.

**FX-13, info. Bodies are always compressed before encryption.** E/src/tools/serializer.rs:548, 609. Sizes are visible to the TLS layer, so a reply that mixes a secret with attacker-influenced text leaks through length (BREACH style). PLAUSIBLE. Fix direction: make compression optional.

**FX-14, info. Smaller items, all by reading.**
- An exempt pattern of `*` or `/*` exempts the whole scope and gets no warning (E/src/interceptor.rs:228, 362).
- The in-memory store ages entries by monotonic clock while the window uses wall time, so a backward clock step re-opens old packets.
- The Redis key prefix has no per-deployment namespace.

## Part B7: test quality

- `no_single_bit_flip_anywhere_is_ever_accepted`: flips one bit per byte, not every bit, on v3 static only, and asserts "not 200". The property is sound by the associated data. It is false for legacy `ts` and `key_id`, which the suite pins elsewhere.
- `a_captured_packet_cannot_be_replayed`: single instance. Weaker than the claim (FX-1).
- `a_context_bound_packet_is_refused_on_any_other_route`: path change only, on an opted-in packet. No method or query case. Weaker than the claim (FX-4).
- `a_response_cannot_be_reflected_back_as_a_request`: masked by the replay store (FX-9).
- `every_rejection_stage_is_indistinguishable`: compares status and body string for six static-key stages. No timing, no parse-failure stage, no handshake stage. Weaker than "indistinguishable".
- `requiring_encryption_refuses_a_plaintext_body`: POST only (FX-2).
- `a_malformed_packet_is_rejected_uniformly_and_never_passed_through`: covers three `Malformed` shapes only (A4).
- `a_corrupted_copy_does_not_poison_the_replay_store`: sound, in-memory store only.
- `a_stream_truncated_on_a_frame_boundary_has_no_end_marker`: only shows the fin frame is absent after the test removes it. Detection is a client duty. No test covers the handler-error path.
- Sound for their claim: `a_stranger_cannot_burn_a_pending_v3_handshake_with_garbage` (real implicit-rejection case), the v2-path burn test, `a_v3_handshake_key_is_single_use` (second packet is new, so the replay store does not mask it), the rewritten-timestamp test (has a control), `extreme_timestamps_are_refused_without_overflow`, `a_reordered_stream_frame_does_not_verify`, `the_frozen_request_packet_opens_and_a_changed_field_does_not`, `a_pre_quantum_packet_is_refused_when_post_quantum_is_required`.

## Checked and found sound

- All v2 and v3 fields are under a tag; version labels differ, so relabelling fails.
- Handshake single use under concurrency (T8).
- Replay marker order; Redis check-and-set is atomic and fails closed.
- Timestamp arithmetic.
- AES helper refuses short input without panic (E/src/tools/crypt.rs:135).
- Low-order X25519 points are refused on all four paths.
- The envelope decoder does not pre-allocate from declared lengths (rmp-serde 1.3.1 decode.rs:1044-1052).
- Body limit is enforced while buffering (E/src/interceptor.rs:512). Decompression is capped before the handler runs.
- Exempt matching is segment-wise on the raw path. I found no path that is exempt yet routed to a protected handler. Percent-encoding mismatches fail closed.
- `require_post_quantum` is checked before any key work and overrides legacy.
- Handler errors and in-app 404/405 replies to a sealed request are sealed.
- A failed seal returns 500, never plaintext.
- Stream sequence starts at 1; fin is emitted on normal end only, so an aborted stream has no fin.
- No panic reachable from attacker input found in the request path, apart from the FX-12 config case.

## Not checked

- JavaScript client, `key_endpoints.rs`, `identity.rs`, `pstore.rs`, password hashing.
- Live Redis behaviour, including timeouts.
- HTTP/2, chunked bodies, Content-Length mismatch, slow body trickle (left to actix).
- FX-6 through a real reverse proxy; 304 replies.
- Timing over a real network.
- Fuzzing; aws-lc and dalek internals; the body of the draft-06 and ACVP vector tests.
- Stream behaviour on client disconnect or handler panic (read only, not run).
