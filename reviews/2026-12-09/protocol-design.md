# Review: Protocol design and cryptographic core (alterion-encrypt c919c8a, alterion-ecdh 8533800)

Date: 2026-12-09. Reviewer: one AI review agent (Claude), read-only, fresh context, working on a
fixed snapshot of the commit named above. Not a human and not independent of the project:
the same maintainer tooling wrote the code and commissioned the review.

The brief and the report are reproduced as written. Only the scratch directory path has been
shortened to `<review>`. Dispositions are in `SECURITY-REVIEW.md`, not here.

## Brief given to the reviewer

```text
Cryptographic design review, READ-ONLY. Do not edit, create or delete any file in the repositories, and do not run git commands that change state. You may run `cargo test` inside the two paths below, read dependency sources under ~/.cargo/registry/src, fetch public standards documents from the web if you have a tool for it, and write throwaway files ONLY under <review>/work-design (create it). Act as an independent, sceptical cryptographer hired to decide whether this protocol should be trusted with sensitive data. Assume the authors are competent engineers but not cryptographers, and that every claim in their documents is unproven until you have checked it against the code.

Targets, at fixed commits:
- <review>/encrypt  (crate `alterion-encrypt` 2.0.1): SPEC.md, THREAT-MODEL.md, SECURITY-REVIEW.md, src/tools/serializer.rs, src/tools/crypt.rs, src/interceptor.rs, vectors/, tests/vectors.rs
- <review>/ecdh  (crate `alterion-ecdh` 2.0.1): src/xwing.rs, src/identity.rs, src/keystore.rs, vectors/, tests/kat.rs

What it is: an application-layer envelope inside TLS. A client fetches a server X-Wing public key (static and rotating, or single-use "handshake"), signed by a hybrid Ed25519 + ML-DSA-65 identity; encapsulates; derives a wrap key with HKDF; wraps a random 32-byte session key (`kx`) with AES-256-GCM; seals the request body with a key derived from the session key; the server replies under keys derived from the same session key (AES-256-GCM plus HMAC-SHA256); event streams are sealed frame by frame.

Questions to answer, with evidence from the code (file:line), not from the documents:

1. Is the construction sound as a whole? Treat it as a KEM-DEM / HPKE-like design and compare it with RFC 9180 HPKE and with X-Wing draft-connolly-cfrg-xwing-kem. What does HPKE do that this does not, and does each omission matter here? In particular: key schedule and context binding (is the full transcript bound: suite/version, server public key, key id, ciphertext, ts, ctx); the extra layer where a random session key is wrapped instead of deriving keys directly from the KEM secret (any weakness or benefit, key-commitment issues with AES-GCM, partitioning-oracle style attacks given the server tries a key and reports accept/reject); nonce strategy (random 96-bit nonces under single-use versus long-lived keys, bounds for long streams under `resp_key`); the response being bound only to the session key and a constant AAD (can a response to one request be accepted for another, can a server's reply be replayed to the client, is the response bound to the request body or to ctx); HMAC over an AEAD ciphertext (redundant, harmful, or load-bearing; does it fix AES-GCM's lack of key commitment here or not); stream frames (AAD with sequence only: is a frame from one stream acceptable in another stream under the same key, is the stream bound to its request, is `fin` authenticated, truncation).
2. X-Wing implementation in ecdh/src/xwing.rs against draft-06: combiner input order and label, which values are bound, the deliberate deviation (refusing non-contributory X25519), the private key not being seed-derived, ML-KEM public key validation on encapsulation, decapsulation key validation, ciphertext length handling, implicit rejection interplay with the later AEAD check. Is the claim "secure if either half holds" justified for THIS code, including the v2 path that uses the same X25519 key alone (does accepting v2 with the same X25519 static key weaken v3 in any way: think about what an attacker with a future X25519 break can do to a v3-only client, and about cross-protocol use of one key)?
3. Hybrid signature in ecdh/src/identity.rs: plain concatenation of two signatures over the same message. Is that a sound hybrid ("both must verify")? Separability/stripping, whether either scheme's signature can be transplanted, ML-DSA mode (pure, hedged or deterministic, context string), Ed25519 strictness, message encoding ambiguity (label, 0x00, fixed-length key, u64 little-endian expiry, then key_id with no length prefix: any collision between two distinct tuples, or with the legacy message `x25519_pk || key_id || u64le(expiry)`), the i64-to-u64 cast of expiry, and what the signature does NOT cover (algorithm identifiers, the X25519 legacy key, the fact that a PQ key exists).
4. Forward secrecy and compromise analysis: state exactly what an attacker learns after (i) recording traffic then stealing the static private key, (ii) stealing the identity seed, (iii) compromising a handshake key before use, (iv) breaking X25519 only, (v) breaking ML-KEM only, (vi) breaking Ed25519 only, (vii) breaking ML-DSA only. Compare each with what THREAT-MODEL.md claims and flag every overclaim or missing caveat.
5. Replay and freshness as a design: timestamp window plus a replay cache keyed on SHA-256(kx). Any way to make two distinct accepted packets share a kx hash, or one packet be accepted twice (multi-instance, cache expiry edge versus the window, clock steps, the static-key grace period)? Does the single-use handshake path make the replay cache redundant, and does the static path depend on it entirely?
6. The frozen vectors (encrypt/vectors/alterion-v3.json and tests/vectors.rs): do they actually pin what they claim? Recompute at least the wrap key, the three schedule keys and both AADs independently (write a small script in your work directory using only standard primitives, for example Python hashlib/hmac, not the crate's own functions) and report whether your independent values match the file. Report any value the tests only check against themselves.
7. SPEC.md against the code: every statement in SPEC.md sections 2 to 7 and every row of the table in section 8. List each mismatch, however small (labels, lengths, status codes, ordering of checks, limits, the claim that rejections are indistinguishable, the retention and window constants).
8. Parameter and primitive choices: ML-KEM-768 and ML-DSA-65 (NIST category 3) with AES-256 and X25519; any mismatch in security levels worth stating; SHA-256-based HKDF/HMAC against a quantum attacker; anything a 2026 reviewer would call out given current guidance (for example CNSA 2.0 preferring ML-KEM-1024 and ML-DSA-87).

Output: a verdict paragraph first: would you sign off on this for (a) defence in depth behind TLS for ordinary business data, (b) sole protection of long-lived sensitive data. Then a ranked list of findings, most severe first, each with: an id (DS-1, DS-2, ...), severity (critical/high/medium/low/info), where (file:line or SPEC section), what is wrong, a concrete attack or the precise property that fails, CONFIRMED (say how) or PLAUSIBLE or THEORETICAL, and a one-line direction for a fix. Then the result of your independent vector recomputation. Then the compromise table for question 4. Then what you checked and found sound, one line each, and what you did NOT check. Be direct and do not soften. No em dash characters anywhere in your output.
```

## Report

CRYPTOGRAPHIC DESIGN REVIEW: alterion-encrypt 2.0.1 / alterion-ecdh 2.0.1 (read-only; nothing in the two repositories was changed)

Paths below are relative to `<review>/`. `encrypt/` and `ecdh/` are the targets. My scripts and logs are in `work-design/`.

## VERDICT

(a) Defence in depth behind TLS for ordinary business data: YES, conditionally. I found no break of the v3 cryptographic core. The X-Wing implementation matches draft-06 (independently recomputed), the key schedule and AADs are unambiguous, and hybrid signature verification is correct. Conditions: turn on `require_post_quantum`, turn off the legacy envelope, require `ctx`, and correct the documents where they overclaim (DS-1, DS-2, DS-3).

(b) Sole protection of long-lived sensitive data: NO. Reasons:
- The envelope authenticates no client and binds no credential. The active TLS-terminating party that the threat model itself names can steal header credentials and run its own sealed session (DS-1).
- For browser clients the identity pin arrives over the same channel it is meant to protect.
- The static-key path has no forward secrecy, and the handshake path's forward secrecy rests on an attribute that is not signed (DS-3).
- The body is compressed before encryption (DS-4).
- The composition is unaudited, sits on an individual Internet-Draft, and does not meet CNSA 2.0.
- The JavaScript client, which is the real peer, was out of my scope and is unreviewed by the authors' own record.

## FINDINGS (most severe first)

**DS-1, HIGH. The stated adversary can substitute a whole request and read the reply.**
- Where: `encrypt/src/interceptor.rs:484-661` (no header or credential is ever bound), `encrypt/THREAT-MODEL.md` section 2 row 2 and section 3 ("in headers as usual"), `SPEC.md` section 1.
- What is wrong: anyone can seal a request to the server key, and the server replies under the requester's `enc_key`. THREAT-MODEL row 2 says a TLS-terminating party "sees only sealed bodies, cannot alter". That holds per packet, not per request.
- Attack: the proxy reads `Cookie` or `Authorization` in the clear, drops or keeps the victim packet, seals its own body with its own `enc_key`, attaches the victim's credential, and reads the sealed reply. Request integrity and the confidentiality of server-held data are both lost against the exact adversary the document lists.
- Status: CONFIRMED by code reading. The interceptor consults only method and path, and THREAT-MODEL section 3 itself states "anyone can fetch a key and seal a request".
- Extra caveat: for a browser client the pinned identity key ships in JavaScript served through the same TLS-terminating party. `ecdh/src/identity.rs:4-7` admits this; THREAT-MODEL section 2 does not.
- Fix direction: put the credential inside the sealed body, or bind a hash of it into `ctx`/AAD and verify it server side. Delete "or in headers as usual" and qualify row 2.

**DS-2, MEDIUM. Route binding is off by default and the query string is never bound.**
- Where: `encrypt/src/tools/serializer.rs:704-710` (`build_request_packet` sends `ctx = ""`), `encrypt/src/interceptor.rs:344` (`require_request_context: false`), `:539-545`, `serializer.rs:748-750`.
- What is wrong: THREAT-MODEL row 2 claims "cannot redirect to another route". With defaults an intercepted, not yet delivered packet can be delivered to any other route on the same key.
- Attack: even with `ctx` required, `?account=attacker` can be appended or rewritten on a bound packet.
- Status: CONFIRMED. My test `query_string_is_not_bound` returned 200 with `require_request_context = true`.
- Two smaller gaps: the server does not uppercase the method although SPEC 4.3 says `UPPERCASE(method)`, and it uses the raw un-normalised `req.path()`.
- Fix direction: make `ctx` mandatory in v3 and include the query string (or its hash) and the host.

**DS-3, MEDIUM. The served-key signature does not say what kind of key it signs.**
- Where: `ecdh/src/identity.rs:149-156` and `:169-196`, `encrypt/src/key_endpoints.rs:86-89` and `:105-108`, SPEC section 7.
- What is wrong: the signed message is label, key, expiry, id. "Static" versus "single-use handshake" exists only as the `hs_` id prefix, which no verifier checks.
- Attack: an active party answers the handshake POST with the validly signed static key, with `key_id` renamed `handshake_id`. The client believes it has forward secrecy; its request is in fact recoverable from the static private key for up to interval + 300 s.
- Status: CONFIRMED. My test `static_key_signature_verifies_where_a_handshake_key_is_expected` returned true. A grep of `js/src` (outside my assigned scope) found no `hs_` check either.
- Fix direction: sign a key-type byte, or have the verifier take the expected type and enforce the prefix. Add the rule to SPEC section 7.

**DS-4, MEDIUM. DEFLATE before encryption on every request, response and stream frame, with no padding.**
- Where: `serializer.rs:548`, `:609`, `:652`.
- What is wrong: this is a CRIME/BREACH-class length oracle wherever attacker-influenced data and a secret share one body, for example a reply that reflects input next to a token. Sealed lengths are exact to the byte for the TLS-terminating party.
- Status: PLAUSIBLE; it depends on the application. THREAT-MODEL lists "body sizes" as metadata but not the compression oracle.
- Fix direction: make compression opt-in per route, or pad to buckets.

**DS-5, MEDIUM. Default configuration accepts pre-quantum v2 and legacy v1.**
- Where: `interceptor.rs:343-345`, `encrypt/Cargo.toml` default feature `legacy_envelope`, `serializer.rs:441` and `:469`.
- What is wrong: v1 has an unauthenticated `ts` and no AAD, so a captured v1 static-key packet is replayable after 90 s for the life of the key. v2 is harvest-now-decrypt-later material.
- Status: CONFIRMED by code. It is documented and logged as a warning, but it is the default.
- Scope: I found no way to turn a v3 packet into v2 or v1 (different wrap derivation and AAD labels), so v3-only clients are not weakened.
- Fix direction: default `require_post_quantum = true` and legacy off; make migration opt-in.

**DS-6, LOW/MEDIUM. Stream frames corrupt non-ASCII data.**
- Where: `interceptor.rs:757` (`String::from_utf8_lossy(&chunk)` per chunk).
- What is wrong: a multi-byte character split across two body chunks becomes U+FFFD, silently, under a valid tag. This contradicts SPEC section 6 ("frame boundaries are transport only").
- Status: CONFIRMED. My test `utf8_split_across_chunks_is_corrupted` reassembled `"data: caf\u{fffd}\u{fffd} €"`. An attacker cannot trigger it; it is an integrity and correctness defect.
- Fix direction: carry bytes (base64 or msgpack bin), or buffer incomplete UTF-8 tails.

**DS-7, LOW. The compromise window is understated.**
- Where: `ecdh/src/keystore.rs:122`, `:341-353` (`next` is generated up to 600 s early), `:308-311`, `:381`, `:171`; THREAT-MODEL row 5.
- What is wrong: a single memory read yields `current`, `previous`, and `next`. `next` exposes the entire following interval after the attacker has left. It also yields every pending handshake secret and every in-flight `enc_key`. THREAT-MODEL names only "current, previous within grace".
- Related: expired handshake secrets are pruned only by the `start_rotation` task. Without that task they are never freed and the 10 000 cap becomes a permanent 503.
- Status: CONFIRMED by code.
- Fix direction: document `next`, and prune inside `init_handshake_raw`.

**DS-8, LOW. Rejections are distinguishable.**
- Where: `interceptor.rs:572-576`, `:609-612`, `:624-633`, `:642-648`; SPEC 4.2 and 8; the comment at `interceptor.rs:175-176`.
- What is wrong: an unknown key id returns before decapsulation.
- Status: CONFIRMED. Measured minimum over 300 calls in a debug build: 20 µs for an unknown key id against 763 µs for a live key with a bad `kx`. Other statuses observed or read: Redis outage 500, post-authentication decode 400 or 413, unknown map key 400.
- Gap in the evidence: the named test compares only status and body for six variants.
- Fix direction: claim only "same status and body", or do a dummy decapsulation.

**DS-9, LOW. Replay freshness mixes clocks, and the static path depends on it entirely.**
- Where: `serializer.rs:385-390` and `:415-417` (wall clock), `interceptor.rs:75-91` (monotonic `Instant`), `:369-374` (no store configured is only a warning), `:601-620`.
- What is wrong: a wall-clock step back of 30 s or more after the store forgets an entry (90 s) re-admits a static-key packet. With Redis, the same happens when instance clocks differ by more than 30 s.
- Status: THEORETICAL.
- What holds: I found no way to get two accepted packets with one `kx` hash, or one packet accepted twice, on a single instance with a sane clock. `kx` is under AAD that covers `key_id`, `kem_ct`, `ts` and `ctx`; insertion is atomic (mutex or `SET NX`); TTL 90 s exceeds the 61 s span.
- Handshake path: single use makes the cache redundant there.
- Multi-instance: key and handshake stores are per process and have no import API. THREAT-MODEL 4.5's cross-instance replay therefore cannot occur, and multi-instance operation needs sticky routing.
- Fix direction: reject on a clock regression, or make the store TTL cover the key lifetime.

**DS-10, LOW. No issued-at, revocation or identity rotation.**
- Where: `identity.rs:149-156`, `keystore.rs:318-325`.
- What is wrong: after a forced rotation, the old signed static key stays acceptable to clients until its signed expiry (up to interval + 300 s). The identity key has no expiry, no key id and no rollover path. Both seeds sit in one 64-byte blob, so the hybrid gives no compartmentalisation against theft.
- Status: CONFIRMED by code.
- Fix direction: short signed validity with not-before, and an identity key id plus a rollover statement.

**DS-11, LOW. One X25519 secret serves both X-Wing and the bare v2 exchange.**
- Where: `ecdh/src/xwing.rs:150-152`, `keystore.rs:258-269` and `:450-459`.
- What is wrong: in the "ML-KEM broken" branch, X-Wing's proof assumes the X25519 key is used only inside the combiner. The v2 path adds an accept/reject oracle on HKDF-SHA256 of the raw DH value. That stays inside the gap-DH assumption, so I see no attack, but it is outside the cited proof.
- Related: a pending handshake key can be consumed by any valid v2 or v3 packet from whoever saw the key reply. "Cannot cancel another client's handshake" therefore holds only against a blind prober.
- Status: THEORETICAL.
- Fix direction: separate X25519 keys for v2, or drop v2.

**DS-12, LOW. The response is bound to its request only by the uniqueness of the client-chosen `enc_key`.**
- Where: `serializer.rs:119`, `:547-562`.
- What is wrong: the AAD is a constant. HTTP status and headers are not authenticated, and neither is the transcript (`kem_ct`, `ts`, `ctx`).
- What holds: with a sound client RNG a reply cannot be accepted for another request, and a frame cannot stand in for a reply (distinct AAD).
- Residual: if one request is ever processed twice (DS-5, DS-9), two valid replies exist and the attacker chooses which to deliver.
- Status: THEORETICAL.
- Fix direction: derive the response keys from `enc_key` plus a transcript hash, as the HPKE exporter does.

**DS-13, INFO. Packet encoding is malleable.**
- Where: `serializer.rs:252-267`, `:347-355`, `:290-296`.
- What is wrong: a positional MessagePack array is accepted as a request, although SPEC 4.1/4.2 say "a map with exactly these keys". `Response` tolerates unknown keys.
- Status: CONFIRMED. My test `array_encoded_packet_is_accepted` got 200, and the map form then got 401 as a replay. There is no security impact because deduplication is keyed on `kx`.
- Fix direction: reject non-map input, or relax the SPEC.

**DS-14, INFO. Nonces, HMAC and key commitment.**
- Where: `crypt.rs:123`, `serializer.rs:553-556`.
- Nonces: random 96-bit. `wrap_key` and `req_key` are single use; `resp_key` covers one reply or one stream. The SP 800-38D bound is 2^32 frames per stream, which is fine. A counter nonce from `seq` would remove the bound.
- HMAC: over the AEAD ciphertext it is redundant. It is not harmful (separate key, encrypt-then-MAC, verified first in constant time at `serializer.rs:572`). It does make responses key-committing, but nothing here needs that.
- Requests: `kx` and `data` are non-committing AES-GCM. No partitioning oracle applies because the keys are high entropy and there is one recipient.
- The wrap layer: it adds no weakness and no cryptographic benefit over deriving directly from the KEM secret.

**DS-15, INFO. Hybrid signature details.**
- Where: `identity.rs:127-135`, `:138`, `:159-165`.
- Soundness: plain concatenation with AND is a sound "both must verify" hybrid.
- Separability: the halves are separable. Each is a valid standalone signature on the same message. This is harmless because no verifier accepts one half; the legacy verifier uses a different message.
- Collisions: v2 against legacy needs an honest X25519 key that begins with the 23-byte label (2^-184). Tuples within v2 are unambiguous only because the verifier enforces 1216 bytes; the public `sign_served_key` does not check length.
- Expiry cast: `i64` to `u64` is a bijection, and a negative expiry is refused.
- Not covered by the signature: key type (DS-3), issue time, and anything telling a v2 client that a post-quantum key exists (so a mixed-mode client can be downgraded, as THREAT-MODEL 4.2 says).

**DS-16, INFO. Parameters.**
- ML-KEM-768 and ML-DSA-65 are category 3; X25519 and Ed25519 are about 128-bit classical. AES-256 exceeds both, which is fine.
- SHA-256 HKDF/HMAC with 256-bit keys keeps 128 bits under Grover. SHA-256 collision margin matters only for the salt and the replay key, neither critical.
- Not CNSA 2.0: that wants ML-KEM-1024, ML-DSA-87 and SHA-384/512, and does not approve X25519 or Ed25519.
- X-Wing is pinned to an individual draft (-06). The combiner is not a NIST-approved KDF construction as written.
- A deviation from the draft: non-contributory X25519 is refused (`xwing.rs:90-96`). This only rejects inputs no honest party produces.

## SPEC.md AGAINST THE CODE (sections 2 to 9)

Mismatches:
1. 4.1/4.2 step 1, "map with exactly these keys": an array form is accepted (DS-13).
2. 4.2, "every failure from step 3 on gets the same 401 and body": step 10 failures are 400 or 413 with distinct text; a store outage is 500; step 2 failures also get 401; unknown keys get 400; timing separates step 5 from steps 6 and 7 (DS-8).
3. 4.2 step 10, "then JSON": the interceptor only does MessagePack and inflate. JSON happens in the handler via `decode_request_payload`, which uses the fixed 10 MiB constant (`serializer.rs:481`) and not the interceptor's configured limit.
4. 4.3, `UPPERCASE(method)`: the server does not uppercase. The query string is excluded and therefore unauthenticated (DS-2).
5. 3, handshake "lives 60 seconds" and is destroyed: it is refused after 60 s, but freed only on use or by the 30 s prune inside `start_rotation` (DS-7). The pre-generated `next` key is not mentioned.
6. 3.1, identity endpoint "returns 1984 bytes": it returns `{"identity_key": null}` without an identity (`key_endpoints.rs:118-120`).
7. 5: the `Response` decoder accepts unknown keys and the array form.
8. 6, "`data` is a chunk of the event stream": it is a lossy UTF-8 conversion (DS-6). `seq` uses saturating addition.
9. 7: the signer does not enforce the 1216-byte length; there is no key-type rule (DS-3). Hedged ML-DSA signing is not stated.
10. 1: "protects against anyone who can alter traffic" overclaims (DS-1).

Section 8 table:
- All 14 named tests exist.
- "Rejections are indistinguishable" is held only for status and body, six variants.
- "Cannot be moved to another route" holds only when the client sets `ctx`.
- "Confidentiality if either half holds" is evidenced by KATs, which show correctness, not security.

Matches:
- Section 2: primitives, `lp`, `i64be`, sizes, strict Ed25519, pure ML-DSA with empty context, raw DEFLATE.
- Section 4.1: labels, salt and field order.
- Section 4.2: check order for steps 3 to 9, handshake consumed only after both tags, replay check after authentication.
- Section 5: key labels, AAD, HMAC input, constant-time verify first.
- Section 6: framing, AAD, `fin`.
- Section 7: message layout.
- Section 9: all seven constants.

## INDEPENDENT VECTOR RECOMPUTATION

Script: `work-design/recompute.py`. It uses hashlib, hmac, struct and zlib for every derived value, a hand-written MessagePack reader, and pyca/cryptography on OpenSSL 4.1 for AES-GCM, X25519, Ed25519, ML-KEM and ML-DSA. No crate code.

Result: 31 checks, 0 mismatches.
- `wrap_key`, `request_key`, `response_key`, `response_mac_key`: MATCH.
- `kx_aad`, `request_aad`, response AAD, the three stream AADs: MATCH.
- X-Wing vector 1 rebuilt from the draft seed (SHAKE256 expand, OpenSSL ML-KEM-768 keygen and decapsulation, X25519, SHA3-256 combiner with the label last): public key and shared secret MATCH.
- Frozen packet: `kx` opens under my wrap key and AAD to `enc_key`; `data` opens to the payload; response HMAC verifies and payload opens; all three frames open with the right `seq`, `data` and `fin`.
- Served key: message bytes MATCH; Ed25519 public key and the deterministic Ed25519 half reproduced byte for byte; ML-DSA-65 public key from seed matches OpenSSL; the ML-DSA half verifies under OpenSSL in pure mode with empty context and fails with a non-empty context.
- `vectors/xwing-draft06.json` compared with the published draft-06 text fetched from ietf.org: seed, eseed and shared secret of all three vectors are present, as are the leading bytes of each public key and ciphertext. The two repository copies are identical.

Values the Rust tests check only against themselves: everything in `alterion-v3.json` except the X-Wing triple. The file is generated by the same functions `tests/vectors.rs` then compares (wrap key, three keys, all AADs, served-key message, identity public key, signature). Independence rests on the npm test, which I did not run. Other gaps in `tests/vectors.rs`:
- It never runs `kem_ct` through decapsulation (only the ecdh crate does).
- It never checks that `request.kx` equals the packet's `kx` (I did; they are equal).
- It has no negative vectors (low-order `ct_X`, wrong lengths, non-map encodings).
- Sealed blobs can only be opened, not reproduced, because nonces are random and ML-DSA signing is hedged.

`cargo test --offline` on scratch copies: both crates pass (exit 0). The encrypt crate does not build in place under the review directory, because its path dependency is `../alterion-ehcd` and the checkout is named `ecdh`.

## COMPROMISE TABLE

| Event | What the attacker gets | THREAT-MODEL says | Gap |
| --- | --- | --- | --- |
| (i) Record traffic, then steal a static private key | Every v3/v2/v1 request, reply and stream sent to that key. One memory read yields `current`, `previous` (grace + up to 30 s) and pre-generated `next` (the whole next interval), plus pending handshake secrets and in-flight `enc_key`s. Handshake traffic already completed stays safe. | "exposed for current, previous within grace" | Omits `next`, pending handshakes and replies |
| (ii) Steal the identity seed | No passive decryption. Active impersonation of the server to every pinned client, indefinitely, with any expiry; no revocation. One 64-byte blob holds both halves. | 4.7: "shipping a new pin, urgently" | Accurate. Missing: no rotation mechanism |
| (iii) Handshake key read before use | That one request and its reply; the attacker can also use the key first. Forward secrecy starts only at destruction (use, or prune up to 90 s later, never without `start_rotation`). | Silent | Missing caveat. DS-3 can swap in the static key |
| (iv) X25519 broken | v3 bodies hold on ML-KEM-768. All v2/v1 traffic is readable, recorded or live, and accepted by default. Headers and credentials fall under classical TLS, which then feeds DS-1. | "confidentiality and key authenticity both survive" | True for v3 bodies only |
| (v) ML-KEM broken | v3 holds on X25519 (classical attacker), assuming SHA3-256 as random oracle and gap-DH. | Same | Accurate. Note DS-11 key reuse |
| (vi) Ed25519 broken | Hybrid `pq_sig` holds. Legacy `sig` is forgeable, so v2/legacy clients and any client accepting either form can be given an attacker key. Browser pin delivery (WebPKI) also falls. | "key authenticity survives" | True only for a v3 client with an out-of-band pin |
| (vii) ML-DSA broken | Holds on Ed25519. | Same | Accurate |

## CHECKED AND FOUND SOUND

- X-Wing combiner order, bound values and label: match draft-06 (`xwing.rs:37`, `:76-86`); confirmed against the draft text and by independent recomputation.
- Public key and ciphertext layouts and lengths; exact ciphertext length enforced (`xwing.rs:103`, `serializer.rs:406`).
- ML-KEM public key check on encapsulation: aws-lc `mlk_kem_check_pk` in the encapsulation path. The decapsulation key is always generated in process, never imported.
- Implicit rejection: a bad `ct_M` gives a pseudorandom secret, then a `kx` tag failure, the same 401, and the handshake key is not consumed (`keystore.rs:207-254`).
- The non-seed private format never leaves the process.
- "Secure if either half holds" is justified for v3 as coded.
- Wrap key: HKDF-SHA256, salt `SHA-256(kem_ct || pk)` over fixed lengths, distinct info for v2 and v3.
- AADs: length-prefixed and unambiguous; they cover `key_id`, `kem_ct`, `ts`, `ctx`, and `kx` for the body. v2 and v3 labels are separated.
- Key schedule labels give independent keys; request and response keys are distinct.
- Timestamp check is overflow safe (`serializer.rs:415-417`).
- Replay marker is written only after both tags verify, atomically; TTL exceeds the window.
- Handshake consumption is atomic and single use (`remove_if`).
- Hybrid verification: exact lengths, expiry, `verify_strict`, both halves evaluated (`identity.rs:177-195`).
- ML-DSA is hedged (aws-lc `sign.c` draws `rnd`), pure mode, empty context. The two identity seeds are independent.
- Stream: per-frame AAD carries `seq`; `fin` is inside the authenticated plaintext; a frame cannot verify as a whole reply or under another `seq`; frames from another request fail (different key).
- Fail-closed sealing of replies and streams (`interceptor.rs:685-696`, `:795-806`).

## NOT CHECKED

- The JavaScript client. I only grepped it for `hs_`.
- `pstore.rs` identity storage, the Argon2/pepper code, and the `key_encrypt` helpers.
- Side channels inside the dependencies.
- The Redis path at run time.
- Whether actix seals handler error bodies.
- The rest of `ecdh/tests/kat.rs` beyond its first 60 lines, and the ACVP files' provenance.
- `SECURITY-REVIEW.md` beyond its first 60 lines; `end_to_end_attacks.rs` beyond one test.
- Any X-Wing draft revision later than -06.
- No formal proof or model of the composition was attempted.

Files are in `<review>/work-design/`:
- recompute.py
- review_confirm.rs
- ecdh-test.log
- encrypt-test.log
- dl/xwing06.txt
