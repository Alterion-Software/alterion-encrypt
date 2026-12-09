# Review: JavaScript client (alterion-encrypt npm 2.0.1, commit c917458)

Date: 2026-12-09. Reviewer: one AI review agent (Claude), read-only, fresh context, working on a
fixed snapshot of the commit named above. Not a human and not independent of the project:
the same maintainer tooling wrote the code and commissioned the review.

The brief and the report are reproduced as written. Only the scratch directory path has been
shortened to `<review>`. Dispositions are in `SECURITY-REVIEW.md`, not here.

## Brief given to the reviewer

```text
Security review, READ-ONLY. Do not edit, create or delete any file in the repositories, and do not run git commands that change state. You may run `npm test` and write throwaway scripts ONLY under <review>/work-js (create it). You are a second reviewer; the first review never looked at this code. Be adversarial: your job is to find what is wrong, not to confirm it is fine.

Target: the TypeScript client of an application-layer encryption envelope, at a fixed commit:
<review>/js  (commit c917458, npm package `alterion-encrypt` 2.0.1)
Read ALL of src/: serializer.ts, keys.ts, identity.ts, crypt.ts, compress.ts, stream.ts, index.ts. Dependencies are in node_modules (@noble/post-quantum, @noble/curves, @noble/ciphers, @noble/hashes, @msgpack/msgpack); read their source where a claim depends on it.

The wire format it must implement is specified in
<review>/encrypt/SPEC.md
and the threat model is THREAT-MODEL.md beside it. The Rust server it talks to is in that same directory (src/tools/serializer.rs, src/interceptor.rs) if you need to compare behaviour. Treat the spec and threat model as claims to test, not as truth.

This code runs in browsers. A user's browser fetches a server X-Wing public key (signed by a hybrid Ed25519 + ML-DSA-65 identity), verifies it, seals a request, and opens the sealed reply and sealed event streams.

Also review specifically the changes made in 2.0.1: run `git -C <js path> diff a92232c c917458 -- src` (the `now` option in BuildOptions/packetTime, and `exactBytes`).

Attackers: (a) passive recorder who later breaks elliptic curves; (b) active network attacker or malicious CDN/proxy between browser and server, who may be able to forge Ed25519; (c) a malicious or compromised server response (the client must not be made to accept a forged reply, mis-order or truncate a stream, or exhaust memory); (d) other script on the page is OUT of scope.

Look for, and report anything else you find:
1. Spec conformance: any place the client's bytes differ from SPEC.md (AAD layout, labels, integer widths and endianness, ts range handling, key_id/ctx encoding, msgpack field set and types). Numbers larger than 2^53, negative ts, non-integer ts.
2. Served-key verification (identity.ts): can it be satisfied with one valid half, wrong lengths, an expired key, a non-canonical or small-order Ed25519 input, a different message; does `zip215: false` really give strict verification in this version of @noble/curves; what ML-DSA mode and context does @noble use and does it match FIPS 204 pure with empty context; any exception path that returns true.
3. Downgrade in the client: any option or code path by which a caller or a server reply makes the client emit the pre-quantum (v2) or legacy envelope, or accept a 32-byte key, without the caller explicitly asking. Any fallback from WebCrypto to software that changes security properties.
4. Response and stream handling: HMAC verified before decrypt and in constant time (how is equality done), response accepted under the wrong version, legacy path reachable by an attacker-controlled reply, stream sequence and `fin` enforcement, truncation, frame length limits, unbounded buffering, decompression bombs (limits actually enforced before allocation?), msgpack decode of attacker bytes (prototype pollution, huge allocations, non-Uint8Array types where bytes are expected).
5. Randomness and nonces: source of randomness, nonce reuse risk, key reuse across request/response, whether encKey is unique per request.
6. Secret hygiene: what is zeroed, what cannot be, anything logged or put in an Error message.
7. API misuse traps: things a reasonable caller will get wrong (for example reusing encKey after decodeResponsePacket zeroes it, passing a subarray view, calling verifyServedKey with client time). Is there any helper that fetches and verifies a served key, or must every application hand-roll it?
8. The 2.0.1 changes: is `now` validated correctly, can it be abused, is the exact-size copy correct for every return path.

Method: read the code; where a suspicion is cheap to confirm, confirm it by running a small script against dist (run `npm run build` inside the js path is NOT allowed since it writes; instead import from the original built package at <workspace>/packages_js/alterion-encrypt/dist/esm/index.js, which is built from the same commit). Give exact file:line evidence. Do not report style, naming, or missing docs.

Output: a ranked list, most severe first. For each finding: an id (JS-1, JS-2, ...), severity (critical/high/medium/low/info), file:line, what is wrong, a concrete attack or failure scenario, whether you CONFIRMED it (say how) or it is PLAUSIBLE, and a one-line suggested direction for a fix. Then a list of what you checked and found sound, one line each, and a list of what you did NOT check. Be direct. No em dash characters anywhere in your output.
```

## Report

Security review of the alterion-encrypt 2.0.1 TypeScript client (commit c917458): 14 findings, none critical. Nothing forges a reply, breaks the hybrid signature check, or triggers a downgrade the caller did not ask for. The worst issues are in stream handling and in the clock guidance added in 2.0.1.

All paths below are under `<review>/`, written as `js/...` or `encrypt/...`. Confirmations come from one script, `<review>/work-js/t1.mjs`, run against the original package's `dist/esm`.

Caveat on that dist: the original package's working tree is ahead of c917458. It has an extra `src/keyclient.ts`, `test/keyclient.test.ts`, and a changed `index.ts`. The other six `src` files are byte-identical to the reviewed commit, so the confirmations hold, but I did not check that the dist was rebuilt after the last edit.

## Findings, most severe first

**JS-1, high: an empty stream body is accepted as a complete stream.**
- Where: `js/src/stream.ts:132`, the `expected > 0` exemption in `if (!options.legacy && !finished && expected > 0)`.
- What is wrong: SPEC section 6 says a stream that ends without a `fin` frame MUST be treated as truncated, and section 8 claims truncation detection. The Rust server always sends a `fin` frame, even for an empty inner stream (`encrypt/src/interceptor.rs:724-728`), so a legitimate v2/v3 stream never has zero frames.
- Attack: a CDN or proxy replaces the stream body with zero bytes, keeping status and content type. The generator yields nothing and returns normally, so the app sees "the server sent an empty stream".
- CONFIRMED: `collect(streamOf([]), key)` returned `[]` with no error. `js/test/stream.test.ts:209` asserts this behaviour, so it is deliberate.
- Fix direction: for non-legacy streams require `finished`, with no exemption for zero frames.

**JS-2, medium: unauthenticated frame length drives unbounded, quadratic buffering.**
- Where: `js/src/stream.ts:76-81` (`append` copies the whole buffer on every read), `:93-94` (no cap on `len`), `:119` (`buf.slice` per frame).
- What is wrong: `len` is read before any authentication and can be up to 4 GiB. Bytes are buffered until `4 + len` arrive, and each network chunk re-copies everything buffered so far.
- Attack: a network attacker with no key sends the header `FF FF FF FF` and then trickles bytes. The tab's memory grows toward 4 GiB and CPU cost is O(n^2).
- CONFIRMED: 48 MiB fed in 16 KiB chunks took 82.5 s of CPU and 221 MiB RSS before the stream closed, with no error raised earlier.
- Second variant, by reading only: a server packing many small authentic frames into one network chunk triggers a full-buffer copy per frame at `:119`.
- Fix direction: reject `len` above a hard cap before buffering, and use a chunk list or read offset instead of re-concatenating.

**JS-3, medium: the 2.0.1 `now` option is documented to take an unauthenticated value, which defeats the 30 s freshness window.**
- Where: `js/src/serializer.ts:84-89` (doc comment suggests the `Date` header of the handshake reply), `:99-105` (`packetTime`), and `encrypt/THREAT-MODEL.md:66-69` (same advice).
- What is wrong: the `Date` header is not covered by `pq_sig`; only key, expiry and key_id are signed. `packetTime` checks only "safe integer, not negative", with no comparison to the local clock. The AEAD authenticates `ts` but only proves the client chose it.
- Attack: a TLS-terminating proxy sets `Date` to T + 50 minutes, the client seals with that `ts`, the proxy withholds the request (client sees a timeout) and delivers it at T + 50 minutes. The server accepts it as fresh. This turns a 30 s window into the static key lifetime plus grace (about 1 h 5 min), or 60 s for a handshake key.
- PLAUSIBLE: client side confirmed (`now: 4102444800` produced a packet with that `ts`); server acceptance follows from SPEC 4.2 step 3 and was not run.
- Fix direction: put server time inside the signed served-key message, or bound `now` to a caller-set maximum skew from the local clock.

**JS-4, medium: `verifyServedKey` does not validate `nowUnix`, so `NaN` or `null` silently disables the expiry check.**
- Where: `js/src/identity.ts:46,49` (`expiry < nowUnix`).
- What is wrong: `expiry < NaN` is false and `expiry < null` compares against 0.
- Failure scenario: an app following the Date-header advice calls `verifyServedKey(..., Math.floor(Date.parse(res.headers.get("Date")) / 1000))`. On a cross-origin fetch `Date` is not CORS-exposed, so `get` returns null and the result is `NaN`. Every key now passes expiry. Even with a present header, the attacker in JS-3 controls it.
- Impact is limited: the attacker still needs the private half of an expired signed key, so this removes a defence-in-depth layer.
- CONFIRMED: a validly signed key returned `true` for `nowUnix = NaN`, `Math.floor(Date.parse(undefined) / 1000)`, and `null`. A numeric string failed closed.
- Fix direction: return false unless `nowUnix` is a safe non-negative integer.

**JS-5, medium/low: the signed message does not say whether the key is static or handshake, and the client does not check.**
- Where: `js/src/identity.ts:15-23` (message is label, key, expiry, key_id), `:36` (doc: "`key_id` (or `handshake_id`)").
- Attack: the client POSTs for a one-time handshake key. An active attacker answers with the server's current static key reply, which is public, validly signed and unexpired, relabelled as `handshake_id`. Verification passes and the client seals to the long-lived key. Forward secrecy is lost silently.
- A second variant is denial of service only: the attacker requests their own handshake key, hands it to the victim, and burns it first.
- CONFIRMED that a signature over a non-`hs_` id verifies through the same call; the forward-secrecy consequence is by design reading.
- Fix direction: add a key-kind byte to the signed message, or let the caller state the expected kind and enforce the `hs_` prefix.

**JS-6, low: decoded responses and frames are cast, never type-checked.**
- Where: `js/src/serializer.ts:251-258` (`decode(...) as Response`), `:268`, `js/src/stream.ts:113-125`.
- CONFIRMED cases:
  - A frame with `data: 12345` is yielded as a number from a generator typed `string`.
  - `fin: "false"` (any truthy value) ends the stream.
  - `fin: true` with `data` missing throws a raw `TypeError`.
  - A msgpack nil packet throws `Cannot read properties of null (reading 'v')` rather than the uniform security error.
  - `v` encoded as float64 `2.0` is accepted.
  - `hmac` sent as an array of numbers, each plus 2^32, is accepted, as are unknown extra keys.
- None of these bypasses the MAC; I tried null arrays and coercion and all failed closed. The risk is encoding malleability and a malicious server feeding wrong types to the app.
- Fix direction: require `payload` and `hmac` to be `Uint8Array` (hmac length 32), `v` to be an integer 2, and frames to have integer `seq`, string `data`, boolean `fin`.

**JS-7, low: `maxDecompressedBytes: NaN` turns the decompression cap off.**
- Where: `js/src/compress.ts:11` (`total > max`), `:40`; `js/src/serializer.ts:245`.
- CONFIRMED: a 61 KB wire packet inflating to 60 MiB is refused by default and fully decoded with `NaN`.
- Related: streams have no cap option (fixed 10 MiB per frame) and no cap on total stream size.
- Fix direction: validate the option as a positive safe integer.

**JS-8, low: Ed25519 verification is not equivalent to the server's `verify_strict`, contrary to the comment.**
- Where: `js/src/identity.ts:60-61`; `node_modules/@noble/curves/abstract/edwards.js` `verify` (installed version 2.4.0).
- What `zip215: false` does give: canonical point encodings, `S < L`, and rejection of a small-order public key. All CONFIRMED.
- What it does not give: noble checks the cofactored equation and never rejects a small-order `R`. ed25519-dalek `verify_strict` is cofactorless and rejects small-order `R`.
- CONFIRMED: a signature with `R = rB + T8` made with the real key returns `true` from `verifyServedKey`, while the cofactorless equation computed in the script is false.
- Not a forgery; it needs the identity secret key. The two ends disagree on a class of signatures. The named properties in SPEC section 2 are met.
- Fix direction: correct the comment, or add a cofactorless check if byte-for-byte agreement with the server matters.

**JS-9, low: the stream does not end at `fin`.**
- Where: `js/src/stream.ts:121-134`, `:136`.
- After an authenticated `fin` the generator keeps reading until the body closes. An attacker who holds the connection open makes `for await` hang after all data was delivered.
- CONFIRMED: two junk bytes after `fin` turn a complete, authentic stream into "stream ended mid-frame".
- By reading: the `finally` block calls `releaseLock()` but never `reader.cancel()`, so on error or early `break` the body keeps downloading.
- Fix direction: return at `fin`, and cancel the reader in `finally`.

**JS-10, low: secret hygiene gaps.**
- `js/src/stream.ts:66-138`: `encKey` is not zeroed if the generator is created but never iterated. CONFIRMED: `g.return()` on an unstarted generator leaves the key intact, against the "zeroed when the stream ends" doc.
- `js/src/serializer.ts:159`: in the v2 path `packetTime` runs before `clientSk.fill(0)` and `shared.fill(0)` at `:160-161`, so an invalid `now` throws with `clientSk`, `shared`, `wrapKey` and `encKey` left in memory. A 2.0.1 regression; by reading.
- `js/src/serializer.ts:216`: in v3 the same call sits outside the `try` at `:217`, so `wrapKey` and `encKey` are not wiped on that throw. By reading.
- Not fixable in JS: plaintext JSON, compressed and msgpacked copies, WebCrypto internal copies.
- Error messages contain only lengths and sequence numbers, no key material; nothing is logged.
- Fix direction: validate `now` before generating any secret.

**JS-11, low: API traps, and no fetch-and-verify helper at this commit.**
- `js/src/index.ts` exports no helper that fetches a served key, base64-decodes it, and verifies it. Every app hand-rolls this, including the JS-4 and JS-5 mistakes.
- `buildRequestPacket` accepts any 1216-byte key; nothing links it to a prior `verifyServedKey`.
- `js/README.md:134-138` (main quick start) still reads the 32-byte `public_key` and never verifies. That now throws, and the error text at `js/src/serializer.ts:205-206` names `{ preQuantum: true }` as the way out, steering a developer to the downgrade.
- `js/README.md:54` presents verification as optional.
- `decodeResponsePacket` zeroes `encKey` on failure too (`serializer.ts:306-308`), so a failed decode cannot be retried. Documented, but still a trap.
- Fix direction: ship one helper that takes a pinned identity key and returns a verified key or throws.

**JS-12, info: spec edge cases, all fail closed.**
- `requestContext` (`js/src/serializer.ts:108-110`) does not strip the query string; SPEC 4.3 says the path excludes it. CONFIRMED `ctx = "POST /x?q=1"`; the server will refuse it.
- A `key_id` or `ctx` with a lone surrogate gets `EF BF BD` in the AAD (TextEncoder) but different bytes in the msgpack string. CONFIRMED; the server refuses.
- `{ legacy: true, context }` silently drops the context. CONFIRMED.
- `preQuantum` is a truthiness test (`:147`); `preQuantum: 1` emits v2.
- `now` in milliseconds is accepted client side and refused by the server.

**JS-13, info: silent software AES fallback.**
- Where: `js/src/crypt.ts:31,52`.
- `crypto.subtle` is absent on insecure origins, so the code switches to T-table AES without notice. The wire output is identical and only timing exposure to co-resident code changes. `hasWebCrypto()` exists but nothing enforces it.

**JS-14, info, server side: lossy UTF-8 conversion per stream chunk.**
- Where: `encrypt/src/interceptor.rs:757`, `String::from_utf8_lossy(&chunk)`.
- A multi-byte character split across two chunks becomes U+FFFD. The claim in `js/src/stream.ts:10-12` that a chunk boundary splitting an event is harmless is false for non-ASCII. By reading; a correctness bug, not an attack.

## Checked and found sound

- AAD layout, labels, `u32be` length prefixes, `i64be` ts and `u64be` seq match SPEC 4.1 and 6 (`js/src/keys.ts:56-113`).
- The v3 packet has exactly `v, data, kx, kem_ct, key_id, ts, ctx`, with no `client_pk` and a 1120-byte `kem_ct`.
- `ts` handling: non-integer, negative, NaN, Infinity, 2^53, string and null all throw; the client cannot emit a negative or fractional `ts`.
- `exactBytes` is applied on all three return paths (`serializer.ts:168,190,235`); the returned buffer has offset 0 and exact length.
- `@msgpack/msgpack` 3.1.3 creates a new `Encoder` per `encode` call, so concurrent `buildRequestPacket` calls do not share a buffer. The "pooled" wording in the comment is inaccurate but harmless.
- Served-key verification needs both halves: breaking either half, changing key id or expiry, a 3374-byte signature, or a string expiry all return false. Expiry above 2^53 fails closed.
- ML-DSA: noble 0.7.1 argument order `(sig, msg, publicKey)` matches the call; pure mode with empty context by default; a signature made under context `[1]` is refused.
- The two catch blocks in `verifyServedKey` set false; no exception path returns true. Null inputs throw, despite the "never throws" doc.
- Downgrade: a 32-byte key without an explicit option throws. No server reply field reaches `preQuantum`, `legacy`, or the decode `legacy` option. `openV2` requires `v === 2`; a legacy response is unreachable without the caller's option.
- X-Wing input validation: a zero X25519 half throws, and ML-KEM coefficients at or above q throw.
- HMAC is verified before decryption (`serializer.ts:258` then `:264`), using an XOR-accumulate compare with a length check.
- A stream frame replayed as a single response fails, and a reordered frame fails.
- msgpack on unauthenticated bytes: `__proto__` key causes no pollution; 4 GiB array, map and bin headers throw without allocating; trailing bytes are refused.
- The decompression cap is enforced incrementally before the final allocation; a 60 MiB bomb is refused at 10 MiB.
- Randomness comes from `crypto.getRandomValues` via noble; fresh 12-byte nonce per seal; `encKey` differs per call; request, response and MAC keys use distinct HKDF labels.
- WebCrypto keys are imported non-extractable and the raw copy is zeroed. Subarray views are handled correctly everywhere.
- The package's 58 tests pass, including the frozen v3 vectors, X-Wing draft-06 and ACVP sets. This was run on the working-tree dist described in the caveat.

## Not checked

- `src/keyclient.ts` and its test in the original package's working tree. They are not in c917458. If this is the fetch-and-verify helper, it needs its own review against JS-3, JS-4 and JS-5.
- Any real browser run; everything was Node. `DecompressionStream` chunk sizes and CORS header exposure are assumed from platform behaviour.
- End-to-end against the Rust server. Server acceptance of a future-dated `ts` (JS-3) and server refusal in JS-12 are inferred from SPEC and code.
- The v2 and legacy envelopes beyond reachability; SPEC does not specify them.
- Internals of the noble primitives (ML-KEM, ML-DSA, SHA3, GCM) and timing behaviour of `equalBytes` under JIT.
- Whether the dist was rebuilt after the last source edit.
- The CommonJS build and the published tarball contents.
