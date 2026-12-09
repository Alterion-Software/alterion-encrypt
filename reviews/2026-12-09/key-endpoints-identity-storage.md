# Review: Key endpoints and identity storage (alterion-encrypt c919c8a, alterion-ecdh 8533800)

Date: 2026-12-09. Reviewer: one AI review agent (Claude), read-only, fresh context, working on a
fixed snapshot of the commit named above. Not a human and not independent of the project:
the same maintainer tooling wrote the code and commissioned the review.

The brief and the report are reproduced as written. Only the scratch directory path has been
shortened to `<review>`. Dispositions are in `SECURITY-REVIEW.md`, not here.

## Brief given to the reviewer

```text
Security review, READ-ONLY. Do not edit, create or delete any file in the repositories, and do not run git commands that change state. You may run `cargo test` / `cargo build` inside the two paths below (they write only to target/), read dependency sources under ~/.cargo/registry/src, and write throwaway files ONLY under <review>/work-keys (create it). You are a second reviewer; an earlier review did not cover this code. Be adversarial: find what is wrong.

Targets, at fixed commits:
- <review>/encrypt  (crate `alterion-encrypt` 2.0.1, commit c919c8a)
- <review>/ecdh  (crate `alterion-ecdh` 2.0.1, commit 8533800)

Primary scope, read every line:
1. encrypt/src/key_endpoints.rs: builds the JSON replies of the key endpoints (static key, single-use handshake key, identity) and signs served keys with the server identity.
2. encrypt/src/tools/helper/pstore.rs: the secret store. It holds the password pepper and the 64-byte identity seed, in the Linux kernel keyring or, when ALTERION_PEPPER_DIR is set, in files. `load_or_generate_identity` lives here. This is where the root of trust is kept.
3. ecdh/src/identity.rs: the hybrid Ed25519 + ML-DSA-65 identity key, signing, verification, the signed-key cache, `upgrade_from_ed25519`.
4. ecdh/src/keystore.rs as far as the key endpoints use it: static key rotation, grace window, handshake creation, the pending-handshake cap, expiry.
Supporting documents to test as claims, not to trust: encrypt/SPEC.md (section 3 and 7), encrypt/THREAT-MODEL.md.

Context: a browser client fetches a served X-Wing public key, verifies its hybrid signature against an identity public key pinned into the client at build time, and encrypts to it. If the identity seed leaks or can be replaced, or a served key can be signed for an attacker, the whole scheme fails against an active attacker.

Attackers: (a) unauthenticated network client hammering or probing the key endpoints; (b) active network attacker who may be able to forge Ed25519 but not ML-DSA; (c) a local unprivileged user or another service on the same host as the server; (d) an attacker who can make the server restart, run with a different environment, or run with an empty or corrupted store.

Look for, and report anything else you find:
1. Identity storage: file permissions and creation race (is the file created with 0600 atomically, or created then chmod'ed; umask; directory permissions; symlink following; TOCTOU between exists and read; partial writes and crash consistency; what happens on a short, empty, corrupted or wrong-length file: does it silently generate a NEW identity and thereby break every pinned client, or silently fall back to unsigned keys?). Keyring: which keyring (session, user, process), who else can read it, lifetime across restart and reboot, behaviour when the keyring is unavailable. Any path where two processes starting at once generate two different identities. Is the seed ever logged, put in an error string, or left in a non-zeroized buffer? Is the PUBLIC key logged at a level and in a way that is safe?
2. Fallbacks: every condition under which the server ends up serving UNSIGNED keys (identity None) and whether that is loud or silent. Can an environment variable or a failure downgrade a signing deployment to unsigned?
3. Signing: what exactly is signed (key, id, expiry), can a signature for a static key be replayed as a handshake key or the reverse, can two different (key_id, expiry, key) triples produce the same signed message (look at the message encoding: fixed-length key, u64 little-endian expiry, then the variable-length key_id with no length prefix), domain separation between the legacy Ed25519-only message and the hybrid message, expiry sign and cast handling (i64 as u64), the signed-key cache (stale entry after rotation, keyed on what, poisoning, lock poisoning panics).
4. Key lifecycle: rotation and grace window correctness, a key served with an expiry later than the moment the server stops accepting it or the reverse, clock changes, whether a handshake key's signed expiry matches its real lifetime, id generation (source of randomness, predictability, the `hs_` prefix convention and what happens if a static key id starts with `hs_`).
5. Denial of service on the endpoints: cost per request (ML-KEM keygen, X25519 keygen, Ed25519 and ML-DSA signatures), the global pending-handshake cap and how cheaply it is held full, non-atomic check-then-insert, work done synchronously on async worker threads, lock hold times, unbounded growth anywhere. State plainly whether there is any per-client limit.
6. Panics reachable from the network or from a bad store: unwrap, expect, slicing, integer casts.
7. Anything where a comment or the SPEC/THREAT-MODEL claims a property the code does not deliver.

Method: read the code; confirm cheaply where you can (for example write a small Rust test in your work directory, or run the existing tests with `cargo test`). Give exact file:line evidence. Do not report style, naming or missing docs.

Output: a ranked list, most severe first. For each finding: an id (KE-1, KE-2, ...), severity (critical/high/medium/low/info), file:line, what is wrong, a concrete attack or failure scenario, whether you CONFIRMED it (say how) or it is PLAUSIBLE, and a one-line suggested direction for a fix. Then a list of what you checked and found sound, one line each, and a list of what you did NOT check. Be direct. No em dash characters anywhere in your output.
```

## Report

# Key endpoints / identity store review (second reviewer)

Scope read line by line: `encrypt/src/key_endpoints.rs`, `encrypt/src/tools/helper/pstore.rs`, `ecdh/src/identity.rs`, `ecdh/src/keystore.rs`. Claims tested against `encrypt/SPEC.md` (3, 7), `encrypt/THREAT-MODEL.md`, README identity section. Nothing in either repo was modified (`git status` clean after the run).

Confirmation method: a probe binary in `<review>/work-keys/probe/src/main.rs`. It includes the real `pstore.rs` by `#[path]` and links the real `alterion-ecdh`. "CONFIRMED (probe)" below means that binary showed it.

No critical finding: I found no way for a network attacker to get a key of their choosing signed, and no seed disclosure to a different UID under a correctly permissioned store. The problems are fail-open behaviour, first-start races, store hygiene, missing key-type binding, and a cheap handshake DoS.

## Findings, most severe first

### KE-1 (high) Any identity store error silently downgrades a signing server to UNSIGNED keys
- Where: `encrypt/src/key_endpoints.rs:48-66` (the `Err` arm returns `identity: None`), served unsigned at `:91-97` and `:109-112`.
- Wrong: `KeyEndpoints::new` is fail-open. The only signal is one `tracing::error!` line at startup.
- Triggers, all CONFIRMED (probe) to make `load_or_generate_identity` return `Err`:
  - empty identity file (crash or ENOSPC between create/truncate and write): `InvalidLength`
  - a 64-hex (32-byte, pre-2.0 style) seed: `InvalidLength`
  - `ALTERION_PEPPER_DIR` pointing at a missing dir: `No such file or directory`
  - read-only dir without the file: `Permission denied`
  - a reader racing a first-start writer (see KE-2): `InvalidLength`
- Triggers by reading, not run: keyring syscalls blocked (default Docker seccomp), `ALTERION_PEPPER_DIR` unset or empty or non-UTF-8 (`pstore.rs:149-152` falls to the keyring with no log).
- Scenario: attacker (d) restarts the service with a changed environment, or fills the disk before first start. The server comes up "healthy" and serves unsigned keys. Pinned clients fail closed (full outage). Any client that treats a missing `pq_sig` as "this server has no identity" accepts a substituted key from an active attacker.
- Claim vs code: the doc comment at `key_endpoints.rs:45-47` calls this "the safe direction". It is safe only for clients that pin and refuse; the server cannot know that.
- Fix direction: make `new` return `Result` (or panic) when a store is configured but unusable; unsigned mode only by explicit opt-in.

### KE-2 (high on multi-worker or multi-replica first start, otherwise medium) No exclusive create: concurrent first starts generate different identities
- Where: `pstore.rs:259-272` (get, then generate, then set, no lock), `pstore.rs:135-136` (`create(true).truncate(true)`, no `create_new`), `pstore.rs:79` (`add_key` updates an existing key).
- CONFIRMED (probe): 16 threads calling the real `load_or_generate_identity` on an empty dir gave 14, 15 and 16 distinct identities in three runs. Only 1 of 16 matched what ended on disk. One run had a thread read the file mid-truncate and return `InvalidLength` (that thread would serve unsigned, per KE-1).
- Scenario: `KeyEndpoints::new` called inside an actix `HttpServer::new(|| ...)` factory (runs once per worker), or two replicas sharing one directory. Each worker signs with its own identity. Each logs "generated a new server identity key; give this public key to clients". The operator pins one of them; after the next restart every process loads the last writer's seed and all pinned clients refuse the server.
- Same pattern for the pepper: `get_pepper` at `pstore.rs:192-209` and `read_current_version` at `:168-173`. Two processes can hash under different peppers.
- Fix direction: create with `O_EXCL` to a temp name, fsync, rename; on `AlreadyExists` re-read; hold a lock for the keyring path.

### KE-3 (medium) Default keyring backend: identity is silently replaced after a reboot, and is readable by every process of the same UID
- Where: `pstore.rs:55` and `:75` (`SpecialKeyring::User`), `:266-272` (regenerate on `None`, logged at `info`), `key_endpoints.rs:49`.
- By reading (kernel behaviour not exercised, I did not touch the host keyring): PLAUSIBLE, partly documented.
  - The user keyring does not survive reboot. After reboot `get` returns `None`, a NEW identity is generated and the server starts signing with it. Every pinned client breaks. The doc at `pstore.rs:242-246` admits the lifetime but the default constructor still does it, with an `info` line as the only notice.
  - The same applies to the pepper: empty keyring means a new `alterion_pepper_v1` with no log at all, so all stored password hashes stop verifying.
  - No permissions or restrictions are set on the key (`keyutils` defaults). Any process with the same UID can link `@u` into its session and read the 64-byte seed (`keyctl print`). Another UID cannot.
  - Under systemd's default `KeyringMode=private`, a service has a session keyring not linked to `@u`. `search_for_key` succeeds but `k.read()` (`pstore.rs:61`) can return `EACCES` because the key is not possessed. That would mean: first start signs, every later start hits KE-1 and serves unsigned. Worth one test on a real unit: `systemd-run -p User=<svc> ...` then start twice.
  - On kernels before 5.3 the user keyring is freed when the UID's last process exits, so a dedicated service UID could lose the identity on every full restart.
- Fix direction: treat "store empty" as an error once an identity has ever been pinned (explicit `init` step separate from `load`), and do not default a pinned root of trust to a volatile store.

### KE-4 (medium) Handshake endpoint: global cap is cheap to hold full; expired entries count; no per-client limit anywhere
- Where: `ecdh/src/keystore.rs:171` (`len() >= MAX_HANDSHAKES`, counts expired entries), `:308-311` (prune only from the task spawned in `start_rotation`, every 30 s, `:361-381`), `encrypt/src/key_endpoints.rs:103-114`.
- CONFIRMED (probe):
  - cap reached at exactly 10 000 entries
  - 62 s later, all entries past their 60 s TTL, no prune: handshake STILL REFUSED; after `prune_handshakes` it is served again
  - cost per request on the caller's thread: signed handshake about 240 µs (ML-KEM + X25519 keygen, 2 Ed25519 + 1 ML-DSA-65 signature), raw about 32 µs, rejection at cap about 262 ns
- Plainly: there is NO per-client limit in `KeyEndpoints`, `HandshakeStore` or the keystore. One unauthenticated client can own all 10 000 slots.
- Scenario A: entries live 60 to 90 s (TTL plus prune period), so about 110 to 170 requests per second from one source keeps `POST /api/ecdh/init` at 503 for everyone, indefinitely. The forward-secret path is gone; a client that falls back to the static key has been downgraded by an unauthenticated attacker.
- Scenario B: a host that uses `KeyEndpoints` without `start_rotation` (nothing enforces it) is locked out permanently after 10 000 requests total.
- Also: `tracing::warn!` fires on every refused request at `keystore.rs:172`, so the flood also floods the log.
- Check-then-insert (`:171` then `:190`) is not atomic; overshoot is bounded by the number of concurrent callers, not a real problem.
- `handshake()` is a sync function doing about 240 µs of CPU on the async worker; acceptable per call, but it is the amplification lever (tiny request, about 6 KB reply plus keygen and three signatures).
- THREAT-MODEL section 3 admits a flood "crowds out real clients"; it does not say expired entries hold slots or that the cap is permanent without the prune task.
- Fix direction: evict expired entries inline when at cap, and partition the cap per client address (or require a cheap client puzzle) inside the library.

### KE-5 (medium) The signature does not bind the key type: a signed static key is accepted as a handshake key
- Where: `ecdh/src/identity.rs:149-156` (message = label, key, expiry, id; no type field), `:169-196` (verifier has no notion of type), `encrypt/src/interceptor.rs:562` (server decides static vs single-use only from the `hs_` prefix of the client-sent id). JS `verifyServedKey` (`js/src/identity.ts`) has no prefix check either.
- CONFIRMED (probe): a static-key reply verifies with its `key_id` used as `handshake_id` (id does not start with `hs_`, signed validity 3900 s).
- Scenario: an active attacker answers `POST /api/ecdh/init` with the server's own static-key reply (renaming `key_id` to `handshake_id`). The signature is genuine. The client seals to the static key; the server routes it down the static path and accepts. The client believes it had forward secrecy. This breaks the THREAT-MODEL row "Requests sent to a handshake key stay secret" for anyone who later obtains the static key within its `interval + 300` lifetime.
- Reverse direction (handshake reply replayed as the static key, or one handshake reply replayed to many clients inside 60 s) gives denial of service only: first use consumes it.
- Fix direction: put a type byte (static / handshake) in the signed message and have the verifier take the expected type; clients must also require the `hs_` prefix.

### KE-6 (medium, needs a writable or badly provisioned directory) File backend trusts whatever is at the path
- Where: `pstore.rs:120-127` (read), `:129-144` (write).
- CONFIRMED (probe):
  - a dangling symlink at `alterion_identity_v1` reads as "absent", then the seed is written THROUGH the link to the target (`elsewhere/leak`, 128 bytes). No `O_NOFOLLOW`, no `O_EXCL`.
  - a pre-existing seed file with mode 0644 is loaded with no warning. `mode(0o600)` applies only when the file is created; an existing file keeps its mode and owner (the comment at `:133-134` says "owner-only from the moment the file exists").
- By reading: no check of directory ownership or mode; no fsync and no temp-plus-rename, so a crash leaves an empty file, which then triggers KE-1 on every start; a FIFO at the path would hang startup.
- Scenario (attacker c with write access to the dir, before first start): plant your own 128-hex seed. The server loads it, logs its public key, the operator pins it. The attacker now holds the root of trust.
- Scenario (operator): SOPS or `cp` drops the seed at 0644; every local user reads it; nothing complains.
- Good part: creation is atomic with 0600 (`OpenOptionsExt::mode`), not create-then-chmod; umask can only tighten it. Confirmed mode 600 on created files.
- Fix direction: open with `O_NOFOLLOW`, `fstat` the handle and refuse group/other bits or a foreign owner, check the directory too, write via temp file + fsync + rename.

### KE-7 (low) Lifetimes: wall clock for expiry, monotonic timer for rotation, and several mismatches
- `keystore.rs:334` takes its own `interval_secs`, separate from `KeyStore.interval_secs` (`:65`, used at `:321`). `init_key_store(60)` with `start_rotation(.., 3600, ..)` leaves the current key expired for most of each hour. Nothing checks they agree.
- Without `start_rotation`, `static_key()` keeps serving the expired key, with a cached valid signature over an expiry in the past (`key_endpoints.rs:82-98`, `keystore.rs:395-403`). No error at the endpoint, only at decrypt (`:412-417`).
- Wall clock stepped forward more than 300 s: `live_entry` refuses the current key until the next monotonic rotation tick, up to a full interval of outage. Stepped back: `previous` and handshake entries stay accepted longer than the 300 s / 60 s the spec states.
- `rotate_now` (`:318-325`) sets `old.expires_at = now + 300` unconditionally. A key already past its expiry is accepted again for 300 s. A manual early `rotate_now` makes the server stop accepting a key earlier than the expiry it signed.
- Tokio `interval` defaults to burst catch-up. After a stall, two rotations can fire back to back; the second overwrites `previous` at once, so a key whose signed expiry is still far away is dropped with no grace.
- In the normal path the signed static expiry is equal to or earlier than the server's real cut-off, and the handshake signed expiry is the real one rounded down to the second. That direction is right.
- All PLAUSIBLE by reading; availability or policy drift, not key compromise.
- Fix direction: one source for the interval, derive rotation deadlines from the same clock as expiry, never extend an expired key.

### KE-8 (low) Legacy Ed25519-only signature is always served and cannot be turned off
- Where: `identity.rs:234-236` (`signed` always produces `sig`), `key_endpoints.rs:86-89`, `:105-108`.
- `identity.rs:28-29` says "stop serving it once every client verifies v2". `KeyEndpoints` has no switch to do that.
- Scenario: attacker (b) who can forge Ed25519 substitutes an X25519 key for any client still on the v2 path. Expected for old clients, but the deployer has no way to end it at the key endpoint.
- Domain separation: the hybrid message is labelled, the legacy one is not (`identity.rs:159-165`), and one Ed25519 key signs both. I could not build a collision: fixed-length fields come first in the hybrid message, and reading a hybrid message as a legacy one needs a non-UTF-8 `key_id` and an "X25519 key" equal to the label bytes. Not exploitable; noted because the separation is one-sided.
- Fix direction: constructor option to omit `public_key`/`sig`.

### KE-9 (low) Upgrade path from a 32-byte identity is not wired, and gives no authenticated transition
- Where: `identity.rs:94-99` (`upgrade_from_ed25519`), `pstore.rs:262`.
- The loader never calls it. A 64-hex seed in the store is `InvalidLength` (CONFIRMED, probe), then KE-1.
- The fresh ML-DSA half is not signed by, or otherwise bound to, the old Ed25519 identity. Clients can only learn the new 1984-byte key out of band.
- `alterion_identity_v1` first appears in commit `fca429a` (2.0.0), so the library itself never stored a 32-byte seed under that name; this hits hosts that managed their own.
- Fix direction: document the manual step, or have the loader upgrade and persist explicitly with a loud log.

### KE-10 (low) Seed copies left un-zeroized
- `pstore.rs:123`: `s.trim().to_string()` copies the seed hex; the original `String` from `read_to_string` is dropped without zeroizing. Same for pepper files.
- `pstore.rs:63-64`: on invalid UTF-8 the `FromUtf8Error` holding the raw key bytes is dropped un-zeroized.
- Everything after that is wrapped in `Zeroizing` correctly (`:260-262`, `:267`, `identity.rs:69`, `:79`, `:102-108`).
- Fix direction: read into a `Zeroizing<Vec<u8>>` and trim in place.

### KE-11 (low) Panics in the background tasks stop rotation with no recovery
- `keystore.rs:135` `expect` inside the rotation task while holding the write lock (`:368`), `:350` `expect` in the warm task. A failed key generation kills the task; rotation never runs again; the key expires and every request is refused.
- `keystore.rs:130`: `interval_secs + KEY_GRACE_SECS` overflows for huge values; `start_rotation(.., 0, ..)` panics in `tokio::time::interval_at`. Operator input only.
- `identity.rs:131`: `expect("ML-DSA-65 signing failed")` is on the request path, reachable only if aws-lc signing fails.
- The fallback at `:368` does X-Wing keygen synchronously on an async worker under the write lock (about 30 µs, harmless).
- No network-reachable unwrap, slice or cast panic found in the four files. Lock poisoning on the signed-key cache is handled (`identity.rs:256`).

### KE-12 (info) Comment or document says one thing, code does another
- `pstore.rs:131-132`: "a missing pepper must NOT be silently regenerated". `get_pepper` (`:204-208`) does exactly that, for ANY version number passed in, with no log.
- `pstore.rs:242-246`: "returns an error instead of running with an identity that would be gone". True of the function; `KeyEndpoints::new` then runs with no identity at all.
- `keystore.rs:327`: "Spawns two background tasks", lists three jobs; the prune job is the only thing keeping KE-4 from being permanent, and its dependence on `start_rotation` is not stated at `KeyEndpoints`.
- THREAT-MODEL 4.7 says the seed is stored "in a file with mode 0600": only when the library creates the file (KE-6).
- Key store and handshake store are per process. Two instances behind a balancer serve different static keys under one identity; a key from A is `KeyExpired` on B. THREAT-MODEL 4.5 covers only the replay store.

## Checked and found sound
- Signed message encoding is injective: fixed label, fixed 1216-byte key, 8-byte expiry, then the id as the only variable tail. Two different (key, expiry, id) triples cannot collide. Verifier enforces the key length (`identity.rs:180`).
- `expiry as u64` is a bijection used identically by signer and verifier; a negative expiry is refused by `expiry < now` first. JS uses the same little-endian u64 and rejects non-safe integers.
- Hybrid verification needs both halves, no short circuit, Ed25519 `verify_strict`, exact lengths (`identity.rs:177-195`).
- Only server-generated keys are ever signed on the endpoint paths; no request input reaches the signer.
- Signed-key cache: keyed on `(key_id, expiry)`, both change on rotation; a stale entry is re-signed, never served for a different key; around a rotation it can flap for one request, harmless. The mutex is held only for one signature, never across an await.
- Ids: `Uuid::new_v4` from the OS RNG, 122 bits; static ids can never start with `hs_` unless the host overwrites the public `key_id` field.
- Handshake entries: single use, removal atomic with the proof check (`remove_if`), garbage does not burn another client's entry on the `_with` paths the interceptor uses.
- A corrupt or wrong-length stored identity is an error and is not overwritten (existing test plus probe).
- New identity files are created 0600 in one `open` call.
- The seed never appears in a log line or error string. `IdentityKey` has no `Debug`. The public key logged at `info` is safe to log.
- `/api/ecdh/identity` is correctly described as not a trust anchor.

## Not checked
- Kernel keyring behaviour at run time (possession under systemd, lifetime per kernel version). I did not touch the host keyring; KE-3 is from reading.
- `win64` Credential Manager backend.
- `interceptor.rs`, `serializer.rs`, `xwing.rs` internals, replay store, beyond the lines cited.
- The JS client beyond `identity.ts`: whether a real key loader refuses unsigned keys when pinned, enforces `hs_`, or falls back to the static key on 503.
- aws-lc zeroization of the expanded ML-DSA and ML-KEM keys (comment at `identity.rs:52-53` taken on trust).
- The existing test suites were not run. `encrypt/Cargo.toml:12` points at `../alterion-ehcd`, which does not exist in the review checkout, so `cargo test` there cannot resolve as laid out.
- Memory footprint of 10 000 pending handshakes was not measured.
