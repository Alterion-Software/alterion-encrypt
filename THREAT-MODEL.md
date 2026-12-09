# Threat model

What this library defends against, what it leaves to you, and what it does not defend against at
all. The wire format is in `SPEC.md`; the record of what has been reviewed, and what the reviews
found, is in `SECURITY-REVIEW.md`. This text was corrected after the 2026-12-09 review, which
found that the previous version claimed more than the code delivered.

## 1. What is protected

The body of an HTTP request and the body of its reply, between a client that runs this library
and a server that mounts the interceptor, and optionally a set of request headers carried inside
the packet. That is all. The envelope sits inside TLS and does not replace it.

It is a second layer. It is suitable as defence in depth behind TLS. It is not designed to be the
sole protection of sensitive data, and nothing here should be read as saying it is.

## 2. Attackers considered

| Attacker | Can do | Outcome |
| -------- | ------ | ------- |
| Passive recorder | Stores traffic today, gets a quantum computer later | Cannot read v3 bodies unless X25519 AND ML-KEM-768 are both broken. v2 and legacy bodies are readable once X25519 falls, and both are accepted unless `require_post_quantum` is on |
| TLS-terminating party: a CDN, a proxy, a logging middlebox | Reads and alters everything outside the envelope | Cannot read a sealed body or sealed headers. Cannot change a packet, replay one, or turn a reply into a request. CAN do everything in the list below this table |
| Active network attacker | Substitutes the served key | Refused, provided the client pinned the identity key and checks the kind of key it asked for (section 4) |
| Cryptanalyst of one family | Breaks elliptic curves only, or lattices only | v3 bodies and the hybrid signature both survive. Everything that rests on elliptic curves alone does not: v2 and legacy packets, the legacy Ed25519-only signature, and classical TLS, which carries the headers and, for a browser, the pinned identity itself |
| Later server compromise | Reads server memory once | Requests already made to a handshake key stay secret: that private key was destroyed on use. Exposed: the current static key, the previous one while in grace, the NEXT one (generated up to 600 seconds early, so the whole following interval), every pending handshake key, and the session keys of requests in flight |
| Unauthenticated prober | Sends malformed or forged packets | Gets the same status and body for every authentication-stage refusal, and cannot learn from timing whether a key id is live. Cannot cancel another client's handshake by guessing or by sending garbage, and cannot fill the replay store with forgeries |

What a TLS-terminating party CAN do. Each of these was claimed impossible, or left unsaid, before
the 2026-12-09 review:

- **Send sealed requests of its own.** Sealing needs no secret. If the user's credential travels
  as a plain HTTP header (`Authorization`, `Cookie`), this party reads it, seals a request of its
  own, attaches the credential, and reads the sealed reply. The envelope then protects nothing
  against it. The defence is to carry the credential inside the packet (`SPEC.md` section 4.4)
  and turn on `require_sealed_credentials`. Cookies set by the server cannot be sealed this way.
- **Replace a reply's status and headers.** Only the body of a reply is authenticated. This
  party can change a 200 to a 500, add or strip headers, or replace a sealed reply with a plain
  error. A client must not act on the status or headers of a sealed reply as if they were
  authenticated, and must not accept a plain body as the application's answer.
- **Deliver a packet somewhere else.** Route binding is opt-in (the client sets a context, and
  the server can require one). Without it, an intercepted and undelivered packet can be delivered
  to any route. With it, the query string is still not bound and can be rewritten.
- **Withhold and delay.** A packet is acceptable for 30 seconds either side of the server's
  clock, and for a handshake key only until that key expires.
- **Measure sizes.** Bodies are compressed before encryption and not padded. Sizes are exact.
  Where a reply mixes a secret with text the attacker can influence, repeated requests can
  recover the secret from the lengths (the CRIME and BREACH class of attack).
- **Consume a handshake key it watched being issued.** The key reply is not secret. Whoever saw
  it can use the key first, with a valid packet, and the real client's request then fails. This
  is denial of service, not disclosure.
- **For a browser client, replace the client.** The page and its script, including the pinned
  identity key, arrive through this same party. A party that can alter the script can remove the
  pin. Pinning protects installed or separately delivered clients; for a web page it protects
  against everyone except whoever serves the page.

## 3. Not defended

These are outside the design. None is a bug to report.

- **The server itself.** The server decrypts every request. This is transport protection between
  client and server, not end-to-end encryption between users. An operator, or anyone who
  compromises the running server, reads the plaintext.
- **A compromised client.** Malicious script in the page, a hostile browser extension, or malware
  on the device sees the plaintext before it is sealed.
- **Metadata.** URL, query string, method, plain headers, body sizes, timing and the fact of
  communication are visible to whoever can see inside TLS.
- **Data at rest.** Nothing here encrypts a database, a file store or a backup.
- **Authentication of the user.** A sealed request proves nothing about who sent it. Anyone can
  fetch a key and seal a request. Authenticate with your own tokens, carried inside the packet:
  in the sealed body or in sealed headers. A token in a plain header is exposed as described in
  section 2.
- **Reply status and headers**, and any reply the server sends before it knows the session key.
- **Compression side channels**, as described in section 2. Do not put secrets and
  attacker-influenced text in one sealed body if the attacker can cause many requests.
- **Denial of service by many clients.** `KeyEndpoints::handshake_for` limits each client
  address (30 handshakes a minute by default), which stops one sender filling the table. A flood
  from many addresses still can: the table holds 10 000 pending handshakes and answers 503 when
  full. Put a network-level limit in front as well.
- **Side channels in the JavaScript client.** JavaScript gives no constant-time guarantee and no
  reliable way to erase a secret from memory. The client wipes what it can; treat that as best
  effort. On an insecure origin, where WebCrypto is unavailable, it falls back to a software AES
  without telling the caller.
- **Bodyless requests.** A request with no body has nothing to seal and passes the interceptor
  even with `require_encrypted` on. Its reply is then not sealed either. Send reads as sealed
  POSTs when the reply is sensitive, and guard bodyless routes yourself.
- **Revocation.** A signed served key stays acceptable to clients until its signed expiry, even
  after the server has rotated it away. The identity key has no expiry and no rollover
  mechanism: replacing it means shipping a new pin to every client.

## 4. What the deployer must do

The guarantees in section 2 hold only with these in place.

1. **Pin the identity key in the client, and get keys through the verifying helper.** Build or
   install the 1984-byte identity public key into the client. In JavaScript use
   `fetchServedKey`, which refuses an unsigned or wrongly signed key, refuses a static key where
   a handshake key was asked for, and will not run at all without a pin unless told to. A client
   that fetches the identity key from the server at run time gains nothing against an active
   attacker.
2. **Carry credentials inside the packet and turn on `require_sealed_credentials`.** See
   section 2. Until this is on, a party that terminates TLS can act as any user whose header it
   has seen.
3. **Turn on `require_post_quantum`** once every client sends v3. Until then v2 and legacy
   packets are accepted, and those are recordable today and readable once X25519 falls.
4. **Turn on `require_request_context`** once every client binds its packets, and keep anything
   that matters out of the query string.
5. **Keep `require_encrypted` on** (the default). With it off, stripping the envelope downgrades
   silently to plaintext and the request still succeeds.
6. **Do not write a plaintext fallback into the client.** A client that retries in the clear when
   the key endpoint fails hands the same downgrade to anyone who can block one request.
7. **Serve handshake keys through `handshake_for`**, with the real client address. Behind a
   reverse proxy that is the address the proxy reports, and only for connections that really
   come from the proxy.
8. **Use a shared replay store when you run more than one instance.** The in-memory store is
   shared by every worker of one process, not across processes. Key stores are per process too:
   a key served by one instance is unknown to another, so several instances need sticky routing
   as well as Redis.
9. **Keep clocks roughly right, and take time only from a signed source.** The server refuses a
   packet more than 30 seconds from its own clock. A client on a drifting device may stamp its
   packet with the server's time, but only a signed value: `ServedKey.packetTime()` derives it
   from the signed expiry of a handshake key. Never use the `Date` header of a reply for this.
   It is not signed, and whoever sets it can make the client seal a packet dated in the future,
   withhold it, and deliver it later as fresh.
10. **Protect the identity seed, and store it durably.** It is 64 bytes and is the root of trust
    for every pinned client. Use the file backend (`ALTERION_PEPPER_DIR`) on a durable,
    owner-only directory. The file is created exclusively with mode 0600, and a file that group
    or others can read, a symlink, or a file owned by another user is refused. The default
    keyring backend does not survive a reboot: after one, a NEW identity is generated and every
    pinned client refuses the server. `KeyEndpoints::new` refuses to start when the identity
    cannot be loaded; it does not fall back to unsigned keys.
11. **Serve over TLS with a hybrid key exchange group** (for example `X25519MLKEM768`), so that
    what is outside the envelope is not left to elliptic curves alone.

## 5. Assumptions about the primitives

- X-Wing is secure if either ML-KEM-768 or X25519 is. X-Wing is an individual IETF draft
  (draft-connolly-cfrg-xwing-kem, revision 06), not an RFC, and its combiner is not a
  NIST-approved key derivation as written. The analysis depends on SHA3-256 for the combiner.
- The same X25519 key is used inside X-Wing and, while v2 is accepted, on its own. The X-Wing
  proof assumes the first use only. No attack is known; turning on `require_post_quantum`
  removes the second use.
- The hybrid signature is unforgeable if either Ed25519 or ML-DSA-65 is. It is a plain
  concatenation of two signatures over one message; each half is a valid signature on its own,
  which is harmless because no verifier accepts one half.
- AES-256-GCM, HKDF-SHA256 and HMAC-SHA256 are assumed secure, including against a quantum
  attacker (256-bit keys leave a 128-bit margin under Grover's algorithm).
- Nonces are 96 random bits. Every AES-GCM key in the request path is used for one message
  (`wrap_key`) or one packet (`req_key`), and `resp_key` for one reply or one stream, so nonce
  collision under one key is not a practical concern below 2^32 frames in a stream.
- The system random number generator is sound on both ends. A reply is bound to its request
  only by the client's randomly chosen session key.
- Security level: ML-KEM-768 and ML-DSA-65 are NIST category 3; X25519 and Ed25519 give about
  128 bits against a classical attacker. This does NOT meet CNSA 2.0, which asks for
  ML-KEM-1024, ML-DSA-87 and SHA-384 or SHA-512 and does not approve X25519 or Ed25519.

## 6. Implementation trust

No cryptographic primitive is implemented in this repository. The Rust side uses `aws-lc-rs`
(ML-KEM, ML-DSA), `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `hkdf`, `hmac`, `sha2`, `sha3` and
`argon2`. The JavaScript side uses the `@noble` packages and WebCrypto where available. What
this project wrote is the composition: the key schedule, the associated data, the packet layout,
the server-side ordering of checks, and key management. `SPEC.md` describes exactly that part,
and the frozen vectors pin it. The composition has been reviewed by AI review agents and tested;
it has not been audited by an independent party, and no formal analysis of it exists.

## 7. Envelope v4 (the CNSA 2.0 parameter profile)

Everything above applies to v4 as it does to v3. What changes:

- **Parameter level.** ML-KEM-1024 and ML-DSA-87 are NIST category 5; P-384 is about 192 bits
  of classical strength. v3 uses category 3 with a 128-bit classical half.
- **Assumptions.** `MLKEM1024-P384` is secure if either ML-KEM-1024 or the P-384 Diffie-Hellman
  problem holds, with SHA3-256 as the combiner. It comes from an IETF CFRG draft
  (draft-irtf-cfrg-concrete-hybrid-kems-04), not an RFC, and a later draft could change it. The
  signature is unforgeable if either ECDSA P-384 or ML-DSA-87 is.
- **Closed by the v4 signature format.** A signed static key can no longer be presented as a
  single-use key (the kind is signed), and a client can take server time from a signed field
  instead of deriving it. On v3 these rest on the id prefix and on the fixed handshake lifetime.
- **Not closed.** Everything in section 3 that is about what the envelope does not cover:
  the server reads the data, credentials in plain headers, unauthenticated reply status and
  headers, the query string, compression before encryption, metadata, data at rest.
- **Downgrade.** A server that accepts both versions serves both keys. An attacker who strips
  the v4 fields from a key reply pushes a client that accepts either profile down to v3. A
  client that wants v4 must ask for it (`profile: "cnsa"`) and then never accepts a v3 key; a
  server that wants v4 only sets `min_envelope` to 4.
- **Implementation.** On the server every v4 primitive is called through aws-lc-rs, and with
  the `fips` feature through the AWS-LC FIPS module. In a browser the client uses the platform's
  WebCrypto for each primitive it offers and the noble JavaScript libraries for the rest; the
  JavaScript path gives no constant-time guarantee. `COMPLIANCE.md` sets out what these facts
  do and do not amount to.
- **Review status.** The v4 code is new in 3.0.0 and has had no review of any kind beyond its
  own tests and vectors. See `SECURITY-REVIEW.md`.
