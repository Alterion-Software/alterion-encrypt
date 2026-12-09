# Threat model

What this library defends against, what it leaves to you, and what it does not defend against at
all. The wire format is in `SPEC.md`; the record of what has been reviewed is in
`SECURITY-REVIEW.md`.

## 1. What is protected

The body of an HTTP request and the body of its reply, between a client that runs this library
and a server that mounts the interceptor. That is all. The envelope sits inside TLS and does not
replace it.

## 2. Attackers considered

| Attacker | Can do | Outcome |
| -------- | ------ | ------- |
| Passive recorder | Stores traffic today, gets a quantum computer later | Cannot read v3 bodies unless X25519 AND ML-KEM-768 are both broken |
| TLS-terminating party | Reads and alters bytes after TLS ends: a CDN, a proxy, a logging middlebox | Sees only sealed bodies. Cannot alter, replay, redirect to another route, or reflect a packet |
| Active network attacker | Substitutes the served key | Refused, provided the client pinned the identity key (section 4) |
| Cryptanalyst of one family | Breaks elliptic curves only, or lattices only | Confidentiality and key authenticity both survive: the KEM and the signature are each hybrid |
| Later server compromise | Steals server keys after the fact | Requests sent to a handshake key stay secret: that private key was destroyed on use. Requests sent to the static key are exposed for the keys still held (current, previous within grace) |
| Unauthenticated prober | Sends malformed or forged packets | Gets one uniform refusal. Cannot cancel another client's handshake, and cannot fill the replay store with forgeries |

## 3. Not defended

These are outside the design. None is a bug to report.

- **The server itself.** The server decrypts every request. This is transport protection between
  client and server, not end-to-end encryption between users. An operator, or anyone who
  compromises the running server, reads the plaintext.
- **A compromised client.** Malicious script in the page, a hostile browser extension, or malware
  on the device sees the plaintext before it is sealed.
- **Metadata.** URL, method, headers, body sizes, timing and the fact of communication are visible
  to whoever can see the TLS layer below.
- **Data at rest.** Nothing here encrypts a database, a file store or a backup.
- **Authentication of the user.** A sealed request proves nothing about who sent it. Anyone can
  fetch a key and seal a request. Authenticate with your own tokens, inside the sealed body or in
  headers as usual.
- **Denial of service.** Key endpoints do real work (an ML-KEM key generation per handshake).
  Rate limit them in front of the application. The pending-handshake table is capped at 10 000
  entries and answers 503 when full, which bounds memory but lets a flood crowd out real clients.
- **Side channels in the JavaScript client.** JavaScript gives no constant-time guarantee and no
  reliable way to erase a secret from memory. The client wipes what it can; treat that as best
  effort.
- **Bodyless requests.** A request with no body has nothing to seal and passes the interceptor
  even with `require_encrypted` on. Its reply is then not sealed either. Send reads as sealed
  POSTs when the reply is sensitive, and guard bodyless routes yourself.

## 4. What the deployer must do

The guarantees in section 2 hold only with these in place.

1. **Pin the identity key in the client.** Build or install the 1984-byte identity public key
   into the client. A client that fetches the identity key from the server at run time gains
   nothing against an active attacker: whoever can swap the served key can swap that reply too.
   Without a pin, the signature only detects accidents.
2. **Turn on `require_post_quantum`** once every client sends v3. Until then an attacker who can
   break X25519 can steer a client that still speaks v2, and v2 traffic is recordable today.
3. **Keep `require_encrypted` on** (the default). With it off, stripping the envelope downgrades
   silently to plaintext and the request still succeeds.
4. **Do not write a plaintext fallback into the client.** A client that retries in the clear when
   the key endpoint fails hands the same downgrade to anyone who can block one request.
5. **Use a shared replay store when you run more than one instance.** The in-memory store is per
   process. Without Redis, a packet replayed to a second instance inside the 30 second window is
   accepted once per instance.
6. **Keep clocks roughly right.** The server refuses a packet more than 30 seconds from its own
   clock. A client on a drifting device should take the time from the server (for example the
   `Date` header of the key reply) and pass it as the packet time before sealing. It must never
   edit a packet after sealing: the timestamp is authenticated.
7. **Protect the identity seed.** It is 64 bytes and is the root of trust for every pinned
   client. The library stores it in the kernel keyring or in a file of mode 0600. Losing it means
   shipping a new pin to every client; leaking it means the same, urgently.
8. **Serve over TLS.** Use a hybrid key exchange group for TLS as well (for example
   `X25519MLKEM768`) so the metadata in section 3 is not left to elliptic curves alone.

## 5. Assumptions about the primitives

- X-Wing is secure if either ML-KEM-768 or X25519 is. X-Wing is an IETF draft
  (draft-connolly-cfrg-xwing-kem), not yet an RFC. The draft's own analysis, and this design,
  depend on SHA3-256 for the combiner.
- The hybrid signature is unforgeable if either Ed25519 or ML-DSA-65 is.
- AES-256-GCM, HKDF-SHA256 and HMAC-SHA256 are assumed secure, including against a quantum
  attacker (256-bit keys leave a 128-bit margin under Grover's algorithm).
- Nonces are 96 random bits. Every AES-GCM key in the request path is used for one message
  (`wrap_key` and `req_key`) or one reply or stream (`resp_key`), so nonce collision under one
  key is not a practical concern at any realistic stream length.
- The system random number generator is sound on both ends.

## 6. Implementation trust

No cryptographic primitive is implemented in this repository. The Rust side uses `aws-lc-rs`
(ML-KEM, ML-DSA), `x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `hkdf`, `hmac`, `sha2`, `sha3` and `argon2`. The
JavaScript side uses the `@noble` packages and WebCrypto where available. What this project wrote
is the composition: the key schedule, the associated data, the packet layout, the server-side
ordering of checks, and key management. `SPEC.md` describes exactly that part, and the frozen
vectors pin it.
