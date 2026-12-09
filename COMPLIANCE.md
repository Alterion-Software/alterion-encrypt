# Compliance position

What the v4 envelope (the "CNSA 2.0 parameter profile") uses, where each primitive runs, and
what that does and does not amount to. Written 2026-12-09 for version 3.0.0. Facts with a date
were checked on that day; check them again before relying on them.

**Short version.** v4 uses the algorithms and parameter sizes of the NSA's CNSA 2.0 list, with
P-384 as the classical half of each hybrid. On the server all of it can run inside one
cryptographic module that holds an active FIPS 140-3 certificate. That is a statement about
algorithms and about one library. It is not a compliance status: this library is not validated,
evaluated or approved by anyone, and nothing here makes a product that uses it so.

## 1. Algorithms: CNSA 2.0 next to each profile

CNSA 2.0 is the NSA's algorithm suite for US National Security Systems (announced September
2022). Its public-key and symmetric entries, and what this library uses:

| Purpose | CNSA 2.0 | Envelope v4 | Envelope v3 |
| ------- | -------- | ----------- | ----------- |
| Key establishment | ML-KEM-1024 (FIPS 203) | ML-KEM-1024, combined with ECDH P-384 | ML-KEM-768, combined with X25519 |
| Signatures | ML-DSA-87 (FIPS 204) | ML-DSA-87, combined with ECDSA P-384 | ML-DSA-65, combined with Ed25519 |
| Symmetric encryption | AES-256 | AES-256-GCM | AES-256-GCM |
| Hashing | SHA-384 or SHA-512 | SHA-384 (HKDF, HMAC, ECDSA) | SHA-256 |
| Firmware and software signing | LMS, XMSS | not applicable | not applicable |

Three points where v4 is NOT a plain reading of the list:

1. **It is a hybrid.** CNSA 2.0 names ML-KEM-1024 and ML-DSA-87 alone. v4 always pairs each
   with a P-384 algorithm (the CNSA 1.0 curve) so that a flaw in the lattice mathematics does
   not expose traffic. The NSA's CNSA 2.0 FAQ says it "will not require NSS developers to use
   hybrid certified products for security purposes" (as quoted by secondary sources from the
   December 2024 edition; the PDF itself was not read in full for this document). For TLS, the
   hybrid group of this pairing is `SecP384r1MLKEM1024` (RFC 10024). v4 has no pure ML-KEM-1024
   mode.
2. **The hybrid KEM is an IETF draft.** `MLKEM1024-P384` is defined in
   draft-irtf-cfrg-concrete-hybrid-kems-04 (July 2026), an Internet-Draft of the CFRG, not an
   RFC and not a NIST publication. Its combiner hashes with SHA3-256, which is fixed by the
   draft. SHA3-256 is a NIST standard (FIPS 202) but is not on the CNSA 2.0 list as a general
   hash; it produces a 256-bit shared secret.
3. **Key sizes inside the envelope are 256 bits.** HKDF-SHA384 outputs and the session key are
   32 bytes, matching AES-256.

v3 does not use the CNSA 2.0 parameter sets at all.

## 2. Where each v4 primitive runs

### Server (Rust)

Every v4 primitive is called through `aws-lc-rs`: ML-KEM-1024, ECDH P-384, SHA3-256, SHA-384,
HKDF-SHA384, HMAC-SHA384, AES-256-GCM, ECDSA P-384, ML-DSA-87 and the random generator. The v4
code path does not call the RustCrypto or dalek crates. (v2 and v3 do, so only v4 has this
property, and a server that still accepts v3 still runs that code.)

Not cryptography, and outside any module: MessagePack, DEFLATE, JSON, the replay cache, key
lifetime management, and the secret store that holds the identity seed.

### Client (JavaScript)

For each primitive the client uses the platform's WebCrypto when the platform offers it, and
the noble JavaScript libraries otherwise. `cryptoProviders()` reports which is in use, and
`requireNativeCrypto: true` makes the client throw instead of falling back.

| Primitive | Native API | Availability checked 2026-12-09 |
| --------- | ---------- | ------------------------------- |
| AES-256-GCM, ECDH P-384, ECDSA P-384, HKDF-SHA384, HMAC-SHA384 | WebCrypto (long standing) | All current browsers; Node.js |
| ML-KEM-1024 (`encapsulateBits`), ML-DSA-87 | "Modern Algorithms in the Web Cryptography API", a WICG draft | Node.js 26.13 (tested here, all native). Cloudflare Workers behind a flag (September 2026). Chrome: reported as an origin trial from Chrome 151 by a secondary source, not verified here. Firefox and Safari: not verified. |
| SHA3-256 | same draft | Node.js 26.13 (marked experimental by Node, which prints a warning) |

So in most browsers today the two post-quantum primitives and SHA3-256 run in JavaScript, and
`requireNativeCrypto` will refuse to run there.

## 3. FIPS 140-3: what the `fips` feature gives

Facts, from the NIST CMVP certificate pages and the aws-lc-rs release notes, read 2026-12-09:

| Certificate | Module | Status | Notes |
| ----------- | ------ | ------ | ----- |
| [#5298](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5298), [#5314](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5314) | AWS-LC 3 Cryptographic Module (dynamic, static) | Active, FIPS 140-3 level 1, sunset June 2031 | Lists ML-KEM. Does not list ML-DSA. |
| [#5595](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5595), [#5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596) | AWS-LC 4 Cryptographic Module (dynamic, static) | Active, FIPS 140-3 level 1, validated 2026-11-19, sunset 2031-11-18 | Lists ML-KEM (KeyGen, EncapDecap), ML-DSA (KeyGen, SigGen, SigVer), SHA3-256, KAS-ECC-SSC, ECDSA, KDA HKDF, HMAC-SHA2-384, AES-GCM. |

- The crates' `fips` feature turns on `aws-lc-rs/fips`. With aws-lc-rs 1.19.0 that builds
  `aws-lc-fips-sys` 0.14.4, which bundles an AWS-LC FIPS **4.2.0** source snapshot (the "FIPS
  4.x" line; aws-lc-rs moved to it in 1.18.0).
- **Not confirmed:** that the exact 4.2.0 snapshot is the software version the two AWS-LC 4
  certificates name. The certificate pages were read for status and algorithm list only. Read
  the Security Policy of the certificate and compare versions before making any claim.
- Building needs CMake and Go. On the machine this was written on, both crates build and pass
  their full test suites with `--features fips`.

What a build with `fips` is: the server's v4 primitives are executed by the AWS-LC FIPS module
code, with its power-on self-tests and its approved DRBG.

What it is not:

- **Not a validation of this library or of your product.** A certificate covers the module, on
  the operating environments it lists, used as its Security Policy says. The code around it
  (this envelope, your application) is outside the boundary.
- **Not automatic "approved mode".** The certificate caveat reads "When operated in approved
  mode. When installed, initialized and configured as specified in Section 11.1 of the Security
  Policy." Your platform has to be a tested (or vendor-affirmed) operating environment, and you
  have to follow that policy.
- **Not a claim about the hybrid.** Each component is an approved algorithm in the module. The
  combination (`MLKEM1024-P384`, with SHA3-256 as combiner) is not a NIST-approved key
  establishment scheme as such; NIST's own guidance on hybrid key establishment (SP 800-56C
  and its successors) is the place to check whether a given combiner qualifies.
- **Not applicable to v3 or v2.** Those use libraries outside the module.

## 4. The browser layer: what it gives

When a primitive is "native", the arithmetic runs in the browser's own compiled cryptographic
library instead of in JavaScript. That gives constant-time implementations maintained by the
browser vendor, and keys that can be held as non-extractable handles.

It does not give a validated module in general. A browser's WebCrypto is backed by a validated
module only when that browser build and the operating system under it are themselves running
in a validated FIPS configuration (for example an enterprise OS in FIPS mode with a browser
built to use the system module). A web page cannot detect or verify that. `cryptoProviders()`
tells you native versus JavaScript, nothing more.

The page itself, including this library and the pinned identity key, is delivered over TLS by
the same server and is not inside any module.

## 5. What is not achieved, and what it would take

| Goal | Status | What it would take |
| ---- | ------ | ------------------ |
| Independent security audit | Not done | An external review. See `SECURITY-REVIEW.md`: the v4 code has had no review at all. |
| FIPS 140-3 validation of this library | Not sought | It contains no primitives of its own; the route is to use a validated module correctly, as section 3 describes, and to say so precisely. |
| Use in US National Security Systems (the scope of CNSA 2.0) | Not achieved | NSS product approval runs through NIAP (Common Criteria, against a protection profile) and, for commercial solutions, CSfC. That is an evaluation of a product by an accredited lab, not a property of an algorithm choice. |
| FedRAMP, CMMC, ISO 27001, SOC 2 and similar | Not applicable to a library | These assess an organisation and a system. Using validated cryptography is one control among many. |
| A standards-track key exchange | Not yet | Both hybrid KEMs used here are Internet-Drafts. |

## 6. What can and cannot be said

Accurate:

- "Uses the CNSA 2.0 algorithms and parameter sizes (ML-KEM-1024, ML-DSA-87, AES-256,
  SHA-384), each public-key algorithm combined with its P-384 counterpart."
- "On the server, the v4 cryptography runs in AWS-LC, a library with active FIPS 140-3
  certificates" and, only if you build with `fips`, confirmed the version match and follow the
  Security Policy: "in the AWS-LC FIPS module".
- "In browsers that provide them, the client uses the browser's native implementations."
- "Tested against the official IETF draft vectors and NIST ACVP sample vectors."

Not accurate, and not to be said:

- "CNSA 2.0 compliant", "NSA approved", "NSA grade", "approved for classified or national
  security use".
- "FIPS 140-3 validated" or "FIPS compliant" about this library or about a product, on the
  strength of this library.
- "Audited".
- "Quantum-proof".
