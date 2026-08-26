# Changelog

All notable changes to `alterion-encrypt` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.8.0] - 2026-08-26

### Security

- **Response encryption now fails closed.** When `build_signed_response_raw` failed, the middleware
  returned the RAW response body. `RequestSessionKeys` being present means the client had already
  completed a handshake and sent an encrypted request, so this silently handed plaintext to a client
  that had proved it wanted end-to-end encryption, with no way for it to notice. It now returns 500
  and logs the cause.

### Added

- **Encrypted `text/event-stream` responses**, controlled by `Interceptor::encrypt_streams`
  (default `true`). The response envelope seals one complete body, which an event stream never
  becomes, so an encrypted request to a streaming endpoint previously buffered for the life of the
  stream and delivered nothing. Each chunk is now sealed on its own and emitted as one `data:` frame
  carrying base64 of an ordinary signed response packet, decoding to `{"seq": <u64>, "data": "..."}`
  through the existing `decode_response_packet`. Clients concatenate `data` across frames, so an
  event split across a chunk boundary survives. `seq` counts from 1 so a dropped or reordered frame
  is detectable. Clients that never handshook still receive ordinary plaintext SSE.
- `exempt_paths` accepts a `*` segment matching exactly one path segment, so a route carrying an id
  in the MIDDLE can be exempted without exempting its whole subtree.

### Fixed

- `repository` metadata pointed at GitHub; the project is hosted on GitLab.

### Testing

- End-to-end tests run against a real handshake rather than fixtures. Every single-bit flip across a
  valid packet, every truncation length, replay, a packet built for a foreign server key, and
  attacker-chosen ciphertext are all refused, and none degrade to plaintext.
- Streaming tests cover round-trip reassembly across a deliberately split event, tamper detection on
  a frame, and unencrypted clients still receiving plain SSE.

## [1.7.0] - 2026-08-26

### Added

- `Interceptor::exempt_paths`: request paths that bypass the middleware entirely, matched on segment
  boundaries. The middleware must read a whole request body before it can tell whether the body is
  an encrypted packet, which is incompatible with streaming and multipart. Without an exemption,
  mounting it on a scope that also carries a file upload rejects every upload over `max_body_bytes`
  with a 413, and raising that limit instead buffers the whole upload in memory.
- `Interceptor::require_encrypted`: refuses a non-empty body that is not a valid encrypted packet.
  Passthrough is what makes incremental adoption possible, but on its own it is only a capability:
  an attacker who strips the envelope is simply accepted, so encryption could never become a
  guarantee. Both new options default to off, so existing deployments are unaffected on upgrade.

### Security

Adversarial testing of the new controls found three bypasses, all fixed before release:

- `exempt_paths` matched as a raw string prefix, so exempting `/api/upload` also exempted
  `/api/uploadmanifest`, a different endpoint carrying different data. Now matched per segment.
- An empty string in `exempt_paths` disabled the middleware for an entire scope, since every path
  starts with `""`. Now ignored, and logged at mount time.
- A GET carrying a body never reached the enforcement branch, because GET is not treated as
  body-carrying by default, leaving any handler that reads a GET body outside the guarantee. An
  enforced scope now refuses it unless `allow_encrypted_get` is set.

### Documentation

- The README mount example used a struct literal that no longer compiles; it now uses
  `Interceptor::new_with_memory_replay`. Dependency and badge versions were stale at 1.3 and 1.4.1.

## [1.6.0] and earlier

See the commit history. This changelog starts at 1.7.0.

[1.8.0]: https://gitlab.com/Alterion-Software/alterion-encrypt/-/releases/v1.8.0
[1.7.0]: https://gitlab.com/Alterion-Software/alterion-encrypt/-/releases/v1.7.0
