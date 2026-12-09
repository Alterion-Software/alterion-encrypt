# Test vectors

| File | Made by | Contents |
| ---- | ------- | -------- |
| `xwing-draft06.json` | draft-connolly-cfrg-xwing-kem-06, Appendix C (published) | The three official X-Wing vectors |
| `mlkem1024-p384-draft04.json` | draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.3 (published; one added field, see the `alterion-ecdh` vectors README) | The ten official `MLKEM1024-P384` vectors |
| `alterion-v4.json` | this crate, `tests/v4.rs` | Frozen values for envelope v4 (the CNSA 2.0 parameter profile): the same items as the v3 file, starting from the first official `MLKEM1024-P384` vector. Regenerate with `ALTERION_REGEN_VECTORS=1 cargo test --test v4` |
| `alterion-v3.json` | this crate, `tests/vectors.rs` | Frozen values for the Alterion envelope: wrap key, key schedule, associated data, a sealed request, the same request with a sealed header block, a sealed response, stream frames, a signed served key |

`alterion-v3.json` starts from the first official X-Wing vector (its public key, ciphertext and
shared secret), so every later value follows from a published answer. `SPEC.md` defines each
layout the file names.

The primitive vectors (NIST ACVP for ML-KEM-768 and ML-DSA-65) live in the `alterion-ecdh` crate,
which owns those calls. The `alterion-encrypt` npm package carries a copy of all four files and
checks them with its own code.

## Checking

```text
cargo test --test vectors
```

## Regenerating

Only after a deliberate change to the wire format:

```text
ALTERION_REGEN_VECTORS=1 cargo test --test vectors
```

Sealing uses random nonces, so every ciphertext in the file changes on regeneration. The derived
keys and associated data must stay the same unless the format changed. Copy the new file to the
npm package (`test/vectors/`) and run its tests.

## Using these to check another implementation

1. Derive `wrap_key` from `key_exchange` (`SPEC.md` section 4.1, step 4) and compare.
2. Derive the three keys in `key_schedule` from `enc_key` and compare.
3. Build `kx_aad` and `request_aad` from the fields of `request` and compare.
4. Decode `request.packet`, open `kx` with `wrap_key`, open `data`, and compare with
   `request.payload`.
5. Open `response.packet` and each `stream[].frame` with `enc_key`.
6. Build `served_key.message`, then verify `served_key.signature` under `served_key.identity_pk`.
