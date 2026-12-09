// SPDX-License-Identifier: Apache-2.0
//! Randomised mutation testing of every parser an attacker can reach.
//!
//! Starts from the frozen, valid packets in `vectors/alterion-v3.json`, applies random edits
//! (byte flips, overwrites, insertions, deletions, truncation, duplication, splices of random
//! bytes) and checks two properties:
//!
//! 1. Nothing panics, whatever the bytes are.
//! 2. Nothing but the exact original is ever accepted.
//!
//! The random stream is seeded with a constant, so a failure reproduces. This is NOT
//! coverage-guided fuzzing: it explores near valid inputs, where authenticated-encryption bugs
//! live, but it cannot find its way through a parser the way a guided fuzzer can. The guided
//! harness is in `fuzz/` (see `fuzz/README.md`).
//!
//! `ALTERION_MUTATION_ROUNDS` overrides the number of rounds per target (default 20000).

use alterion_encrypt::tools::serializer::{
    decode_response_packet, decode_stream_frame, decompress, deserialize_packet,
    open_request_data, parse_packet, unwrap_session_key,
};
use alterion_encrypt::verify_served_key;
use serde_json::Value;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize { (self.next() % n.max(1) as u64) as usize }
    fn byte(&mut self) -> u8 { self.next() as u8 }
}

fn rounds() -> usize {
    std::env::var("ALTERION_MUTATION_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(20_000)
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/alterion-v3.json")).unwrap()
}
fn unhex(v: &Value) -> Vec<u8> { hex::decode(v.as_str().unwrap()).unwrap() }
fn key32(v: &Value) -> [u8; 32] { unhex(v).try_into().unwrap() }

/// One to four random edits. May return the input unchanged (a flip with mask 0 is excluded,
/// but an overwrite can write the byte that was already there).
fn mutate(rng: &mut Rng, original: &[u8]) -> Vec<u8> {
    let mut b = original.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(9) {
            0 if !b.is_empty() => { let i = rng.below(b.len()); b[i] ^= 1 << rng.below(8); }
            1 if !b.is_empty() => { let i = rng.below(b.len()); b[i] = rng.byte(); }
            2 => { let i = rng.below(b.len() + 1); b.insert(i, rng.byte()); }
            3 if !b.is_empty() => { let i = rng.below(b.len()); b.remove(i); }
            4 => { let n = rng.below(b.len() + 1); b.truncate(n); }
            5 if !b.is_empty() => {
                // duplicate a run in place
                let i = rng.below(b.len());
                let n = rng.below((b.len() - i).min(64)) + 1;
                let run = b[i..i + n].to_vec();
                b.splice(i..i, run);
            }
            6 if !b.is_empty() => {
                // overwrite a run with random bytes
                let i = rng.below(b.len());
                let n = rng.below((b.len() - i).min(32)) + 1;
                for x in &mut b[i..i + n] { *x = rng.byte(); }
            }
            7 if b.len() > 1 => {
                // swap two runs' worth of bytes
                let (i, j) = (rng.below(b.len()), rng.below(b.len()));
                b.swap(i, j);
            }
            _ => { let n = rng.below(24); for _ in 0..n { b.push(rng.byte()); } }
        }
    }
    b
}

#[test]
fn no_mutated_request_packet_is_ever_accepted() {
    let v = vectors();
    let original = unhex(&v["request"]["packet"]);
    let wrap_key = key32(&v["key_exchange"]["wrap_key"]);
    let open = |bytes: &[u8]| -> bool {
        // The full server-side parser, for panic-freedom. It also checks the timestamp window,
        // which the frozen packet (fixed `ts`) never passes, so acceptance is judged with the
        // same parser minus the window.
        let _ = deserialize_packet(bytes);
        let Ok(p) = parse_packet(bytes) else { return false };
        unwrap_session_key(&p, &wrap_key).and_then(|k| open_request_data(&p, &k)).is_ok()
    };
    assert!(open(&original), "the unmodified packet opens");

    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut changed, mut accepted) = (0usize, 0usize);
    for _ in 0..rounds() {
        let m = mutate(&mut rng, &original);
        if m == original { continue; }
        changed += 1;
        if open(&m) { accepted += 1; }
    }
    assert!(changed > rounds() / 2, "the mutator must actually change the input");
    assert_eq!(accepted, 0, "{accepted} of {changed} mutated packets were accepted");
}

/// Exhaustive, not sampled: every byte of the packet set to every other value. This is the
/// test that found the parser accepting a `str` type tag where `bin` is specified, and a signed
/// integer tag for `ts`: the same packet under different bytes.
#[test]
fn no_single_byte_change_to_a_request_packet_is_accepted() {
    let v = vectors();
    let original = unhex(&v["request"]["packet"]);
    let wrap_key = key32(&v["key_exchange"]["wrap_key"]);
    let mut accepted = Vec::new();
    for i in 0..original.len() {
        for value in 0..=255u8 {
            if value == original[i] { continue; }
            let mut m = original.clone();
            m[i] = value;
            let Ok(p) = parse_packet(&m) else { continue };
            if unwrap_session_key(&p, &wrap_key).and_then(|k| open_request_data(&p, &k)).is_ok() {
                accepted.push((i, original[i], value));
            }
        }
    }
    assert!(accepted.is_empty(), "accepted single-byte changes (offset, from, to): {accepted:02x?}");
}

/// The other encodings serde would take for the same packet are refused.
#[test]
fn non_canonical_encodings_of_a_valid_packet_are_refused() {
    use alterion_encrypt::tools::serializer::{serialize, Request};
    let v = vectors();
    let original = unhex(&v["request"]["packet"]);
    let p: Request = parse_packet(&original).unwrap();

    // Positional array in place of the map.
    let as_array = rmp_serde::to_vec(&(&p.data, &p.kx, &p.key_id, p.ts, p.v, &p.ctx, &p.kem_ct)).unwrap();
    assert!(parse_packet(&as_array).is_err(), "array form accepted");
    // One trailing byte.
    let mut trailing = original.clone();
    trailing.push(0xc0);
    assert!(parse_packet(&trailing).is_err(), "trailing byte accepted");
    // An unknown key, and a duplicated key.
    let mut value = rmpv::decode::read_value(&mut &original[..]).unwrap();
    if let rmpv::Value::Map(m) = &mut value {
        m.push((rmpv::Value::from("extra"), rmpv::Value::from(1)));
    }
    let mut extra = Vec::new();
    rmpv::encode::write_value(&mut extra, &value).unwrap();
    assert!(parse_packet(&extra).is_err(), "unknown key accepted");
    let mut value = rmpv::decode::read_value(&mut &original[..]).unwrap();
    if let rmpv::Value::Map(m) = &mut value {
        let first = m[0].clone();
        m.push(first);
    }
    let mut dup = Vec::new();
    rmpv::encode::write_value(&mut dup, &value).unwrap();
    assert!(parse_packet(&dup).is_err(), "duplicate key accepted");
    // The crate's own serialisation of the same packet is canonical.
    assert!(parse_packet(&serialize(&p).unwrap()).is_ok());
}

#[test]
fn no_mutated_response_or_stream_frame_is_ever_accepted() {
    let v = vectors();
    let enc_key = key32(&v["key_schedule"]["enc_key"]);
    let response = unhex(&v["response"]["packet"]);
    assert!(decode_response_packet::<Value>(&response, &enc_key).is_ok());
    let frame = unhex(&v["stream"][0]["frame"]);
    assert!(decode_stream_frame::<Value>(&frame, &enc_key, 1).is_ok());

    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let (mut changed, mut accepted) = (0usize, 0usize);
    for _ in 0..rounds() {
        let m = mutate(&mut rng, &response);
        if m != response {
            changed += 1;
            if decode_response_packet::<Value>(&m, &enc_key).is_ok() { accepted += 1; }
        }
        let m = mutate(&mut rng, &frame);
        if m != frame {
            changed += 1;
            // Under its own sequence number and under a neighbouring one.
            if decode_stream_frame::<Value>(&m, &enc_key, 1).is_ok() { accepted += 1; }
            if decode_stream_frame::<Value>(&m, &enc_key, 2).is_ok() { accepted += 1; }
        }
    }
    assert!(changed > rounds(), "the mutator must actually change the input");
    assert_eq!(accepted, 0, "{accepted} mutated responses or frames were accepted");
}

#[test]
fn random_bytes_never_panic_any_parser_and_never_exceed_the_decompression_limit() {
    let enc_key = [7u8; 32];
    let mut rng = Rng(0xA076_1D64_78BD_642F);
    const LIMIT: usize = 64 * 1024;
    for _ in 0..rounds() {
        let n = rng.below(600);
        let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        let _ = deserialize_packet(&bytes);
        let _ = parse_packet(&bytes);
        assert!(decode_response_packet::<Value>(&bytes, &enc_key).is_err());
        assert!(decode_stream_frame::<Value>(&bytes, &enc_key, 1).is_err());
        if let Ok(out) = decompress(&bytes, LIMIT) {
            assert!(out.len() <= LIMIT, "decompress returned {} bytes past a limit of {LIMIT}", out.len());
        }
    }
}

/// A compressed stream that expands far past the limit must be refused, not allocated.
#[test]
fn a_decompression_bomb_is_refused_at_the_limit() {
    use alterion_encrypt::tools::serializer::compress;
    let bomb = compress(&vec![0u8; 64 * 1024 * 1024]).unwrap();
    assert!(bomb.len() < 128 * 1024, "64 MiB of zeros compresses to {} bytes", bomb.len());
    assert!(decompress(&bomb, 1024 * 1024).is_err());
    assert_eq!(decompress(&bomb, 64 * 1024 * 1024).unwrap().len(), 64 * 1024 * 1024);
}

#[test]
fn no_mutated_served_key_signature_or_identity_verifies() {
    let v = vectors();
    let s = &v["served_key"];
    let xwing_pk = unhex(&v["key_exchange"]["server_xwing_pk"]);
    let identity_pk = unhex(&s["identity_pk"]);
    let sig = unhex(&s["signature"]);
    let (key_id, expiry) = (s["key_id"].as_str().unwrap(), s["expiry"].as_i64().unwrap());
    let now = 1_800_000_000;
    assert!(verify_served_key(&identity_pk, &xwing_pk, key_id, expiry, &sig, now));

    let mut rng = Rng(0xE703_7ED1_A0B4_28DB);
    let n = (rounds() / 10).max(500);
    let mut accepted = 0usize;
    for _ in 0..n {
        let m = mutate(&mut rng, &sig);
        if m != sig && verify_served_key(&identity_pk, &xwing_pk, key_id, expiry, &m, now) { accepted += 1; }
        let m = mutate(&mut rng, &identity_pk);
        if m != identity_pk && verify_served_key(&m, &xwing_pk, key_id, expiry, &sig, now) { accepted += 1; }
        let m = mutate(&mut rng, &xwing_pk);
        if m != xwing_pk && verify_served_key(&identity_pk, &m, key_id, expiry, &sig, now) { accepted += 1; }
        let m = String::from_utf8_lossy(&mutate(&mut rng, key_id.as_bytes())).into_owned();
        if m != key_id && verify_served_key(&identity_pk, &xwing_pk, &m, expiry, &sig, now) { accepted += 1; }
        let e = expiry ^ (1i64 << rng.below(40));
        if e >= now && verify_served_key(&identity_pk, &xwing_pk, key_id, e, &sig, now) { accepted += 1; }
    }
    assert_eq!(accepted, 0, "{accepted} forged served keys verified");
}
