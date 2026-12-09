// SPDX-License-Identifier: Apache-2.0
//! Frozen vectors for the Alterion envelope itself (`vectors/alterion-v3.json`).
//!
//! The primitives are pinned to their standards elsewhere (alterion-ecdh `tests/kat.rs`). This
//! file pins what is specific to this protocol: the key schedule, the associated data layouts,
//! and complete sealed packets. An independent implementation that reproduces every value here
//! speaks the same wire format. The JavaScript package checks the same file.
//!
//! The shared secret, ciphertext and public key of the key exchange are the first official
//! X-Wing vector (draft-connolly-cfrg-xwing-kem-06), so the chain from a published KEM answer
//! to an opened packet has no private step.
//!
//! Normal runs only VERIFY the frozen file. To rewrite it after a deliberate format change:
//!
//! ```text
//!   ALTERION_REGEN_VECTORS=1 cargo test --test vectors
//! ```
//!
//! Sealing uses random nonces, so a regenerated file differs in every ciphertext; the derived
//! keys and associated data must not change unless the format did.

use alterion_encrypt::tools::crypt::aes_encrypt_aad;
use alterion_encrypt::tools::serializer::{
    build_signed_response_raw, build_stream_frame, compress, decode_request_payload,
    decode_response_packet, decode_stream_frame, derive_request_key, derive_response_key,
    derive_response_mac_key_v2, derive_wrap_key_v3, deserialize, kx_aad_v3, open_request_data,
    request_aad_v3, headers_aad_v3, open_request_headers, serialize, stream_frame_aad, unwrap_session_key, Request, ENVELOPE_V3,
    RESPONSE_AAD,
};
use alterion_encrypt::{verify_served_key, IdentityKey};
use serde_bytes::ByteBuf;
use serde_json::{json, Value};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/alterion-v3.json");

const KEY_ID:  &str = "kat-key-0001";
const TS:      i64  = 1_796_000_000;
const CTX:     &str = "POST /api/example";
/// 2100-01-01T00:00:00Z, so the frozen signature never expires under test.
const EXPIRY:  i64  = 4_102_444_800;
const ENC_KEY: [u8; 32] = [0x42; 32];
const HEADER_VALUE: &str = "Bearer kat-token-0001";

fn h(b: &[u8]) -> String { hex::encode(b) }
fn unhex(v: &Value) -> Vec<u8> { hex::decode(v.as_str().expect("hex string")).expect("hex") }
fn key32(v: &Value) -> [u8; 32] { unhex(v).try_into().expect("32 bytes") }

/// The first official X-Wing vector: (public key, ciphertext, shared secret).
fn xwing() -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let doc: Value = serde_json::from_str(include_str!("../vectors/xwing-draft06.json")).unwrap();
    let t = &doc["tests"][0];
    (unhex(&t["pk"]), unhex(&t["ct"]), key32(&t["ss"]))
}

fn payload() -> Value {
    json!({ "hello": "world", "n": 42, "list": [1, 2, 3] })
}

fn identity_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    seed.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
    seed
}

fn generate() -> Value {
    let (server_pk, kem_ct, shared) = xwing();
    let wrap_key = derive_wrap_key_v3(&shared, &kem_ct, &server_pk);

    let json_bytes = serde_json::to_vec(&payload()).unwrap();
    let msgpacked  = serialize(&ByteBuf::from(compress(&json_bytes).unwrap())).unwrap();
    let kx_aad     = kx_aad_v3(KEY_ID, &kem_ct, TS, CTX);
    let kx         = aes_encrypt_aad(&ENC_KEY, &wrap_key, &kx_aad).unwrap();
    let req_aad    = request_aad_v3(KEY_ID, &kem_ct, &kx, TS, CTX);
    let data       = aes_encrypt_aad(&msgpacked, &derive_request_key(&ENC_KEY), &req_aad).unwrap();
    let packet = serialize(&Request {
        data:      ByteBuf::from(data),
        kx:        ByteBuf::from(kx.clone()),
        client_pk: ByteBuf::new(),
        key_id:    KEY_ID.into(),
        ts:        TS,
        v:         ENVELOPE_V3,
        ctx:       CTX.into(),
        kem_ct:    ByteBuf::from(kem_ct.clone()),
        hdr:       ByteBuf::new(),
    }).unwrap();

    // The same packet again, carrying a sealed header block.
    let header_map: std::collections::BTreeMap<String, String> = [("authorization".to_owned(), HEADER_VALUE.to_owned())].into();
    let hdr_aad = headers_aad_v3(&kx);
    let hdr = aes_encrypt_aad(&serialize(&header_map).unwrap(), &derive_request_key(&ENC_KEY), &hdr_aad).unwrap();
    let data2 = aes_encrypt_aad(&msgpacked, &derive_request_key(&ENC_KEY), &req_aad).unwrap();
    let packet_with_headers = serialize(&Request {
        data:      ByteBuf::from(data2),
        kx:        ByteBuf::from(kx.clone()),
        client_pk: ByteBuf::new(),
        key_id:    KEY_ID.into(),
        ts:        TS,
        v:         ENVELOPE_V3,
        ctx:       CTX.into(),
        kem_ct:    ByteBuf::from(kem_ct.clone()),
        hdr:       ByteBuf::from(hdr),
    }).unwrap();

    let response = build_signed_response_raw(&json_bytes, &ENC_KEY).unwrap();
    let frames: Vec<Value> = [(1u64, "data: first\n\n", false), (2, "data: second\n\n", false), (3, "", true)]
        .into_iter()
        .map(|(seq, data, fin)| json!({
            "seq": seq, "data": data, "fin": fin,
            "aad": h(&stream_frame_aad(seq)),
            "frame": h(&build_stream_frame(seq, data, fin, &ENC_KEY, ENVELOPE_V3).unwrap()),
        }))
        .collect();

    let identity = IdentityKey::from_bytes(&identity_seed()).unwrap();
    let signature = identity.sign_served_key(&server_pk, KEY_ID, EXPIRY);

    json!({
        "description": "Frozen vectors for the Alterion v3 envelope. Hex is lowercase. See SPEC.md for every layout named here.",
        "key_exchange": {
            "note": "pk, ct and ss are test vector 1 of draft-connolly-cfrg-xwing-kem-06",
            "server_xwing_pk": h(&server_pk),
            "kem_ct": h(&kem_ct),
            "shared_secret": h(&shared),
            "wrap_key": h(wrap_key.as_ref()),
        },
        "key_schedule": {
            "enc_key": h(&ENC_KEY),
            "request_key": h(derive_request_key(&ENC_KEY).as_ref()),
            "response_key": h(derive_response_key(&ENC_KEY).as_ref()),
            "response_mac_key": h(derive_response_mac_key_v2(&ENC_KEY).as_ref()),
        },
        "request": {
            "key_id": KEY_ID, "ts": TS, "ctx": CTX,
            "kx": h(&kx),
            "kx_aad": h(&kx_aad),
            "request_aad": h(&req_aad),
            "payload": payload(),
            "packet": h(&packet),
        },
        "request_with_headers": {
            "note": "same key exchange and kx as request; adds the sealed header block (SPEC.md section 4.4)",
            "headers": { "authorization": HEADER_VALUE },
            "hdr_aad": h(&hdr_aad),
            "packet": h(&packet_with_headers),
        },
        "response": {
            "aad": h(RESPONSE_AAD),
            "payload": payload(),
            "packet": h(&response),
        },
        "stream": frames,
        "served_key": {
            "identity_seed": h(&identity_seed()),
            "identity_pk": h(&identity.public_key_bytes()),
            "xwing_pk_is": "key_exchange.server_xwing_pk",
            "key_id": KEY_ID,
            "expiry": EXPIRY,
            "message": h(&alterion_ecdh::served_key_message(&server_pk, KEY_ID, EXPIRY)),
            "signature": h(&signature),
        },
    })
}

fn frozen() -> Value {
    // Tests run in parallel; regenerate at most once per run so they all read one file.
    static REGEN: std::sync::Once = std::sync::Once::new();
    REGEN.call_once(|| {
        if std::env::var("ALTERION_REGEN_VECTORS").is_ok_and(|v| v == "1") {
            let text = serde_json::to_string_pretty(&generate()).unwrap();
            std::fs::write(FILE, text + "\n").expect("write vector file");
        }
    });
    let text = std::fs::read_to_string(FILE).expect("vectors/alterion-v3.json is missing; run with ALTERION_REGEN_VECTORS=1 once");
    serde_json::from_str(&text).expect("vector file is JSON")
}

#[test]
fn key_exchange_and_key_schedule_match_the_frozen_values() {
    let v = frozen();
    let (server_pk, kem_ct, shared) = xwing();
    assert_eq!(unhex(&v["key_exchange"]["server_xwing_pk"]), server_pk);
    assert_eq!(unhex(&v["key_exchange"]["kem_ct"]), kem_ct);
    assert_eq!(key32(&v["key_exchange"]["shared_secret"]), shared);
    assert_eq!(h(derive_wrap_key_v3(&shared, &kem_ct, &server_pk).as_ref()), v["key_exchange"]["wrap_key"]);

    let enc_key = key32(&v["key_schedule"]["enc_key"]);
    assert_eq!(h(derive_request_key(&enc_key).as_ref()), v["key_schedule"]["request_key"]);
    assert_eq!(h(derive_response_key(&enc_key).as_ref()), v["key_schedule"]["response_key"]);
    assert_eq!(h(derive_response_mac_key_v2(&enc_key).as_ref()), v["key_schedule"]["response_mac_key"]);
}

#[test]
fn associated_data_layouts_match_the_frozen_values() {
    let v = frozen();
    let r = &v["request"];
    let kem_ct = unhex(&v["key_exchange"]["kem_ct"]);
    let (key_id, ts, ctx) = (r["key_id"].as_str().unwrap(), r["ts"].as_i64().unwrap(), r["ctx"].as_str().unwrap());
    assert_eq!(h(&kx_aad_v3(key_id, &kem_ct, ts, ctx)), r["kx_aad"]);
    assert_eq!(h(&request_aad_v3(key_id, &kem_ct, &unhex(&r["kx"]), ts, ctx)), r["request_aad"]);
    assert_eq!(h(RESPONSE_AAD), v["response"]["aad"]);
    for f in v["stream"].as_array().unwrap() {
        assert_eq!(h(&stream_frame_aad(f["seq"].as_u64().unwrap())), f["aad"]);
    }
}

#[test]
fn the_frozen_request_packet_opens_and_a_changed_field_does_not() {
    let v = frozen();
    let wrap_key = key32(&v["key_exchange"]["wrap_key"]);
    let packet: Request = deserialize(&unhex(&v["request"]["packet"])).unwrap();
    assert_eq!(packet.v, ENVELOPE_V3);
    assert_eq!(packet.kem_ct.as_ref(), unhex(&v["key_exchange"]["kem_ct"]));

    let enc_key = unwrap_session_key(&packet, &wrap_key).unwrap();
    assert_eq!(h(enc_key.as_ref()), v["key_schedule"]["enc_key"]);
    let opened: Value = decode_request_payload(&open_request_data(&packet, &enc_key).unwrap()).unwrap();
    assert_eq!(opened, v["request"]["payload"]);

    // Every authenticated field: changing it must fail the unwrap or the body.
    let reopen = |edit: &dyn Fn(&mut Request)| {
        let mut p: Request = deserialize(&unhex(&v["request"]["packet"])).unwrap();
        edit(&mut p);
        unwrap_session_key(&p, &wrap_key).and_then(|k| open_request_data(&p, &k)).is_ok()
    };
    assert!(reopen(&|_| {}));
    assert!(!reopen(&|p| p.ts += 1), "ts is authenticated");
    assert!(!reopen(&|p| p.key_id.push('x')), "key_id is authenticated");
    assert!(!reopen(&|p| p.ctx = "POST /api/other".into()), "ctx is authenticated");
    assert!(!reopen(&|p| p.kem_ct[0] ^= 1), "kem_ct is authenticated");
    assert!(!reopen(&|p| { let n = p.data.len(); p.data[n - 1] ^= 1 }), "data is authenticated");
}

#[test]
fn the_frozen_sealed_headers_open_and_cannot_be_moved_or_changed() {
    let v = frozen();
    let wrap_key = key32(&v["key_exchange"]["wrap_key"]);
    let r = &v["request_with_headers"];
    let packet: Request = deserialize(&unhex(&r["packet"])).unwrap();
    assert_eq!(h(&headers_aad_v3(&packet.kx)), r["hdr_aad"]);
    let enc_key = unwrap_session_key(&packet, &wrap_key).unwrap();
    assert!(open_request_data(&packet, &enc_key).is_ok());
    let headers = open_request_headers(&packet, &enc_key).unwrap();
    assert_eq!(headers, vec![("authorization".to_owned(), r["headers"]["authorization"].as_str().unwrap().to_owned())]);

    // A changed block fails; so does the block under another packet's `kx`.
    let mut p: Request = deserialize(&unhex(&r["packet"])).unwrap();
    let n = p.hdr.len();
    p.hdr[n - 1] ^= 1;
    assert!(open_request_headers(&p, &enc_key).is_err());
    let mut p: Request = deserialize(&unhex(&r["packet"])).unwrap();
    p.kx[0] ^= 1;
    assert!(open_request_headers(&p, &enc_key).is_err());
    // A packet without the block has no headers, and that is not an error.
    let plain: Request = deserialize(&unhex(&v["request"]["packet"])).unwrap();
    assert!(open_request_headers(&plain, &enc_key).unwrap().is_empty());
}

#[test]
fn the_frozen_response_and_stream_frames_decode() {
    let v = frozen();
    let enc_key = key32(&v["key_schedule"]["enc_key"]);
    let reply: Value = decode_response_packet(&unhex(&v["response"]["packet"]), &enc_key).unwrap();
    assert_eq!(reply, v["response"]["payload"]);

    let frames = v["stream"].as_array().unwrap();
    assert!(frames.len() >= 3);
    for f in frames {
        let seq = f["seq"].as_u64().unwrap();
        let frame: Value = decode_stream_frame(&unhex(&f["frame"]), &enc_key, seq).unwrap();
        assert_eq!(frame["seq"], f["seq"]);
        assert_eq!(frame["data"], f["data"]);
        assert_eq!(frame["fin"].as_bool().unwrap_or(false), f["fin"].as_bool().unwrap());
        // A frame replayed under another sequence number is refused.
        assert!(decode_stream_frame::<Value>(&unhex(&f["frame"]), &enc_key, seq + 1).is_err());
    }
}

#[test]
fn the_frozen_served_key_signature_verifies_and_tampering_is_refused() {
    let v = frozen();
    let s = &v["served_key"];
    let xwing_pk = unhex(&v["key_exchange"]["server_xwing_pk"]);
    let identity = IdentityKey::from_bytes(&unhex(&s["identity_seed"]).try_into().unwrap()).unwrap();
    let identity_pk = unhex(&s["identity_pk"]);
    assert_eq!(identity.public_key_bytes(), identity_pk, "identity public key from seed");

    let (key_id, expiry) = (s["key_id"].as_str().unwrap(), s["expiry"].as_i64().unwrap());
    assert_eq!(h(&alterion_ecdh::served_key_message(&xwing_pk, key_id, expiry)), s["message"]);

    let sig = unhex(&s["signature"]);
    let now = 1_800_000_000;
    assert!(verify_served_key(&identity_pk, &xwing_pk, key_id, expiry, &sig, now));
    assert!(!verify_served_key(&identity_pk, &xwing_pk, "other-key", expiry, &sig, now));
    assert!(!verify_served_key(&identity_pk, &xwing_pk, key_id, expiry, &sig, expiry + 1), "expired");

    // Either half of the hybrid signature alone is not enough.
    let mut bad_ed = sig.clone();
    bad_ed[0] ^= 1;
    assert!(!verify_served_key(&identity_pk, &xwing_pk, key_id, expiry, &bad_ed, now));
    let mut bad_ml = sig.clone();
    bad_ml[100] ^= 1;
    assert!(!verify_served_key(&identity_pk, &xwing_pk, key_id, expiry, &bad_ml, now));
}
