// SPDX-License-Identifier: Apache-2.0
//! The JSON a server's key endpoints return, in one place.
//!
//! Every Alterion backend exposes the same three routes, and the JavaScript clients parse one
//! shape. [`KeyEndpoints`] produces that shape so the hosts do not each rebuild it:
//!
//! | Route (by convention) | Method | Body |
//! |---|---|---|
//! | `GET /api/auth/public-key` | [`KeyEndpoints::static_key`] | `{ key_id, public_key, xwing_public_key, expiry, sig?, pq_sig? }` |
//! | `POST /api/ecdh/init` | [`KeyEndpoints::handshake`] | `{ handshake_id, public_key, xwing_public_key, expiry, sig?, pq_sig? }` |
//! | `GET /api/ecdh/identity` | [`KeyEndpoints::identity`] | `{ identity_key }` |
//!
//! `xwing_public_key` is the post-quantum hybrid key clients encrypt to. `pq_sig` is the hybrid
//! Ed25519 + ML-DSA-65 signature over it by the server identity, present whenever an identity
//! is loaded. `public_key` / `sig` are the X25519 half and its Ed25519-only signature, for
//! clients older than 2.0.
//!
//! ## What the identity endpoint is and is not
//!
//! `/api/ecdh/identity` hands out the PUBLIC identity key so an operator can copy it into a
//! client build. A client that fetches it from there at run time and trusts it has gained
//! nothing: whoever can substitute a served key can substitute this response too. The key is a
//! trust anchor only when it reaches the client by another road, such as a build-time constant.
use std::sync::Arc;
use tokio::sync::RwLock;
use serde_json::{json, Value};
use alterion_ecdh::{
    get_current_public_key_raw, get_current_public_key_signed, init_handshake_raw,
    init_handshake_signed, HandshakeStore, IdentityKey, KeyStore,
};

/// Shared handle for the key routes. Cheap to clone.
#[derive(Clone)]
pub struct KeyEndpoints {
    key_store:       Arc<RwLock<KeyStore>>,
    handshake_store: HandshakeStore,
    identity:        Option<Arc<IdentityKey>>,
}

impl KeyEndpoints {
    /// Loads the server identity from the secret store, generating it on first start
    /// ([`load_or_generate_identity`](crate::load_or_generate_identity)), and signs every
    /// served key with it.
    ///
    /// If the secret store is unavailable the server still starts and serves UNSIGNED keys,
    /// with an error in the log. Clients that verify signatures then refuse this server, which
    /// is the safe direction; clients that do not are unaffected.
    pub fn new(key_store: Arc<RwLock<KeyStore>>, handshake_store: HandshakeStore) -> Self {
        let identity = match crate::load_or_generate_identity() {
            Ok(id) => {
                tracing::info!(
                    identity_public_key = %id.public_key_b64(),
                    "alterion-encrypt: served keys are signed with the server identity"
                );
                Some(Arc::new(id))
            }
            Err(e) => {
                tracing::error!(
                    "alterion-encrypt: could not load or create the server identity key ({e}); \
                     served keys will be UNSIGNED. In a container, set ALTERION_PEPPER_DIR to a \
                     writable, durable directory."
                );
                None
            }
        };
        Self { key_store, handshake_store, identity }
    }

    /// Uses the given identity, or none. For hosts that manage the identity themselves.
    pub fn with_identity(
        key_store:       Arc<RwLock<KeyStore>>,
        handshake_store: HandshakeStore,
        identity:        Option<Arc<IdentityKey>>,
    ) -> Self {
        Self { key_store, handshake_store, identity }
    }

    /// Whether served keys carry signatures.
    pub fn is_signing(&self) -> bool { self.identity.is_some() }

    /// The current rotating key.
    pub async fn static_key(&self) -> Value {
        match &self.identity {
            Some(id) => {
                let k = get_current_public_key_signed(&self.key_store, id).await;
                json!({
                    "key_id": k.key_id, "public_key": k.public_key, "xwing_public_key": k.xwing_public_key,
                    "expiry": k.expiry, "sig": k.sig, "pq_sig": k.pq_sig,
                })
            }
            None => {
                let k = get_current_public_key_raw(&self.key_store).await;
                json!({
                    "key_id": k.key_id, "public_key": k.x25519_pk_b64(),
                    "xwing_public_key": k.xwing_pk_b64(), "expiry": k.expiry,
                })
            }
        }
    }

    /// A fresh single-use handshake key, or `None` when the handshake store is at capacity
    /// (answer 503 and let the client retry).
    pub fn handshake(&self) -> Option<Value> {
        match &self.identity {
            Some(id) => init_handshake_signed(&self.handshake_store, id).map(|k| json!({
                "handshake_id": k.key_id, "public_key": k.public_key, "xwing_public_key": k.xwing_public_key,
                "expiry": k.expiry, "sig": k.sig, "pq_sig": k.pq_sig,
            })),
            None => init_handshake_raw(&self.handshake_store).map(|k| json!({
                "handshake_id": k.key_id, "public_key": k.x25519_pk_b64(),
                "xwing_public_key": k.xwing_pk_b64(), "expiry": k.expiry,
            })),
        }
    }

    /// `{ "identity_key": base64 }`, or `null` when keys are unsigned. See the module docs for
    /// why a client must not treat this response as its trust anchor.
    pub fn identity(&self) -> Value {
        json!({ "identity_key": self.identity.as_ref().map(|id| id.public_key_b64()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alterion_ecdh::{init_handshake_store, init_key_store, verify_served_key};
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    fn b64(v: &Value) -> Vec<u8> { B64.decode(v.as_str().unwrap()).unwrap() }
    fn now() -> i64 { chrono::Utc::now().timestamp() }

    #[tokio::test]
    async fn signed_endpoints_verify_against_the_published_identity() {
        let id   = Arc::new(IdentityKey::generate());
        let keys = KeyEndpoints::with_identity(init_key_store(3600), init_handshake_store(), Some(id));
        let ipk  = b64(&keys.identity()["identity_key"]);

        let s = keys.static_key().await;
        assert!(verify_served_key(&ipk, &b64(&s["xwing_public_key"]), s["key_id"].as_str().unwrap(),
            s["expiry"].as_i64().unwrap(), &b64(&s["pq_sig"]), now()));

        let h = keys.handshake().unwrap();
        assert!(h["handshake_id"].as_str().unwrap().starts_with("hs_"));
        assert!(verify_served_key(&ipk, &b64(&h["xwing_public_key"]), h["handshake_id"].as_str().unwrap(),
            h["expiry"].as_i64().unwrap(), &b64(&h["pq_sig"]), now()));
    }

    #[tokio::test]
    async fn without_an_identity_keys_are_served_unsigned_and_say_so() {
        let keys = KeyEndpoints::with_identity(init_key_store(3600), init_handshake_store(), None);
        assert!(!keys.is_signing());
        assert!(keys.identity()["identity_key"].is_null());
        let h = keys.handshake().unwrap();
        assert!(h.get("pq_sig").is_none() && h.get("sig").is_none());
        assert_eq!(b64(&h["xwing_public_key"]).len(), alterion_ecdh::XWING_PK_LEN);
        let s = keys.static_key().await;
        assert!(s.get("pq_sig").is_none());
    }
}
