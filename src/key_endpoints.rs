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
    HandshakeStore, IdentityKey, KeyStore,
};

/// Shared handle for the key routes. Cheap to clone.
#[derive(Clone)]
pub struct KeyEndpoints {
    key_store:       Arc<RwLock<KeyStore>>,
    handshake_store: HandshakeStore,
    identity:        Option<Arc<IdentityKey>>,
    /// The envelope v4 identity (ECDSA P-384 + ML-DSA-87). Signs the `MLKEM1024-P384` key.
    cnsa_identity:   Option<Arc<alterion_ecdh::CnsaIdentityKey>>,
    limiter:         Arc<crate::ratelimit::ClientLimiter>,
}

/// Why [`KeyEndpoints::handshake_for`] gave no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRefused {
    /// This client is over its per-minute limit. Answer 429.
    RateLimited,
    /// The pending-handshake table is full, or key generation failed. Answer 503.
    AtCapacity,
}

impl KeyEndpoints {
    /// Loads the server identity from the secret store, generating it on first start
    /// ([`load_or_generate_identity`](crate::load_or_generate_identity)), and signs every
    /// served key with it.
    ///
    /// # Panics
    ///
    /// If the identity cannot be loaded or created. This is deliberate. The identity is the
    /// root of trust, and the alternative, starting anyway and serving unsigned keys, turns a
    /// full disk, a wrong environment variable or a damaged file into a silent downgrade: the
    /// server looks healthy while every client that does not insist on a signature accepts
    /// whatever key the network hands it. A server that cannot sign should not start. Use
    /// [`try_new`](Self::try_new) to handle the error yourself, or [`unsigned`](Self::unsigned)
    /// to run without an identity on purpose.
    pub fn new(key_store: Arc<RwLock<KeyStore>>, handshake_store: HandshakeStore) -> Self {
        match Self::try_new(key_store, handshake_store) {
            Ok(keys) => keys,
            Err(e) => panic!(
                "alterion-encrypt: could not load or create the server identity key ({e}). \
                 Refusing to start and serve unsigned keys. Check the secret store \
                 (ALTERION_PEPPER_DIR must be a writable, durable directory when set), or call \
                 KeyEndpoints::unsigned to run without an identity deliberately."
            ),
        }
    }

    /// [`new`](Self::new), returning the error instead of panicking.
    pub fn try_new(
        key_store: Arc<RwLock<KeyStore>>,
        handshake_store: HandshakeStore,
    ) -> Result<Self, crate::tools::helper::pstore::PstoreError> {
        let id = crate::load_or_generate_identity()?;
        tracing::info!(
            identity_public_key = %id.public_key_b64(),
            "alterion-encrypt: served keys are signed with the server identity"
        );
        let cnsa = crate::tools::helper::pstore::load_or_generate_cnsa_identity()?;
        tracing::info!(
            cnsa_identity_public_key = %cnsa.public_key_b64(),
            "alterion-encrypt: served v4 keys are signed with the CNSA profile identity"
        );
        Ok(Self::with_identities(key_store, handshake_store, Some(Arc::new(id)), Some(Arc::new(cnsa))))
    }

    /// Serves UNSIGNED keys, on purpose. An unsigned key protects against a passive recorder
    /// only: anyone who can alter traffic can substitute their own key. For development, or for
    /// a deployment whose clients authenticate the server some other way.
    pub fn unsigned(key_store: Arc<RwLock<KeyStore>>, handshake_store: HandshakeStore) -> Self {
        tracing::warn!("alterion-encrypt: served keys are UNSIGNED by configuration");
        Self::with_identity(key_store, handshake_store, None)
    }

    /// Uses the given identity, or none. For hosts that manage the identity themselves.
    pub fn with_identity(
        key_store:       Arc<RwLock<KeyStore>>,
        handshake_store: HandshakeStore,
        identity:        Option<Arc<IdentityKey>>,
    ) -> Self {
        Self { key_store, handshake_store, identity, cnsa_identity: None, limiter: Arc::new(crate::ratelimit::ClientLimiter::new(crate::ratelimit::DEFAULT_HANDSHAKES_PER_MINUTE)) }
    }

    /// Uses the given identities, or none, for the v3 keys and the v4 keys respectively.
    pub fn with_identities(
        key_store:       Arc<RwLock<KeyStore>>,
        handshake_store: HandshakeStore,
        identity:        Option<Arc<IdentityKey>>,
        cnsa_identity:   Option<Arc<alterion_ecdh::CnsaIdentityKey>>,
    ) -> Self {
        let mut keys = Self::with_identity(key_store, handshake_store, identity);
        keys.cnsa_identity = cnsa_identity;
        keys
    }

    /// Sets how many handshakes one client may start per minute through
    /// [`handshake_for`](Self::handshake_for). Default:
    /// [`DEFAULT_HANDSHAKES_PER_MINUTE`](crate::ratelimit::DEFAULT_HANDSHAKES_PER_MINUTE).
    /// `0` disables the limit. Call before cloning: clones made earlier keep the old limiter.
    pub fn with_handshake_limit(mut self, per_client_per_minute: u32) -> Self {
        self.limiter = Arc::new(crate::ratelimit::ClientLimiter::new(per_client_per_minute));
        self
    }

    /// Whether served keys carry signatures.
    pub fn is_signing(&self) -> bool { self.identity.is_some() }

    /// The JSON of one served key: the v3 fields (`xwing_public_key`, `pq_sig`, and the X25519
    /// fields for v2 clients) and the v4 fields (`cnsa_public_key`, `kind`, `issued_at`,
    /// `cnsa_sig`), under `id_field`. Signature fields are present only when the matching
    /// identity is loaded.
    fn reply(&self, id_field: &str, k: alterion_ecdh::ServedKey, v3: Option<alterion_ecdh::SignedServedKey>) -> Value {
        let mut out = match v3 {
            Some(s) => json!({
                "public_key": s.public_key, "xwing_public_key": s.xwing_public_key,
                "expiry": s.expiry, "sig": s.sig, "pq_sig": s.pq_sig,
            }),
            None => json!({
                "public_key": k.x25519_pk_b64(), "xwing_public_key": k.xwing_pk_b64(), "expiry": k.expiry,
            }),
        };
        out[id_field] = json!(k.key_id);
        out["kind"] = json!(match alterion_ecdh::key_kind(&k.key_id) {
            alterion_ecdh::KeyKind::Static => "static",
            alterion_ecdh::KeyKind::Handshake => "handshake",
        });
        match &self.cnsa_identity {
            Some(id) => {
                let s = id.sign_served(&k);
                out["cnsa_public_key"] = json!(s.cnsa_public_key);
                out["issued_at"] = json!(s.issued_at);
                out["cnsa_sig"] = json!(s.cnsa_sig);
            }
            None => out["cnsa_public_key"] = json!(k.cnsa_pk_b64()),
        }
        out
    }

    /// The current rotating key.
    pub async fn static_key(&self) -> Value {
        let k = get_current_public_key_raw(&self.key_store).await;
        let v3 = match &self.identity {
            Some(id) => {
                // Cached per rotation. If a rotation landed between the two reads, sign the
                // record we are actually serving.
                let s = get_current_public_key_signed(&self.key_store, id).await;
                Some(if s.key_id == k.key_id { s } else { alterion_ecdh::sign_served_record(id, k.clone()) })
            }
            None => None,
        };
        self.reply("key_id", k, v3)
    }

    /// A fresh single-use handshake key, or `None` when the handshake store is at capacity
    /// (answer 503 and let the client retry).
    ///
    /// NOT rate limited. Each call costs an ML-KEM key generation and two signatures and takes
    /// one of a global pool of slots, so on a public endpoint use
    /// [`handshake_for`](Self::handshake_for) instead.
    pub fn handshake(&self) -> Option<Value> {
        let k = init_handshake_raw(&self.handshake_store)?;
        let v3 = self.identity.as_ref().map(|id| alterion_ecdh::sign_served_record(id, k.clone()));
        Some(self.reply("handshake_id", k, v3))
    }

    /// A fresh single-use handshake key for `client`, subject to the per-client limit.
    ///
    /// Use this, not [`handshake`](Self::handshake), on any endpoint the public can reach.
    /// `client` identifies who is asking: build it with
    /// [`client_key`](crate::ratelimit::client_key) from the REAL client address (see that
    /// function for what "real" means behind a proxy). The check runs before any key is
    /// generated, so a refused request costs a hash lookup.
    pub fn handshake_for(&self, client: &str) -> Result<Value, HandshakeRefused> {
        if !self.limiter.allow(client) {
            return Err(HandshakeRefused::RateLimited);
        }
        self.handshake().ok_or(HandshakeRefused::AtCapacity)
    }

    /// `{ "identity_key": base64 }`, or `null` when keys are unsigned. See the module docs for
    /// why a client must not treat this response as its trust anchor.
    pub fn identity(&self) -> Value {
        json!({
            "identity_key": self.identity.as_ref().map(|id| id.public_key_b64()),
            "cnsa_identity_key": self.cnsa_identity.as_ref().map(|id| id.public_key_b64()),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn handshake_for_enforces_the_per_client_limit_before_generating_a_key() {
        let hs = alterion_ecdh::init_handshake_store();
        let keys = KeyEndpoints::with_identity(alterion_ecdh::init_key_store(3600), hs, None).with_handshake_limit(3);
        for _ in 0..3 {
            assert!(keys.handshake_for("203.0.113.9").is_ok());
        }
        assert_eq!(keys.handshake_for("203.0.113.9").unwrap_err(), HandshakeRefused::RateLimited);
        assert!(keys.handshake_for("203.0.113.10").is_ok(), "another client is unaffected");
    }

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
