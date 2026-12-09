// SPDX-License-Identifier: Apache-2.0
//! OS-keyring pepper store for the Argon2id password hasher.
//!
//! ## What is a pepper?
//! A pepper is a 32-byte random secret stored **outside** the database (in the OS keyring) and
//! mixed into the password hash via HMAC-SHA256 before Argon2id runs. If the database is
//! exfiltrated without the keyring, offline brute-force attacks are infeasible even for weak
//! passwords.
//!
//! ## Backends
//! - **Default (Linux)**: backed by the kernel keyring via [`keyutils`]. No D-Bus or Secret
//!   Service daemon required; works on any kernel ≥ 2.6.10.
//! - **Windows** (`features = ["win64"]`): backed by Windows Credential Manager via [`keyring`].
//! - **File** (set the `ALTERION_PEPPER_DIR` env var): reads/writes one file per key in that
//!   directory instead of the keyring. For containers, where the default Docker seccomp
//!   profile blocks the keyring syscalls (`keyctl`/`add_key`/`request_key`). Feed the
//!   directory from an out-of-band encrypted store (e.g. SOPS+age) unsealed to a tmpfs mount.
//!   When the env var is unset the keyring backend is used (unchanged default).
//!
//! ## Storage layout
//! | Key name | Value |
//! |----------|-------|
//! | `alterion_pepper_v1` | Lowercase hex of 32 random bytes |
//! | `alterion_pepper_v2` | … next version after rotation … |
//! | `alterion_pepper_current_v` | Version number of the active pepper (e.g. `"1"`) |
//!
//! ## Pepper rotation
//! Call [`rotate_pepper`] to generate a new pepper at `current_version + 1` and advance the
//! version pointer. Old pepper versions are **not deleted**: [`verify_password`](crate::tools::crypt::verify_password)
//! accepts a `pepper_version` argument so existing hashes remain verifiable indefinitely.
//! Re-hash on next successful login to migrate users to the new pepper.

use zeroize::Zeroizing;

const SERVICE:             &str = "alterion-enc-pipeline";
const PEPPER_KEY_PREFIX:   &str = "alterion_pepper_v";
const VERSION_POINTER_KEY: &str = "alterion_pepper_current_v";

#[derive(Debug, thiserror::Error)]
pub enum PstoreError {
    #[error("keystore error: {0}")]
    KeystoreError(String),
    #[error("invalid pepper encoding")]
    InvalidEncoding,
    #[error("invalid pepper length: expected 32 bytes")]
    InvalidLength,
}

// ── Linux kernel keyring backend (default) ──────────────────────────────────

#[cfg(not(feature = "win64"))]
fn keyring_get(key: &str) -> Result<Option<String>, PstoreError> {
    use keyutils::{Keyring, SpecialKeyring, keytypes::User};

    let ring = Keyring::attach_or_create(SpecialKeyring::User)
        .map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
    let desc = format!("{}:{}", SERVICE, key);

    match ring.search_for_key::<User, _, _>(desc.as_str(), None) {
        Ok(k) => {
            let bytes = k.read()
                .map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
            Ok(Some(String::from_utf8(bytes)
                .map_err(|_| PstoreError::InvalidEncoding)?))
        }
        Err(e) if e.0 == libc::ENOKEY => Ok(None),
        Err(e) => Err(PstoreError::KeystoreError(e.to_string())),
    }
}

#[cfg(not(feature = "win64"))]
fn keyring_set(key: &str, value: &str) -> Result<(), PstoreError> {
    use keyutils::{Keyring, SpecialKeyring, keytypes::User};

    let mut ring = Keyring::attach_or_create(SpecialKeyring::User)
        .map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
    let desc = format!("{}:{}", SERVICE, key);

    ring.add_key::<User, _, _>(desc.as_str(), value.as_bytes())
        .map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
    Ok(())
}

// ── Windows Credential Manager backend (feature = "win64") ──────────────────

#[cfg(feature = "win64")]
fn keyring_get(key: &str) -> Result<Option<String>, PstoreError> {
    use keyring::Entry;

    let entry = Entry::new(SERVICE, key)
        .map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
    match entry.get_password() {
        Ok(s)                        => Ok(Some(s)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e)                       => Err(PstoreError::KeystoreError(e.to_string())),
    }
}

#[cfg(feature = "win64")]
fn keyring_set(key: &str, value: &str) -> Result<(), PstoreError> {
    use keyring::Entry;

    Entry::new(SERVICE, key)
        .map_err(|e| PstoreError::KeystoreError(e.to_string()))?
        .set_password(value)
        .map_err(|e| PstoreError::KeystoreError(e.to_string()))
}

// ── File backend (containers: set ALTERION_PEPPER_DIR) ──────────────────────
//
// Docker's default seccomp profile blocks the kernel-keyring syscalls (keyctl/add_key/
// request_key), so in a container the pepper is read from files in `ALTERION_PEPPER_DIR`
// (one file per key name, lowercase-hex contents). The durable source is an out-of-band
// encrypted store (SOPS+age) unsealed to a tmpfs dir and bind-mounted read-only. When the
// env var is unset, the OS keyring backend above is used (unchanged default: the website
// and panel are unaffected).

const PEPPER_DIR_ENV: &str = "ALTERION_PEPPER_DIR";

fn file_get(dir: &str, key: &str) -> Result<Option<String>, PstoreError> {
    let path = std::path::Path::new(dir).join(key);
    match std::fs::read_to_string(&path) {
        Ok(s) => Ok(Some(s.trim().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(PstoreError::KeystoreError(e.to_string())),
    }
}

fn file_set(dir: &str, key: &str, value: &str) -> Result<(), PstoreError> {
    let path = std::path::Path::new(dir).join(key);
    // On a read-only mount this fails loudly, which is correct: a missing pepper must NOT
    // be silently regenerated (that's the bug that breaks every existing hash on restart).
    // Owner-only from the moment the file exists: these are long-lived secrets, and the
    // default mode would leave them readable by every local user.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path).map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
    std::io::Write::write_all(&mut file, value.as_bytes()).map_err(|e| PstoreError::KeystoreError(e.to_string()))
}

// ── Backend dispatch ─────────────────────────────────────────────────────────

fn store_get(key: &str) -> Result<Option<String>, PstoreError> {
    match std::env::var(PEPPER_DIR_ENV) {
        Ok(dir) if !dir.is_empty() => file_get(&dir, key),
        _ => keyring_get(key),
    }
}

fn store_set(key: &str, value: &str) -> Result<(), PstoreError> {
    match std::env::var(PEPPER_DIR_ENV) {
        Ok(dir) if !dir.is_empty() => file_set(&dir, key, value),
        _ => keyring_set(key, value),
    }
}

// ── Shared logic ─────────────────────────────────────────────────────────────

fn key_name(version: i32) -> String {
    format!("{}{}", PEPPER_KEY_PREFIX, version)
}

fn read_current_version() -> Result<i32, PstoreError> {
    match store_get(VERSION_POINTER_KEY)? {
        Some(s) => s.trim().parse::<i32>().map_err(|_| PstoreError::InvalidEncoding),
        None    => { set_current_version(1)?; Ok(1) }
    }
}

fn set_current_version(version: i32) -> Result<(), PstoreError> {
    store_set(VERSION_POINTER_KEY, &version.to_string())
}

/// Returns `(pepper_bytes, version)` for the currently active pepper, lazily creating v1 if none exists.
///
/// This is the function [`crate::tools::crypt::hash_password`] calls. The returned `version` must
/// be persisted alongside the password hash so the correct pepper can be fetched at verify time.
pub fn get_current_pepper() -> Result<(Zeroizing<[u8; 32]>, i32), PstoreError> {
    let version = read_current_version()?;
    get_pepper(version).map(|p| (p, version))
}

/// Retrieves the pepper at `version` from the keystore, generating and persisting it if absent.
///
/// Called by [`crate::tools::crypt::verify_password`] with the version stored at hash time.
/// Old versions are kept indefinitely: rotation does not delete them.
pub fn get_pepper(version: i32) -> Result<Zeroizing<[u8; 32]>, PstoreError> {
    match store_get(&key_name(version))? {
        Some(hex_str) => {
            let hex_str = Zeroizing::new(hex_str);
            let raw = Zeroizing::new(
                hex::decode(hex_str.as_bytes()).map_err(|_| PstoreError::InvalidEncoding)?
            );
            if raw.len() != 32 { return Err(PstoreError::InvalidLength); }
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&raw);
            Ok(out)
        }
        None => {
            let pepper = generate_pepper();
            store_set(&key_name(version), &Zeroizing::new(hex::encode(pepper.as_ref())))?;
            Ok(pepper)
        }
    }
}

fn generate_pepper() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(rand::random())
}

/// Rotates to a new pepper: generates 32 random bytes, stores them at `current_version + 1`,
/// advances the version pointer, and returns the new version number.
///
/// Existing hashes are **not invalidated**: they still reference their original version, which
/// remains in the keyring. To fully migrate, re-hash users' passwords on their next successful
/// login using [`crate::tools::crypt::hash_password`] (which will pick up the new active version).
pub fn rotate_pepper() -> Result<i32, PstoreError> {
    let current     = read_current_version()?;
    let new_version = current + 1;
    store_set(&key_name(new_version), &Zeroizing::new(hex::encode(generate_pepper().as_ref())))?;
    set_current_version(new_version)?;
    Ok(new_version)
}

// ── Server identity key ─────────────────────────────────────────────────────

const IDENTITY_KEY_NAME: &str = "alterion_identity_v1";

/// Loads the server's hybrid (Ed25519 + ML-DSA-65) identity key from the secret store, creating
/// and storing a fresh one the first time.
///
/// The identity signs every served public key, so clients that hold its public half can tell a
/// genuine key from a substituted one. It uses the same backend as the pepper: the kernel
/// keyring by default, Windows Credential Manager with `win64`, or one file in
/// `ALTERION_PEPPER_DIR` (named `alterion_identity_v1`, 128 hex characters).
///
/// The identity must OUTLIVE restarts: a client that pinned the public key refuses a server
/// that comes back with a different one. The kernel user keyring does not survive a reboot, so
/// a deployment that pins the key on clients should use the file backend, fed from the same
/// durable store as the pepper. On a read-only `ALTERION_PEPPER_DIR` without the file this
/// returns an error instead of running with an identity that would be gone on the next start.
///
/// A stored value that does not decode is an error, never a reason to regenerate.
pub fn load_or_generate_identity() -> Result<alterion_ecdh::IdentityKey, PstoreError> {
    load_or_generate_identity_with(store_get, store_set)
}

fn load_or_generate_identity_with(
    get: impl Fn(&str) -> Result<Option<String>, PstoreError>,
    set: impl Fn(&str, &str) -> Result<(), PstoreError>,
) -> Result<alterion_ecdh::IdentityKey, PstoreError> {
    use alterion_ecdh::{IdentityKey, IDENTITY_SEED_LEN};

    if let Some(stored) = get(IDENTITY_KEY_NAME)? {
        let stored = Zeroizing::new(stored);
        let bytes  = Zeroizing::new(hex::decode(stored.trim()).map_err(|_| PstoreError::InvalidEncoding)?);
        let seed: &[u8; IDENTITY_SEED_LEN] = bytes.as_slice().try_into().map_err(|_| PstoreError::InvalidLength)?;
        return IdentityKey::from_bytes(seed).map_err(|_| PstoreError::InvalidEncoding);
    }

    let identity = IdentityKey::generate();
    set(IDENTITY_KEY_NAME, &Zeroizing::new(hex::encode(identity.to_bytes().as_ref())))?;
    tracing::info!(
        identity_public_key = %identity.public_key_b64(),
        "alterion-encrypt: generated a new server identity key; give this public key to clients that verify served keys"
    );
    Ok(identity)
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    /// Drives the file backend directly, so the process-wide `ALTERION_PEPPER_DIR` that the
    /// pepper tests depend on is never touched.
    #[test]
    fn the_identity_is_created_once_then_reloaded_and_a_corrupt_one_is_not_replaced() {
        let dir = std::env::temp_dir().join(format!("alterion-identity-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let load_or_generate_identity = || load_or_generate_identity_with(|k| file_get(d, k), |k, v| file_set(d, k, v));

        let first  = load_or_generate_identity().unwrap();
        let second = load_or_generate_identity().unwrap();
        assert_eq!(first.public_key_bytes(), second.public_key_bytes());
        let stored = std::fs::read_to_string(dir.join(IDENTITY_KEY_NAME)).unwrap();
        assert_eq!(stored.trim().len(), 128);

        std::fs::write(dir.join(IDENTITY_KEY_NAME), "not hex").unwrap();
        assert!(matches!(load_or_generate_identity(), Err(PstoreError::InvalidEncoding)));
        std::fs::write(dir.join(IDENTITY_KEY_NAME), "abcd").unwrap();
        assert!(matches!(load_or_generate_identity(), Err(PstoreError::InvalidLength)));
        assert_eq!(std::fs::read_to_string(dir.join(IDENTITY_KEY_NAME)).unwrap(), "abcd", "a corrupt identity was overwritten");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(IDENTITY_KEY_NAME)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the identity file is readable by other users");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
