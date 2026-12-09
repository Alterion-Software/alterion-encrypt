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

/// Opens a secret file for reading without following a symlink, and refuses one that anyone
/// but its owner can read or write, or that another user owns. A secret that other local users
/// can read is not a secret, and one they can write is not ours.
#[cfg(unix)]
fn open_secret(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let meta = file.metadata()?;
    let refuse = |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("{}: {why}", path.display()));
    if !meta.is_file() {
        return Err(refuse("not a regular file"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(refuse("readable or writable by group or others; run chmod 600 on it"));
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if meta.uid() != me && meta.uid() != 0 {
        return Err(refuse("owned by another user"));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_secret(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

fn file_get(dir: &str, key: &str) -> Result<Option<String>, PstoreError> {
    use std::io::Read;
    let path = std::path::Path::new(dir).join(key);
    let mut file = match open_secret(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A dangling symlink also reports NotFound on some paths; it must not read as
            // "absent", or the next write would go through it to wherever it points.
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(PstoreError::KeystoreError(format!("{}: is a symlink", path.display())));
            }
            return Ok(None);
        }
        Err(e) => return Err(PstoreError::KeystoreError(e.to_string())),
    };
    // Read into a buffer that is wiped, and trim without making a second copy.
    let mut raw = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw).map_err(|e| PstoreError::KeystoreError(e.to_string()))?;
    let text = std::str::from_utf8(&raw).map_err(|_| PstoreError::InvalidEncoding)?;
    Ok(Some(text.trim().to_string()))
}

/// Writes `value` to a new file and puts it in place only if nothing is there yet.
///
/// Returns `Ok(false)` when the name already exists: someone else created it first, and the
/// caller must read THEIR value instead of keeping its own. That is what makes concurrent first
/// starts (several workers, several replicas on one directory) agree on a single secret.
///
/// The content is complete and flushed to disk before the name appears, so a crash cannot leave
/// an empty or half-written secret behind, and the file is owner-only from creation.
fn file_create_new(dir: &str, key: &str, value: &str) -> Result<bool, PstoreError> {
    use std::io::Write;
    let err = |e: std::io::Error| PstoreError::KeystoreError(e.to_string());
    let dir_path = std::path::Path::new(dir);
    let path = dir_path.join(key);
    let tmp = dir_path.join(format!(".{key}.{}.tmp", uuid::Uuid::new_v4()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let result = (|| {
        let mut file = opts.open(&tmp).map_err(err)?;
        file.write_all(value.as_bytes()).map_err(err)?;
        file.sync_all().map_err(err)?;
        drop(file);
        // A hard link fails if the name exists, which a rename would silently replace.
        match std::fs::hard_link(&tmp, &path) {
            Ok(()) => {
                if let Ok(d) = std::fs::File::open(dir_path) {
                    let _ = d.sync_all();
                }
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(err(e)),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Replaces a value that is allowed to change (the pepper version pointer), atomically.
fn file_set(dir: &str, key: &str, value: &str) -> Result<(), PstoreError> {
    use std::io::Write;
    let err = |e: std::io::Error| PstoreError::KeystoreError(e.to_string());
    let dir_path = std::path::Path::new(dir);
    let tmp = dir_path.join(format!(".{key}.{}.tmp", uuid::Uuid::new_v4()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let result = (|| {
        let mut file = opts.open(&tmp).map_err(err)?;
        file.write_all(value.as_bytes()).map_err(err)?;
        file.sync_all().map_err(err)?;
        std::fs::rename(&tmp, dir_path.join(key)).map_err(err)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

// ── Backend dispatch ─────────────────────────────────────────────────────────

fn store_get(key: &str) -> Result<Option<String>, PstoreError> {
    match std::env::var(PEPPER_DIR_ENV) {
        Ok(dir) if !dir.is_empty() => file_get(&dir, key),
        _ => keyring_get(key),
    }
}

/// Stores `value` under `key` only if `key` is not there yet. `Ok(false)` means it already was.
///
/// The file backend does this atomically across processes. The keyring backends have no
/// create-if-absent call, so there it is atomic within this process only (see [`INIT_LOCK`]);
/// two separate processes starting at the same instant on an empty keyring can still differ.
fn store_create_new(key: &str, value: &str) -> Result<bool, PstoreError> {
    match std::env::var(PEPPER_DIR_ENV) {
        Ok(dir) if !dir.is_empty() => file_create_new(&dir, key, value),
        _ => {
            if keyring_get(key)?.is_some() {
                return Ok(false);
            }
            keyring_set(key, value).map(|()| true)
        }
    }
}

/// Serialises every "read, and create if absent" in this process. Actix builds application
/// state once per worker thread, so without this each worker that found the store empty
/// generated its own secret.
static INIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
            let _guard = INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let pepper = generate_pepper();
            if store_create_new(&key_name(version), &Zeroizing::new(hex::encode(pepper.as_ref())))? {
                tracing::warn!(version, "alterion-encrypt: no pepper was stored for this version; generated a new one");
                return Ok(pepper);
            }
            // Someone else stored one between our read and our write: theirs is the pepper.
            drop(_guard);
            get_pepper(version)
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
    let volatile = !matches!(std::env::var(PEPPER_DIR_ENV), Ok(dir) if !dir.is_empty());
    load_or_generate_identity_with(store_get, store_create_new, volatile)
}

fn decode_identity(stored: String) -> Result<alterion_ecdh::IdentityKey, PstoreError> {
    use alterion_ecdh::{IdentityKey, IDENTITY_SEED_LEN};
    let stored = Zeroizing::new(stored);
    let bytes  = Zeroizing::new(hex::decode(stored.trim()).map_err(|_| PstoreError::InvalidEncoding)?);
    let seed: &[u8; IDENTITY_SEED_LEN] = bytes.as_slice().try_into().map_err(|_| PstoreError::InvalidLength)?;
    IdentityKey::from_bytes(seed).map_err(|_| PstoreError::InvalidEncoding)
}

fn load_or_generate_identity_with(
    get:        impl Fn(&str) -> Result<Option<String>, PstoreError>,
    create_new: impl Fn(&str, &str) -> Result<bool, PstoreError>,
    volatile:   bool,
) -> Result<alterion_ecdh::IdentityKey, PstoreError> {
    use alterion_ecdh::IdentityKey;

    // One at a time within the process: every worker thread calls this at startup.
    let _guard = INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    if let Some(stored) = get(IDENTITY_KEY_NAME)? {
        return decode_identity(stored);
    }

    let identity = IdentityKey::generate();
    if !create_new(IDENTITY_KEY_NAME, &Zeroizing::new(hex::encode(identity.to_bytes().as_ref())))? {
        // Another process created it between our read and our write. Its identity is the
        // identity; ours is discarded, never used and never logged.
        return decode_identity(get(IDENTITY_KEY_NAME)?.ok_or(PstoreError::InvalidEncoding)?);
    }
    // WARN, not INFO: on a server that has run before, this line means every client that
    // pinned the old identity will now refuse this server.
    tracing::warn!(
        identity_public_key = %identity.public_key_b64(),
        "alterion-encrypt: no server identity was stored, so a NEW one was generated. Clients that pinned a previous identity will refuse this server. Pin this public key in clients."
    );
    if volatile {
        tracing::warn!(
            "alterion-encrypt: the identity is in the OS keyring, which does not survive a reboot. \
             After a reboot a different identity will be generated and pinned clients will refuse \
             the server. Set ALTERION_PEPPER_DIR to a durable directory to keep it in a file."
        );
    }
    Ok(identity)
}

const CNSA_IDENTITY_KEY_NAME: &str = "alterion_identity_v2";

/// Loads the server's envelope v4 identity (ECDSA P-384 + ML-DSA-87) from the secret store,
/// creating and storing a fresh one the first time.
///
/// It is a separate secret from the v3 identity (`alterion_identity_v1`), stored under the
/// name `alterion_identity_v2` (160 hex characters) by the same backend and with the same
/// rules as [`load_or_generate_identity`]: exclusive creation, no symlinks, owner-only file,
/// and a stored value that does not decode is an error, never a reason to regenerate.
pub fn load_or_generate_cnsa_identity() -> Result<alterion_ecdh::CnsaIdentityKey, PstoreError> {
    let volatile = !matches!(std::env::var(PEPPER_DIR_ENV), Ok(dir) if !dir.is_empty());
    load_or_generate_cnsa_identity_with(store_get, store_create_new, volatile)
}

fn decode_cnsa_identity(stored: String) -> Result<alterion_ecdh::CnsaIdentityKey, PstoreError> {
    use alterion_ecdh::{CnsaIdentityKey, CNSA_IDENTITY_SEED_LEN};
    let stored = Zeroizing::new(stored);
    let bytes  = Zeroizing::new(hex::decode(stored.trim()).map_err(|_| PstoreError::InvalidEncoding)?);
    let seed: &[u8; CNSA_IDENTITY_SEED_LEN] = bytes.as_slice().try_into().map_err(|_| PstoreError::InvalidLength)?;
    CnsaIdentityKey::from_bytes(seed).map_err(|_| PstoreError::InvalidEncoding)
}

fn load_or_generate_cnsa_identity_with(
    get:        impl Fn(&str) -> Result<Option<String>, PstoreError>,
    create_new: impl Fn(&str, &str) -> Result<bool, PstoreError>,
    volatile:   bool,
) -> Result<alterion_ecdh::CnsaIdentityKey, PstoreError> {
    let _guard = INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(stored) = get(CNSA_IDENTITY_KEY_NAME)? {
        return decode_cnsa_identity(stored);
    }
    let identity = alterion_ecdh::CnsaIdentityKey::generate();
    if !create_new(CNSA_IDENTITY_KEY_NAME, &Zeroizing::new(hex::encode(identity.to_bytes().as_ref())))? {
        return decode_cnsa_identity(get(CNSA_IDENTITY_KEY_NAME)?.ok_or(PstoreError::InvalidEncoding)?);
    }
    tracing::warn!(
        cnsa_identity_public_key = %identity.public_key_b64(),
        "alterion-encrypt: no v4 (CNSA profile) server identity was stored, so a NEW one was generated. Clients that pinned a previous v4 identity will refuse this server. Pin this public key in clients."
    );
    if volatile {
        tracing::warn!(
            "alterion-encrypt: the v4 identity is in the OS keyring, which does not survive a reboot. \
             Set ALTERION_PEPPER_DIR to a durable directory to keep it in a file."
        );
    }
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
        let load_or_generate_identity = || load_or_generate_identity_with(|k| file_get(d, k), |k, v| file_create_new(d, k, v), false);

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

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("alterion-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Review 2026-12-09, KE-2: sixteen threads starting on an empty store used to end up with
    /// up to sixteen identities. Across threads the process lock serialises them; the second
    /// half of the test takes the lock away to show the file creation alone is exclusive, which
    /// is what separate processes rely on.
    #[test]
    fn concurrent_first_starts_agree_on_one_identity() {
        let dir = temp_dir("identity-race");
        let d = dir.to_str().unwrap().to_string();
        let keys: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| {
                    load_or_generate_identity_with(|k| file_get(&d, k), |k, v| file_create_new(&d, k, v), false)
                        .expect("every starter gets an identity")
                        .public_key_bytes()
                }))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(keys.windows(2).all(|w| w[0] == w[1]), "starters disagree on the identity");

        // No lock: sixteen racing exclusive creates, exactly one wins, and the file holds the
        // winner's complete value.
        let dir2 = temp_dir("identity-race-nolock");
        let d2 = dir2.to_str().unwrap().to_string();
        let wins: Vec<(bool, String)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|i| { let d2 = &d2; scope.spawn(move || {
                    let value = format!("{i:0>128}");
                    (file_create_new(d2, "racer", &value).unwrap(), value)
                }) })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let winners: Vec<_> = wins.iter().filter(|(won, _)| *won).collect();
        assert_eq!(winners.len(), 1, "exactly one exclusive create must succeed");
        assert_eq!(file_get(&d2, "racer").unwrap().unwrap(), winners[0].1);
        assert!(std::fs::read_dir(&dir2).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")), "temp files left behind");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// Review 2026-12-09, KE-6.
    #[cfg(unix)]
    #[test]
    fn a_symlink_or_a_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("identity-perms");
        let d = dir.to_str().unwrap();

        // A dangling symlink at the name: not "absent", and nothing is written through it.
        let target = dir.join("elsewhere");
        std::os::unix::fs::symlink(&target, dir.join(IDENTITY_KEY_NAME)).unwrap();
        assert!(file_get(d, IDENTITY_KEY_NAME).is_err(), "a dangling symlink read as absent");
        assert!(!file_create_new(d, IDENTITY_KEY_NAME, "aa").unwrap(), "created through a symlink");
        assert!(!target.exists(), "the secret was written to the symlink target");
        assert!(load_or_generate_identity_with(|k| file_get(d, k), |k, v| file_create_new(d, k, v), false).is_err());
        std::fs::remove_file(dir.join(IDENTITY_KEY_NAME)).unwrap();

        // A symlink to a real, well-formed seed is refused too.
        let seed = hex::encode([7u8; 64]);
        std::fs::write(&target, &seed).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, dir.join(IDENTITY_KEY_NAME)).unwrap();
        assert!(file_get(d, IDENTITY_KEY_NAME).is_err(), "a symlinked seed was loaded");
        std::fs::remove_file(dir.join(IDENTITY_KEY_NAME)).unwrap();

        // The same seed as a regular file: loaded at 0600, refused at 0644 and 0640.
        let path = dir.join(IDENTITY_KEY_NAME);
        std::fs::write(&path, &seed).unwrap();
        for (mode, ok) in [(0o600, true), (0o400, true), (0o644, false), (0o640, false), (0o604, false)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(file_get(d, IDENTITY_KEY_NAME).is_ok(), ok, "mode {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A created secret is owner-only, complete, and an empty file is an error, not "absent".
    #[cfg(unix)]
    #[test]
    fn a_created_secret_is_owner_only_and_an_empty_file_is_not_regenerated() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("identity-create");
        let d = dir.to_str().unwrap();
        let id = load_or_generate_identity_with(|k| file_get(d, k), |k, v| file_create_new(d, k, v), false).unwrap();
        let path = dir.join(IDENTITY_KEY_NAME);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap().len(), 128);

        std::fs::write(&path, "").unwrap();
        assert!(load_or_generate_identity_with(|k| file_get(d, k), |k, v| file_create_new(d, k, v), false).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "", "an empty identity file was overwritten");
        drop(id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_v4_identity_is_created_once_reloaded_and_kept_apart_from_the_v3_one() {
        let dir = temp_dir("identity-v4");
        let d = dir.to_str().unwrap();
        let load = || load_or_generate_cnsa_identity_with(|k| file_get(d, k), |k, v| file_create_new(d, k, v), false);
        let first = load().unwrap().public_key_bytes();
        assert_eq!(load().unwrap().public_key_bytes(), first, "the v4 identity changed between starts");
        assert_eq!(std::fs::read_to_string(dir.join(CNSA_IDENTITY_KEY_NAME)).unwrap().len(), 160);
        // The v3 identity lives under another name and is untouched.
        let v3 = load_or_generate_identity_with(|k| file_get(d, k), |k, v| file_create_new(d, k, v), false).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join(IDENTITY_KEY_NAME)).unwrap().len(), 128);
        assert_ne!(v3.public_key_bytes().len(), first.len());
        // A damaged file is an error and is not replaced.
        std::fs::write(dir.join(CNSA_IDENTITY_KEY_NAME), "00").unwrap();
        assert!(load().is_err());
        assert_eq!(std::fs::read_to_string(dir.join(CNSA_IDENTITY_KEY_NAME)).unwrap(), "00");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
