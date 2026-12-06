use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use rand_core::RngCore;
use sha2::{Digest, Sha256};

use crate::hybrid::{HybridPublicKey, HybridSignature, HybridSigningKey};

/// File name of the ML-DSA-87 seed, beside the Ed25519 one
/// (`mesh-identity.key`) in the node's data directory.
pub const ML_DSA_87_IDENTITY_FILE: &str = "mesh-identity-mldsa87.key";

/// Node identity: an Ed25519 key and an ML-DSA-87 key, both signing every
/// message this node sends (`hybrid`). The node id stays the Ed25519 public
/// key in hex, so peers that pinned it keep it. Generated on first run,
/// persisted as two 32-byte seeds (`mesh-identity.key` and
/// [`ML_DSA_87_IDENTITY_FILE`]), each readable by its owner only.
pub struct NodeIdentity {
    keypair: SigningKey,
    hybrid: HybridSigningKey,
    pub public_key: VerifyingKey,
    /// Both public keys, as peers pin them.
    pub hybrid_public_key: HybridPublicKey,
    pub node_id: String, // hex-encoded public key (64 chars)
}

impl NodeIdentity {
    /// Generate a new random identity.
    pub fn generate() -> Self {
        let mut ed = [0u8; 32];
        let mut ml = [0u8; 32];
        OsRng.fill_bytes(&mut ed);
        OsRng.fill_bytes(&mut ml);
        Self::from_seeds(&ed, &ml)
    }

    /// The identity two seeds make: the Ed25519 secret key and the ML-DSA-87
    /// seed. The same seeds always make the same node.
    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_87_seed: &[u8; 32]) -> Self {
        let keypair = SigningKey::from_bytes(ed25519_seed);
        let public_key = keypair.verifying_key();
        let node_id = hex::encode(public_key.as_bytes());
        let hybrid = HybridSigningKey::from_seeds(ed25519_seed, ml_dsa_87_seed);
        let hybrid_public_key = hybrid.public_key();
        Self {
            keypair,
            hybrid,
            public_key,
            hybrid_public_key,
            node_id,
        }
    }

    /// Load from the seed files, or generate and save what is absent. A node
    /// from before hybrid signatures has only `mesh-identity.key`: it keeps
    /// its node id and gains an ML-DSA-87 seed beside it.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let ml_path = path.with_file_name(ML_DSA_87_IDENTITY_FILE);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let ed = load_or_create_seed(path, "mesh identity (Ed25519 seed)")?;
        let ml = load_or_create_seed(&ml_path, "mesh identity (ML-DSA-87 seed)")?;
        Ok(Self::from_seeds(&ed, &ml))
    }

    /// Both public keys in base64 (the `"IWHK"` encoding): what a peer sets as
    /// this node's `public_key` to pin both.
    pub fn hybrid_public_key_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.hybrid_public_key.to_bytes())
    }

    /// Sign a canonical message with both keys. Returns the base64 envelope.
    pub fn sign_hybrid(&self, message: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.hybrid.sign(message).to_bytes())
    }

    /// Verify a base64 hybrid envelope over `message` against `key`.
    pub fn verify_hybrid(
        key: &HybridPublicKey,
        message: &[u8],
        signature_b64: &str,
    ) -> std::result::Result<(), crate::hybrid::Error> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(signature_b64)
            .map_err(|_| crate::hybrid::Error::Malformed("base64"))?;
        key.verify(message, &HybridSignature::from_bytes(&bytes)?)
    }

    /// PURE. Parse a peer's `public_key` setting: an Ed25519 key in hex (the
    /// node id alone; the ML-DSA-87 key is then learned from the peer's
    /// ping), or both keys in base64 (`hybrid_public_key_b64`). Returns the
    /// node id, and the hybrid key when the setting holds it. None: neither.
    pub fn parse_peer_key(text: &str) -> Option<(String, Option<HybridPublicKey>)> {
        let text = text.trim();
        if Self::is_node_id(text) {
            return Some((text.to_string(), None));
        }
        let key = Self::parse_hybrid_public_key(text)?;
        Some((hex::encode(&key.ed25519_bytes()), Some(key)))
    }

    /// PURE. Both public keys from their base64 `"IWHK"` encoding.
    pub fn parse_hybrid_public_key(text: &str) -> Option<HybridPublicKey> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .ok()?;
        HybridPublicKey::from_bytes(&bytes).ok()
    }

    /// PURE. The node id (Ed25519 key in hex) a hybrid key belongs to.
    pub fn node_id_of(key: &HybridPublicKey) -> String {
        hex::encode(&key.ed25519_bytes())
    }

    /// PURE. The first 16 characters of a node id, for a log line. By
    /// character, never by byte: an id off the network may hold a
    /// multi-byte character where a byte slice would split it and panic.
    pub fn short_id(text: &str) -> String {
        text.chars().take(16).collect()
    }

    /// PURE. Is `text` a node id: an Ed25519 public key, 64 hex digits.
    pub fn is_node_id(text: &str) -> bool {
        let Ok(bytes) = hex::decode(text) else {
            return false;
        };
        let Ok(array) = <[u8; 32]>::try_from(bytes) else {
            return false;
        };
        VerifyingKey::from_bytes(&array).is_ok()
    }

    /// Sign a canonical message. Returns base64-encoded signature.
    pub fn sign(&self, message: &[u8]) -> String {
        let sig = self.keypair.sign(message);
        base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())
    }

    /// Verify a signature from a peer. `public_key_hex` is the peer's node_id.
    pub fn verify(public_key_hex: &str, message: &[u8], signature_b64: &str) -> bool {
        let pk_bytes = match hex::decode(public_key_hex) {
            Ok(b) if b.len() == 32 => b,
            _ => return false,
        };
        let pk_array: [u8; 32] = match pk_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let verifying_key = match VerifyingKey::from_bytes(&pk_array) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let sig_bytes = match base64::engine::general_purpose::STANDARD.decode(signature_b64) {
            Ok(b) if b.len() == 64 => b,
            _ => return false,
        };
        let sig_array: [u8; 64] = match sig_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let signature = ed25519_dalek::Signature::from_bytes(&sig_array);
        verifying_key.verify(message, &signature).is_ok()
    }
}

/// The prefix of an [`evidence_hash_v2`] value.
pub const EVIDENCE_HASH_V2_PREFIX: &str = "sha384:";

/// The evidence hash a signal signs, from the CNSA 2.0 suite on: SHA-384,
/// written `sha384:<96 hex>` so the value names its own algorithm. A node
/// from before writes 64 hex characters of SHA-256 with no prefix; no node
/// recomputes the hash of another node's evidence (the evidence never
/// leaves the host), so both forms are read the same way: as bytes inside
/// the signed message.
pub fn evidence_hash_v2(data: &[u8]) -> String {
    use sha2::Sha384;
    let mut hasher = Sha384::new();
    hasher.update(data);
    format!(
        "{EVIDENCE_HASH_V2_PREFIX}{}",
        hex::encode(&hasher.finalize())
    )
}

/// SHA-256 hash of arbitrary data, returned as hex string.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(&hasher.finalize())
}

/// Minimal hex encode/decode (avoids adding `hex` crate dependency).
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        // A node id comes off the network: a multi-byte character would put
        // a slice below in the middle of it, and that panics.
        if !s.len().is_multiple_of(2) || !s.is_ascii() {
            return Err(());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
            .collect()
    }
}

/// Read a 32-byte seed, or make one and write it 0600 when the file is absent.
fn load_or_create_seed(path: &Path, what: &str) -> Result<[u8; 32]> {
    if path.exists() {
        let bytes = std::fs::read(path).with_context(|| format!("reading {what}"))?;
        return <[u8; 32]>::try_from(bytes)
            .map_err(|_| anyhow::anyhow!("{what} file must be 32 bytes"));
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    write_private(path, &seed).with_context(|| format!("writing {what}"))?;
    Ok(seed)
}

/// Create `path` with `bytes`, readable by its owner only (0600 from the
/// start, never widened by the umask first), never over an existing file.
/// The signing seed: whoever reads it signs signals as this node.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_id_is_an_ed25519_key_in_hex_and_never_panics() {
        let id = NodeIdentity::generate();
        assert!(NodeIdentity::is_node_id(&id.node_id));
        assert!(!NodeIdentity::is_node_id(""));
        assert!(!NodeIdentity::is_node_id(&"zz".repeat(32)));
        assert!(!NodeIdentity::is_node_id(&id.node_id[..62]));
        // Multi-byte characters: slicing by byte would panic.
        assert!(!NodeIdentity::is_node_id(&format!(
            "a\u{e9}a{}",
            &id.node_id[4..]
        )));
        assert!(!NodeIdentity::verify("a\u{e9}a0", b"m", "sig"));
        // The log form cuts by character: a byte cut at 16 would split \u{e9}.
        let odd = format!("{}\u{e9}{}", "a".repeat(15), "b".repeat(8));
        assert_eq!(
            NodeIdentity::short_id(&odd),
            format!("{}\u{e9}", "a".repeat(15))
        );
        assert_eq!(NodeIdentity::short_id("abc"), "abc");
    }

    /// FAILS ON REVERT (`std::fs::write`): the seed is created 0644 under the
    /// usual umask, readable by every local account that reaches the data
    /// directory, and any of them signs signals as this node.
    #[cfg(unix)]
    #[test]
    fn the_identity_seed_is_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mesh-identity.key");
        let made = NodeIdentity::load_or_create(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Loaded again, the same node.
        assert_eq!(
            NodeIdentity::load_or_create(&path).unwrap().node_id,
            made.node_id
        );
    }

    /// FAILS ON REVERT (no ML-DSA-87 seed): the node has no second key, so a
    /// peer cannot require both halves from it.
    #[cfg(unix)]
    #[test]
    fn the_ml_dsa_87_seed_is_kept_beside_the_ed25519_one_and_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mesh-identity.key");
        // A node from before hybrid signatures: only the Ed25519 seed.
        std::fs::write(&path, [5u8; 32]).unwrap();
        let old_id = NodeIdentity::from_seeds(&[5u8; 32], &[0u8; 32]).node_id;
        let made = NodeIdentity::load_or_create(&path).unwrap();
        assert_eq!(made.node_id, old_id, "the node id survives the upgrade");
        let ml = dir.path().join(ML_DSA_87_IDENTITY_FILE);
        assert_eq!(std::fs::read(&ml).unwrap().len(), 32);
        let mode = std::fs::metadata(&ml).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let again = NodeIdentity::load_or_create(&path).unwrap();
        assert_eq!(again.hybrid_public_key, made.hybrid_public_key);
        // The id a hybrid key names is the Ed25519 node id.
        assert_eq!(
            NodeIdentity::node_id_of(&made.hybrid_public_key),
            made.node_id
        );
    }

    #[test]
    fn a_peer_key_is_a_node_id_or_both_keys_and_nothing_else() {
        let id = NodeIdentity::generate();
        assert_eq!(
            NodeIdentity::parse_peer_key(&id.node_id),
            Some((id.node_id.clone(), None))
        );
        let (node, key) = NodeIdentity::parse_peer_key(&id.hybrid_public_key_b64()).unwrap();
        assert_eq!(node, id.node_id);
        assert_eq!(key.as_ref(), Some(&id.hybrid_public_key));
        assert!(NodeIdentity::parse_peer_key("").is_none());
        assert!(NodeIdentity::parse_peer_key("SVdISw==").is_none());
    }

    #[test]
    fn a_hybrid_signature_verifies_and_each_half_is_required() {
        let id = NodeIdentity::generate();
        let sig = id.sign_hybrid(b"m");
        assert_eq!(
            NodeIdentity::verify_hybrid(&id.hybrid_public_key, b"m", &sig),
            Ok(())
        );
        let other = NodeIdentity::generate();
        assert!(NodeIdentity::verify_hybrid(&other.hybrid_public_key, b"m", &sig).is_err());
        assert!(NodeIdentity::verify_hybrid(&id.hybrid_public_key, b"m", "!!").is_err());
    }

    #[test]
    fn sign_verify_roundtrip() {
        let identity = NodeIdentity::generate();
        let msg = b"threat signal data";
        let sig = identity.sign(msg);
        assert!(NodeIdentity::verify(&identity.node_id, msg, &sig));
    }

    #[test]
    fn reject_tampered_message() {
        let identity = NodeIdentity::generate();
        let sig = identity.sign(b"original");
        assert!(!NodeIdentity::verify(&identity.node_id, b"tampered", &sig));
    }

    #[test]
    fn reject_wrong_key() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let sig = alice.sign(b"message");
        assert!(!NodeIdentity::verify(&bob.node_id, b"message", &sig));
    }

    #[test]
    fn reject_invalid_signature() {
        let identity = NodeIdentity::generate();
        assert!(!NodeIdentity::verify(
            &identity.node_id,
            b"msg",
            "not-valid-base64!!!"
        ));
    }

    #[test]
    fn persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mesh-identity.key");

        let id1 = NodeIdentity::load_or_create(&path).unwrap();
        let id2 = NodeIdentity::load_or_create(&path).unwrap();

        assert_eq!(id1.node_id, id2.node_id);

        let sig = id1.sign(b"test");
        assert!(NodeIdentity::verify(&id2.node_id, b"test", &sig));
    }

    #[test]
    fn sha256_hex_works() {
        let hash = sha256_hex(b"hello");
        assert_eq!(hash.len(), 64);
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
