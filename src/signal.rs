use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::{evidence_hash_v2, NodeIdentity};
use crate::hybrid::HybridPublicKey;

/// The one signature scheme a hybrid mesh message may declare in `sig_alg`:
/// the InnerWarden hybrid envelope v1, Ed25519 and ML-DSA-87, both required.
/// A message that declares anything else is refused, never read as some
/// weaker scheme. A message with no `sig_alg` at all comes from a node from
/// before hybrid signatures and carries only the Ed25519 `signature`.
pub const SIG_ALG_HYBRID_V1: &str = "ed25519+ml-dsa-87/v1";

/// Why a message's signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// `sig_alg` names a scheme other than [`SIG_ALG_HYBRID_V1`], or the
    /// envelope names another version or other algorithms.
    AlgorithmNotAccepted,
    /// The Ed25519 half of the hybrid signature does not verify.
    Ed25519HalfInvalid,
    /// The ML-DSA-87 half of the hybrid signature does not verify.
    MlDsa87HalfInvalid,
    /// No hybrid signature, or one that is not a well-formed envelope, or the
    /// key it was checked against is not this message's node id.
    Invalid,
}

/// Check the hybrid signature of a message from `node_id` against `key`,
/// the hybrid key this node has for that peer.
fn verify_hybrid_fields(
    node_id: &str,
    sig_alg: &str,
    hybrid_signature: &str,
    canonical: &[u8],
    key: &HybridPublicKey,
) -> Result<(), SignatureError> {
    if sig_alg != SIG_ALG_HYBRID_V1 {
        return Err(SignatureError::AlgorithmNotAccepted);
    }
    if NodeIdentity::node_id_of(key) != node_id {
        return Err(SignatureError::Invalid);
    }
    use crate::hybrid::Error;
    match NodeIdentity::verify_hybrid(key, canonical, hybrid_signature) {
        Ok(()) => Ok(()),
        Err(Error::Ed25519Invalid) => Err(SignatureError::Ed25519HalfInvalid),
        Err(Error::MlDsa87Invalid) => Err(SignatureError::MlDsa87HalfInvalid),
        Err(Error::VersionNotAccepted(_)) => Err(SignatureError::AlgorithmNotAccepted),
        Err(Error::Malformed(why))
            if why.contains("version")
                || why.contains("algorithm")
                || why.contains("half count") =>
        {
            Err(SignatureError::AlgorithmNotAccepted)
        }
        Err(Error::Malformed(_)) => Err(SignatureError::Invalid),
    }
}

/// A threat signal shared between mesh nodes.
///
/// When a node blocks an IP, it broadcasts a ThreatSignal to all peers.
/// Peers validate the signature, score it against the sender's reputation,
/// and stage it for potential blocking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatSignal {
    /// Ed25519 public key (hex) of the sending node
    pub node_id: String,
    /// IP address being reported as malicious
    pub ip: String,
    /// Which detector triggered the block (e.g., "ssh_bruteforce")
    pub detector: String,
    /// AI confidence from the sending node (0.0-1.0)
    pub confidence: f32,
    /// Hash of the incident evidence (privacy-preserving), inside the
    /// signed bytes: `sha384:<96 hex>` from the CNSA 2.0 suite on, 64 hex
    /// of SHA-256 from a node from before (`crypto::evidence_hash_v2`).
    pub evidence_hash: String,
    /// Suggested block duration in seconds
    pub ttl_secs: u64,
    /// When the signal was created
    pub timestamp: DateTime<Utc>,
    /// Ed25519 signature (base64) over the canonical JSON of all fields above.
    /// Kept so a node from before hybrid signatures still reads this signal;
    /// a node that knows the sender's hybrid key never takes it alone.
    pub signature: String,
    /// The signature scheme of `hybrid_signature`: [`SIG_ALG_HYBRID_V1`].
    /// Absent from a node from before hybrid signatures.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig_alg: String,
    /// The hybrid envelope (base64): Ed25519 and ML-DSA-87 over the same
    /// canonical bytes, under the mesh domain.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hybrid_signature: String,
}

impl ThreatSignal {
    /// Create and sign a new threat signal.
    pub fn new(
        identity: &NodeIdentity,
        ip: String,
        detector: String,
        confidence: f32,
        evidence: &[u8],
        ttl_secs: u64,
    ) -> Self {
        let mut signal = Self {
            node_id: identity.node_id.clone(),
            ip,
            detector,
            confidence,
            evidence_hash: evidence_hash_v2(evidence),
            ttl_secs,
            timestamp: Utc::now(),
            signature: String::new(), // placeholder, filled below
            sig_alg: SIG_ALG_HYBRID_V1.to_string(),
            hybrid_signature: String::new(),
        };
        let canonical = signal.canonical_bytes();
        signal.signature = identity.sign(&canonical);
        signal.hybrid_signature = identity.sign_hybrid(&canonical);
        signal
    }

    /// Canonical byte representation for signing/verification.
    /// Excludes the `signature` field itself.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{:.4}|{}|{}|{}",
            self.node_id,
            self.ip,
            self.detector,
            self.confidence,
            self.evidence_hash,
            self.ttl_secs,
            self.timestamp.to_rfc3339(),
        )
        .into_bytes()
    }

    /// Verify the signal's Ed25519 signature alone: all a node can check from
    /// a peer whose hybrid key it does not have.
    pub fn verify_signature(&self) -> bool {
        let canonical = self.canonical_bytes();
        NodeIdentity::verify(&self.node_id, &canonical, &self.signature)
    }

    /// Verify the hybrid signature against the sender's hybrid key: the
    /// declared scheme must be [`SIG_ALG_HYBRID_V1`] and both halves valid.
    pub fn verify_hybrid(&self, key: &HybridPublicKey) -> Result<(), SignatureError> {
        verify_hybrid_fields(
            &self.node_id,
            &self.sig_alg,
            &self.hybrid_signature,
            &self.canonical_bytes(),
            key,
        )
    }
}

/// An *advisory* signal that a node has learned a `(detector | ip)` incident
/// shape is routine noise it auto-dismissed `dismissals` times.
///
/// **Polarity matters.** A [`ThreatSignal`] asks peers to BLOCK — it fails
/// safe (worst case: extra blocking). A `SuppressionSignal` asks peers to stop
/// alerting on a shape — it fails *dangerous* (worst case: ignoring a real
/// attacker). That asymmetry is the whole reason this type is **advisory
/// only**: the mesh layer transports, verifies, and trust-scores it, but the
/// receiving agent must never auto-suppress on it alone. The application
/// policy (spec 062 Phase 6b) requires the shape to ALREADY be dismissed
/// locally and the sender to be high-trust; a peer can at most corroborate a
/// suppression the host was already heading toward, never originate one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionSignal {
    /// Ed25519 public key (hex) of the sending node.
    pub node_id: String,
    /// Detector half of the shape (e.g. "imds_ssrf").
    pub detector: String,
    /// IP half of the shape.
    pub ip: String,
    /// How many genuine local dismissals the sender has for this shape.
    pub dismissals: u64,
    /// Advisory validity window in seconds.
    pub ttl_secs: u64,
    /// When the signal was created.
    pub timestamp: DateTime<Utc>,
    /// Ed25519 signature (base64) over the canonical bytes, for nodes from
    /// before hybrid signatures (see [`ThreatSignal::signature`]).
    pub signature: String,
    /// The signature scheme of `hybrid_signature`: [`SIG_ALG_HYBRID_V1`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig_alg: String,
    /// The hybrid envelope (base64) over the canonical bytes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hybrid_signature: String,
}

impl SuppressionSignal {
    /// Create and sign a new suppression advisory.
    pub fn new(
        identity: &NodeIdentity,
        detector: String,
        ip: String,
        dismissals: u64,
        ttl_secs: u64,
    ) -> Self {
        let mut signal = Self {
            node_id: identity.node_id.clone(),
            detector,
            ip,
            dismissals,
            ttl_secs,
            timestamp: Utc::now(),
            signature: String::new(),
            sig_alg: SIG_ALG_HYBRID_V1.to_string(),
            hybrid_signature: String::new(),
        };
        let canonical = signal.canonical_bytes();
        signal.signature = identity.sign(&canonical);
        signal.hybrid_signature = identity.sign_hybrid(&canonical);
        signal
    }

    /// Canonical byte representation for signing/verification. Excludes the
    /// `signature` field itself.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.node_id,
            self.detector,
            self.ip,
            self.dismissals,
            self.ttl_secs,
            self.timestamp.to_rfc3339(),
        )
        .into_bytes()
    }

    /// Verify the advisory's Ed25519 signature alone.
    pub fn verify_signature(&self) -> bool {
        let canonical = self.canonical_bytes();
        NodeIdentity::verify(&self.node_id, &canonical, &self.signature)
    }

    /// Verify the hybrid signature against the sender's hybrid key.
    pub fn verify_hybrid(&self, key: &HybridPublicKey) -> Result<(), SignatureError> {
        verify_hybrid_fields(
            &self.node_id,
            &self.sig_alg,
            &self.hybrid_signature,
            &self.canonical_bytes(),
            key,
        )
    }

    /// The shape key this advisory is about: `detector|ip`.
    pub fn shape(&self) -> String {
        format!("{}|{}", self.detector, self.ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new signal signs a SHA-384 evidence hash that names its algorithm;
    /// a signal from a node from before (64 hex of SHA-256) still verifies,
    /// and the hash is inside what is signed.
    #[test]
    fn the_evidence_hash_is_sha384_and_the_old_form_still_verifies() {
        let id = NodeIdentity::generate();
        let s = ThreatSignal::new(&id, "1.2.3.4".into(), "d".into(), 0.5, b"ev", 60);
        let hex = s.evidence_hash.strip_prefix("sha384:").expect("versioned");
        assert_eq!(hex.len(), 96);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(s.verify_signature());
        assert!(s.verify_hybrid(&id.hybrid_public_key).is_ok());
        let mut changed = s.clone();
        changed.evidence_hash = crate::crypto::evidence_hash_v2(b"other");
        assert!(!changed.verify_signature());

        let mut old = s.clone();
        old.evidence_hash = crate::crypto::sha256_hex(b"ev");
        let canonical = old.canonical_bytes();
        old.signature = id.sign(&canonical);
        old.hybrid_signature = id.sign_hybrid(&canonical);
        assert!(old.verify_signature());
        assert!(old.verify_hybrid(&id.hybrid_public_key).is_ok());
    }

    #[test]
    fn create_and_verify() {
        let id = NodeIdentity::generate();
        let signal = ThreatSignal::new(
            &id,
            "1.2.3.4".to_string(),
            "ssh_bruteforce".to_string(),
            0.92,
            b"incident evidence json",
            3600,
        );

        assert!(signal.verify_signature());
        assert_eq!(signal.node_id, id.node_id);
        assert_eq!(signal.ip, "1.2.3.4");
        assert_eq!(signal.confidence, 0.92);
    }

    #[test]
    fn tampered_ip_fails_verification() {
        let id = NodeIdentity::generate();
        let mut signal = ThreatSignal::new(
            &id,
            "1.2.3.4".to_string(),
            "ssh_bruteforce".to_string(),
            0.92,
            b"evidence",
            3600,
        );
        signal.ip = "5.6.7.8".to_string(); // tamper
        assert!(!signal.verify_signature());
    }

    #[test]
    fn tampered_confidence_fails_verification() {
        let id = NodeIdentity::generate();
        let mut signal = ThreatSignal::new(
            &id,
            "1.2.3.4".to_string(),
            "ssh_bruteforce".to_string(),
            0.92,
            b"evidence",
            3600,
        );
        signal.confidence = 1.0; // tamper
        assert!(!signal.verify_signature());
    }

    #[test]
    fn wrong_node_id_fails() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let mut signal = ThreatSignal::new(
            &alice,
            "1.2.3.4".to_string(),
            "ssh_bruteforce".to_string(),
            0.85,
            b"evidence",
            3600,
        );
        signal.node_id = bob.node_id.clone(); // impersonate
        assert!(!signal.verify_signature());
    }

    #[test]
    fn serialization_roundtrip() {
        let id = NodeIdentity::generate();
        let signal = ThreatSignal::new(
            &id,
            "10.0.0.1".to_string(),
            "port_scan".to_string(),
            0.75,
            b"evidence",
            7200,
        );
        let json = serde_json::to_string(&signal).unwrap();
        let deserialized: ThreatSignal = serde_json::from_str(&json).unwrap();
        assert!(deserialized.verify_signature());
    }

    // --- Hybrid signatures ---

    fn hybrid_signal(id: &NodeIdentity) -> ThreatSignal {
        ThreatSignal::new(
            id,
            "1.2.3.4".to_string(),
            "ssh_bruteforce".to_string(),
            0.92,
            b"evidence",
            3600,
        )
    }

    /// Flip one bit of the decoded envelope at `at` and encode it again.
    fn flip_envelope_bit(b64: &str, at: usize) -> String {
        use base64::Engine;
        let e = base64::engine::general_purpose::STANDARD;
        let mut bytes = e.decode(b64).unwrap();
        bytes[at] ^= 1;
        e.encode(bytes)
    }

    #[test]
    fn a_new_signal_carries_both_signatures_and_both_verify() {
        let id = NodeIdentity::generate();
        let s = hybrid_signal(&id);
        assert_eq!(s.sig_alg, SIG_ALG_HYBRID_V1);
        assert_eq!(s.verify_hybrid(&id.hybrid_public_key), Ok(()));
        // A node from before hybrid signatures still reads it.
        assert!(s.verify_signature());
        let back: ThreatSignal = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.verify_hybrid(&id.hybrid_public_key), Ok(()));
    }

    #[test]
    fn each_tampered_half_is_refused_by_name() {
        let id = NodeIdentity::generate();
        let mut s = hybrid_signal(&id);
        // Ed25519 half: right after magic(4) version(1) n(1) id(1) len(2).
        s.hybrid_signature = flip_envelope_bit(&s.hybrid_signature, 9);
        assert_eq!(
            s.verify_hybrid(&id.hybrid_public_key),
            Err(SignatureError::Ed25519HalfInvalid)
        );
        let mut s = hybrid_signal(&id);
        // ML-DSA-87 half: the last bytes of the envelope.
        let len = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(&s.hybrid_signature)
                .unwrap()
                .len()
        };
        s.hybrid_signature = flip_envelope_bit(&s.hybrid_signature, len - 50);
        assert_eq!(
            s.verify_hybrid(&id.hybrid_public_key),
            Err(SignatureError::MlDsa87HalfInvalid)
        );
    }

    /// The algorithm switch: a signal that declares another scheme or another
    /// envelope version is refused, never read under a weaker scheme.
    #[test]
    fn a_signal_declaring_another_algorithm_or_version_is_refused() {
        let id = NodeIdentity::generate();
        for declared in [
            "",
            "ed25519",
            "ed25519+ml-dsa-87/v2",
            "ml-dsa-87/v2",
            "ED25519+ML-DSA-87/V1",
        ] {
            let mut s = hybrid_signal(&id);
            s.sig_alg = declared.to_string();
            assert_eq!(
                s.verify_hybrid(&id.hybrid_public_key),
                Err(SignatureError::AlgorithmNotAccepted),
                "{declared:?}"
            );
        }
        // The envelope's own version byte and algorithm id.
        for at in [4usize, 6] {
            let mut s = hybrid_signal(&id);
            s.hybrid_signature = flip_envelope_bit(&s.hybrid_signature, at);
            assert_eq!(
                s.verify_hybrid(&id.hybrid_public_key),
                Err(SignatureError::AlgorithmNotAccepted),
                "byte {at}"
            );
        }
        let mut sup =
            SuppressionSignal::new(&id, "web_scan".to_string(), "8.8.8.8".to_string(), 5, 3600);
        assert_eq!(sup.verify_hybrid(&id.hybrid_public_key), Ok(()));
        sup.sig_alg = "ed25519".to_string();
        assert_eq!(
            sup.verify_hybrid(&id.hybrid_public_key),
            Err(SignatureError::AlgorithmNotAccepted)
        );
    }

    #[test]
    fn a_hybrid_signature_is_checked_against_the_senders_own_key() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let s = hybrid_signal(&alice);
        assert_eq!(
            s.verify_hybrid(&bob.hybrid_public_key),
            Err(SignatureError::Invalid)
        );
        let mut s = hybrid_signal(&alice);
        s.hybrid_signature.clear();
        assert_eq!(
            s.verify_hybrid(&alice.hybrid_public_key),
            Err(SignatureError::Invalid)
        );
    }

    // --- SuppressionSignal (spec 062 Phase 6b) ---

    #[test]
    fn suppression_create_and_verify() {
        let id = NodeIdentity::generate();
        let s = SuppressionSignal::new(
            &id,
            "imds_ssrf".to_string(),
            "169.254.169.254".to_string(),
            42,
            86_400,
        );
        assert!(s.verify_signature());
        assert_eq!(s.node_id, id.node_id);
        assert_eq!(s.shape(), "imds_ssrf|169.254.169.254");
        assert_eq!(s.dismissals, 42);
    }

    #[test]
    fn suppression_tampered_detector_fails_verification() {
        let id = NodeIdentity::generate();
        let mut s = SuppressionSignal::new(
            &id,
            "imds_ssrf".to_string(),
            "169.254.169.254".to_string(),
            42,
            86_400,
        );
        s.detector = "ssh_bruteforce".to_string(); // tamper: widen what gets ignored
        assert!(!s.verify_signature());
    }

    #[test]
    fn suppression_tampered_dismissals_fails_verification() {
        let id = NodeIdentity::generate();
        let mut s =
            SuppressionSignal::new(&id, "web_scan".to_string(), "9.9.9.9".to_string(), 5, 3600);
        s.dismissals = 9999; // tamper: inflate corroboration
        assert!(!s.verify_signature());
    }

    #[test]
    fn suppression_serialization_roundtrip() {
        let id = NodeIdentity::generate();
        let s =
            SuppressionSignal::new(&id, "nmap_scan".to_string(), "8.8.8.8".to_string(), 7, 7200);
        let json = serde_json::to_string(&s).unwrap();
        let back: SuppressionSignal = serde_json::from_str(&json).unwrap();
        assert!(back.verify_signature());
        assert_eq!(back.shape(), "nmap_scan|8.8.8.8");
    }
}
