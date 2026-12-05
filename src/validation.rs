use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, Duration, Utc};

use crate::hybrid::HybridPublicKey;
use crate::signal::{SignatureError, ThreatSignal, SIG_ALG_HYBRID_V1};

/// Validation errors for inbound signals.
#[derive(Debug, PartialEq)]
pub enum ValidationError {
    PrivateIp,
    InvalidConfidence,
    TimestampTooFarFuture,
    TimestampTooOld,
    InvalidSignature,
    RateLimited,
    Quarantined,
    /// The message declares a signature scheme, envelope version or
    /// algorithm other than the hybrid v1 one.
    AlgorithmNotAccepted,
    /// The Ed25519 half of the hybrid signature does not verify.
    Ed25519HalfInvalid,
    /// The ML-DSA-87 half of the hybrid signature does not verify.
    MlDsa87HalfInvalid,
    /// Only an Ed25519 signature, from a peer whose hybrid key this node has:
    /// that peer signs with both, so a message with one is not taken.
    ClassicalFromHybridPeer,
}

impl ValidationError {
    /// A message from a configured peer whose hybrid signature fails in one
    /// half, or that drops to Ed25519 alone: discarded and counted against
    /// that peer as a contradicted signal.
    pub fn counts_as_contradicted(&self) -> bool {
        matches!(
            self,
            Self::Ed25519HalfInvalid | Self::MlDsa87HalfInvalid | Self::ClassicalFromHybridPeer
        )
    }
}

/// What this node holds to check a peer's signatures with.
#[derive(Debug, Clone, Copy)]
pub enum PeerKey<'a> {
    /// The peer's hybrid key: both halves are required.
    Hybrid(&'a HybridPublicKey),
    /// Only the peer's Ed25519 node id: a node from before hybrid
    /// signatures, or one whose hybrid key is not known yet. Its messages
    /// are checked by Ed25519 and weigh at the minimum trust
    /// (`PeerReputation::classical_only`).
    ClassicalOnly,
}

/// How an accepted message was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedWith {
    /// Ed25519 and ML-DSA-87, both valid.
    Hybrid,
    /// Ed25519 alone, from a peer whose hybrid key this node does not have.
    ClassicalOnly,
}

fn check_signature(
    key: PeerKey<'_>,
    sig_alg: &str,
    hybrid: impl FnOnce(&HybridPublicKey) -> Result<(), SignatureError>,
    classical: impl FnOnce() -> bool,
) -> Result<SignedWith, ValidationError> {
    match key {
        PeerKey::Hybrid(k) => {
            if sig_alg.is_empty() {
                return Err(ValidationError::ClassicalFromHybridPeer);
            }
            hybrid(k).map_err(|e| match e {
                SignatureError::AlgorithmNotAccepted => ValidationError::AlgorithmNotAccepted,
                SignatureError::Ed25519HalfInvalid => ValidationError::Ed25519HalfInvalid,
                SignatureError::MlDsa87HalfInvalid => ValidationError::MlDsa87HalfInvalid,
                SignatureError::Invalid => ValidationError::InvalidSignature,
            })?;
            Ok(SignedWith::Hybrid)
        }
        PeerKey::ClassicalOnly => {
            // Even unread, a declared scheme must be the one this node knows:
            // a message never switches algorithm by naming another.
            if !sig_alg.is_empty() && sig_alg != SIG_ALG_HYBRID_V1 {
                return Err(ValidationError::AlgorithmNotAccepted);
            }
            if classical() {
                Ok(SignedWith::ClassicalOnly)
            } else {
                Err(ValidationError::InvalidSignature)
            }
        }
    }
}

/// Validate a signal from a peer whose hybrid key this node does not have:
/// its Ed25519 signature alone. See [`validate_signal_from`].
pub fn validate_signal(signal: &ThreatSignal) -> Result<(), ValidationError> {
    validate_signal_from(signal, PeerKey::ClassicalOnly).map(|_| ())
}

/// Validate a signal before processing, against what this node holds for
/// its sender (`key`), and say how it was signed.
pub fn validate_signal_from(
    signal: &ThreatSignal,
    key: PeerKey<'_>,
) -> Result<SignedWith, ValidationError> {
    // Reject private/reserved IPs
    if is_private_ip(&signal.ip) {
        return Err(ValidationError::PrivateIp);
    }

    // Confidence must be in [0.0, 1.0]
    if signal.confidence < 0.0 || signal.confidence > 1.0 {
        return Err(ValidationError::InvalidConfidence);
    }

    // Timestamp: not more than 5 minutes in the future
    let now = Utc::now();
    if signal.timestamp > now + Duration::minutes(5) {
        return Err(ValidationError::TimestampTooFarFuture);
    }

    // Timestamp: not more than 1 hour in the past
    if signal.timestamp < now - Duration::hours(1) {
        return Err(ValidationError::TimestampTooOld);
    }

    check_signature(
        key,
        &signal.sig_alg,
        |k| signal.verify_hybrid(k),
        || signal.verify_signature(),
    )
}

/// Validate an inbound suppression advisory (spec 062 Phase 6b).
///
/// Deliberately does NOT reject private / link-local IPs the way
/// [`validate_signal`] does: the canonical suppression shape is noise on an
/// internal or metadata IP (e.g. `imds_ssrf | 169.254.169.254`), so rejecting
/// those would reject the entire feature. It still rejects an *unparseable* IP
/// and an empty detector (a malformed advisory), enforces the same timestamp
/// freshness window, and verifies the signature.
pub fn validate_suppression(
    signal: &crate::signal::SuppressionSignal,
) -> Result<(), ValidationError> {
    validate_suppression_from(signal, PeerKey::ClassicalOnly).map(|_| ())
}

/// [`validate_suppression`] against what this node holds for the sender.
pub fn validate_suppression_from(
    signal: &crate::signal::SuppressionSignal,
    key: PeerKey<'_>,
) -> Result<SignedWith, ValidationError> {
    if signal.detector.trim().is_empty() || signal.ip.parse::<std::net::IpAddr>().is_err() {
        return Err(ValidationError::PrivateIp); // reuse: "bad target shape"
    }
    let now = Utc::now();
    if signal.timestamp > now + Duration::minutes(5) {
        return Err(ValidationError::TimestampTooFarFuture);
    }
    if signal.timestamp < now - Duration::hours(1) {
        return Err(ValidationError::TimestampTooOld);
    }
    check_signature(
        key,
        &signal.sig_alg,
        |k| signal.verify_hybrid(k),
        || signal.verify_signature(),
    )
}

/// Returns true if the IP is private, loopback, link-local, or reserved.
pub fn is_private_ip(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return true; // unparseable = reject
    };
    match addr {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

/// Per-peer rate limiter. Tracks signal timestamps in a sliding window.
pub struct RateLimiter {
    windows: HashMap<String, VecDeque<DateTime<Utc>>>,
    max_per_hour: usize,
}

impl RateLimiter {
    pub fn new(max_per_hour: usize) -> Self {
        Self {
            windows: HashMap::new(),
            max_per_hour,
        }
    }

    /// Check if a peer is within rate limits. Returns true if allowed.
    pub fn check(&mut self, peer_id: &str) -> bool {
        let now = Utc::now();
        let cutoff = now - Duration::hours(1);
        let window = self.windows.entry(peer_id.to_string()).or_default();
        window.retain(|ts| *ts > cutoff);
        if window.len() >= self.max_per_hour {
            return false;
        }
        window.push_back(now);
        true
    }

    /// Check if a peer should be quarantined (consistently exceeding limits).
    pub fn should_quarantine(&self, peer_id: &str) -> bool {
        let Some(window) = self.windows.get(peer_id) else {
            return false;
        };
        window.len() >= self.max_per_hour
    }

    /// Number of signals from a peer in the last hour.
    pub fn count(&self, peer_id: &str) -> usize {
        self.windows.get(peer_id).map(|w| w.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::NodeIdentity;

    fn valid_signal() -> ThreatSignal {
        let id = NodeIdentity::generate();
        ThreatSignal::new(
            &id,
            "1.2.3.4".to_string(),
            "ssh_bruteforce".to_string(),
            0.85,
            b"evidence",
            3600,
        )
    }

    #[test]
    fn accepts_valid_signal() {
        assert!(validate_signal(&valid_signal()).is_ok());
    }

    #[test]
    fn validate_suppression_allows_link_local_but_rejects_garbage() {
        use crate::signal::SuppressionSignal;
        let id = NodeIdentity::generate();

        // Link-local metadata IP is the canonical suppression shape — allowed.
        let ok = SuppressionSignal::new(
            &id,
            "imds_ssrf".to_string(),
            "169.254.169.254".to_string(),
            1105,
            3600,
        );
        assert!(validate_suppression(&ok).is_ok());

        // Unparseable IP → rejected.
        let bad_ip = SuppressionSignal::new(
            &id,
            "imds_ssrf".to_string(),
            "not-an-ip".to_string(),
            5,
            3600,
        );
        assert_eq!(
            validate_suppression(&bad_ip),
            Err(ValidationError::PrivateIp)
        );

        // Empty detector → rejected.
        let bad_det = SuppressionSignal::new(&id, "  ".to_string(), "8.8.8.8".to_string(), 5, 3600);
        assert_eq!(
            validate_suppression(&bad_det),
            Err(ValidationError::PrivateIp)
        );

        // Tampered signature → rejected.
        let mut tampered =
            SuppressionSignal::new(&id, "web_scan".to_string(), "8.8.8.8".to_string(), 5, 3600);
        tampered.dismissals = 9999;
        assert_eq!(
            validate_suppression(&tampered),
            Err(ValidationError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_private_ip() {
        let id = NodeIdentity::generate();
        let signal = ThreatSignal::new(
            &id,
            "192.168.1.1".to_string(),
            "test".to_string(),
            0.9,
            b"e",
            3600,
        );
        assert_eq!(validate_signal(&signal), Err(ValidationError::PrivateIp));
    }

    #[test]
    fn rejects_loopback() {
        let id = NodeIdentity::generate();
        let signal = ThreatSignal::new(
            &id,
            "127.0.0.1".to_string(),
            "test".to_string(),
            0.9,
            b"e",
            3600,
        );
        assert_eq!(validate_signal(&signal), Err(ValidationError::PrivateIp));
    }

    #[test]
    fn rejects_invalid_confidence() {
        let id = NodeIdentity::generate();
        let signal = ThreatSignal::new(
            &id,
            "1.2.3.4".to_string(),
            "test".to_string(),
            1.5, // invalid
            b"e",
            3600,
        );
        // Re-sign won't help — confidence is out of range
        assert_eq!(
            validate_signal(&signal),
            Err(ValidationError::InvalidConfidence)
        );
    }

    #[test]
    fn rejects_tampered_signature() {
        let mut signal = valid_signal();
        signal.ip = "5.6.7.8".to_string(); // tamper after signing
        assert_eq!(
            validate_signal(&signal),
            Err(ValidationError::InvalidSignature)
        );
    }

    /// Each half of a hybrid signal, tampered, is refused, and counts against
    /// the peer; so does the same signal stripped to Ed25519 alone.
    #[test]
    fn a_hybrid_peers_signal_needs_both_halves_and_never_drops_to_ed25519() {
        use base64::Engine;
        let e = base64::engine::general_purpose::STANDARD;
        let id = NodeIdentity::generate();
        let key = PeerKey::Hybrid(&id.hybrid_public_key);
        let good = ThreatSignal::new(&id, "1.2.3.4".into(), "port_scan".into(), 0.9, b"e", 60);
        assert_eq!(validate_signal_from(&good, key), Ok(SignedWith::Hybrid));

        let envelope_len = e.decode(&good.hybrid_signature).unwrap().len();
        for (at, want) in [
            (9usize, ValidationError::Ed25519HalfInvalid),
            (envelope_len - 1, ValidationError::MlDsa87HalfInvalid),
        ] {
            let mut s = good.clone();
            let mut b = e.decode(&s.hybrid_signature).unwrap();
            b[at] ^= 0x40;
            s.hybrid_signature = e.encode(b);
            let got = validate_signal_from(&s, key).unwrap_err();
            assert_eq!(got, want);
            assert!(got.counts_as_contradicted());
        }

        // Stripped to the Ed25519 signature a node from before hybrid
        // signatures sends: valid on its own, refused from this peer.
        let mut classical = good.clone();
        classical.sig_alg.clear();
        classical.hybrid_signature.clear();
        assert!(classical.verify_signature());
        let got = validate_signal_from(&classical, key).unwrap_err();
        assert_eq!(got, ValidationError::ClassicalFromHybridPeer);
        assert!(got.counts_as_contradicted());
        // The same message from a peer whose hybrid key is unknown is taken,
        // as classical only.
        assert_eq!(
            validate_signal_from(&classical, PeerKey::ClassicalOnly),
            Ok(SignedWith::ClassicalOnly)
        );
    }

    /// The algorithm switch, at the validation a received signal goes
    /// through: whatever key this node holds, a signal naming another scheme
    /// is refused.
    #[test]
    fn a_signal_naming_another_scheme_is_refused_whatever_key_is_held() {
        let id = NodeIdentity::generate();
        for declared in ["ed25519", "ml-dsa-87/v2", "ed25519+ml-dsa-87/v2", "none"] {
            let mut s = ThreatSignal::new(&id, "1.2.3.4".into(), "port_scan".into(), 0.9, b"e", 60);
            s.sig_alg = declared.to_string();
            for key in [
                PeerKey::Hybrid(&id.hybrid_public_key),
                PeerKey::ClassicalOnly,
            ] {
                assert_eq!(
                    validate_signal_from(&s, key),
                    Err(ValidationError::AlgorithmNotAccepted),
                    "{declared:?} {key:?}"
                );
            }
        }
    }

    #[test]
    fn rate_limiter_allows_within_limit() {
        let mut rl = RateLimiter::new(3);
        assert!(rl.check("peer1"));
        assert!(rl.check("peer1"));
        assert!(rl.check("peer1"));
        assert!(!rl.check("peer1")); // 4th should fail
    }

    #[test]
    fn rate_limiter_independent_per_peer() {
        let mut rl = RateLimiter::new(2);
        assert!(rl.check("peer1"));
        assert!(rl.check("peer1"));
        assert!(!rl.check("peer1"));
        assert!(rl.check("peer2")); // different peer, fresh window
    }

    #[test]
    fn rate_limiter_quarantine_detection() {
        let mut rl = RateLimiter::new(2);
        rl.check("peer1");
        rl.check("peer1");
        assert!(rl.should_quarantine("peer1"));
        assert!(!rl.should_quarantine("peer2"));
    }

    #[test]
    fn private_ip_detection() {
        assert!(is_private_ip("192.168.1.1"));
        assert!(is_private_ip("10.0.0.1"));
        assert!(is_private_ip("172.16.0.1"));
        assert!(is_private_ip("127.0.0.1"));
        assert!(is_private_ip("0.0.0.0"));
        assert!(!is_private_ip("1.2.3.4"));
        assert!(!is_private_ip("8.8.8.8"));
    }
}
