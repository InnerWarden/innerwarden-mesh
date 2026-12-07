//! Hybrid signatures for mesh messages: Ed25519 and ML-DSA-87 (FIPS 204),
//! both required.
//!
//! This is the InnerWarden hybrid signature format, byte for byte: the same
//! signed bytes, the same envelope (`"IWHS"`) and the same public key
//! encoding (`"IWHK"`) every other InnerWarden signature uses, under the mesh
//! domain `iw-mesh-v1`. The agent that links this crate checks that a mesh
//! signature verifies under its own implementation of the format and the
//! other way round, so the two can never drift apart.
//!
//! The rules:
//!
//! - **Both halves must verify.** A v1 signature is accepted only when the
//!   Ed25519 half AND the ML-DSA-87 half are valid. One valid half is a
//!   refusal.
//! - **The domain is signed.** `iw-mesh-v1` is inside the signed bytes of both
//!   halves, so a signature made for another InnerWarden use (a release, a
//!   config) never verifies as a mesh message, and the reverse.
//! - **The version and the algorithms are signed.** The envelope names its
//!   version and one algorithm id per half, and both are also inside the
//!   signed bytes: a half lifted into another envelope does not verify.
//! - **Only v1 is accepted.** Version 2 (ML-DSA-87 alone) is a valid envelope
//!   of the format and is parsed, but a mesh node refuses it: no mesh message
//!   is accepted with fewer than both halves.
//!
//! The ML-DSA-87 half is FIPS 204 `ML-DSA.Sign` with an empty context, over
//! the same bytes the Ed25519 half signs. Both halves are made and checked
//! by AWS-LC (`crate::module`). The Ed25519 half is deterministic; the
//! ML-DSA-87 half is hedged (the FIPS 204 default: fresh randomness from
//! the module's DRBG in each signature), so two signatures of one message
//! differ and both verify. Nothing compares signature bytes.

use crate::module::{ed25519, ml_dsa_87};

/// The domain every mesh message is signed under.
pub const DOMAIN: &str = "iw-mesh-v1";

/// Bytes every signed message starts with.
pub const SIGNED_PREFIX: &[u8] = b"innerwarden-hybrid-sig\0";
/// First bytes of an encoded [`HybridSignature`].
pub const SIGNATURE_MAGIC: &[u8; 4] = b"IWHS";
/// First bytes of an encoded [`HybridPublicKey`].
pub const PUBLIC_KEY_MAGIC: &[u8; 4] = b"IWHK";

/// Ed25519 public key length.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// ML-DSA-87 public key length (FIPS 204, table 2).
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
/// ML-DSA-87 signature length (FIPS 204, table 2).
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
/// Length of an encoded [`HybridPublicKey`].
pub const PUBLIC_KEY_LEN: usize = 4 + 1 + ED25519_PUBLIC_KEY_LEN + ML_DSA_87_PUBLIC_KEY_LEN;

const ALG_ED25519: u8 = 0x01;
const ALG_ML_DSA_87: u8 = 0x02;
const VERSION_HYBRID: u8 = 1;
const VERSION_ML_DSA_87_ONLY: u8 = 2;

/// Why a mesh signature or key was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not a well-formed envelope or key.
    Malformed(&'static str),
    /// A well-formed envelope of a version a mesh node does not accept.
    VersionNotAccepted(u8),
    /// The Ed25519 half does not verify.
    Ed25519Invalid,
    /// The ML-DSA-87 half does not verify.
    MlDsa87Invalid,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed hybrid signature data: {why}"),
            Self::VersionNotAccepted(v) => write!(f, "signature version {v} is not accepted"),
            Self::Ed25519Invalid => f.write_str("the Ed25519 half of the signature is invalid"),
            Self::MlDsa87Invalid => f.write_str("the ML-DSA-87 half of the signature is invalid"),
        }
    }
}

impl std::error::Error for Error {}

fn algorithms(version: u8) -> Option<&'static [u8]> {
    match version {
        VERSION_HYBRID => Some(&[ALG_ED25519, ALG_ML_DSA_87]),
        VERSION_ML_DSA_87_ONLY => Some(&[ALG_ML_DSA_87]),
        _ => None,
    }
}

fn signature_len(alg: u8) -> Option<usize> {
    match alg {
        ALG_ED25519 => Some(ED25519_SIGNATURE_LEN),
        ALG_ML_DSA_87 => Some(ML_DSA_87_SIGNATURE_LEN),
        _ => None,
    }
}

/// The exact bytes both halves of a v1 mesh signature sign:
/// `SIGNED_PREFIX || 1 || 2 || 0x01 0x02 || len(domain) || domain || message`.
pub fn signed_bytes(message: &[u8]) -> Vec<u8> {
    signed_bytes_for(VERSION_HYBRID, message)
}

fn signed_bytes_for(version: u8, message: &[u8]) -> Vec<u8> {
    let algs = algorithms(version).unwrap_or(&[]);
    let d = DOMAIN.as_bytes();
    let mut out =
        Vec::with_capacity(SIGNED_PREFIX.len() + 3 + algs.len() + d.len() + message.len());
    out.extend_from_slice(SIGNED_PREFIX);
    out.push(version);
    out.push(algs.len() as u8);
    out.extend_from_slice(algs);
    out.push(d.len() as u8);
    out.extend_from_slice(d);
    out.extend_from_slice(message);
    out
}

/// A hybrid signature envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridSignature {
    version: u8,
    ed25519: Option<[u8; ED25519_SIGNATURE_LEN]>,
    ml_dsa_87: Vec<u8>,
}

impl HybridSignature {
    /// Envelope version (1: hybrid; 2: ML-DSA-87 alone, never accepted here).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Encode: `"IWHS" || version || n || n * (alg id || len u16 BE || bytes)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let algs = algorithms(self.version).unwrap_or(&[]);
        let mut out = Vec::with_capacity(
            6 + 3 * algs.len() + ED25519_SIGNATURE_LEN + ML_DSA_87_SIGNATURE_LEN,
        );
        out.extend_from_slice(SIGNATURE_MAGIC);
        out.push(self.version);
        out.push(algs.len() as u8);
        for alg in algs {
            let half: &[u8] = match *alg {
                ALG_ED25519 => self.ed25519.as_ref().map(|s| &s[..]).unwrap_or(&[]),
                _ => &self.ml_dsa_87,
            };
            out.push(*alg);
            out.extend_from_slice(&(half.len() as u16).to_be_bytes());
            out.extend_from_slice(half);
        }
        out
    }

    /// Decode, strictly: the halves must be exactly the ones the version
    /// names, in order, with their exact lengths, and nothing may follow.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let rest = bytes
            .strip_prefix(&SIGNATURE_MAGIC[..])
            .ok_or(Error::Malformed("signature magic"))?;
        let (&version, rest) = rest.split_first().ok_or(Error::Malformed("truncated"))?;
        let want = algorithms(version).ok_or(Error::Malformed("unknown signature version"))?;
        let (&n, mut rest) = rest.split_first().ok_or(Error::Malformed("truncated"))?;
        if n as usize != want.len() {
            return Err(Error::Malformed("half count does not match the version"));
        }
        let mut ed25519 = None;
        let mut ml_dsa_87 = None;
        for expected in want {
            if rest.len() < 3 {
                return Err(Error::Malformed("truncated"));
            }
            let len_of = signature_len(rest[0]).ok_or(Error::Malformed("unknown algorithm id"))?;
            if rest[0] != *expected {
                return Err(Error::Malformed("algorithm does not match the version"));
            }
            let len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if len != len_of {
                return Err(Error::Malformed("signature half length"));
            }
            let body = rest.get(3..3 + len).ok_or(Error::Malformed("truncated"))?;
            if *expected == ALG_ED25519 {
                let mut b = [0u8; ED25519_SIGNATURE_LEN];
                b.copy_from_slice(body);
                ed25519 = Some(b);
            } else {
                ml_dsa_87 = Some(body.to_vec());
            }
            rest = &rest[3 + len..];
        }
        if !rest.is_empty() {
            return Err(Error::Malformed("trailing bytes"));
        }
        Ok(Self {
            version,
            ed25519,
            ml_dsa_87: ml_dsa_87.ok_or(Error::Malformed("missing ML-DSA-87 half"))?,
        })
    }
}

/// A hybrid public key: one Ed25519 key and one ML-DSA-87 key.
#[derive(Clone)]
pub struct HybridPublicKey {
    ed25519: ed25519::VerifyingKey,
    ml_dsa_87: ml_dsa_87::VerifyingKey,
}

impl std::fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPublicKey")
            .field("ed25519", &self.ed25519)
            .finish_non_exhaustive()
    }
}

impl PartialEq for HybridPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for HybridPublicKey {}

impl HybridPublicKey {
    /// Build from the raw keys: 32 bytes of Ed25519, 2592 of ML-DSA-87.
    pub fn from_parts(
        ed25519: &[u8; ED25519_PUBLIC_KEY_LEN],
        ml_dsa_87: &[u8],
    ) -> Result<Self, Error> {
        let ed = ed25519::VerifyingKey::from_bytes(ed25519)
            .map_err(|_| Error::Malformed("Ed25519 public key"))?;
        if ed.is_weak() {
            return Err(Error::Malformed("Ed25519 public key of small order"));
        }
        let ml = ml_dsa_87::VerifyingKey::from_bytes(ml_dsa_87)
            .map_err(|_| Error::Malformed("ML-DSA-87 public key length"))?;
        Ok(Self {
            ed25519: ed,
            ml_dsa_87: ml,
        })
    }

    /// The raw Ed25519 key.
    pub fn ed25519_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.ed25519.to_bytes()
    }

    /// Encode: `"IWHK" || 1 || ed25519 (32) || ml-dsa-87 (2592)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(PUBLIC_KEY_MAGIC);
        out.push(VERSION_HYBRID);
        out.extend_from_slice(&self.ed25519_bytes());
        out.extend_from_slice(self.ml_dsa_87.as_bytes());
        out
    }

    /// Decode the [`Self::to_bytes`] form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::Malformed("public key length"));
        }
        let rest = bytes
            .strip_prefix(&PUBLIC_KEY_MAGIC[..])
            .ok_or(Error::Malformed("public key magic"))?;
        if rest[0] != VERSION_HYBRID {
            return Err(Error::Malformed("unknown public key version"));
        }
        let mut ed = [0u8; ED25519_PUBLIC_KEY_LEN];
        ed.copy_from_slice(&rest[1..1 + ED25519_PUBLIC_KEY_LEN]);
        Self::from_parts(&ed, &rest[1 + ED25519_PUBLIC_KEY_LEN..])
    }

    /// Verify a mesh signature over `message`: v1 only, both halves valid.
    pub fn verify(&self, message: &[u8], signature: &HybridSignature) -> Result<(), Error> {
        if signature.version != VERSION_HYBRID {
            return Err(Error::VersionNotAccepted(signature.version));
        }
        let tbs = signed_bytes_for(signature.version, message);
        let half = signature.ed25519.as_ref().ok_or(Error::Ed25519Invalid)?;
        self.ed25519
            .verify_strict(&tbs, &ed25519::Signature::from_bytes(half))
            .map_err(|_| Error::Ed25519Invalid)?;
        self.ml_dsa_87
            .verify(&tbs, &signature.ml_dsa_87)
            .map_err(|_| Error::MlDsa87Invalid)
    }
}

/// A hybrid signing key. Holds secret material (the Ed25519 seed zeroized on
/// drop, the ML-DSA-87 key freed by AWS-LC). Never Debug, never serialized.
pub struct HybridSigningKey {
    ed25519: ed25519::SigningKey,
    ml_dsa_87: ml_dsa_87::SigningKey,
}

impl HybridSigningKey {
    /// Derive both keys from their 32-byte seeds (RFC 8032 secret key; FIPS
    /// 204 `ML-DSA.KeyGen_internal` seed xi).
    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_87_seed: &[u8; 32]) -> Self {
        Self {
            ed25519: ed25519::SigningKey::from_bytes(ed25519_seed),
            ml_dsa_87: ml_dsa_87::SigningKey::from_seed(ml_dsa_87_seed),
        }
    }

    /// The matching public key.
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa_87: self.ml_dsa_87.verifying_key(),
        }
    }

    /// Sign `message` as a mesh message with both keys (v1).
    pub fn sign(&self, message: &[u8]) -> HybridSignature {
        let tbs = signed_bytes(message);
        let ed = ed25519::Signer::sign(&self.ed25519, &tbs).to_bytes();
        let ml = self
            .ml_dsa_87
            .sign(&tbs)
            .expect("the FIPS module's ML-DSA-87 signing failed");
        HybridSignature {
            version: VERSION_HYBRID,
            ed25519: Some(ed),
            ml_dsa_87: ml,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> HybridSigningKey {
        HybridSigningKey::from_seeds(&[7u8; 32], &[9u8; 32])
    }

    #[test]
    fn a_signature_verifies_and_round_trips() {
        let k = key();
        let sig = k.sign(b"m");
        let back = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        assert_eq!(back, sig);
        let pk = HybridPublicKey::from_bytes(&k.public_key().to_bytes()).unwrap();
        assert_eq!(pk.verify(b"m", &back), Ok(()));
        assert_eq!(pk.verify(b"n", &back), Err(Error::Ed25519Invalid));
    }

    /// A signature made the way nodes signed before the FIPS module
    /// (ed25519-dalek, and the deterministic `ml-dsa` crate) verifies here,
    /// and one made here verifies with those libraries: old and new nodes
    /// read each other.
    #[test]
    fn signatures_cross_verify_with_the_libraries_of_before() {
        use ml_dsa::{Keypair as _, MlDsa87};
        let (ed_seed, ml_seed) = ([7u8; 32], [9u8; 32]);
        let tbs = signed_bytes(b"m");
        let old_ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let old_ml = ml_dsa::SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(ml_seed));
        let old_sig = HybridSignature {
            version: VERSION_HYBRID,
            ed25519: Some(ed25519_dalek::Signer::sign(&old_ed, &tbs).to_bytes()),
            ml_dsa_87: ml_dsa::Signer::sign(&old_ml, &tbs).encode().to_vec(),
        };
        let new = HybridSigningKey::from_seeds(&ed_seed, &ml_seed);
        let old_pk = HybridPublicKey::from_parts(
            &old_ed.verifying_key().to_bytes(),
            &old_ml.verifying_key().encode(),
        )
        .unwrap();
        assert_eq!(new.public_key(), old_pk, "the same seeds, the same keys");
        assert_eq!(new.public_key().verify(b"m", &old_sig), Ok(()));

        let fresh = new.sign(b"m");
        let ed = ed25519_dalek::Signature::from_bytes(&fresh.ed25519.unwrap());
        assert!(old_ed.verifying_key().verify_strict(&tbs, &ed).is_ok());
        let ml = ml_dsa::Signature::<MlDsa87>::try_from(fresh.ml_dsa_87.as_slice()).unwrap();
        assert!(old_ml.verifying_key().verify_with_context(&tbs, &[], &ml));
        // Hedged: a second signature of the same message differs, and verifies.
        let again = new.sign(b"m");
        assert_ne!(again.ml_dsa_87, fresh.ml_dsa_87);
        assert_eq!(new.public_key().verify(b"m", &again), Ok(()));
    }

    #[test]
    fn each_half_is_required() {
        let k = key();
        let pk = k.public_key();
        let mut bytes = k.sign(b"m").to_bytes();
        // Ed25519 half starts after magic(4) version(1) n(1) id(1) len(2).
        bytes[9] ^= 1;
        let sig = HybridSignature::from_bytes(&bytes).unwrap();
        assert_eq!(pk.verify(b"m", &sig), Err(Error::Ed25519Invalid));
        let mut bytes = k.sign(b"m").to_bytes();
        let last = bytes.len() - 1;
        bytes[last - 100] ^= 1;
        let sig = HybridSignature::from_bytes(&bytes).unwrap();
        assert_eq!(pk.verify(b"m", &sig), Err(Error::MlDsa87Invalid));
    }

    /// The mesh accepts no version but the hybrid one, even a well-formed v2
    /// (ML-DSA-87 alone) whose half is valid.
    #[test]
    fn a_version_2_envelope_is_refused_even_with_a_valid_half() {
        let k = key();
        let tbs = signed_bytes_for(VERSION_ML_DSA_87_ONLY, b"m");
        let ml = k.ml_dsa_87.sign(&tbs).unwrap();
        let v2 = HybridSignature {
            version: VERSION_ML_DSA_87_ONLY,
            ed25519: None,
            ml_dsa_87: ml,
        };
        let parsed = HybridSignature::from_bytes(&v2.to_bytes()).unwrap();
        assert_eq!(
            k.public_key().verify(b"m", &parsed),
            Err(Error::VersionNotAccepted(2))
        );
    }

    #[test]
    fn an_envelope_naming_other_algorithms_is_refused() {
        let k = key();
        let good = k.sign(b"m").to_bytes();
        // Swap the algorithm id of the first half.
        let mut swapped = good.clone();
        swapped[6] = ALG_ML_DSA_87;
        assert!(HybridSignature::from_bytes(&swapped).is_err());
        // An unknown algorithm id.
        let mut unknown = good.clone();
        unknown[6] = 0x7f;
        assert!(HybridSignature::from_bytes(&unknown).is_err());
        // An unknown version byte.
        let mut v9 = good.clone();
        v9[4] = 9;
        assert!(HybridSignature::from_bytes(&v9).is_err());
        // A half count the version does not name.
        let mut n1 = good;
        n1[5] = 1;
        assert!(HybridSignature::from_bytes(&n1).is_err());
    }
}
