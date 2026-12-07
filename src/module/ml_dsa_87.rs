//! ML-DSA-87 (FIPS 204, security category 5) from the AWS-LC FIPS module.
//!
//! Pure ML-DSA with an empty context string, the form any FIPS 204 verifier
//! checks from the public key, the message and the signature alone. Keys come
//! in as the 32-byte seed `xi` of `ML-DSA.KeyGen_internal`, so a key made by
//! the ceremony with another FIPS 204 implementation is the same key here.
//!
//! Signing is the FIPS 204 default, hedged: AWS-LC mixes fresh randomness
//! from its approved DRBG into each signature, so two signatures of the same
//! message differ and both verify. (Before 0.17.25 the product signed
//! deterministically with the `ml-dsa` crate; either form verifies with any
//! FIPS 204 verifier, and nothing in the product compares signature bytes.)

use std::fmt;

use aws_lc_rs::signature::PqdsaKeyPair;
use aws_lc_rs::signature::{self as lc, KeyPair as _};

/// Seed length (`xi`).
pub const SEED_LENGTH: usize = 32;
/// Public key length (FIPS 204, table 2).
pub const PUBLIC_KEY_LENGTH: usize = 2592;
/// Signature length (FIPS 204, table 2).
pub const SIGNATURE_LENGTH: usize = 4627;

/// A key or signature was refused, or signing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ML-DSA-87 error")
    }
}

impl std::error::Error for Error {}

/// An ML-DSA-87 public key (FIPS 204 `pkEncode`).
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(Box<[u8; PUBLIC_KEY_LENGTH]>);

impl VerifyingKey {
    /// From its 2592-byte encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let arr: [u8; PUBLIC_KEY_LENGTH] = bytes.try_into().map_err(|_| Error)?;
        Ok(Self(Box::new(arr)))
    }

    /// The encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }

    /// The encoding, owned.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// `Ok` when `sig` is a valid ML-DSA-87 signature of `msg`, empty context.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        if sig.len() != SIGNATURE_LENGTH {
            return Err(Error);
        }
        lc::UnparsedPublicKey::new(&lc::ML_DSA_87, &self.0[..])
            .verify(msg, sig)
            .map_err(|_| Error)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey(ML-DSA-87, ")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

/// An ML-DSA-87 key pair. Never Debug, never serialized here.
pub struct SigningKey {
    pair: PqdsaKeyPair,
}

impl SigningKey {
    /// From the 32-byte seed `xi`.
    pub fn from_seed(seed: &[u8; SEED_LENGTH]) -> Self {
        let pair = PqdsaKeyPair::from_seed(&lc::ML_DSA_87_SIGNING, seed)
            .expect("AWS-LC takes every 32-byte ML-DSA-87 seed");
        Self { pair }
    }

    /// From the expanded private key of FIPS 204 `skEncode` (4896 bytes), as
    /// the NIST ACVP vectors give it.
    pub fn from_expanded(sk: &[u8]) -> Result<Self, Error> {
        let pair =
            PqdsaKeyPair::from_raw_private_key(&lc::ML_DSA_87_SIGNING, sk).map_err(|_| Error)?;
        Ok(Self { pair })
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from_bytes(self.pair.public_key().as_ref())
            .expect("AWS-LC gives a 2592-byte ML-DSA-87 public key")
    }

    /// Sign `msg` (hedged, empty context).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0u8; SIGNATURE_LENGTH];
        let n = self.pair.sign(msg, &mut sig).map_err(|_| Error)?;
        if n != SIGNATURE_LENGTH {
            return Err(Error);
        }
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair as _, MlDsa87};

    fn reference(seed: [u8; 32]) -> ml_dsa::SigningKey<MlDsa87> {
        ml_dsa::SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(seed))
    }

    #[test]
    fn the_same_seed_is_the_same_key_as_the_ml_dsa_crate() {
        for i in 0..4u8 {
            let seed = [i.wrapping_mul(53).wrapping_add(5); 32];
            let ours = SigningKey::from_seed(&seed).verifying_key();
            let theirs = reference(seed);
            assert_eq!(ours.as_bytes(), theirs.verifying_key().encode().as_slice());
        }
    }

    #[test]
    fn signatures_cross_verify_both_ways() {
        let seed = [42u8; 32];
        let ours = SigningKey::from_seed(&seed);
        let theirs = reference(seed);
        let msg = b"innerwarden-hybrid-sig\0 interop";

        let s_ours = ours.sign(msg).unwrap();
        let parsed = ml_dsa::Signature::<MlDsa87>::try_from(s_ours.as_slice()).unwrap();
        assert!(theirs
            .verifying_key()
            .verify_with_context(msg, &[], &parsed));

        let s_theirs: ml_dsa::Signature<MlDsa87> = ml_dsa::Signer::sign(&theirs, msg);
        ours.verifying_key()
            .verify(msg, s_theirs.encode().as_slice())
            .unwrap();
        assert!(ours.verifying_key().verify(b"other", &s_ours).is_err());
    }

    #[test]
    fn signing_is_hedged_and_both_verify() {
        let key = SigningKey::from_seed(&[1; 32]);
        let a = key.sign(b"m").unwrap();
        let b = key.sign(b"m").unwrap();
        assert_ne!(a, b, "FIPS 204 hedged signing");
        key.verifying_key().verify(b"m", &a).unwrap();
        key.verifying_key().verify(b"m", &b).unwrap();
    }

    #[test]
    fn wrong_lengths_are_refused() {
        assert!(VerifyingKey::from_bytes(&[0; 10]).is_err());
        let key = SigningKey::from_seed(&[2; 32]);
        let mut s = key.sign(b"m").unwrap();
        s.pop();
        assert!(key.verifying_key().verify(b"m", &s).is_err());
    }
}
