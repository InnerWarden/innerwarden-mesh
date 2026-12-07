//! Ed25519 (RFC 8032, FIPS 186-5 EdDSA) from the AWS-LC FIPS module.
//!
//! The types and calls mirror the ones the code base used with
//! `ed25519-dalek`: `SigningKey::from_bytes(&seed)`, `verifying_key()`,
//! `sign`, `VerifyingKey::from_bytes`, `verify`, `verify_strict`,
//! `is_weak`, `Signature::from_bytes`.
//!
//! Every signature is made and checked by AWS-LC. On top of that, and never
//! instead of it, a public key is refused at parse when its 32 bytes are not
//! the encoding of a curve point (as `ed25519-dalek` refused it), and
//! [`VerifyingKey::verify_strict`] also refuses a key or an `R` of small
//! order (as `ed25519-dalek`'s `verify_strict` did). Those two checks decode
//! points with curve25519-dalek: they only narrow what verifies, they claim
//! nothing about the certificate, and no key or signature is made with them.

use std::fmt;

use aws_lc_rs::signature::{self as lc, KeyPair as _};
use curve25519_dalek::edwards::CompressedEdwardsY;
use zeroize::Zeroizing;

/// Length of a seed (the RFC 8032 secret key).
pub const SECRET_KEY_LENGTH: usize = 32;
/// Length of a public key.
pub const PUBLIC_KEY_LENGTH: usize = 32;
/// Length of a signature.
pub const SIGNATURE_LENGTH: usize = 64;

/// A key or signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureError;

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519 signature error")
    }
}

impl std::error::Error for SignatureError {}

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LENGTH]);

impl Signature {
    /// From the 64 bytes `R || S`.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LENGTH]) -> Self {
        Self(*bytes)
    }

    /// From a slice that must be 64 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SignatureError> {
        Self::try_from(bytes)
    }

    /// The 64 bytes.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LENGTH] {
        self.0
    }

    /// The 64 bytes, borrowed.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = SignatureError;
    fn try_from(bytes: &[u8]) -> Result<Self, SignatureError> {
        let arr: [u8; SIGNATURE_LENGTH] = bytes.try_into().map_err(|_| SignatureError)?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Make a signature.
pub trait Signer {
    /// Sign `msg`.
    fn sign(&self, msg: &[u8]) -> Signature;
}

/// Check a signature.
pub trait Verifier {
    /// `Ok` when `sig` is a valid signature of `msg` under this key.
    fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), SignatureError>;
}

/// An Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey([u8; PUBLIC_KEY_LENGTH]);

impl VerifyingKey {
    /// From its 32-byte encoding. Refused when the bytes are not a point.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Result<Self, SignatureError> {
        CompressedEdwardsY(*bytes)
            .decompress()
            .ok_or(SignatureError)?;
        Ok(Self(*bytes))
    }

    /// The 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        self.0
    }

    /// The 32-byte encoding, borrowed.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// Whether the key is a point of small order (a key anyone can forge for).
    pub fn is_weak(&self) -> bool {
        small_order(&self.0)
    }

    /// [`Verifier::verify`], also refusing a weak key or a small-order `R`.
    pub fn verify_strict(&self, msg: &[u8], sig: &Signature) -> Result<(), SignatureError> {
        let mut r = [0u8; 32];
        r.copy_from_slice(&sig.0[..32]);
        if self.is_weak() || small_order(&r) {
            return Err(SignatureError);
        }
        self.verify(msg, sig)
    }
}

impl Verifier for VerifyingKey {
    fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), SignatureError> {
        lc::UnparsedPublicKey::new(&lc::ED25519, &self.0)
            .verify(msg, &sig.0)
            .map_err(|_| SignatureError)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

fn small_order(encoding: &[u8; 32]) -> bool {
    CompressedEdwardsY(*encoding)
        .decompress()
        .is_none_or(|p| p.is_small_order())
}

/// An Ed25519 key pair, held as its seed. Never Debug.
pub struct SigningKey {
    seed: Zeroizing<[u8; SECRET_KEY_LENGTH]>,
    pair: lc::Ed25519KeyPair,
}

impl SigningKey {
    /// From the 32-byte seed (RFC 8032 secret key).
    pub fn from_bytes(seed: &[u8; SECRET_KEY_LENGTH]) -> Self {
        let pair = lc::Ed25519KeyPair::from_seed_unchecked(seed)
            .expect("AWS-LC takes every 32-byte Ed25519 seed");
        Self {
            seed: Zeroizing::new(*seed),
            pair,
        }
    }

    /// A new key from the module's random generator.
    pub fn generate() -> Result<Self, SignatureError> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
        aws_lc_rs::rand::fill(&mut seed[..]).map_err(|_| SignatureError)?;
        Ok(Self::from_bytes(&seed))
    }

    /// The seed.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LENGTH] {
        *self.seed
    }

    /// The seed, borrowed.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LENGTH] {
        &self.seed
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let mut pk = [0u8; PUBLIC_KEY_LENGTH];
        pk.copy_from_slice(self.pair.public_key().as_ref());
        VerifyingKey(pk)
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        Self::from_bytes(&self.seed)
    }
}

impl Signer for SigningKey {
    fn sign(&self, msg: &[u8]) -> Signature {
        let mut out = [0u8; SIGNATURE_LENGTH];
        out.copy_from_slice(self.pair.sign(msg).as_ref());
        Signature(out)
    }
}

impl Signer for &SigningKey {
    fn sign(&self, msg: &[u8]) -> Signature {
        (*self).sign(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 section 7.1, test 1 and test 3.
    #[test]
    fn rfc_8032_vectors() {
        let h = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let cases = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (sk, pk, msg, sig) in cases {
            let key = SigningKey::from_bytes(&h(sk).try_into().unwrap());
            assert_eq!(key.verifying_key().to_bytes().to_vec(), h(pk));
            let s = key.sign(&h(msg));
            assert_eq!(s.to_bytes().to_vec(), h(sig));
            let vk = VerifyingKey::from_bytes(&h(pk).try_into().unwrap()).unwrap();
            vk.verify(&h(msg), &s).unwrap();
            vk.verify_strict(&h(msg), &s).unwrap();
            assert!(vk.verify(b"other", &s).is_err());
        }
    }

    #[test]
    fn dalek_and_aws_lc_agree_both_ways() {
        use ed25519_dalek::Signer as _;
        for i in 0..32u8 {
            let seed = [i.wrapping_mul(37).wrapping_add(1); 32];
            let msg = vec![i; usize::from(i) * 13];
            let ours = SigningKey::from_bytes(&seed);
            let theirs = ed25519_dalek::SigningKey::from_bytes(&seed);
            assert_eq!(
                ours.verifying_key().to_bytes(),
                theirs.verifying_key().to_bytes()
            );
            let s_ours = ours.sign(&msg);
            let s_theirs = theirs.sign(&msg);
            // Ed25519 is deterministic: the same bytes from both.
            assert_eq!(s_ours.to_bytes(), s_theirs.to_bytes());
            theirs
                .verifying_key()
                .verify_strict(
                    &msg,
                    &ed25519_dalek::Signature::from_bytes(&s_ours.to_bytes()),
                )
                .unwrap();
            ours.verifying_key()
                .verify_strict(&msg, &Signature::from_bytes(&s_theirs.to_bytes()))
                .unwrap();
        }
    }

    #[test]
    fn small_order_keys_are_weak_as_dalek_says() {
        // The identity, the point of order 2 and one of order 8.
        let identity = {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        };
        let order2 = {
            let mut b = [0xffu8; 32];
            b[0] = 0xec;
            b[31] = 0x7f;
            b
        };
        for enc in [identity, order2] {
            let ours = VerifyingKey::from_bytes(&enc).unwrap();
            let theirs = ed25519_dalek::VerifyingKey::from_bytes(&enc).unwrap();
            assert!(ours.is_weak());
            assert_eq!(ours.is_weak(), theirs.is_weak());
        }
        let real = SigningKey::from_bytes(&[7; 32]).verifying_key();
        assert!(!real.is_weak());
    }

    #[test]
    fn a_weak_key_never_verifies_strictly() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let vk = VerifyingKey::from_bytes(&identity).unwrap();
        // R = identity, S = 0 satisfies the equation for the identity key.
        let mut sig = [0u8; 64];
        sig[0] = 1;
        assert!(vk
            .verify_strict(b"anything", &Signature::from_bytes(&sig))
            .is_err());
    }

    #[test]
    fn bytes_that_are_not_a_point_are_refused_like_dalek() {
        let mut found = 0;
        for i in 0..=255u8 {
            let enc = [i; 32];
            let ours = VerifyingKey::from_bytes(&enc).is_ok();
            let theirs = ed25519_dalek::VerifyingKey::from_bytes(&enc).is_ok();
            assert_eq!(ours, theirs, "byte {i}");
            found += usize::from(!ours);
        }
        assert!(found > 0, "some of these encodings are not points");
    }

    #[test]
    fn a_flipped_bit_fails() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let mut s = key.sign(b"msg").to_bytes();
        s[40] ^= 1;
        assert!(key
            .verifying_key()
            .verify(b"msg", &Signature::from_bytes(&s))
            .is_err());
    }
}
