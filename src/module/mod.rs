//! The one cryptographic module of the mesh: AWS-LC through aws-lc-rs, in
//! FIPS mode on Linux (the AWS-LC FIPS 4 module line, NIST CMVP certificate
//! #5596), the same module the InnerWarden agent that links this crate runs.
//!
//! Every hash, signature, random byte and TLS handshake of the mesh goes
//! through here or through rustls's AWS-LC provider ([`tls_provider`]). The
//! one thing outside the module is the Ed25519 public key hygiene in
//! [`ed25519`] (a key that is not a curve point, or a point of small order,
//! is refused before AWS-LC verifies): curve25519-dalek decodes points
//! there and never makes or checks a signature.

pub mod ed25519;
pub mod ml_dsa_87;

use std::fmt;
use std::sync::Arc;

/// Whether this platform's build is the FIPS module. Linux only: AWS-LC FIPS
/// links statically only there. macOS and Windows run the same AWS-LC
/// without FIPS mode.
pub const FIPS_PLATFORM: bool = cfg!(target_os = "linux");

/// A Linux build whose AWS-LC is not in FIPS mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotFips {
    /// The AWS-LC version linked in.
    pub library_version: String,
}

impl fmt::Display for NotFips {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the mesh's AWS-LC {} is not in FIPS mode; mesh TLS is refused",
            self.library_version
        )
    }
}

impl std::error::Error for NotFips {}

/// `Ok` when this build may use the module: in FIPS mode, or on a platform
/// that has no FIPS build.
pub fn require_fips() -> Result<(), NotFips> {
    check(aws_lc_rs::try_fips_mode().is_ok(), FIPS_PLATFORM)
}

fn check(fips_mode: bool, fips_platform: bool) -> Result<(), NotFips> {
    if fips_mode || !fips_platform {
        Ok(())
    } else {
        Err(NotFips {
            library_version: aws_lc_rs::awslc_version().to_string(),
        })
    }
}

/// The crypto every mesh TLS config is built with: rustls on AWS-LC, its
/// key exchanges and suites cut to the FIPS ones in a FIPS build. Named,
/// never the process default. Refused out of FIPS mode on Linux.
pub fn tls_provider() -> Result<Arc<rustls::crypto::CryptoProvider>, NotFips> {
    require_fips()?;
    Ok(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// Fill `out` from the module's random generator (its approved DRBG in a
/// FIPS build).
pub fn random(out: &mut [u8]) {
    aws_lc_rs::rand::fill(out).expect("the module's random generator failed");
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// SHA-384 of `data`.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FAILS ON REVERT: a Linux build without the `fips` feature of aws-lc-rs.
    #[cfg(target_os = "linux")]
    #[test]
    fn this_build_runs_the_fips_module() {
        assert_eq!(require_fips(), Ok(()));
        assert!(tls_provider().unwrap().fips());
    }

    #[test]
    fn out_of_fips_mode_is_refused_only_where_a_fips_build_exists() {
        assert!(check(false, true).is_err());
        assert!(check(true, true).is_ok());
        assert!(check(false, false).is_ok());
        assert!(check(false, true)
            .unwrap_err()
            .to_string()
            .contains("mesh TLS is refused"));
    }

    #[test]
    fn digests_match_fips_180_4_and_the_sha2_crate() {
        use sha2::Digest as _;
        assert_eq!(
            sha256(b"abc")[..],
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        for msg in [&b""[..], b"abc", &[7u8; 1000][..]] {
            assert_eq!(sha256(msg)[..], sha2::Sha256::digest(msg)[..]);
            assert_eq!(sha384(msg)[..], sha2::Sha384::digest(msg)[..]);
        }
    }

    #[test]
    fn random_bytes_are_not_all_zero() {
        let mut a = [0u8; 32];
        random(&mut a);
        assert_ne!(a, [0u8; 32]);
    }
}
