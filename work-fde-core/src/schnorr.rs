//! Buyer Schnorr signatures from sigconf.tex. All scalar samples are in F_q.
//!
//! All operations use the same G1 base `g` as the KZG SRS:
//! `X = a·g`, `R = k·g`, `e = H(X,R,m)`, and `s = k + e·a`.

use crate::error::FdeError;
use crate::pairing::{G1Point, G1PointProj, Scalar};
use crate::transcript::FsTranscript;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{UniformRand, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use ark_std::rand::RngCore;

/// Schnorr signing key and its public point under the protocol generator.
#[derive(Clone)]
pub struct SchnorrKeypair {
    /// Secret scalar `a`.
    pub secret: Scalar,
    /// Public key `X = a·g`.
    pub public: G1Point,
}

impl SchnorrKeypair {
    /// Sample b uniformly in F_q as written in the manuscript; derive X=b g.
    pub fn generate(
        generator: &G1PointProj,
        rng: &mut (impl RngCore + ark_std::rand::CryptoRng),
    ) -> Self {
        let secret = Scalar::rand(rng);
        let public = (*generator * secret).into_affine();
        Self { secret, public }
    }
}

/// A standard Schnorr signature `(R,s)`.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct SchnorrSignature {
    /// Nonce commitment `R = k·g`.
    pub r: G1Point,
    /// Response `s = k + H(X,R,m)·a`.
    pub s: Scalar,
}

/// Compute `H_sig("FDE/Schnorr", X, R, m) ∈ F_q`.
///
/// The canonical point encodings and explicit transcript labels are shared by
/// ordinary signatures and completed adaptor signatures.
pub(crate) fn signature_challenge(
    public_key: &G1Point,
    r: &G1Point,
    message: &[u8],
) -> Result<Scalar, FdeError> {
    let mut transcript = FsTranscript::new(b"FDE/Schnorr/v1");
    transcript.absorb_serializable(b"public-key", public_key)?;
    transcript.absorb_serializable(b"R", r)?;
    transcript.absorb_bytes(b"message", message);
    Ok(transcript.squeeze_scalar(b"challenge"))
}

/// Sign with a fresh uniform nonce, including the negligible zero event.
pub fn sign(
    generator: &G1PointProj,
    keypair: &SchnorrKeypair,
    message: &[u8],
    rng: &mut (impl RngCore + ark_std::rand::CryptoRng),
) -> Result<SchnorrSignature, FdeError> {
    if generator.is_zero() {
        return Err(FdeError::IdentityPoint("Schnorr generator"));
    }
    if !cfg!(feature = "benchmark-unchecked-points") {
        generator
            .into_affine()
            .check()
            .map_err(|_| FdeError::InvalidPoint("Schnorr generator"))?;
        keypair
            .public
            .check()
            .map_err(|_| FdeError::InvalidPoint("Schnorr public key"))?;
    }
    if (*generator * keypair.secret).into_affine() != keypair.public {
        return Err(FdeError::InvalidParameter(
            "Schnorr keypair does not use the protocol generator",
        ));
    }

    let nonce = Scalar::rand(rng);
    let r = (*generator * nonce).into_affine();
    let challenge = signature_challenge(&keypair.public, &r, message)?;
    let s = nonce + challenge * keypair.secret;
    Ok(SchnorrSignature { r, s })
}

/// Verify `s·g = R + H(X,R,m)·X`.
pub fn verify(
    generator: &G1PointProj,
    public_key: &G1Point,
    message: &[u8],
    signature: &SchnorrSignature,
) -> Result<bool, FdeError> {
    if generator.is_zero()
        || (!cfg!(feature = "benchmark-unchecked-points")
            && (public_key.check().is_err()
                || signature.check().is_err()
                || generator.into_affine().check().is_err()))
    {
        return Ok(false);
    }

    let challenge = signature_challenge(public_key, &signature.r, message)?;
    let left = *generator * signature.s;
    let right = signature.r.into_group() + public_key.into_group() * challenge;
    Ok(left == right)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng;
    use ark_ec::Group;

    /// Verify a valid signature and reject message/key substitution.
    #[test]
    fn schnorr_round_trip_and_binding() {
        let rng = &mut test_rng();
        let generator = G1PointProj::generator();
        let signer = SchnorrKeypair::generate(&generator, rng);
        let other = SchnorrKeypair::generate(&generator, rng);
        let signature = sign(&generator, &signer, b"state-7", rng).unwrap();

        assert!(verify(&generator, &signer.public, b"state-7", &signature).unwrap());
        assert!(!verify(&generator, &signer.public, b"state-8", &signature).unwrap());
        assert!(!verify(&generator, &other.public, b"state-7", &signature).unwrap());
    }
}
