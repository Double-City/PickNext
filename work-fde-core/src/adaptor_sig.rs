//! Exact Schnorr adaptor algorithms in sigconf.tex, Eqs. (3)--(4).
//!
//! For puzzle `A = u·g`, Buyer samples `k`, shifts the nonce to
//! `R̂ = k·g + A`, and returns `s̃ = k + e·a`. Seller verifies
//! `s̃·g = R̂ - A + e·X`, then publishes `s = s̃ + u`. The resulting
//! `(R̂,s)` is an ordinary Schnorr signature and reveals
//! `u = s-s̃` to Buyer.

use crate::error::FdeError;
use crate::pairing::{G1Point, G1PointProj, Scalar};
use crate::schnorr::{SchnorrKeypair, SchnorrSignature, signature_challenge};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use ark_std::{Zero, rand::RngCore};

/// Buyer pre-signature `(R̂,s̃)` bound algebraically to one puzzle `A`.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct AdaptorPreSignature {
    /// Shifted commitment `R̂ = k·g + A`.
    pub r_hat: G1Point,
    /// Incomplete response `s̃ = k + H(X,R̂,m)·a`.
    pub s_hat: Scalar,
}

/// Create a pre-signature for `message` and the private puzzle point `A`.
///
/// The challenge deliberately excludes `A`, as specified by the protocol.
/// Binding to `A` comes from the pre-verification equation and is unique for a
/// fixed `(X,m,R̂,s̃)`.
pub fn pre_sign(
    generator: &G1PointProj,
    buyer_key: &SchnorrKeypair,
    message: &[u8],
    puzzle: &G1Point,
    rng: &mut (impl RngCore + ark_std::rand::CryptoRng),
) -> Result<AdaptorPreSignature, FdeError> {
    if generator.is_zero() {
        return Err(FdeError::IdentityPoint("adaptor generator"));
    }
    if !cfg!(feature = "benchmark-unchecked-points") {
        generator
            .into_affine()
            .check()
            .map_err(|_| FdeError::InvalidPoint("adaptor generator"))?;
        puzzle
            .check()
            .map_err(|_| FdeError::InvalidPoint("adaptor puzzle A"))?;
        buyer_key
            .public
            .check()
            .map_err(|_| FdeError::InvalidPoint("Buyer public key"))?;
    }
    if (*generator * buyer_key.secret).into_affine() != buyer_key.public {
        return Err(FdeError::InvalidParameter(
            "Buyer keypair does not use the protocol generator",
        ));
    }

    // The manuscript samples over all F_q, including k=0 and R_hat=identity.
    let nonce = Scalar::rand(rng);
    let r_hat = (*generator * nonce + puzzle.into_group()).into_affine();
    let challenge = signature_challenge(&buyer_key.public, &r_hat, message)?;
    Ok(AdaptorPreSignature {
        r_hat,
        s_hat: nonce + challenge * buyer_key.secret,
    })
}

/// Verify `s̃·g = R̂ - A + H(X,R̂,m)·X`.
pub fn pre_verify(
    generator: &G1PointProj,
    buyer_public_key: &G1Point,
    message: &[u8],
    puzzle: &G1Point,
    pre_signature: &AdaptorPreSignature,
) -> Result<bool, FdeError> {
    if generator.is_zero()
        || (!cfg!(feature = "benchmark-unchecked-points")
            && (buyer_public_key.check().is_err()
                || puzzle.check().is_err()
                || pre_signature.check().is_err()
                || generator.into_affine().check().is_err()))
    {
        return Ok(false);
    }

    let challenge = signature_challenge(buyer_public_key, &pre_signature.r_hat, message)?;
    let left = *generator * pre_signature.s_hat;
    let right = pre_signature.r_hat.into_group() - puzzle.into_group()
        + buyer_public_key.into_group() * challenge;
    Ok(left == right)
}

/// Complete a valid pre-signature with witness `u`.
///
/// The explicit check `u·g=A` prevents a caller from producing and persisting
/// a malformed settlement package by accidentally supplying the wrong round's
/// mask or data value.
pub fn adapt(
    generator: &G1PointProj,
    puzzle: &G1Point,
    pre_signature: &AdaptorPreSignature,
    witness: Scalar,
) -> Result<SchnorrSignature, FdeError> {
    // Seller performs PreVerify before this call, as in Exchange. Adapt itself
    // checks the witness and adds scalars; it does not repeat PreVerify/Verify.
    if generator.is_zero()
        || (!cfg!(feature = "benchmark-unchecked-points")
            && (generator.into_affine().check().is_err()
                || puzzle.check().is_err()
                || pre_signature.check().is_err()))
    {
        return Err(FdeError::InvalidPreSignature);
    }
    if (*generator * witness).into_affine() != *puzzle {
        return Err(FdeError::InvalidExtractedWitness);
    }

    let completed = SchnorrSignature {
        r: pre_signature.r_hat,
        s: pre_signature.s_hat + witness,
    };
    Ok(completed)
}

/// Extract `u = s-s̃` and verify both the shared `R̂` and `u·g=A`.
pub fn extract(
    generator: &G1PointProj,
    buyer_public_key: &G1Point,
    message: &[u8],
    puzzle: &G1Point,
    pre_signature: &AdaptorPreSignature,
    completed_signature: &SchnorrSignature,
) -> Result<Scalar, FdeError> {
    if generator.is_zero()
        || (!cfg!(feature = "benchmark-unchecked-points")
            && (generator.into_affine().check().is_err()
                || buyer_public_key.check().is_err()
                || puzzle.check().is_err()
                || pre_signature.check().is_err()))
        || completed_signature.s.check().is_err()
    {
        return Err(FdeError::InvalidExtractedWitness);
    }
    if pre_signature.r_hat != completed_signature.r {
        return Err(FdeError::InvalidExtractedWitness);
    }
    // Same key/message/nonce => same c and shared R+c*pk. Validate the common
    // points once, then check BOTH equations independently; this is not merely
    // checking the difference, which would accept two equally corrupted responses.
    // The completed nonce is already validated because it equals r_hat above.
    let c = signature_challenge(buyer_public_key, &pre_signature.r_hat, message)?;
    let common = pre_signature.r_hat.into_group() + buyer_public_key.into_group() * c;
    if *generator * pre_signature.s_hat != common - puzzle.into_group()
        || *generator * completed_signature.s != common
    {
        return Err(FdeError::InvalidExtractedWitness);
    }
    let witness = completed_signature.s - pre_signature.s_hat;
    if (*generator * witness).into_affine() != *puzzle {
        return Err(FdeError::InvalidExtractedWitness);
    }
    Ok(witness)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schnorr::verify;
    use crate::test_rng;
    use ark_ec::Group;
    use ark_ff::UniformRand;

    /// Test pre-sign, adapt, ordinary verification, extraction, and tampering.
    #[test]
    fn adaptor_signature_protocol_equations() {
        let rng = &mut test_rng();
        let generator = G1PointProj::generator();
        let buyer = SchnorrKeypair::generate(&generator, rng);
        let witness = Scalar::rand(rng);
        let puzzle = (generator * witness).into_affine();
        let pre = pre_sign(&generator, &buyer, b"payment-state", &puzzle, rng).unwrap();

        assert!(pre_verify(&generator, &buyer.public, b"payment-state", &puzzle, &pre).unwrap());
        assert!(!pre_verify(&generator, &buyer.public, b"other-state", &puzzle, &pre).unwrap());

        let signature = adapt(&generator, &puzzle, &pre, witness).unwrap();
        assert!(verify(&generator, &buyer.public, b"payment-state", &signature).unwrap());
        assert_eq!(
            extract(
                &generator,
                &buyer.public,
                b"payment-state",
                &puzzle,
                &pre,
                &signature
            )
            .unwrap(),
            witness
        );
    }
}
