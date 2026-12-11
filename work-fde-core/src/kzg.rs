//! KZG Commit/Open/VerifyEval from sigconf.tex; no hiding-power or setup machinery.
use crate::{error::FdeError, pairing::*, parameters::PublicParameters};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM, pairing::Pairing};
use ark_ff::Zero;
use ark_serialize::Valid;
/// Coefficients of phi(X), lowest degree first.
pub type Polynomial381 = ark_poly::univariate::DensePolynomial<Scalar>;

/// Normalize the mathematical degree without cloning caller-owned coefficients.
/// DensePolynomial's public vector may contain arbitrary trailing zeros.
fn coefficients(phi: &Polynomial381) -> &[Scalar] {
    let len = phi
        .coeffs
        .iter()
        .rposition(|x| !x.is_zero())
        .map_or(0, |i| i + 1);
    &phi.coeffs[..len]
}

/// Commit using one variable-base MSM over the imported monomial powers.
pub fn commit(pp: &PublicParameters, phi: &Polynomial381) -> Result<G1Point, FdeError> {
    let coeffs = coefficients(phi);
    if coeffs.len().saturating_sub(1) > pp.capacity() {
        return Err(FdeError::InvalidParameter("KZG degree exceeds CRS"));
    }
    Ok(G1PointProj::msm_unchecked(&pp.g1_powers()[..coeffs.len()], coeffs).into_affine())
}

/// Synthetic division computes Q=(phi-phi(z))/(X-z) in O(degree) field work;
/// one MSM yields W=[Q(tau)]_1. Constants have Q=0, W=identity.
pub fn open(
    pp: &PublicParameters,
    phi: &Polynomial381,
    z: Scalar,
) -> Result<(Scalar, G1Point), FdeError> {
    let coeffs = coefficients(phi);
    if coeffs.len().saturating_sub(1) > pp.capacity() {
        return Err(FdeError::InvalidParameter("KZG degree exceeds CRS"));
    }
    if coeffs.len() <= 1 {
        return Ok((
            coeffs.first().copied().unwrap_or_else(Scalar::zero),
            G1Point::zero(),
        ));
    }
    let d = coeffs.len() - 1;
    let mut q = vec![Scalar::zero(); d];
    q[d - 1] = coeffs[d];
    for j in (1..d).rev() {
        q[j - 1] = coeffs[j] + z * q[j];
    }
    let value = coeffs[0] + z * q[0];
    Ok((
        value,
        G1PointProj::msm_unchecked(&pp.g1_powers()[..d], &q).into_affine(),
    ))
}

/// Check e(C-y g,g2)=e(W,tau g2-z g2) with one final exponentiation.
pub fn verify(
    pp: &PublicParameters,
    commitment: G1Point,
    z: Scalar,
    value: Scalar,
    witness: G1Point,
) -> Result<bool, FdeError> {
    if !cfg!(feature = "benchmark-unchecked-points") {
        commitment
            .check()
            .map_err(|_| FdeError::InvalidPoint("KZG commitment"))?;
        witness
            .check()
            .map_err(|_| FdeError::InvalidPoint("KZG witness"))?;
    }
    let lhs = commitment.into_group() - pp.mul_g(value);
    let rhs = pp.g2_powers()[1].into_group() - pp.g2_powers()[0] * z;
    Ok(Bls12Engine::multi_pairing(
        [lhs.into_affine(), -witness],
        [pp.prepared_g2(), rhs.into_affine().into()],
    )
    .is_zero())
}
