//! sigconf.tex Appendix "The Algebraic Batch Proof", Eqs. (10)--(24).
//! Coordinates are EXACTLY i=0,...,n-1; there is no FFT-domain variant.
//! Prover uses Eq. (14) on immutable registered witnesses; verifier executes
//! Eq. (12)'s two public-vector MSMs. These compute identical public points.
use crate::{
    error::FdeError,
    kzg::{self, Polynomial381},
    pairing::*,
    parameters::PublicParameters,
    transcript::FsTranscript,
};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM, pairing::Pairing};
use ark_ff::{One, UniformRand, Zero};
use ark_poly::{DenseUVPolynomial, Polynomial};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use rand::{CryptoRng, RngCore};
#[cfg(feature = "parallel")]
use rayon::prelude::*;

/// Public x=(C_phi,A,B,CRS,n); the validated CRS is passed separately.
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BatchStatement {
    /// Degree bound / count of consecutive coordinates.
    pub n: u64,
    /// KZG commitment C_phi.
    pub commitment: G1Point,
    /// A_i=(phi(i)+r_i)g; identity is permitted by the paper's relation.
    pub a: Vec<G1Point>,
    /// B_i=r_i h; zero r_i is permitted.
    pub b: Vec<G1Point>,
}

/// Eq. (23): five G1 elements and three Fr elements (336 compressed bytes).
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BatchPuzzleProof {
    /// Eq. (17), C_alpha=x_alpha g+rho D_alpha.
    pub c_alpha: G1Point,
    /// Eq. (17), W_bar=W_alpha-rho g.
    pub w_bar: G1Point,
    /// Eq. (20), (a_x+a_r)g.
    pub t_a: G1Point,
    /// Eq. (20), a_r h.
    pub t_b: G1Point,
    /// Eq. (20), a_x g+a_rho D_alpha.
    pub t_c: G1Point,
    /// Eq. (22), a_x+c x_alpha.
    pub z_x: Scalar,
    /// Eq. (22), a_r+c r_alpha.
    pub z_r: Scalar,
    /// Eq. (22), a_rho+c rho.
    pub z_rho: Scalar,
}

/// Immutable already-published dataset. Registration computes phi(i)=values[i]
/// and C_phi once; each later Prepare generates fresh masks and puzzles without
/// charging the published data commitment again. No unchecked caller-supplied
/// commitment is accepted by this cache.
pub struct CommittedDataset<'a> {
    pp: &'a PublicParameters,
    phi: Polynomial381,
    values: Vec<Scalar>,
    commitment: G1Point,
}
impl<'a> CommittedDataset<'a> {
    /// Register actual field-element data at the manuscript's integer indices.
    /// FFTs accelerate coefficient multiplication only, not the data domain.
    pub fn new(pp: &'a PublicParameters, values: Vec<Scalar>) -> Result<Self, FdeError> {
        pp.validate_size(values.len())?;
        let phi = crate::evaluation::interpolate_consecutive(&values);
        let commitment = kzg::commit(pp, &phi)?;
        Ok(Self {
            pp,
            phi,
            values,
            commitment,
        })
    }

    /// Published data commitment; independent of subsequent purchase choices.
    pub fn commitment(&self) -> G1Point {
        self.commitment
    }

    /// Fresh real Prepare: sample r_i, compute A_i=(x_i+r_i)g and B_i=r_i h.
    /// Cached immutable phi/values are copied into the prover's owned witness.
    pub fn prepare(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<PreparedProver<'a>, FdeError> {
        let masks: Vec<_> = (0..self.values.len())
            .map(|_| Scalar::rand(&mut *rng))
            .collect();
        let u: Vec<_> = self
            .values
            .iter()
            .zip(&masks)
            .map(|(x, r)| *x + r)
            .collect();
        let (a, b) = self.pp.puzzle_multiples(&u, &masks);
        let statement = BatchStatement {
            n: self.values.len() as u64,
            commitment: self.commitment,
            a: G1PointProj::normalize_batch(&a),
            b: G1PointProj::normalize_batch(&b),
        };
        Ok(PreparedProver {
            pp: self.pp,
            phi: self.phi.clone(),
            masks,
            values: self.values.clone(),
            statement,
        })
    }
}

/// Locally established x,w. No mutable getters or unchecked constructors.
/// Preparing x,w is separate from BatchProve; no validation is hidden in a
/// boolean flag and no FFT/interpolation changes phi(i) to phi(z_i).
pub struct PreparedProver<'a> {
    pp: &'a PublicParameters,
    phi: Polynomial381,
    masks: Vec<Scalar>,
    values: Vec<Scalar>,
    statement: BatchStatement,
}
impl<'a> PreparedProver<'a> {
    /// PuzzleGen: independently sample every r_i uniformly in F_q, INCLUDING 0.
    pub fn new(
        pp: &'a PublicParameters,
        phi: Polynomial381,
        n: usize,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, FdeError> {
        pp.validate_size(n)?;
        let masks = (0..n).map(|_| Scalar::rand(&mut *rng)).collect();
        Self::from_witness(pp, phi, masks)
    }
    /// Establish C_phi, A_i, B_i from the supplied polynomial and masks.
    /// This is the relation-checked registration path of the local NIZK box.
    /// Integer-point evaluation uses a fast product/remainder tree for large
    /// high-degree inputs; this is preparation, not part of BatchProve.
    pub fn from_witness(
        pp: &'a PublicParameters,
        phi: Polynomial381,
        masks: Vec<Scalar>,
    ) -> Result<Self, FdeError> {
        let n = masks.len();
        pp.validate_size(n)?;
        // DensePolynomial exposes its coefficient vector publicly. Normalize
        // trailing zeros before its degree() contract is used on caller input.
        let phi = Polynomial381::from_coefficients_vec(phi.coeffs);
        if phi.degree() >= n {
            return Err(FdeError::InvalidParameter("degree must be < n"));
        }
        let values = crate::evaluation::consecutive(&phi, n);
        let u: Vec<_> = values.iter().zip(&masks).map(|(x, r)| *x + r).collect();
        let (a, b) = pp.puzzle_multiples(&u, &masks);
        let a = G1PointProj::normalize_batch(&a);
        let b = G1PointProj::normalize_batch(&b);
        let statement = BatchStatement {
            n: n as u64,
            commitment: kzg::commit(pp, &phi)?,
            a,
            b,
        };
        Ok(Self {
            pp,
            phi,
            masks,
            values,
            statement,
        })
    }
    /// Register externally supplied x,w only if every relation holds exactly.
    /// All expensive witness checks occur here, never silently skipped by prove.
    pub fn register(
        pp: &'a PublicParameters,
        statement: &BatchStatement,
        phi: Polynomial381,
        masks: Vec<Scalar>,
    ) -> Result<Self, FdeError> {
        validate_statement(pp, statement)?;
        let registered = Self::from_witness(pp, phi, masks)?;
        let expected = registered.statement();
        if statement.n != expected.n
            || statement.commitment != expected.commitment
            || statement.a != expected.a
            || statement.b != expected.b
        {
            return Err(FdeError::InvalidBatchProof(
                "witness does not satisfy relation",
            ));
        }
        Ok(registered)
    }
    /// Borrow public x; changing it requires constructing another registration.
    pub fn statement(&self) -> &BatchStatement {
        &self.statement
    }
    /// Immutable setup identity used to reject parameter substitution in Exchange.
    pub fn crs_digest(&self) -> &[u8; 32] {
        self.pp.digest()
    }
    /// Seller-only plaintext phi(i) and r_i for adaptation and release.
    pub fn release_witness(&self, index: usize) -> Result<(Scalar, Scalar), FdeError> {
        self.values
            .get(index)
            .copied()
            .zip(self.masks.get(index).copied())
            .ok_or(FdeError::IndexOutOfRange(index as u64))
    }
    /// Execute the three steps, evaluating Eq. (12) through the EXACT Eq. (14)
    /// identity. Only the registered immutable witness permits this shortcut.
    /// Uniform rho over all F_q preserves the paper's perfect masked-opening
    /// simulation; do not reject rho=0 or identity proof elements.
    pub fn prove(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<BatchPuzzleProof, FdeError> {
        let x = &self.statement;
        let bytes = statement_bytes(x)?;
        let alpha = derive_alpha(self.pp, x, &bytes)?;
        let weights = lagrange_coefficients(self.masks.len(), alpha)?;
        let (x_alpha, w_alpha) = kzg::open(self.pp, &self.phi, alpha)?;
        let r_alpha = self
            .masks
            .iter()
            .zip(&weights)
            .fold(Scalar::zero(), |sum, (r, l)| sum + *r * l);
        let a_alpha = self.pp.mul_g(x_alpha + r_alpha).into_affine();
        let b_alpha = self.pp.mul_h(r_alpha).into_affine();
        let (d, d_hat) = opening_bases(self.pp, alpha)?;
        let rho = Scalar::rand(&mut *rng);
        let c_alpha = (self.pp.mul_g(x_alpha) + d * rho).into_affine();
        let w_bar = (w_alpha.into_group() - self.pp.mul_g(rho)).into_affine();
        let ax = Scalar::rand(&mut *rng);
        let ar = Scalar::rand(&mut *rng);
        let ap = Scalar::rand(&mut *rng);
        let mut proof = BatchPuzzleProof {
            c_alpha,
            w_bar,
            t_a: self.pp.mul_g(ax + ar).into_affine(),
            t_b: self.pp.mul_h(ar).into_affine(),
            t_c: (self.pp.mul_g(ax) + d * ap).into_affine(),
            z_x: Scalar::zero(),
            z_r: Scalar::zero(),
            z_rho: Scalar::zero(),
        };
        let c = sigma_challenge(
            self.pp,
            &bytes,
            alpha,
            a_alpha,
            b_alpha,
            d.into_affine(),
            d_hat,
            &proof,
        )?;
        proof.z_x = ax + c * x_alpha;
        proof.z_r = ar + c * r_alpha;
        proof.z_rho = ap + c * rho;
        Ok(proof)
    }
}

/// Eq. (11) for consecutive integer points, without O(n²) product loops:
/// V(alpha)=prod_k(alpha-k), V'(i)=i!*(-1)^(n-1-i)*(n-1-i)!;
/// L_i=V(alpha)/((alpha-i)V'(i)). One batch inversion gives O(n) field work.
pub fn lagrange_coefficients(n: usize, alpha: Scalar) -> Result<Vec<Scalar>, FdeError> {
    if n == 0 {
        return Err(FdeError::InvalidParameter("empty evaluation set"));
    }
    let mut factorial = vec![Scalar::one(); n];
    for i in 1..n {
        factorial[i] = factorial[i - 1] * Scalar::from(i as u64);
    }
    let mut product = Scalar::one();
    let mut denominators = Vec::with_capacity(n);
    for i in 0..n {
        let delta = alpha - Scalar::from(i as u64);
        if delta.is_zero() {
            return Err(FdeError::InvalidParameter("alpha in [n]"));
        }
        product *= delta;
        let mut derivative = factorial[i] * factorial[n - 1 - i];
        if (n - 1 - i) % 2 == 1 {
            derivative = -derivative;
        }
        denominators.push(delta * derivative);
    }
    ark_ff::batch_inversion(&mut denominators);
    for weight in &mut denominators {
        *weight *= product;
    }
    Ok(denominators)
}

/// Shape and exact subgroup validation for every received point. Identity is a
/// valid prime-order group element, unlike a malformed or wrong-subgroup point.
fn validate_statement(pp: &PublicParameters, x: &BatchStatement) -> Result<(), FdeError> {
    let n = usize::try_from(x.n).map_err(|_| FdeError::InvalidParameter("n overflows usize"))?;
    pp.validate_size(n)?;
    if x.a.len() != n || x.b.len() != n {
        return Err(FdeError::InvalidParameter("statement lengths"));
    }
    if !cfg!(feature = "benchmark-unchecked-points") {
        x.commitment
            .check()
            .map_err(|_| FdeError::InvalidPoint("commitment"))?;
        #[cfg(feature = "parallel")]
        x.a.par_iter()
            .chain(x.b.par_iter())
            .try_for_each(|p| p.check().map_err(|_| FdeError::InvalidPoint("puzzle")))?;
        #[cfg(not(feature = "parallel"))]
        for p in x.a.iter().chain(&x.b) {
            p.check().map_err(|_| FdeError::InvalidPoint("puzzle"))?;
        }
    }
    Ok(())
}

/// Canonically bind x, including n and a digest of the complete stored CRS.
fn bind_statement(
    t: &mut FsTranscript,
    pp: &PublicParameters,
    encoded: &[u8],
) -> Result<(), FdeError> {
    t.absorb_bytes(b"CRS", pp.digest());
    t.absorb_serializable(b"h", &pp.mask_generator())?;
    t.absorb_bytes(b"statement", encoded);
    Ok(())
}

/// Serialize the unchanged public tuple once per prove/verify, not once per
/// Fiat–Shamir stage. Encoding bytes and transcript framing stay identical.
fn statement_bytes(x: &BatchStatement) -> Result<Vec<u8>, FdeError> {
    let mut bytes = Vec::with_capacity(x.compressed_size());
    x.serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    Ok(bytes)
}

/// Eq. (10), rejection sampling excludes exactly the consecutive coordinates.
fn derive_alpha(
    pp: &PublicParameters,
    x: &BatchStatement,
    encoded: &[u8],
) -> Result<Scalar, FdeError> {
    let mut t = FsTranscript::new(b"batch-alpha");
    bind_statement(&mut t, pp, encoded)?;
    loop {
        let alpha: Scalar = t.squeeze_scalar(b"alpha");
        if !(0..x.n).any(|i| alpha == Scalar::from(i)) {
            return Ok(alpha);
        }
    }
}

/// Eq. (12): verifier MUST aggregate the actual received public vectors.
fn aggregate(x: &BatchStatement, weights: &[Scalar]) -> (G1Point, G1Point) {
    (
        G1PointProj::msm_unchecked(&x.a, weights).into_affine(),
        G1PointProj::msm_unchecked(&x.b, weights).into_affine(),
    )
}

/// Eq. (15); reject D=1 or D_hat=1 explicitly on both sides.
fn opening_bases(pp: &PublicParameters, alpha: Scalar) -> Result<(G1PointProj, G2Point), FdeError> {
    let d = pp.g1_powers()[1].into_group() - pp.mul_g(alpha);
    let d_hat = (pp.g2_powers()[1].into_group() - pp.g2_powers()[0] * alpha).into_affine();
    if d.is_zero() || d_hat.is_zero() {
        return Err(FdeError::InvalidBatchProof("alpha equals tau"));
    }
    Ok((d, d_hat))
}

/// Eq. (21): hash x,alpha,A_alpha,B_alpha,D,D_hat,C_alpha,W_bar,T_A,T_B,T_C.
#[allow(clippy::too_many_arguments)]
fn sigma_challenge(
    pp: &PublicParameters,
    encoded: &[u8],
    alpha: Scalar,
    a: G1Point,
    b: G1Point,
    d: G1Point,
    d_hat: G2Point,
    p: &BatchPuzzleProof,
) -> Result<Scalar, FdeError> {
    let mut t = FsTranscript::new(b"batch-consistency");
    bind_statement(&mut t, pp, encoded)?;
    t.absorb_scalar(b"alpha", &alpha)?;
    for (label, point) in [
        (b"A-alpha" as &'static [u8], a),
        (b"B-alpha", b),
        (b"D-alpha", d),
    ] {
        t.absorb_serializable(label, &point)?;
    }
    t.absorb_serializable(b"D-hat-alpha", &d_hat)?;
    for (label, point) in [
        (b"C-alpha" as &'static [u8], p.c_alpha),
        (b"W-bar", p.w_bar),
        (b"T-A", p.t_a),
        (b"T-B", p.t_b),
        (b"T-C", p.t_c),
    ] {
        t.absorb_serializable(label, &point)?;
    }
    Ok(t.squeeze_scalar(b"c"))
}

/// BatchVerify: both MSMs, masked KZG and all three Sigma equations always run.
/// The explicit experiment-only `benchmark-unchecked-points` feature omits
/// curve/subgroup membership checks, not shape checks or protocol equations.
pub fn verify(
    pp: &PublicParameters,
    x: &BatchStatement,
    p: &BatchPuzzleProof,
) -> Result<(), FdeError> {
    validate_statement(pp, x)?;
    if !cfg!(feature = "benchmark-unchecked-points") {
        p.check()
            .map_err(|_| FdeError::InvalidPoint("batch proof"))?;
    }
    let bytes = statement_bytes(x)?;
    let alpha = derive_alpha(pp, x, &bytes)?;
    let weights = lagrange_coefficients(x.n as usize, alpha)?;
    let (a, b) = aggregate(x, &weights);
    let (d, d_hat) = opening_bases(pp, alpha)?;
    let c = sigma_challenge(pp, &bytes, alpha, a, b, d.into_affine(), d_hat, p)?;
    let lhs = (x.commitment.into_group() - p.c_alpha).into_affine();
    if !Bls12Engine::multi_pairing([lhs, -p.w_bar], [pp.prepared_g2(), d_hat.into()]).is_zero() {
        return Err(FdeError::InvalidBatchProof("Eq.18 masked KZG"));
    }
    if pp.mul_g(p.z_x + p.z_r) != p.t_a.into_group() + a * c {
        return Err(FdeError::InvalidBatchProof("Eq.24 A"));
    }
    if pp.mul_h(p.z_r) != p.t_b.into_group() + b * c {
        return Err(FdeError::InvalidBatchProof("Eq.24 B"));
    }
    if pp.mul_g(p.z_x) + d * p.z_rho != p.t_c.into_group() + p.c_alpha * c {
        return Err(FdeError::InvalidBatchProof("Eq.24 C"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_poly::DenseUVPolynomial;

    /// With the SAME randomness, Eq. (14) and fixed-base caches must produce
    /// exactly the bytes of the literal Eq. (12) MSM construction, not merely
    /// a proof accepted by a similarly optimized verifier. Reference is test-only.
    #[test]
    fn optimized_prover_matches_literal_equations() {
        let pp = crate::test_support::test_parameters().unwrap();
        let mut rng = crate::test_rng();
        for n in [1, 3, 16, 64] {
            let phi = Polynomial381::rand(n - 1, &mut rng);
            let prepared = PreparedProver::new(&pp, phi, n, &mut rng).unwrap();
            let mut same_rng = rng.clone();
            let actual = prepared.prove(&mut rng).unwrap();
            let x = prepared.statement();
            let bytes = statement_bytes(x).unwrap();
            let alpha = derive_alpha(&pp, x, &bytes).unwrap();
            let weights = lagrange_coefficients(n, alpha).unwrap();
            let (a, b) = aggregate(x, &weights);
            let (value, w) = kzg::open(&pp, &prepared.phi, alpha).unwrap();
            let mask = prepared
                .masks
                .iter()
                .zip(&weights)
                .fold(Scalar::zero(), |s, (r, l)| s + *r * l);
            assert_eq!(a, (pp.generator() * (value + mask)).into_affine());
            assert_eq!(b, (pp.mask_generator_projective() * mask).into_affine());
            let d = pp.g1_powers()[1].into_group() - pp.generator() * alpha;
            let dh = (pp.g2_powers()[1].into_group() - pp.g2_powers()[0] * alpha).into_affine();
            let rho = Scalar::rand(&mut same_rng);
            let ax = Scalar::rand(&mut same_rng);
            let ar = Scalar::rand(&mut same_rng);
            let ap = Scalar::rand(&mut same_rng);
            let mut reference = BatchPuzzleProof {
                c_alpha: (pp.generator() * value + d * rho).into_affine(),
                w_bar: (w.into_group() - pp.generator() * rho).into_affine(),
                t_a: (pp.generator() * (ax + ar)).into_affine(),
                t_b: (pp.mask_generator_projective() * ar).into_affine(),
                t_c: (pp.generator() * ax + d * ap).into_affine(),
                z_x: Scalar::zero(),
                z_r: Scalar::zero(),
                z_rho: Scalar::zero(),
            };
            let c =
                sigma_challenge(&pp, &bytes, alpha, a, b, d.into_affine(), dh, &reference).unwrap();
            reference.z_x = ax + c * value;
            reference.z_r = ar + c * mask;
            reference.z_rho = ap + c * rho;
            let (mut expected_bytes, mut actual_bytes) = (Vec::new(), Vec::new());
            reference.serialize_compressed(&mut expected_bytes).unwrap();
            actual.serialize_compressed(&mut actual_bytes).unwrap();
            assert_eq!(expected_bytes, actual_bytes);
            verify(&pp, x, &actual).unwrap();
        }
    }
    /// Explicit alpha=tau rejection is exercised with public degenerate powers,
    /// without invoking a setup generator or using real keys.
    #[test]
    fn opening_bases_reject_identity() {
        let fixture = crate::test_support::test_parameters().unwrap();
        let pp = crate::parameters::from_public_powers(
            vec![fixture.g1_powers()[0]; 2],
            [fixture.g2_powers()[0]; 2],
        )
        .unwrap();
        assert!(opening_bases(&pp, Scalar::one()).is_err());
        assert!(opening_bases(&pp, Scalar::from(2)).is_ok());
    }
}
