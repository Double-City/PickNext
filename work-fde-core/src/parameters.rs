//! Validated public KZG powers and independent h. No parameter-generation code.
//! The executable uses the sufficient CRS projection (G1 monomials, G2, tau G2).
//! Additional G2 monomials in the paper are not used by any implemented equation.
use crate::{error::FdeError, pairing::*};
use ark_bls12_381::g1::Config;
use ark_ec::hashing::{
    HashToCurve, curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher,
};
use ark_ec::{AffineRepr, pairing::Pairing, scalar_mul::fixed_base::FixedBase};
use ark_ff::{PrimeField, Zero, field_hashers::DefaultFieldHasher};
use ark_serialize::{CanonicalSerialize, Valid};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use std::sync::Arc;

/// Four-bit tables share scalar doublings across all uses of the fixed bases.
const FIXED_WINDOW: usize = 4;

/// Private fields prevent mutation after subgroup and adjacent-power checks.
#[derive(Clone)]
pub struct PublicParameters {
    g1: Vec<G1Point>,
    g2: [G2Point; 2],
    h: G1Point,
    digest: [u8; 32],
    // Derived local caches, not new CRS elements or a new trusted setup.
    g_table: Arc<Vec<Vec<G1Point>>>,
    h_table: Arc<Vec<Vec<G1Point>>>,
    prepared_g2: <Bls12Engine as Pairing>::G2Prepared,
    first_forbidden_index: Option<usize>,
}
impl PublicParameters {
    /// First-base generator g.
    pub fn generator(&self) -> G1PointProj {
        self.g1[0].into_group()
    }
    /// Independent h=HashToGroup(encode(CRS)||FDE-mask-base).
    pub fn mask_generator(&self) -> G1Point {
        self.h
    }
    /// h in the arithmetic representation.
    pub fn mask_generator_projective(&self) -> G1PointProj {
        self.h.into_group()
    }
    /// Read-only monomial powers for KZG MSMs.
    pub fn g1_powers(&self) -> &[G1Point] {
        &self.g1
    }
    /// The two G2 powers used in every opening equation.
    pub fn g2_powers(&self) -> &[G2Point; 2] {
        &self.g2
    }
    /// Digest binding ALL stored public powers and their length to Fiat–Shamir.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    /// Largest supported n (paper supplies powers through degree n).
    pub fn capacity(&self) -> usize {
        self.g1.len() - 1
    }
    /// Fixed-base g*s, algebraically identical to ordinary scalar multiplication.
    /// Like Arkworks MSM, table access is not claimed to be constant-time.
    pub fn mul_g(&self, scalar: Scalar) -> G1PointProj {
        FixedBase::windowed_mul(self.g_table.len(), FIXED_WINDOW, &self.g_table, &scalar)
    }
    /// Fixed-base h*s using the immutable independent-base table.
    pub fn mul_h(&self, scalar: Scalar) -> G1PointProj {
        FixedBase::windowed_mul(self.h_table.len(), FIXED_WINDOW, &self.h_table, &scalar)
    }
    /// Measurement-only entry point to the exact internal PuzzleGen MSM path.
    /// Excludes evaluation/commitment; does not change arithmetic or its tables.
    #[cfg(feature = "benchmark-unchecked-points")]
    pub fn benchmark_puzzle_multiples(
        &self,
        u: &[Scalar],
        r: &[Scalar],
    ) -> (Vec<G1PointProj>, Vec<G1PointProj>) {
        self.puzzle_multiples(u, r)
    }
    /// Reuse tables for puzzle vectors; larger batches choose wider local windows.
    pub(crate) fn puzzle_multiples(
        &self,
        u: &[Scalar],
        r: &[Scalar],
    ) -> (Vec<G1PointProj>, Vec<G1PointProj>) {
        let bits = Scalar::MODULUS_BIT_SIZE as usize;
        let window = FixedBase::get_mul_window_size(u.len());
        if window > FIXED_WINDOW {
            let gt = FixedBase::get_window_table(bits, window, self.generator());
            let ht = FixedBase::get_window_table(bits, window, self.mask_generator_projective());
            (
                FixedBase::msm(bits, window, &gt, u),
                FixedBase::msm(bits, window, &ht, r),
            )
        } else {
            (
                FixedBase::msm(bits, FIXED_WINDOW, &self.g_table, u),
                FixedBase::msm(bits, FIXED_WINDOW, &self.h_table, r),
            )
        }
    }
    /// Reuse the fixed second-group generator's Miller-loop preparation.
    pub(crate) fn prepared_g2(&self) -> <Bls12Engine as Pairing>::G2Prepared {
        self.prepared_g2.clone()
    }
    /// Enforce n>0, capacity, and tau not in {0,...,n-1} without knowing tau.
    /// On supported 32/64-bit targets usize::MAX < q, hence n<q automatically.
    pub fn validate_size(&self, n: usize) -> Result<(), FdeError> {
        if n == 0 || n > self.capacity() {
            return Err(FdeError::InvalidParameter("n outside CRS capacity"));
        }
        if self.first_forbidden_index.is_some_and(|i| i < n) {
            return Err(FdeError::InvalidParameter("CRS trapdoor lies in [n]"));
        }
        Ok(())
    }
}

/// Import existing public powers. Consistency checks do NOT establish that
/// toxic waste was erased; provenance remains an external trust assumption.
pub fn from_public_powers(
    g1: Vec<G1Point>,
    g2: [G2Point; 2],
) -> Result<PublicParameters, FdeError> {
    if g1.len() < 2 {
        return Err(FdeError::InvalidParameter(
            "at least two G1 powers required",
        ));
    }
    for p in &g1 {
        p.check().map_err(|_| FdeError::InvalidPoint("CRS G1"))?;
        if p.is_zero() {
            return Err(FdeError::IdentityPoint("CRS G1"));
        }
    }
    for p in &g2 {
        p.check().map_err(|_| FdeError::InvalidPoint("CRS G2"))?;
        if p.is_zero() {
            return Err(FdeError::IdentityPoint("CRS G2"));
        }
    }
    for pair in g1.windows(2) {
        if !Bls12Engine::multi_pairing([pair[1], -pair[0]], [g2[0], g2[1]]).is_zero() {
            return Err(FdeError::InvalidParameter("inconsistent CRS powers"));
        }
    }
    let mut bytes = Vec::new();
    g1.serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    g2.serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    let digest = Sha3_256::digest(&bytes).into();
    bytes.extend_from_slice(b"FDE-mask-base");
    type H = MapToCurveBasedHasher<G1PointProj, DefaultFieldHasher<Sha256, 128>, WBMap<Config>>;
    let hasher = H::new(b"FDE-mask-base/BLS12381G1_XMD:SHA-256_SSWU_RO_")
        .map_err(|e| FdeError::General(e.to_string()))?;
    let h = hasher
        .hash(&bytes)
        .map_err(|e| FdeError::General(e.to_string()))?;
    if h.is_zero() || h == g1[0] {
        return Err(FdeError::InvalidParameter("invalid independent base"));
    }
    // Establish tau!=i checks once on immutable powers. Retain the first bad
    // index rather than weakening validation for any later choice of n.
    let tau_g = g1[1].into_group();
    let mut i_g = G1PointProj::zero();
    let first_forbidden_index = (0..g1.len() - 1).find(|_| {
        let equal = i_g == tau_g;
        i_g += g1[0];
        equal
    });
    let bits = Scalar::MODULUS_BIT_SIZE as usize;
    let g_table = Arc::new(FixedBase::get_window_table(
        bits,
        FIXED_WINDOW,
        g1[0].into_group(),
    ));
    let h_table = Arc::new(FixedBase::get_window_table(
        bits,
        FIXED_WINDOW,
        h.into_group(),
    ));
    let prepared_g2 = g2[0].into();
    Ok(PublicParameters {
        g1,
        g2,
        h,
        digest,
        g_table,
        h_table,
        prepared_g2,
        first_forbidden_index,
    })
}
