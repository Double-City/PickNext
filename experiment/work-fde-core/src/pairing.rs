//! Concrete type-3 groups for sigconf.tex: additive notation in the Rust code.
/// Pairing engine e: G1 × G2 → GT.
pub type Bls12Engine = ark_bls12_381::Bls12_381;
/// Canonical G1 point (48 compressed bytes).
pub type G1Point = ark_bls12_381::G1Affine;
/// G1 arithmetic representation.
pub type G1PointProj = ark_bls12_381::G1Projective;
/// Canonical G2 point (96 compressed bytes).
pub type G2Point = ark_bls12_381::G2Affine;
/// Prime-order scalar field (32 encoded bytes; modulus has 255 bits).
pub type Scalar = ark_bls12_381::Fr;
