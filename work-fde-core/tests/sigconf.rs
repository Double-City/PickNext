//! Correctness and rejection tests for sigconf.tex only; no benchmark/setup.
mod support;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{Field, One, Zero};
use ark_poly::{DenseUVPolynomial, Polynomial};
use ark_serialize::CanonicalSerialize;
use rand::{CryptoRng, RngCore, SeedableRng, rngs::StdRng};
use work_fde_core::{
    adaptor_sig,
    batch_proof::{self, CommittedDataset, PreparedProver},
    channel::{self, ChannelContract, ChannelDescriptor},
    encoding,
    kzg::{self, Polynomial381},
    pairing::*,
    parameters::{self, PublicParameters},
    protocol::{BuyerSession, SellerSession},
    schnorr::SchnorrKeypair,
    wire,
};

/// Fixed seeds only in tests; production must provide an unpredictable CSPRNG.
fn rng() -> StdRng {
    StdRng::seed_from_u64(0x1106)
}
/// A polynomial input, NOT an interpolation on alternative evaluation points.
fn polynomial() -> Polynomial381 {
    Polynomial381::from_coefficients_vec(vec![Scalar::from(3), Scalar::from(2), Scalar::from(5)])
}

/// Published commitments are reused without accepting an unchecked witness.
/// Each fresh Prepare proves the same actual values with independent masks.
#[test]
fn committed_dataset_reuses_registration_and_integer_data() {
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    let values: Vec<_> = (0..64).map(|i| Scalar::from((i * i + 5) as u64)).collect();
    let data = CommittedDataset::new(&pp, values.clone()).unwrap();
    let first = data.prepare(&mut r).unwrap();
    let second = data.prepare(&mut r).unwrap();
    assert_eq!(first.statement().commitment, data.commitment());
    assert_eq!(second.statement().commitment, data.commitment());
    assert_ne!(first.statement().a, second.statement().a);
    for prepared in [first, second] {
        for (i, value) in values.iter().enumerate() {
            assert_eq!(prepared.release_witness(i).unwrap().0, *value);
        }
        let proof = prepared.prove(&mut r).unwrap();
        batch_proof::verify(&pp, prepared.statement(), &proof).unwrap();
    }
    assert!(CommittedDataset::new(&pp, vec![]).is_err());
}

/// No u32/plaintext range assumption: x=q-1 and r=2 wrap to u=1 in Fr.
/// Batch proof + adaptor extraction recover x by field subtraction, without
/// solving a discrete logarithm or constructing any range proof.
#[test]
fn full_field_plaintext_recovers_without_range_proof() {
    let pp = support::test_parameters().unwrap();
    let mut rng = rng();
    let x = -Scalar::one();
    let mask = Scalar::from(2u64);
    let prepared = PreparedProver::from_witness(
        &pp,
        Polynomial381::from_coefficients_vec(vec![x]),
        vec![mask; 4],
    )
    .unwrap();
    let proof = prepared.prove(&mut rng).unwrap();
    batch_proof::verify(&pp, prepared.statement(), &proof).unwrap();
    let key = SchnorrKeypair::generate(&pp.generator(), &mut rng);
    let puzzle = prepared.statement().a[0];
    let message = b"full-field recovery test";
    let pre = adaptor_sig::pre_sign(&pp.generator(), &key, message, &puzzle, &mut rng).unwrap();
    assert!(adaptor_sig::pre_verify(&pp.generator(), &key.public, message, &puzzle, &pre).unwrap());
    let sig = adaptor_sig::adapt(&pp.generator(), &puzzle, &pre, x + mask).unwrap();
    let extracted =
        adaptor_sig::extract(&pp.generator(), &key.public, message, &puzzle, &pre, &sig).unwrap();
    assert_eq!(extracted, Scalar::one());
    assert_eq!(pp.mul_h(mask).into_affine(), prepared.statement().b[0]);
    assert_eq!(extracted - mask, x);
}
/// A valid channel with enough escrow to test repeated/adaptive purchases.
fn descriptor(key: &SchnorrKeypair) -> ChannelDescriptor {
    ChannelDescriptor {
        session_id: [1; 32],
        channel_id: [2; 32],
        buyer: [3; 32],
        seller: [4; 32],
        initial_balance: 100,
        deposit: 100,
        buyer_public_key: key.public,
        challenge_window: 5,
    }
}
/// Prepare, verify, fund and open both state machines, returning isolated state.
fn sessions(
    pp: &PublicParameters,
) -> (
    SellerSession<'_>,
    BuyerSession,
    ChannelContract,
    ChannelDescriptor,
    StdRng,
) {
    let mut r = rng();
    let prepared = PreparedProver::new(pp, polynomial(), 8, &mut r).unwrap();
    let proof = prepared.prove(&mut r).unwrap();
    let key = SchnorrKeypair::generate(&pp.generator(), &mut r);
    let eta = descriptor(&key);
    let mut buyer = BuyerSession::new(pp, prepared.statement().clone(), &proof, key).unwrap();
    let mut seller = SellerSession::new(prepared);
    let mut coins = 200;
    let contract = ChannelContract::open(eta.clone(), eta.buyer, &mut coins).unwrap();
    assert_eq!(coins, 100);
    buyer.opened(eta.clone(), 10).unwrap();
    seller.opened(eta.clone(), 10).unwrap();
    (seller, buyer, contract, eta, r)
}

/// Eq. (11)'s O(n) implementation equals the direct products at integer points.
#[test]
fn consecutive_lagrange_matches_definition() {
    for n in [1, 2, 3, 8, 17, 64] {
        let alpha = Scalar::from(101);
        let fast = batch_proof::lagrange_coefficients(n, alpha).unwrap();
        for (i, l) in fast.iter().enumerate() {
            let (mut num, mut den) = (Scalar::one(), Scalar::one());
            for k in 0..n {
                if k != i {
                    num *= alpha - Scalar::from(k as u64);
                    den *= Scalar::from(i as u64) - Scalar::from(k as u64);
                }
            }
            assert_eq!(*l, num * den.inverse().unwrap());
        }
        assert_eq!(fast.iter().copied().sum::<Scalar>(), Scalar::one());
        assert!(batch_proof::lagrange_coefficients(n, Scalar::zero()).is_err());
    }
}

/// Prepared values are literally phi(i); Eq. (23) stays 336 bytes for all n.
#[test]
fn batch_roundtrips_integer_data_and_constant_proof_size() {
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    for n in [1, 2, 3, 8, 17, 64] {
        let phi = Polynomial381::rand(n - 1, &mut r);
        let p = PreparedProver::new(&pp, phi.clone(), n, &mut r).unwrap();
        for i in 0..n {
            assert_eq!(
                p.release_witness(i).unwrap().0,
                phi.evaluate(&Scalar::from(i as u64))
            );
        }
        let proof = p.prove(&mut r).unwrap();
        batch_proof::verify(&pp, p.statement(), &proof).unwrap();
        assert_eq!(proof.compressed_size(), 336);
        let weights = batch_proof::lagrange_coefficients(n, Scalar::from(99)).unwrap();
        let sum = (0..n)
            .map(|i| weights[i] * p.release_witness(i).unwrap().0)
            .sum::<Scalar>();
        assert_eq!(sum, phi.evaluate(&Scalar::from(99)));
    }
}

/// Mutating every transmitted proof field is detected by the combined checks.
#[test]
fn every_batch_component_is_bound() {
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    let p = PreparedProver::new(&pp, polynomial(), 8, &mut r).unwrap();
    let proof = p.prove(&mut r).unwrap();
    for field in 0..8 {
        let mut bad = proof.clone();
        let point = match field {
            0 => Some(&mut bad.c_alpha),
            1 => Some(&mut bad.w_bar),
            2 => Some(&mut bad.t_a),
            3 => Some(&mut bad.t_b),
            4 => Some(&mut bad.t_c),
            _ => None,
        };
        if let Some(x) = point {
            *x = (x.into_group() + pp.generator()).into_affine();
        }
        match field {
            5 => bad.z_x += Scalar::one(),
            6 => bad.z_r += Scalar::one(),
            7 => bad.z_rho += Scalar::one(),
            _ => (),
        }
        assert!(batch_proof::verify(&pp, p.statement(), &bad).is_err());
    }
}

/// x includes the vector order, both vectors, C_phi, n and complete stored CRS.
#[test]
fn statement_and_crs_substitution_rejected() {
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    let p = PreparedProver::new(&pp, polynomial(), 8, &mut r).unwrap();
    let proof = p.prove(&mut r).unwrap();
    for field in 0..5 {
        let mut x = p.statement().clone();
        match field {
            0 => x.a[0] = (x.a[0].into_group() + pp.generator()).into_affine(),
            1 => x.b[0] = (x.b[0].into_group() + pp.generator()).into_affine(),
            2 => x.commitment = (x.commitment.into_group() + pp.generator()).into_affine(),
            3 => x.n -= 1,
            _ => {
                x.a.swap(0, 1);
                x.b.swap(0, 1);
            }
        }
        assert!(batch_proof::verify(&pp, &x, &proof).is_err());
    }
    let other =
        parameters::from_public_powers(pp.g1_powers()[..33].to_vec(), *pp.g2_powers()).unwrap();
    assert!(batch_proof::verify(&other, p.statement(), &proof).is_err());
}

/// Neither serialized nor manually constructed invalid points reach MSM logic.
#[test]
#[cfg(not(feature = "benchmark-unchecked-points"))]
fn off_curve_and_wrong_subgroup_rejected() {
    use ark_bls12_381::Fq;
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    let p = PreparedProver::new(&pp, polynomial(), 8, &mut r).unwrap();
    let proof = p.prove(&mut r).unwrap();
    let torsion = G1Point::new_unchecked(Fq::zero(), Fq::from(2));
    assert!(torsion.is_on_curve());
    assert!(!torsion.is_in_correct_subgroup_assuming_on_curve());
    for invalid in [G1Point::new_unchecked(Fq::zero(), Fq::zero()), torsion] {
        let mut x = p.statement().clone();
        x.a[0] = invalid;
        assert!(batch_proof::verify(&pp, &x, &proof).is_err());
        let mut x = p.statement().clone();
        x.b[0] = invalid;
        assert!(batch_proof::verify(&pp, &x, &proof).is_err());
        let mut bad = proof.clone();
        bad.t_c = invalid;
        assert!(batch_proof::verify(&pp, p.statement(), &bad).is_err());
        // Invalid curve/subgroup inputs are not reported as legal identity
        // points; zero puzzles remain allowed in the separate zero test.
        let mut key = SchnorrKeypair::generate(&pp.generator(), &mut r);
        assert_eq!(
            adaptor_sig::pre_sign(&pp.generator(), &key, b"bad", &invalid, &mut r).unwrap_err(),
            work_fde_core::FdeError::InvalidPoint("adaptor puzzle A")
        );
        key.public = invalid;
        assert_eq!(
            work_fde_core::schnorr::sign(&pp.generator(), &key, b"bad", &mut r).unwrap_err(),
            work_fde_core::FdeError::InvalidPoint("Schnorr public key")
        );
    }
}

/// Deterministic zero RNG forces the mathematically valid zero sampling events.
struct ZeroRng;
impl RngCore for ZeroRng {
    /// Force a zero machine word.
    fn next_u32(&mut self) -> u32 {
        0
    }
    /// Force a zero machine word.
    fn next_u64(&mut self) -> u64 {
        0
    }
    /// Force zero bytes for masks/nonces/rho; never use in real protocols.
    fn fill_bytes(&mut self, b: &mut [u8]) {
        b.fill(0);
    }
    /// Infallible version required by rand 0.8.
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(b);
        Ok(())
    }
}
impl CryptoRng for ZeroRng {}

/// r=0, u=0, rho=0, Sigma randomness=0 are allowed by the stated relation.
#[test]
fn zero_witnesses_and_identity_proof_elements_are_valid() {
    let pp = support::test_parameters().unwrap();
    let mut zero = ZeroRng;
    let p = PreparedProver::new(&pp, Polynomial381::zero(), 4, &mut zero).unwrap();
    assert!(p.statement().a.iter().all(AffineRepr::is_zero));
    assert!(p.statement().b.iter().all(AffineRepr::is_zero));
    let proof = p.prove(&mut zero).unwrap();
    assert!(proof.w_bar.is_zero());
    batch_proof::verify(&pp, p.statement(), &proof).unwrap();
    let key = SchnorrKeypair::generate(&pp.generator(), &mut rng());
    let pre =
        adaptor_sig::pre_sign(&pp.generator(), &key, b"zero", &G1Point::zero(), &mut zero).unwrap();
    assert!(pre.r_hat.is_zero());
    let signature =
        adaptor_sig::adapt(&pp.generator(), &G1Point::zero(), &pre, Scalar::zero()).unwrap();
    assert_eq!(
        adaptor_sig::extract(
            &pp.generator(),
            &key.public,
            b"zero",
            &G1Point::zero(),
            &pre,
            &signature
        )
        .unwrap(),
        Scalar::zero()
    );
}

/// External witness registration does not accept a modified commitment or mask.
#[test]
fn registration_checks_full_relation_and_degree() {
    let pp = support::test_parameters().unwrap();
    let masks = vec![Scalar::from(11); 8];
    let p = PreparedProver::from_witness(&pp, polynomial(), masks.clone()).unwrap();
    assert!(PreparedProver::register(&pp, p.statement(), polynomial(), masks.clone()).is_ok());
    let mut bad = masks;
    bad[0] += Scalar::one();
    assert!(PreparedProver::register(&pp, p.statement(), polynomial(), bad).is_err());
    assert!(PreparedProver::new(&pp, polynomial(), 2, &mut rng()).is_err());
    assert!(PreparedProver::new(&pp, Polynomial381::zero(), 0, &mut rng()).is_err());
    assert!(PreparedProver::new(&pp, Polynomial381::zero(), 65, &mut rng()).is_err());
}

/// A consistent but forbidden tau=1 CRS is rejected for integer domain n>=2.
#[test]
fn crs_trapdoor_cannot_be_an_evaluation_coordinate() {
    let pp = support::test_parameters().unwrap();
    let bad =
        parameters::from_public_powers(vec![pp.g1_powers()[0]; 3], [pp.g2_powers()[0]; 2]).unwrap();
    assert!(bad.validate_size(2).is_err());
}

/// KZG synthetic quotient satisfies the original opening equation, including 0.
#[test]
fn kzg_openings_and_tamper() {
    let pp = support::test_parameters().unwrap();
    for phi in [
        Polynomial381::zero(),
        Polynomial381::from_coefficients_vec(vec![Scalar::from(7)]),
        polynomial(),
    ] {
        let c = kzg::commit(&pp, &phi).unwrap();
        let z = Scalar::from(91);
        let (y, w) = kzg::open(&pp, &phi, z).unwrap();
        assert_eq!(y, phi.evaluate(&z));
        assert!(kzg::verify(&pp, c, z, y, w).unwrap());
        assert!(!kzg::verify(&pp, c, z, y + Scalar::one(), w).unwrap());
    }
}

/// Extract checks BOTH signature equations under the given public key/message.
#[test]
fn adaptor_wrong_context_nonce_and_witness_rejected() {
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    let key = SchnorrKeypair::generate(&pp.generator(), &mut r);
    let u = Scalar::from(9);
    let a = (pp.generator() * u).into_affine();
    let pre = adaptor_sig::pre_sign(&pp.generator(), &key, b"m", &a, &mut r).unwrap();
    assert!(adaptor_sig::pre_verify(&pp.generator(), &key.public, b"m", &a, &pre).unwrap());
    assert!(adaptor_sig::adapt(&pp.generator(), &a, &pre, u + Scalar::one()).is_err());
    let sig = adaptor_sig::adapt(&pp.generator(), &a, &pre, u).unwrap();
    assert!(adaptor_sig::extract(&pp.generator(), &key.public, b"wrong", &a, &pre, &sig).is_err());
    let other = SchnorrKeypair::generate(&pp.generator(), &mut r);
    assert!(adaptor_sig::extract(&pp.generator(), &other.public, b"m", &a, &pre, &sig).is_err());
    let mut bad = sig.clone();
    bad.r = (bad.r.into_group() + pp.generator()).into_affine();
    assert!(adaptor_sig::extract(&pp.generator(), &key.public, b"m", &a, &pre, &bad).is_err());
    // Preserve s-s_tilde=u while corrupting BOTH signatures: subtraction alone
    // would accept this forged pair, but the context-aware extractor must reject.
    let mut bad_pre = pre.clone();
    bad_pre.s_hat += Scalar::one();
    let mut bad_sig = sig;
    bad_sig.s += Scalar::one();
    assert!(
        adaptor_sig::extract(&pp.generator(), &key.public, b"m", &a, &bad_pre, &bad_sig).is_err()
    );
}

/// One proof supports arbitrary and repeated coordinates; Seller Close is immediate.
#[test]
fn adaptive_and_repeated_purchases_then_seller_close() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, mut c, eta, mut r) = sessions(&pp);
    for i in [7, 1, 7, 0] {
        let pre = b.presign(&pp, i, &mut r).unwrap();
        let release = s.accept_preauthorization(&pp, &pre).unwrap();
        assert_eq!(
            b.accept_release(&pp, &release).unwrap(),
            polynomial().evaluate(&Scalar::from(i))
        );
        assert!(s.accept_preauthorization(&pp, &pre).is_err());
    }
    let latest = s.begin_close().unwrap();
    c.close(&pp, eta.seller, latest, 10).unwrap();
    let result = c.settlement().unwrap();
    assert_eq!((result.buyer_balance, result.seller_balance), (60, 40));
    b.observe_closed(&pp, result).unwrap();
    s.observe_closed(result).unwrap();
    assert!(b.presign(&pp, 0, &mut r).is_err());
    assert!(c.expire(99).is_err());
}

/// A withheld release is recoverable from Omega' in a valid CloseRes.
#[test]
fn withheld_release_recovers_from_close_response() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, mut c, eta, mut r) = sessions(&pp);
    let pre = b.presign(&pp, 5, &mut r).unwrap();
    let _withheld = s.accept_preauthorization(&pp, &pre).unwrap();
    assert!(b.release_timed_out());
    assert!(b.presign(&pp, 1, &mut r).is_err());
    b.begin_close().unwrap();
    c.close(&pp, eta.buyer, None, 10).unwrap();
    assert_eq!(c.deadline(), Some(15));
    let claim = s.begin_close().unwrap();
    c.close_response(&pp, eta.seller, claim, 14).unwrap();
    let result = c.settlement().unwrap();
    assert_eq!(result.seller_balance, 10);
    assert_eq!(
        b.observe_closed(&pp, result).unwrap(),
        Some(polynomial().evaluate(&Scalar::from(5)))
    );
}

/// No response, a late response, or invalid response follows the specified refund rule.
#[test]
fn timeout_and_invalid_close_response_refund() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, mut c, eta, mut r) = sessions(&pp);
    let pre = b.presign(&pp, 2, &mut r).unwrap();
    s.accept_preauthorization(&pp, &pre).unwrap();
    c.close(&pp, eta.buyer, None, 20).unwrap();
    assert!(c.expire(24).is_err());
    let claim = s.begin_close().unwrap();
    assert!(c.close_response(&pp, eta.seller, claim, 25).is_err());
    c.expire(25).unwrap();
    assert_eq!(c.settlement().unwrap().seller_balance, 0);
    let (mut s, mut b, mut c, eta, mut r) = sessions(&pp);
    let pre = b.presign(&pp, 2, &mut r).unwrap();
    s.accept_preauthorization(&pp, &pre).unwrap();
    let mut claim = s.begin_close().unwrap().unwrap();
    claim.mask += Scalar::one();
    c.close(&pp, eta.buyer, None, 1).unwrap();
    c.close_response(&pp, eta.seller, Some(claim), 2).unwrap();
    assert_eq!(c.settlement().unwrap().buyer_balance, 100);
}

/// Wrong rounds/releases never advance state or destroy the honest pending request.
#[test]
fn malformed_exchange_rejected_without_losing_pending_request() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, _, _, mut r) = sessions(&pp);
    assert!(b.presign(&pp, 8, &mut r).is_err());
    let pre = b.presign(&pp, 3, &mut r).unwrap();
    let mut wrong = pre.clone();
    wrong.sequence += 1;
    assert!(s.accept_preauthorization(&pp, &wrong).is_err());
    let release = s.accept_preauthorization(&pp, &pre).unwrap();
    let mut bad = release.clone();
    bad.mask += Scalar::one();
    assert!(b.accept_release(&pp, &bad).is_err());
    assert_eq!(
        b.accept_release(&pp, &release).unwrap(),
        polynomial().evaluate(&Scalar::from(3))
    );
    assert!(b.accept_release(&pp, &release).is_err());
}

/// Channel roles, funds, context and exact release digest are checked.
#[test]
fn claim_hash_and_channel_authorization() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, mut c, eta, mut r) = sessions(&pp);
    let pre = b.presign(&pp, 0, &mut r).unwrap();
    s.accept_preauthorization(&pp, &pre).unwrap();
    let claim = s.begin_close().unwrap().unwrap();
    channel::valid_claim(&pp, &eta, &claim).unwrap();
    let mut bytes = Vec::new();
    claim
        .message
        .index
        .serialize_compressed(&mut bytes)
        .unwrap();
    claim.b.serialize_compressed(&mut bytes).unwrap();
    use sha3::Digest;
    assert_eq!(
        claim.message.digest,
        <[u8; 32]>::from(sha3::Sha3_256::digest(bytes))
    );
    let mut other = eta.clone();
    other.channel_id = [99; 32];
    assert!(channel::valid_claim(&pp, &other, &claim).is_err());
    assert!(c.close(&pp, [99; 32], None, 1).is_err());
    assert!(c.close(&pp, eta.buyer, Some(claim), 1).is_err());
    let mut coins = 99;
    assert!(ChannelContract::open(eta.clone(), eta.buyer, &mut coins).is_err());
    assert_eq!(coins, 99);
}

/// Wire parser checks n, all vector lengths, canonical data and trailing bytes.
#[test]
fn bounded_prepare_wire() {
    let pp = support::test_parameters().unwrap();
    let mut r = rng();
    let p = PreparedProver::new(&pp, polynomial(), 8, &mut r).unwrap();
    let proof = p.prove(&mut r).unwrap();
    let bytes = wire::encode_prepare(p.statement(), &proof).unwrap();
    assert_eq!(bytes.len(), 408 + 96 * 8);
    let (x, proof) = wire::decode_prepare(&bytes, 8).unwrap();
    batch_proof::verify(&pp, &x, &proof).unwrap();
    assert!(wire::decode_prepare(&bytes, 7).is_err());
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(wire::decode_prepare(&bad, 8).is_err());
    let mut bad = bytes;
    bad[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(wire::decode_prepare(&bad, 8).is_err());
}

/// The manuscript's optional application encoding is injective WITH byte length.
#[test]
fn length_delimited_application_encoding() {
    for n in [1, 30, 31, 32, 62, 100] {
        let bytes = vec![255; n];
        let values = encoding::pack_bytes(&bytes).unwrap();
        assert_eq!(encoding::unpack_bytes(&values, n).unwrap(), bytes);
    }
    assert!(encoding::unpack_bytes(&[Scalar::from(256)], 1).is_err());
}

/// Public coefficient vectors need not already satisfy Arkworks' normalization
/// convention. They represent the same polynomial and must not cause panics.
#[test]
fn trailing_zero_coefficients_are_normalized() {
    let pp = support::test_parameters().unwrap();
    let mut raw = Polynomial381::zero();
    raw.coeffs = vec![Scalar::zero(); 100];
    assert!(kzg::commit(&pp, &raw).unwrap().is_zero());
    let (value, w) = kzg::open(&pp, &raw, Scalar::from(7)).unwrap();
    assert!(value.is_zero() && w.is_zero());
    raw.coeffs[0] = Scalar::from(9);
    let p = PreparedProver::new(&pp, raw, 1, &mut rng()).unwrap();
    let proof = p.prove(&mut rng()).unwrap();
    batch_proof::verify(&pp, p.statement(), &proof).unwrap();
    assert_eq!(p.release_witness(0).unwrap().0, Scalar::from(9));
}

/// Budget/overflow checks occur before signing; repeated coordinates remain legal.
#[test]
fn budget_and_empty_seller_close() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, _, eta, mut r) = sessions(&pp);
    assert!(eta.state(u64::MAX, 2).is_err());
    for _ in 0..10 {
        let pre = b.presign(&pp, 0, &mut r).unwrap();
        let release = s.accept_preauthorization(&pp, &pre).unwrap();
        b.accept_release(&pp, &release).unwrap();
    }
    assert!(b.presign(&pp, 0, &mut r).is_err());
    let (mut s, _, mut c, eta, _) = sessions(&pp);
    c.close(&pp, eta.seller, s.begin_close().unwrap(), 0)
        .unwrap();
    let result = c.settlement().unwrap();
    assert_eq!((result.buyer_balance, result.seller_balance), (100, 0));
}

/// Exchange cannot substitute a different setup after the one-time proof check.
#[test]
fn exchange_setup_and_close_response_caller_bound() {
    let pp = support::test_parameters().unwrap();
    let (mut s, mut b, mut c, eta, mut r) = sessions(&pp);
    let other =
        parameters::from_public_powers(pp.g1_powers()[..33].to_vec(), *pp.g2_powers()).unwrap();
    assert!(b.presign(&other, 1, &mut r).is_err());
    let pre = b.presign(&pp, 1, &mut r).unwrap();
    assert!(s.accept_preauthorization(&other, &pre).is_err());
    let release = s.accept_preauthorization(&pp, &pre).unwrap();
    assert!(b.accept_release(&other, &release).is_err());
    b.accept_release(&pp, &release).unwrap();
    c.close(&pp, eta.buyer, None, 10).unwrap();
    assert!(
        c.close_response(&pp, eta.buyer, s.begin_close().unwrap(), 11)
            .is_err()
    );
    assert!(c.settlement().is_none());
}
