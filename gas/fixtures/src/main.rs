//! Public local gas fixtures only. Never fund an address or key from this driver.
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::{env, error::Error, fs, path::Path};
use work_fde_core::{
    adaptor_sig::{self, AdaptorPreSignature},
    batch_proof::{self, CommittedDataset},
    pairing::{G1Point, G2Point, Scalar},
    parameters::from_public_powers,
    schnorr::SchnorrKeypair,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::from("0x");
    for b in data {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn scalar(s: Scalar) -> String {
    hex(&s.into_bigint().to_bytes_be())
}

/// EIP-2537 G1 ABI representation; mathematical infinity is (0,0).
fn evm(p: G1Point) -> String {
    let mut out = [0; 128];
    if !p.is_zero() {
        for (slot, c) in out.chunks_exact_mut(64).zip([p.x, p.y]) {
            let bytes = c.into_bigint().to_bytes_be();
            slot[64 - bytes.len()..].copy_from_slice(&bytes);
        }
    }
    hex(&out)
}

fn compressed(p: impl CanonicalSerialize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    p.serialize_compressed(&mut out)?;
    Ok(out)
}

/// Domain-separated, fixed-width experiments only; K is Ethereum Keccak-256.
/// Reduce two independently suffixed K outputs as a wide *big-endian* integer.
fn hash_to_scalar(label: &[u8], inputs: &[&[u8]]) -> Scalar {
    let mut prefix = Keccak256::new();
    prefix.update(Keccak256::digest(label));
    for part in inputs {
        prefix.update(part);
    }
    let seed = prefix.finalize();
    let mut wide = [0u8; 64];
    for (i, out) in wide.chunks_exact_mut(32).enumerate() {
        let mut k = Keccak256::new();
        k.update(seed);
        k.update([i as u8]);
        out.copy_from_slice(&k.finalize());
    }
    Scalar::from_be_bytes_mod_order(&wide)
}

/// Settlement M: bind the channel, both balances and B=[mask]h, then use Fr's
/// 32-byte canonical little-endian representation as the Schnorr message.
fn message(cid: &[u8; 32], bb: u64, bs: u64, b: G1Point) -> Result<Vec<u8>> {
    compressed(hash_to_scalar(
        b"FDE/EVM/v1/claim",
        &[cid, &bb.to_le_bytes(), &bs.to_le_bytes(), &compressed(b)?],
    ))
}

/// Schnorr e: bind the 48-byte compressed public key and shifted nonce, and M.
/// Fixed widths make field boundaries unambiguous; the puzzle is not in e.
fn challenge(pk: G1Point, r_hat: G1Point, msg: &[u8]) -> Result<Scalar> {
    assert_eq!(msg.len(), 32);
    Ok(hash_to_scalar(
        b"FDE/EVM/v1/schnorr",
        &[&compressed(pk)?, &compressed(r_hat)?, msg],
    ))
}

/// Prepare one real catalog, sign the revised message, adapt, verify and recover one item.
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if !(1..=2).contains(&args.len()) {
        return Err("expected <cid32:hex> [public seed index]".into());
    }
    let input = args[0].trim_start_matches("0x");
    if input.len() != 64 || !input.is_ascii() {
        return Err("expected bytes32".into());
    }
    let mut cid = [0u8; 32];
    for (i, b) in cid.iter_mut().enumerate() {
        *b = u8::from_str_radix(&input[2 * i..2 * i + 2], 16)?;
    }
    let seed = args
        .get(1)
        .map(|n| n.parse::<u64>())
        .transpose()?
        .unwrap_or(0);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../experiment");
    let raw = fs::read(root.join("atomic-fde/artifacts/powers-4096.bin"))?;
    assert_eq!(
        hex(&Sha256::digest(&raw)),
        "0x1dc3553924c02881471f44f0a71909a90d46d04baae33f6e1cf67b6e8da58d6e"
    );
    let mut reader = raw.as_slice();
    let g1 = Vec::<G1Point>::deserialize_compressed(&mut reader)?;
    let g2 = Vec::<G2Point>::deserialize_compressed(&mut reader)?;
    assert!(reader.is_empty() && g1.len() == 4097 && g2.len() == 4097);
    let pp = from_public_powers(g1, [g2[0], g2[1]])?;
    let file = fs::read(root.join("performance/inputs/data/blocks.bin"))?;
    assert_eq!(
        hex(&Sha256::digest(&file)),
        "0xe9594392a2ae9f2dc59850dc5f800bce20a1a988a6e66570b8beee182e08072a"
    );
    let data: Vec<_> = file[..64]
        .chunks_exact(32)
        .map(Scalar::from_le_bytes_mod_order)
        .collect();
    let key = SchnorrKeypair::generate(&pp.generator(), &mut StdRng::from_seed([37; 32]));
    let nonce_seed = Sha256::digest(
        [
            b"FDE/main-v2/public-gas-fixture".as_slice(),
            &cid,
            &seed.to_le_bytes(),
        ]
        .concat(),
    );
    let mut rng = StdRng::from_seed(nonce_seed.into());
    let dataset = CommittedDataset::new(&pp, data.clone())?;
    let prep = dataset.prepare(&mut rng)?;
    batch_proof::verify(&pp, prep.statement(), &prep.prove(&mut rng)?)?;
    let i = 1;
    let (x, mask) = prep.release_witness(i)?;
    let a = prep.statement().a[i];
    let b = prep.statement().b[i];
    assert_eq!((pp.mask_generator() * mask).into_affine(), b);
    let (bb, bs) = (999u64, 1u64);
    let msg = message(&cid, bb, bs, b)?;
    let g = pp.generator();
    // A public reproducibility vector, never a production key/nonce source.
    // Independent domain from the legacy fixture: do NOT sign two challenges
    // with the same ephemeral nonce when reusing the benchmark buying key.
    let sign_seed = Sha256::digest(
        [
            b"FDE/EVM/v1/public-presign-fixture".as_slice(),
            &cid,
            &seed.to_le_bytes(),
        ]
        .concat(),
    );
    let k = Scalar::rand(&mut StdRng::from_seed(sign_seed.into()));
    let r_hat = (g * k + a).into_affine();
    let e = challenge(key.public, r_hat, &msg)?;
    let pre = AdaptorPreSignature {
        r_hat,
        s_hat: k + e * key.secret,
    };
    // Seller verifies the pre-signature before adapting it with u=x+mask.
    assert_eq!(g * pre.s_hat, pre.r_hat.into_group() - a + key.public * e);
    let sig = adaptor_sig::adapt(&g, &a, &pre, x + mask)?;
    // Buyer verifies the ordinary Schnorr signature and extracts the witness.
    assert_eq!(sig.r, pre.r_hat);
    assert_eq!(
        g * sig.s,
        sig.r.into_group() + key.public * challenge(key.public, sig.r, &msg)?
    );
    let extracted = sig.s - pre.s_hat;
    assert_eq!((g * extracted).into_affine(), a);
    assert_eq!(extracted - mask, data[i]);
    println!(
        "{}",
        json!({"g":evm(g.into_affine()),"h":evm(pp.mask_generator()),"pk":evm(key.public),
        "claim":{"buyerAmount":bb,"sellerAmount":bs,"mask":scalar(mask),"R":evm(sig.r),"s":scalar(sig.s)},
        "diagnostics":{"messageFr":hex(&msg),"compressedB":hex(&compressed(b)?),"preS":scalar(pre.s_hat),
                       "purchasedScalar":scalar(x),"challengeScalar":scalar(e),"challengeDraws":1}})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Independently computed with ethers v6 Keccak (not FIPS SHA3-256).
    #[test]
    fn keccak_field_vectors() {
        assert_eq!(
            scalar(hash_to_scalar(b"FDE/EVM/v1/claim", &[&[0; 96]])),
            "0x52244a3fc15d80a129cdd0120ebe6bf6fed500e98c547d136064bcfc26c52596"
        );
        assert_eq!(
            scalar(hash_to_scalar(b"FDE/EVM/v1/schnorr", &[&[0; 128]])),
            "0x1c89ea08305b47bbc978cd173f2ee1890d91f70f6aa590254797eafead50645c"
        );
    }

    /// A second independently encoded ethers vector covers point compression,
    /// little-endian message serialization and both distinct field embeddings.
    #[test]
    fn message_and_challenge_vector() -> Result<()> {
        let p = G1Point::generator();
        let m = message(&[0; 32], 999, 1, p)?;
        assert_eq!(
            hex(&m),
            "0x6a48a92647663631f0cc7280040cd936f236e923678c2b891444dfea9ebd0b05"
        );
        assert_eq!(
            scalar(challenge(p, p, &m)?),
            "0x64349cadd82056cd654e17447d356c5373642acd7b4e2a9fa9235e4a655f6e6f"
        );
        Ok(())
    }
}
