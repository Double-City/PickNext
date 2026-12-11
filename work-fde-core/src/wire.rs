//! Canonical bounded Prepare framing required by the manuscript's encoding rule.
use crate::{
    batch_proof::{BatchPuzzleProof, BatchStatement},
    error::FdeError,
    pairing::G1Point,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
/// Encode public x followed by Eq. (23)'s proof, excluding CRS and witnesses.
pub fn encode_prepare(x: &BatchStatement, p: &BatchPuzzleProof) -> Result<Vec<u8>, FdeError> {
    let mut bytes = Vec::new();
    x.serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    p.serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    Ok(bytes)
}
/// Decode only an independently expected n; validate lengths BEFORE allocating.
/// Frame = n(8)+C(48)+two vector lengths(16)+96n+proof(336) = 408+96n bytes.
pub fn decode_prepare(
    bytes: &[u8],
    expected_n: usize,
) -> Result<(BatchStatement, BatchPuzzleProof), FdeError> {
    let length = expected_n
        .checked_mul(96)
        .and_then(|x| x.checked_add(408))
        .ok_or(FdeError::InvalidParameter("frame length overflow"))?;
    if expected_n == 0 || bytes.len() != length {
        return Err(FdeError::InvalidParameter("Prepare frame length"));
    }
    let mut input = bytes;
    let n = u64::deserialize_compressed(&mut input).map_err(decode_error)?;
    if n != expected_n as u64 {
        return Err(FdeError::InvalidParameter("unexpected n"));
    }
    let commitment = G1Point::deserialize_compressed(&mut input).map_err(decode_error)?;
    let a = points(&mut input, expected_n)?;
    let b = points(&mut input, expected_n)?;
    let proof = BatchPuzzleProof::deserialize_compressed(&mut input).map_err(decode_error)?;
    if !input.is_empty() {
        return Err(FdeError::InvalidParameter("trailing bytes"));
    }
    Ok((
        BatchStatement {
            n,
            commitment,
            a,
            b,
        },
        proof,
    ))
}
/// Read a length-checked, subgroup-checked vector without trusting wire sizes.
fn points(input: &mut &[u8], n: usize) -> Result<Vec<G1Point>, FdeError> {
    let count = u64::deserialize_compressed(&mut *input).map_err(decode_error)?;
    if count != n as u64 {
        return Err(FdeError::InvalidParameter("puzzle vector length"));
    }
    (0..n)
        .map(|_| G1Point::deserialize_compressed(&mut *input).map_err(decode_error))
        .collect()
}
/// Convert canonical decoding failures into protocol errors.
fn decode_error(e: ark_serialize::SerializationError) -> FdeError {
    FdeError::SerializationError(e.to_string())
}
