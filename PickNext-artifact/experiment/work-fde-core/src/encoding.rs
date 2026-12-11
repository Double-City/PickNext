//! Lossless file packing: 31 bytes < 2^248 < BLS12-381 scalar modulus.
//! Never claim that arbitrary 256-bit strings fit in one field element.
use crate::{error::FdeError, pairing::Scalar};
use ark_ff::{BigInteger, PrimeField};

/// Pack nonempty raw bytes into field elements; authenticate the original byte
/// length in the surrounding application metadata alongside its commitment.
pub fn pack_bytes(bytes: &[u8]) -> Result<Vec<Scalar>, FdeError> {
    if bytes.is_empty() {
        return Err(FdeError::InvalidParameter("empty files are not a dataset"));
    }
    Ok(bytes
        .chunks(31)
        .map(Scalar::from_le_bytes_mod_order)
        .collect())
}

/// Invert packing, rejecting high bits, wrong counts and nonzero last padding.
pub fn unpack_bytes(values: &[Scalar], original_len: usize) -> Result<Vec<u8>, FdeError> {
    if original_len == 0 || values.len() != original_len.div_ceil(31) {
        return Err(FdeError::InvalidParameter("packed file length mismatch"));
    }
    let mut result = Vec::with_capacity(original_len);
    for (i, value) in values.iter().enumerate() {
        let bytes = value.into_bigint().to_bytes_le();
        let take = (original_len - i * 31).min(31);
        if bytes[take..].iter().any(|b| *b != 0) {
            return Err(FdeError::InvalidParameter(
                "noncanonical packed value or padding",
            ));
        }
        result.extend_from_slice(&bytes[..take]);
    }
    Ok(result)
}
