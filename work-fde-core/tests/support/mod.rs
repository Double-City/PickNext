//! Test-only loader for the existing public-powers fixture; never a setup API.
use ark_serialize::CanonicalDeserialize;
use work_fde_core::{
    error::FdeError,
    pairing::{G1Point, G2Point},
    parameters::{PublicParameters, from_public_powers},
};

/// Existing degree-64 fixture for correctness only; no setup, network or writes.
pub(crate) fn test_parameters() -> Result<PublicParameters, FdeError> {
    static FIXTURE: std::sync::OnceLock<Result<PublicParameters, FdeError>> =
        std::sync::OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let text: String = include_str!("../../fixtures/srs-prefix.hex")
                .split_whitespace()
                .collect();
            let bytes: Vec<u8> = (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect();
            let mut input = bytes.as_slice();
            let mut g1 = Vec::with_capacity(65);
            for _ in 0..65 {
                g1.push(
                    G1Point::deserialize_compressed(&mut input)
                        .map_err(|e| FdeError::SerializationError(e.to_string()))?,
                );
            }
            let a = G2Point::deserialize_compressed(&mut input)
                .map_err(|e| FdeError::SerializationError(e.to_string()))?;
            let b = G2Point::deserialize_compressed(&mut input)
                .map_err(|e| FdeError::SerializationError(e.to_string()))?;
            if !input.is_empty() {
                return Err(FdeError::InvalidParameter("trailing fixture bytes"));
            }
            from_public_powers(g1, [a, b])
        })
        .clone()
}
