//! # work-fde-core
//!
//! Executable implementation of the payment-channel fair data exchange in
//! `work_fde/sigconf.tex` (Detailed Construction and Algebraic Batch Proof).
//!
//! The crate separates the one-time KZG/puzzle preprocessing from the
//! per-block adaptor-signature and cumulative-channel path. Public APIs return
//! errors for malformed network input and the session layer enforces the
//! order/phase conditions used by the protocol. No disk/benchmark extensions.

/// Schnorr adaptor pre-sign, adaptation, and witness extraction.
pub mod adaptor_sig;
/// Aggregated KZG/Sigma consistency proof for every `(A_i,B_i)` puzzle.
pub mod batch_proof;
/// Cumulative payment state and dispute-window settlement model.
pub mod channel;
/// Lossless 31-byte scalar packing for actual files.
pub mod encoding;
/// Protocol-wide structured error type.
pub mod error;
/// Internal integer-point multipoint evaluation used only by PuzzleGen.
mod evaluation;
/// KZG10 commitment, point opening, and verification.
pub mod kzg;
/// BLS12-381 pairing type aliases and helpers.
pub mod pairing;
/// Concrete BLS12-381 setup and independent mask generator derivation.
pub mod parameters;
/// Stateful Seller/Buyer end-to-end workflow.
pub mod protocol;
/// Ordinary Schnorr signatures used by both channel participants.
pub mod schnorr;
/// Canonically encoded Merlin Fiat--Shamir transcripts.
pub mod transcript;
/// Bounded canonical decoding for confidential protocol messages.
pub mod wire;

pub use error::FdeError;

// Share the fixture loader with integration tests without exposing it in the
// production library or embedding fixture bytes in normal library builds.
#[cfg(test)]
extern crate self as work_fde_core;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;

/// Reproducible CSPRNG for unit tests only. Production callers must supply an
/// unpredictable, freshly seeded CryptoRng and never reuse test seeds/nonces.
#[cfg(test)]
pub(crate) fn test_rng() -> rand::rngs::StdRng {
    use rand::SeedableRng;
    rand::rngs::StdRng::seed_from_u64(0x464445)
}
