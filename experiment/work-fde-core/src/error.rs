//! Fail-closed errors for the algorithms and local state machines.
use thiserror::Error;
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum FdeError {
    /// Curve or subgroup validation failed.
    #[error("invalid point: {0}")]
    InvalidPoint(&'static str),
    /// Only public bases and the opening bases are required to be nonidentity.
    #[error("identity base: {0}")]
    IdentityPoint(&'static str),
    /// Public input shape, bounds, or witness relation is invalid.
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
    /// A named batch equation or witness check failed.
    #[error("invalid batch proof: {0}")]
    InvalidBatchProof(&'static str),
    /// Public statements, channels, or round context differ.
    #[error("context mismatch: {0}")]
    ContextMismatch(&'static str),
    /// Wrong message, public key, or signature equation.
    #[error("invalid signature")]
    InvalidSignature,
    /// Invalid adaptor pre-verification equation.
    #[error("invalid pre-signature")]
    InvalidPreSignature,
    /// Nonce mismatch or extracted u does not open A.
    #[error("invalid adaptor witness")]
    InvalidExtractedWitness,
    /// Released r does not open B.
    #[error("invalid mask opening")]
    InvalidMaskOpening,
    /// Canonical decoding, encoding, or bounded-frame validation failed.
    #[error("serialization: {0}")]
    SerializationError(String),
    /// Local phase, sequence, balance, or timer violation.
    #[error("invalid state: {0}")]
    InvalidChannelState(&'static str),
    /// Index is not in [n].
    #[error("index out of range: {0}")]
    IndexOutOfRange(u64),
    /// Underlying library failed.
    #[error("{0}")]
    General(String),
}
