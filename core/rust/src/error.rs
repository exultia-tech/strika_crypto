//! Gate-specific error types for STRIKA-1.0 (`no_std`).

use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrikaError {
    /// Gate 1: Invalid magic, version, UTF-8 sender, truncated/trailing bytes, or Payload_Len > cap.
    Gate1Framing(&'static str),
    /// Gate 2: Timestamp drift, replay, counter rollback, or counter skip exceeded.
    Gate2Freshness(&'static str),
    /// Gate 3: Unregistered suite, profile mismatch, length policy violation, or downgrade.
    Gate3Policy(&'static str),
    /// Gate 4: Constant-time MAC or signature verification failed (Gate 5 NOT invoked).
    Gate4Integrity(&'static str),
    /// Gate 5: AEAD decryption or output buffer failure.
    Gate5Decryption(&'static str),
    /// Invalid key derivation input parameters.
    KeyDerivation(&'static str),
    /// Caller-supplied fixed buffer too small (`no_std`).
    BufferTooSmall,
}

impl StrikaError {
    pub const fn gate(&self) -> Option<u8> {
        match self {
            StrikaError::Gate1Framing(_) => Some(1),
            StrikaError::Gate2Freshness(_) => Some(2),
            StrikaError::Gate3Policy(_) => Some(3),
            StrikaError::Gate4Integrity(_) => Some(4),
            StrikaError::Gate5Decryption(_) => Some(5),
            StrikaError::KeyDerivation(_) | StrikaError::BufferTooSmall => None,
        }
    }
}

impl fmt::Display for StrikaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrikaError::Gate1Framing(msg) => write!(f, "Gate 1 framing error: {msg}"),
            StrikaError::Gate2Freshness(msg) => write!(f, "Gate 2 freshness error: {msg}"),
            StrikaError::Gate3Policy(msg) => write!(f, "Gate 3 policy error: {msg}"),
            StrikaError::Gate4Integrity(msg) => write!(f, "Gate 4 integrity error: {msg}"),
            StrikaError::Gate5Decryption(msg) => write!(f, "Gate 5 decryption error: {msg}"),
            StrikaError::KeyDerivation(msg) => write!(f, "KDF error: {msg}"),
            StrikaError::BufferTooSmall => write!(f, "Output buffer too small"),
        }
    }
}
