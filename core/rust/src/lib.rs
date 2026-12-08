//! STRIKA-1.0 High-Assurance Core Library (`#![no_std]` compatible).
//!
//! Designed for both constrained embedded targets (ESP32, ARM Cortex-M; < 4 KB RAM)
//! and high-assurance host verifiers.
//!
//! Security Guardrails Enforced:
//! - Exclusively audited RustCrypto primitives (`sha2`, `hmac`, `hkdf`, `chacha20poly1305`).
//! - Zero raw XOR secret combiners.
//! - Constant-time tag comparisons via `subtle::ConstantTimeEq`.
//! - Explicit memory zeroization via `zeroize` (`ZeroizeOnDrop` / `Zeroizing`).
//! - Strict Gate 1 -> 2 -> 3 -> 4 -> 5 execution order before decryption or state commit.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

pub mod envelope;
pub mod error;
pub mod iot;
pub mod kdf;

pub const MAGIC: [u8; 4] = *b"STRK";
pub const VERSION: u8 = 0x01;

pub const PROFILE_WAN: u8 = 0x01;
pub const PROFILE_WEB: u8 = 0x02;
pub const PROFILE_MOB: u8 = 0x03;
pub const PROFILE_ONE: u8 = 0x04;
pub const PROFILE_IOT: u8 = 0x05;
pub const PROFILE_ARC: u8 = 0x06;

pub const SUITE_WAN_HYBRID: u16 = 0x0101;
pub const SUITE_WAN_LEGACY: u16 = 0x0102;
pub const SUITE_WEB_TLS13: u16 = 0x0201;
pub const SUITE_MOB_RATCHET: u16 = 0x0301;
pub const SUITE_ONE_HPKE: u16 = 0x0401;
pub const SUITE_ONE_HASH: u16 = 0x0402;
pub const SUITE_IOT_SYM: u16 = 0x0501;
pub const SUITE_ARC_ROOT: u16 = 0x0601;

pub const NONCE_LEN: usize = 16;
pub const FIXED_PREFIX_LEN: usize = 36;
pub const MAX_SENDER_ID_LEN: usize = 255;
pub const HMAC_TAG_LEN: usize = 32;
pub const CHACHA_IV_LEN: usize = 12;
pub const CHACHA_TAG_LEN: usize = 16;
pub const DEFAULT_IOT_MAX_SKIP: u64 = 64;
