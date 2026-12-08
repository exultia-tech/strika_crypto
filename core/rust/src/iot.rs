//! Profile 5 (`0x0501` STRIKA-IOT-SYM) `#![no_std]` Forward-Ratcheting Engine.
//!
//! - Zero heap allocations; operates strictly on caller-provided stack buffers (< 4 KB RAM).
//! - Explicit memory zeroization on drop and on every ratchet advance (`zeroize`).
//! - Enforces full 5-Gate ordering and anti-desync candidate ratcheting on receive.

use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::envelope::{
    compute_outer_hmac_sha256, header_encoded_len, parse_envelope, verify_outer_hmac_sha256,
    write_header, HeaderRef,
};
use crate::error::StrikaError;
use crate::kdf::{derive_iot_message_keys, ratchet_iot_key};
use crate::{
    CHACHA_IV_LEN, CHACHA_TAG_LEN, DEFAULT_IOT_MAX_SKIP, HMAC_TAG_LEN, NONCE_LEN, PROFILE_IOT,
    SUITE_IOT_SYM, VERSION,
};

/// Stateful Profile 5 IoT symmetric ratchet session (zeroized automatically on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IotRatchetSession {
    key_epoch: u32,
    current_key: [u8; 32],
    counter: u64,
    max_skip: u64,
}

impl IotRatchetSession {
    /// Initialize from unique provisioned 256-bit `k_dev` (`counter` starts at 1).
    pub fn new(key_epoch: u32, k_dev: [u8; 32]) -> Self {
        Self {
            key_epoch,
            current_key: k_dev,
            counter: 1,
            max_skip: DEFAULT_IOT_MAX_SKIP,
        }
    }

    /// Initialize with custom starting counter and skip window.
    pub fn with_counter_and_skip(
        key_epoch: u32,
        k_dev: [u8; 32],
        counter: u64,
        max_skip: u64,
    ) -> Result<Self, StrikaError> {
        if counter == 0 {
            return Err(StrikaError::Gate2Freshness("counter must start >= 1"));
        }
        Ok(Self {
            key_epoch,
            current_key: k_dev,
            counter,
            max_skip,
        })
    }

    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Compute exact wire size in bytes for sealing a plaintext of `plaintext_len` bytes.
    pub fn sealed_len(sender_id: &str, plaintext_len: usize) -> Result<usize, StrikaError> {
        let hdr_len = header_encoded_len(sender_id, 0)?;
        let payload_len = CHACHA_IV_LEN + plaintext_len + CHACHA_TAG_LEN;
        Ok(hdr_len + 4 + payload_len + 2 + HMAC_TAG_LEN)
    }

    /// Seal `plaintext` into `out_buf` as a canonical STRIKA-1.0 `0x0501` envelope.
    ///
    /// Ratchets `K_n -> K_{n+1}` and explicitly zeroes `K_n`, `CEK_n`, and `K_mac_n`.
    /// Returns the total bytes written into `out_buf`.
    pub fn seal(
        &mut self,
        sender_id: &str,
        plaintext: &[u8],
        nonce: [u8; NONCE_LEN],
        iv: [u8; CHACHA_IV_LEN],
        out_buf: &mut [u8],
    ) -> Result<usize, StrikaError> {
        let total_len = Self::sealed_len(sender_id, plaintext.len())?;
        if out_buf.len() < total_len {
            return Err(StrikaError::BufferTooSmall);
        }

        let ctr = self.counter;
        let hdr = HeaderRef {
            version: VERSION,
            profile_id: PROFILE_IOT,
            suite_id: SUITE_IOT_SYM,
            key_epoch: self.key_epoch,
            timestamp_or_counter: ctr,
            nonce,
            sender_id,
            encap_block: &[],
        };
        let hdr_len = write_header(&hdr, out_buf)?;

        // Derive isolated (CEK_n, K_mac_n) and next ratchet key K_{n+1}
        let (cek_n, k_mac_n) =
            derive_iot_message_keys(&self.current_key, &out_buf[0..hdr_len], SUITE_IOT_SYM)?;
        let next_key = ratchet_iot_key(&self.current_key, ctr)?;

        // Overwrite old K_n immediately (zeroize before storing K_{n+1})
        self.current_key.zeroize();
        self.current_key.copy_from_slice(next_key.as_ref());
        self.counter = ctr
            .checked_add(1)
            .ok_or(StrikaError::Gate2Freshness("monotonic counter overflow"))?;

        // Encrypted_Payload = iv(12) || ciphertext || poly1305_tag(16)
        let payload_len = CHACHA_IV_LEN + plaintext.len() + CHACHA_TAG_LEN;
        let payload_len_pos = hdr_len;
        out_buf[payload_len_pos..payload_len_pos + 4]
            .copy_from_slice(&(payload_len as u32).to_be_bytes());

        let payload_start = payload_len_pos + 4;
        let ct_start = payload_start + CHACHA_IV_LEN;
        let ct_end = ct_start + plaintext.len();
        let tag_end = ct_end + CHACHA_TAG_LEN;

        out_buf[payload_start..ct_start].copy_from_slice(&iv);
        out_buf[ct_start..ct_end].copy_from_slice(plaintext);

        let cipher = ChaCha20Poly1305::new((&*cek_n).into());
        let aead_nonce = Nonce::from_slice(&iv);

        // Borrow HDR (immutable) and ciphertext region (mutable) via split_at_mut
        let (hdr_slice, rest) = out_buf.split_at_mut(payload_start);
        let hdr_exact = &hdr_slice[0..hdr_len];
        let ct_slice = &mut rest[CHACHA_IV_LEN..CHACHA_IV_LEN + plaintext.len()];
        let tag = cipher
            .encrypt_in_place_detached(aead_nonce, hdr_exact, ct_slice)
            .map_err(|_| StrikaError::Gate5Decryption("ChaCha20-Poly1305 encryption failed"))?;
        rest[CHACHA_IV_LEN + plaintext.len()..CHACHA_IV_LEN + plaintext.len() + CHACHA_TAG_LEN]
            .copy_from_slice(tag.as_slice());

        // Compute outer Auth_Tag = HMAC-SHA256(K_mac_n, HDR || SHA256(Encrypted_Payload))
        let outer_tag = compute_outer_hmac_sha256(
            &*k_mac_n,
            &out_buf[0..hdr_len],
            &out_buf[payload_start..tag_end],
        )?;

        let auth_len_pos = tag_end;
        out_buf[auth_len_pos..auth_len_pos + 2]
            .copy_from_slice(&(HMAC_TAG_LEN as u16).to_be_bytes());
        out_buf[auth_len_pos + 2..auth_len_pos + 2 + HMAC_TAG_LEN].copy_from_slice(&outer_tag);

        debug_assert_eq!(auth_len_pos + 2 + HMAC_TAG_LEN, total_len);
        Ok(total_len)
    }

    /// Strict 5-Gate verification and decryption of a Profile 5 (`0x0501`) envelope.
    ///
    /// Persistent ratchet state is NEVER mutated unless Gates 1 through 4 ALL pass.
    /// Writes decrypted plaintext into `plaintext_out` and returns plaintext byte length.
    pub fn verify_and_open(
        &mut self,
        expected_sender_id: &str,
        raw_envelope: &[u8],
        max_policy_bytes: usize,
        plaintext_out: &mut [u8],
    ) -> Result<usize, StrikaError> {
        // Gate 1: Framing & Resource Cap
        let env = parse_envelope(raw_envelope, max_policy_bytes)?;
        let h = env.header;

        // Gate 2: Strict Monotonic Counter Validation (before policy/crypto)
        if h.timestamp_or_counter < self.counter {
            return Err(StrikaError::Gate2Freshness("IoT counter replay or rollback"));
        }
        let skip = h.timestamp_or_counter - self.counter;
        if skip > self.max_skip {
            return Err(StrikaError::Gate2Freshness("IoT counter jump exceeds MAX_SKIP"));
        }

        // Gate 3: Policy & Downgrade Enforcement
        if h.profile_id != PROFILE_IOT {
            return Err(StrikaError::Gate3Policy("Profile_ID mismatch for Profile 5"));
        }
        if h.suite_id != SUITE_IOT_SYM {
            return Err(StrikaError::Gate3Policy("Suite_ID downgrade or mismatch"));
        }
        if h.sender_id != expected_sender_id {
            return Err(StrikaError::Gate3Policy("unauthorized Sender_ID"));
        }
        if h.key_epoch != self.key_epoch {
            return Err(StrikaError::Gate3Policy("unauthorized Key_Epoch"));
        }
        if !h.encap_block.is_empty() {
            return Err(StrikaError::Gate3Policy("Profile 5 requires empty Encap_Block"));
        }
        if env.auth_tag.len() != HMAC_TAG_LEN {
            return Err(StrikaError::Gate3Policy("invalid Auth_Tag length"));
        }

        // Gate 4: Candidate Ratchet & Constant-Time Outer Integrity Verification
        let mut candidate_key = Zeroizing::new(self.current_key);
        for skipped_ctr in self.counter..h.timestamp_or_counter {
            let advanced = ratchet_iot_key(&*candidate_key, skipped_ctr)?;
            candidate_key.copy_from_slice(&*advanced);
        }

        let (cek_n, k_mac_n) =
            derive_iot_message_keys(&*candidate_key, env.hdr_bytes, SUITE_IOT_SYM)?;

        // Constant-time MAC verification BEFORE mutating state or calling Gate 5
        verify_outer_hmac_sha256(
            &*k_mac_n,
            env.hdr_bytes,
            env.encrypted_payload,
            env.auth_tag,
        )?;

        // Gate 4 PASSED -> commit ratcheted key & monotonic counter (zeroizing old key)
        let next_key = ratchet_iot_key(&*candidate_key, h.timestamp_or_counter)?;
        self.current_key.zeroize();
        self.current_key.copy_from_slice(&*next_key);
        self.counter = h
            .timestamp_or_counter
            .checked_add(1)
            .ok_or(StrikaError::Gate2Freshness("monotonic counter overflow"))?;

        // Gate 5: Isolated AEAD Decryption
        if env.encrypted_payload.len() < CHACHA_IV_LEN + CHACHA_TAG_LEN {
            return Err(StrikaError::Gate5Decryption("ChaCha20-Poly1305 payload too short"));
        }
        let iv = &env.encrypted_payload[0..CHACHA_IV_LEN];
        let ct_len = env.encrypted_payload.len() - CHACHA_IV_LEN - CHACHA_TAG_LEN;
        if plaintext_out.len() < ct_len {
            return Err(StrikaError::BufferTooSmall);
        }
        let ct = &env.encrypted_payload[CHACHA_IV_LEN..CHACHA_IV_LEN + ct_len];
        let tag_bytes = &env.encrypted_payload[CHACHA_IV_LEN + ct_len..];

        plaintext_out[0..ct_len].copy_from_slice(ct);
        let cipher = ChaCha20Poly1305::new((&*cek_n).into());
        let aead_nonce = Nonce::from_slice(iv);
        let tag = Tag::from_slice(tag_bytes);
        cipher
            .decrypt_in_place_detached(aead_nonce, env.hdr_bytes, &mut plaintext_out[0..ct_len], tag)
            .map_err(|_| StrikaError::Gate5Decryption("ChaCha20-Poly1305 tag verification failed"))?;

        Ok(ct_len)
    }
}
