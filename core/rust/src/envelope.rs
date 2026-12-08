//! Zero-copy big-endian STRIKA-1.0 binary envelope serializer & Gate 1 parser (`no_std`).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::StrikaError;
use crate::{
    FIXED_PREFIX_LEN, HMAC_TAG_LEN, MAGIC, MAX_SENDER_ID_LEN, NONCE_LEN, PROFILE_ARC,
    PROFILE_WAN, VERSION,
};

type HmacSha256 = Hmac<Sha256>;

/// Borrowed view of a parsed canonical STRIKA-1.0 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderRef<'a> {
    pub version: u8,
    pub profile_id: u8,
    pub suite_id: u16,
    pub key_epoch: u32,
    pub timestamp_or_counter: u64,
    pub nonce: [u8; NONCE_LEN],
    pub sender_id: &'a str,
    pub encap_block: &'a [u8],
}

/// Borrowed zero-copy view of a parsed canonical STRIKA-1.0 wire envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeRef<'a> {
    pub header: HeaderRef<'a>,
    /// Exact contiguous bytes of HDR (Magic through Encap_Block).
    pub hdr_bytes: &'a [u8],
    pub encrypted_payload: &'a [u8],
    pub auth_tag: &'a [u8],
}

/// Compute total serialized byte length of a header (`HDR`).
pub fn header_encoded_len(sender_id: &str, encap_len: usize) -> Result<usize, StrikaError> {
    let s_len = sender_id.len();
    if s_len == 0 || s_len > MAX_SENDER_ID_LEN {
        return Err(StrikaError::Gate1Framing("invalid Sender_ID length"));
    }
    if sender_id.as_bytes().contains(&0u8) {
        return Err(StrikaError::Gate1Framing("Sender_ID contains NUL byte"));
    }
    if encap_len > u16::MAX as usize {
        return Err(StrikaError::Gate1Framing("Encap_Block exceeds u16"));
    }
    Ok(FIXED_PREFIX_LEN + 2 + s_len + 2 + encap_len)
}

/// Serialize canonical big-endian `HDR` into `out`; returns bytes written.
pub fn write_header(hdr: &HeaderRef<'_>, out: &mut [u8]) -> Result<usize, StrikaError> {
    if hdr.version != VERSION {
        return Err(StrikaError::Gate1Framing("unsupported version"));
    }
    if hdr.profile_id < PROFILE_WAN || hdr.profile_id > PROFILE_ARC {
        return Err(StrikaError::Gate1Framing("invalid Profile_ID"));
    }
    let needed = header_encoded_len(hdr.sender_id, hdr.encap_block.len())?;
    if out.len() < needed {
        return Err(StrikaError::BufferTooSmall);
    }

    let mut pos = 0usize;
    out[pos..pos + 4].copy_from_slice(&MAGIC);
    pos += 4;
    out[pos] = hdr.version;
    pos += 1;
    out[pos] = hdr.profile_id;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&hdr.suite_id.to_be_bytes());
    pos += 2;
    out[pos..pos + 4].copy_from_slice(&hdr.key_epoch.to_be_bytes());
    pos += 4;
    out[pos..pos + 8].copy_from_slice(&hdr.timestamp_or_counter.to_be_bytes());
    pos += 8;
    out[pos..pos + NONCE_LEN].copy_from_slice(&hdr.nonce);
    pos += NONCE_LEN;

    let s_bytes = hdr.sender_id.as_bytes();
    out[pos..pos + 2].copy_from_slice(&(s_bytes.len() as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + s_bytes.len()].copy_from_slice(s_bytes);
    pos += s_bytes.len();

    out[pos..pos + 2].copy_from_slice(&(hdr.encap_block.len() as u16).to_be_bytes());
    pos += 2;
    out[pos..pos + hdr.encap_block.len()].copy_from_slice(hdr.encap_block);
    pos += hdr.encap_block.len();

    debug_assert_eq!(pos, needed);
    Ok(pos)
}

/// Gate 1 strict zero-copy envelope parser with resource cap enforcement.
pub fn parse_envelope<'a>(
    raw: &'a [u8],
    max_policy_bytes: usize,
) -> Result<EnvelopeRef<'a>, StrikaError> {
    if raw.len() < FIXED_PREFIX_LEN + 2 {
        return Err(StrikaError::Gate1Framing("envelope truncated in fixed prefix"));
    }
    if raw[0..4] != MAGIC {
        return Err(StrikaError::Gate1Framing("invalid magic"));
    }
    let version = raw[4];
    if version != VERSION {
        return Err(StrikaError::Gate1Framing("unsupported version"));
    }
    let profile_id = raw[5];
    if profile_id < PROFILE_WAN || profile_id > PROFILE_ARC {
        return Err(StrikaError::Gate1Framing("invalid Profile_ID"));
    }
    let suite_id = u16::from_be_bytes([raw[6], raw[7]]);
    let key_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let timestamp_or_counter = u64::from_be_bytes([
        raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
    ]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[20..36]);

    let mut pos = FIXED_PREFIX_LEN;
    let sender_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if sender_len == 0 || sender_len > MAX_SENDER_ID_LEN {
        return Err(StrikaError::Gate1Framing("invalid Sender_ID_Len"));
    }
    if raw.len() < pos + sender_len + 2 {
        return Err(StrikaError::Gate1Framing("truncated Sender_ID"));
    }
    let sender_slice = &raw[pos..pos + sender_len];
    if sender_slice.contains(&0u8) {
        return Err(StrikaError::Gate1Framing("Sender_ID contains NUL"));
    }
    let sender_id = core::str::from_utf8(sender_slice)
        .map_err(|_| StrikaError::Gate1Framing("Sender_ID invalid UTF-8"))?;
    pos += sender_len;

    let encap_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + encap_len + 4 {
        return Err(StrikaError::Gate1Framing("truncated Encap_Block or Payload_Len"));
    }
    let encap_block = &raw[pos..pos + encap_len];
    pos += encap_len;

    let hdr_bytes = &raw[0..pos];

    let payload_len =
        u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
    pos += 4;
    if payload_len > max_policy_bytes {
        return Err(StrikaError::Gate1Framing("Payload_Len exceeds MAX_POLICY_BYTES"));
    }
    if raw.len() < pos + payload_len + 2 {
        return Err(StrikaError::Gate1Framing("truncated Encrypted_Payload or Auth_Tag_Len"));
    }
    let encrypted_payload = &raw[pos..pos + payload_len];
    pos += payload_len;

    let auth_tag_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + auth_tag_len {
        return Err(StrikaError::Gate1Framing("truncated Auth_Tag"));
    }
    let auth_tag = &raw[pos..pos + auth_tag_len];
    pos += auth_tag_len;

    if pos != raw.len() {
        return Err(StrikaError::Gate1Framing("unexpected trailing bytes after Auth_Tag"));
    }

    Ok(EnvelopeRef {
        header: HeaderRef {
            version,
            profile_id,
            suite_id,
            key_epoch,
            timestamp_or_counter,
            nonce,
            sender_id,
            encap_block,
        },
        hdr_bytes,
        encrypted_payload,
        auth_tag,
    })
}

/// Compute `HMAC-SHA256(k_mac, HDR || SHA256(Encrypted_Payload))` with zero heap allocation.
pub fn compute_outer_hmac_sha256(
    k_mac: &[u8; 32],
    hdr_bytes: &[u8],
    encrypted_payload: &[u8],
) -> Result<[u8; HMAC_TAG_LEN], StrikaError> {
    let payload_digest = Sha256::digest(encrypted_payload);
    let mut mac = HmacSha256::new_from_slice(k_mac)
        .map_err(|_| StrikaError::Gate4Integrity("invalid HMAC key"))?;
    mac.update(hdr_bytes);
    mac.update(&payload_digest);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; HMAC_TAG_LEN];
    out.copy_from_slice(&result);
    Ok(out)
}

/// Constant-time Gate 4 outer HMAC-SHA256 verification using `subtle::ConstantTimeEq`.
pub fn verify_outer_hmac_sha256(
    k_mac: &[u8; 32],
    hdr_bytes: &[u8],
    encrypted_payload: &[u8],
    expected_tag: &[u8],
) -> Result<(), StrikaError> {
    if expected_tag.len() != HMAC_TAG_LEN {
        return Err(StrikaError::Gate4Integrity("invalid HMAC tag length"));
    }
    let actual = compute_outer_hmac_sha256(k_mac, hdr_bytes, encrypted_payload)?;
    if bool::from(actual.ct_eq(expected_tag)) {
        Ok(())
    } else {
        Err(StrikaError::Gate4Integrity("HMAC-SHA256 verification failed"))
    }
}
