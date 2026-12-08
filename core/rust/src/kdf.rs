//! Normative STRIKA-1.0 KDF schedules (`no_std`, zero-allocation streaming HKDF).
//!
//! Strictly implements RFC 5869 HKDF via RustCrypto `hkdf` + `sha2`.
//! All derived keys are returned wrapped in `Zeroizing<[u8; 32]>`.

use hkdf::{Hkdf, HkdfExtract};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::StrikaError;

const LABEL_HYBRID_CEK: &[u8] = b"STRIKA-v1-CEK";
const LABEL_DEVICE_MAC: &[u8] = b"STRIKA-v1-MAC";
const LABEL_DEVICE_ENC: &[u8] = b"STRIKA-v1-ENC";
const LABEL_LEGACY_CEK: &[u8] = b"STRIKA-v1-LEGACY-CEK";
const LABEL_IOT_CEK: &[u8] = b"STRIKA-v1-IOT-CEK";
const LABEL_IOT_MAC: &[u8] = b"STRIKA-v1-IOT-MAC";
const LABEL_IOT_RATCHET: &[u8] = b"STRIKA-IOT-RATCHET";

/// STRIKA-KDF Section 3.1 Hybrid Post-Quantum Key Combiner (`HKDF-SHA-512`).
///
/// Streams `ss_classical || ss_PQ || pk_classical || pk_PQ` into `HkdfExtract`
/// with zero heap allocation.
pub fn derive_hybrid_cek(
    ss_classical: &[u8; 32],
    ss_pq: &[u8; 32],
    pk_classical: &[u8; 32],
    pk_pq: &[u8],
    hdr_bytes: &[u8],
    suite_id: u16,
) -> Result<Zeroizing<[u8; 32]>, StrikaError> {
    if pk_pq.is_empty() || hdr_bytes.is_empty() {
        return Err(StrikaError::KeyDerivation("pk_pq and hdr_bytes must be non-empty"));
    }

    let salt = Sha512::digest(hdr_bytes);
    let mut extract = HkdfExtract::<Sha512>::new(Some(&salt));
    extract.input_ikm(ss_classical);
    extract.input_ikm(ss_pq);
    extract.input_ikm(pk_classical);
    extract.input_ikm(pk_pq);
    let (_, hk) = extract.finalize();

    let suite_be = suite_id.to_be_bytes();
    let info_slices = [LABEL_HYBRID_CEK, &suite_be];
    let mut cek = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&info_slices, cek.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("HKDF-SHA-512 expand failed"))?;
    Ok(cek)
}

/// Server-side Per-Device Key Derivation (Section 3.2, `HKDF-SHA-512`).
///
/// Returns `(K_mac_dev, K_enc_dev)`. `K_MASTER` MUST NEVER be deployed to endpoints.
pub fn derive_device_keys(
    k_master: &[u8],
    key_epoch: u32,
    sender_id: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), StrikaError> {
    if k_master.len() < 32 {
        return Err(StrikaError::KeyDerivation("K_MASTER must be at least 32 bytes"));
    }
    if sender_id.is_empty() {
        return Err(StrikaError::KeyDerivation("Sender_ID must be non-empty"));
    }

    let salt = key_epoch.to_be_bytes();
    let hk = Hkdf::<Sha512>::new(Some(&salt), k_master);

    let mut k_mac = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[LABEL_DEVICE_MAC, sender_id], k_mac.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("K_mac_dev expand failed"))?;

    let mut k_enc = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[LABEL_DEVICE_ENC, sender_id], k_enc.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("K_enc_dev expand failed"))?;

    Ok((k_mac, k_enc))
}

/// Profile 1B (`0x0102` STRIKA-WAN-LEGACY) CEK derivation (`HKDF-SHA-256`).
pub fn derive_legacy_cek(
    k_enc_dev: &[u8; 32],
    r_eph: &[u8; 32],
    hdr_bytes: &[u8],
    suite_id: u16,
) -> Result<Zeroizing<[u8; 32]>, StrikaError> {
    if hdr_bytes.is_empty() {
        return Err(StrikaError::KeyDerivation("hdr_bytes must be non-empty"));
    }

    let salt = Sha256::digest(hdr_bytes);
    let mut extract = HkdfExtract::<Sha256>::new(Some(&salt));
    extract.input_ikm(k_enc_dev);
    extract.input_ikm(r_eph);
    let (_, hk) = extract.finalize();

    let suite_be = suite_id.to_be_bytes();
    let mut cek = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[LABEL_LEGACY_CEK, &suite_be], cek.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("legacy CEK expand failed"))?;
    Ok(cek)
}

/// Profile 5 (`0x0501` STRIKA-IOT-SYM) isolated per-message `(CEK_n, K_mac_n)` derivation.
pub fn derive_iot_message_keys(
    k_n: &[u8; 32],
    hdr_bytes: &[u8],
    suite_id: u16,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), StrikaError> {
    if hdr_bytes.is_empty() {
        return Err(StrikaError::KeyDerivation("hdr_bytes must be non-empty"));
    }

    let salt = Sha256::digest(hdr_bytes);
    let hk = Hkdf::<Sha256>::new(Some(&salt), k_n);
    let suite_be = suite_id.to_be_bytes();

    let mut cek_n = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[LABEL_IOT_CEK, &suite_be], cek_n.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("IoT CEK expand failed"))?;

    let mut k_mac_n = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[LABEL_IOT_MAC, &suite_be], k_mac_n.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("IoT MAC key expand failed"))?;

    Ok((cek_n, k_mac_n))
}

/// Profile 5 (`0x0501`) forward ratchet:
/// `K_{n+1} = HKDF-Expand-SHA256(PRK = K_n, info = "STRIKA-IOT-RATCHET" || u64be(Counter), 32)`
pub fn ratchet_iot_key(k_n: &[u8; 32], counter: u64) -> Result<Zeroizing<[u8; 32]>, StrikaError> {
    if counter == 0 {
        return Err(StrikaError::KeyDerivation("IoT monotonic counter must be >= 1"));
    }

    let hk = Hkdf::<Sha256>::from_prk(k_n)
        .map_err(|_| StrikaError::KeyDerivation("HKDF from_prk failed"))?;
    let ctr_be = counter.to_be_bytes();
    let mut k_next = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[LABEL_IOT_RATCHET, &ctr_be], k_next.as_mut())
        .map_err(|_| StrikaError::KeyDerivation("IoT ratchet expand failed"))?;
    Ok(k_next)
}
