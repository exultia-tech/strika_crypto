"""Normative STRIKA-1.0 Key Derivation Functions (STRIKA-KDF, Per-Device, Legacy, IoT Ratchet).

Strictly uses RFC 5869 HKDF via the audited `cryptography` library.
Raw XOR combination of secrets is strictly prohibited.
"""

from __future__ import annotations

import hashlib
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

from .constants import AES256_KEY_LEN, R_EPH_LEN, SuiteID
from .exceptions import KeyDerivationError

_LABEL_HYBRID_CEK = b"STRIKA-v1-CEK"
_LABEL_DEVICE_MAC = b"STRIKA-v1-MAC"
_LABEL_DEVICE_ENC = b"STRIKA-v1-ENC"
_LABEL_LEGACY_CEK = b"STRIKA-v1-LEGACY-CEK"
_LABEL_IOT_CEK = b"STRIKA-v1-IOT-CEK"
_LABEL_IOT_MAC = b"STRIKA-v1-IOT-MAC"
_LABEL_IOT_RATCHET = b"STRIKA-IOT-RATCHET"


def _require_nonempty(name: str, val: bytes, exact_len: int | None = None) -> None:
    if not isinstance(val, (bytes, bytearray)):
        raise KeyDerivationError(f"{name} must be bytes")
    if exact_len is not None:
        if len(val) != exact_len:
            raise KeyDerivationError(f"{name} must be exactly {exact_len} bytes, got {len(val)}")
    elif len(val) == 0:
        raise KeyDerivationError(f"{name} must be non-empty")


def derive_hybrid_cek(
    *,
    ss_classical: bytes,
    ss_pq: bytes,
    pk_classical: bytes,
    pk_pq: bytes,
    hdr_bytes: bytes,
    suite_id: int,
) -> bytes:
    """Derive 32-byte CEK via STRIKA-KDF (Section 3.1, HKDF-SHA-512).

    IKM  = ss_classical || ss_PQ || pk_classical || pk_PQ
    salt = SHA512(HDR)
    PRK  = HKDF-Extract-SHA512(salt, IKM)
    CEK  = HKDF-Expand-SHA512(PRK, b"STRIKA-v1-CEK" || u16be(Suite_ID), 32)
    """
    _require_nonempty("ss_classical", ss_classical, 32)
    _require_nonempty("ss_pq", ss_pq, 32)
    _require_nonempty("pk_classical", pk_classical, 32)
    _require_nonempty("pk_pq", pk_pq)
    _require_nonempty("hdr_bytes", hdr_bytes)
    if not (0 <= suite_id <= 0xFFFF):
        raise KeyDerivationError(f"Invalid suite_id: {suite_id}")

    ikm = bytes(ss_classical) + bytes(ss_pq) + bytes(pk_classical) + bytes(pk_pq)
    salt = hashlib.sha512(hdr_bytes).digest()
    info = _LABEL_HYBRID_CEK + struct.pack(">H", suite_id)

    hkdf = HKDF(
        algorithm=hashes.SHA512(),
        length=AES256_KEY_LEN,
        salt=salt,
        info=info,
    )
    return hkdf.derive(ikm)


def derive_device_keys(
    *,
    k_master: bytes,
    key_epoch: int,
    sender_id: str | bytes,
) -> tuple[bytes, bytes]:
    """Server-side per-device key derivation (Section 3.2, HKDF-SHA-512).

    SECURITY RULE: K_MASTER MUST NEVER leave the collector/KMS.
    Endpoints MUST receive ONLY the derived (k_mac_dev, k_enc_dev) pair.

    PRK_epoch = HKDF-Extract-SHA512(salt=u32be(Key_Epoch), IKM=K_MASTER)
    K_mac_dev = HKDF-Expand-SHA512(PRK_epoch, b"STRIKA-v1-MAC" || utf8(Sender_ID), 32)
    K_enc_dev = HKDF-Expand-SHA512(PRK_epoch, b"STRIKA-v1-ENC" || utf8(Sender_ID), 32)
    """
    _require_nonempty("k_master", k_master)
    if len(k_master) < 32:
        raise KeyDerivationError("K_MASTER must be at least 32 bytes (256-bit security floor)")
    if not (0 <= key_epoch <= 0xFFFFFFFF):
        raise KeyDerivationError(f"key_epoch out of u32 range: {key_epoch}")
    sender_bytes = sender_id.encode("utf-8") if isinstance(sender_id, str) else bytes(sender_id)
    _require_nonempty("sender_id", sender_bytes)

    salt = struct.pack(">I", key_epoch)
    k_mac_dev = HKDF(
        algorithm=hashes.SHA512(),
        length=AES256_KEY_LEN,
        salt=salt,
        info=_LABEL_DEVICE_MAC + sender_bytes,
    ).derive(bytes(k_master))

    k_enc_dev = HKDF(
        algorithm=hashes.SHA512(),
        length=AES256_KEY_LEN,
        salt=salt,
        info=_LABEL_DEVICE_ENC + sender_bytes,
    ).derive(bytes(k_master))

    return k_mac_dev, k_enc_dev


def derive_legacy_cek(
    *,
    k_enc_dev: bytes,
    r_eph: bytes,
    hdr_bytes: bytes,
    suite_id: int = SuiteID.WAN_LEGACY,
) -> bytes:
    """Profile 1B (0x0102) per-message CEK derivation via HKDF-SHA-256.

    salt = SHA256(HDR)
    PRK  = HKDF-Extract-SHA256(salt, IKM = K_enc_dev || R_eph)
    CEK  = HKDF-Expand-SHA256(PRK, b"STRIKA-v1-LEGACY-CEK" || u16be(Suite_ID), 32)
    """
    _require_nonempty("k_enc_dev", k_enc_dev, AES256_KEY_LEN)
    _require_nonempty("r_eph", r_eph, R_EPH_LEN)
    _require_nonempty("hdr_bytes", hdr_bytes)

    salt = hashlib.sha256(hdr_bytes).digest()
    info = _LABEL_LEGACY_CEK + struct.pack(">H", suite_id)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES256_KEY_LEN,
        salt=salt,
        info=info,
    ).derive(bytes(k_enc_dev) + bytes(r_eph))


def derive_iot_message_keys(
    *,
    k_n: bytes,
    hdr_bytes: bytes,
    suite_id: int = SuiteID.IOT_SYM,
) -> tuple[bytes, bytes]:
    """Profile 5 (0x0501) per-message isolated (CEK_n, K_mac_n) derivation via HKDF-SHA-256.

    PRK_msg = HKDF-Extract-SHA256(salt=SHA256(HDR), IKM=K_n)
    CEK_n   = HKDF-Expand-SHA256(PRK_msg, b"STRIKA-v1-IOT-CEK" || u16be(Suite_ID), 32)
    K_mac_n = HKDF-Expand-SHA256(PRK_msg, b"STRIKA-v1-IOT-MAC" || u16be(Suite_ID), 32)
    """
    _require_nonempty("k_n", k_n, AES256_KEY_LEN)
    _require_nonempty("hdr_bytes", hdr_bytes)

    salt = hashlib.sha256(hdr_bytes).digest()
    suite_be = struct.pack(">H", suite_id)

    cek_n = HKDF(
        algorithm=hashes.SHA256(),
        length=AES256_KEY_LEN,
        salt=salt,
        info=_LABEL_IOT_CEK + suite_be,
    ).derive(bytes(k_n))

    k_mac_n = HKDF(
        algorithm=hashes.SHA256(),
        length=AES256_KEY_LEN,
        salt=salt,
        info=_LABEL_IOT_MAC + suite_be,
    ).derive(bytes(k_n))

    return cek_n, k_mac_n


def ratchet_iot_key(k_n: bytes, counter: int) -> bytes:
    """Profile 5 (0x0501) forward symmetric ratchet.

    K_{n+1} = HKDF-Expand-SHA256(PRK=K_n, info=b"STRIKA-IOT-RATCHET" || u64be(Counter), 32)
    """
    _require_nonempty("k_n", k_n, AES256_KEY_LEN)
    if not (1 <= counter <= 0xFFFFFFFFFFFFFFFF):
        raise KeyDerivationError(f"IoT monotonic counter must be >= 1 and fit u64, got {counter}")

    info = _LABEL_IOT_RATCHET + struct.pack(">Q", counter)
    return HKDFExpand(
        algorithm=hashes.SHA256(),
        length=AES256_KEY_LEN,
        info=info,
    ).derive(bytes(k_n))
