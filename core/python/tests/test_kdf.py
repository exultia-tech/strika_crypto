"""Unit tests for STRIKA-KDF, Per-Device KDF, Legacy 0x0102 KDF, and IoT 0x0501 Ratchet."""

from __future__ import annotations

import pytest

from strika import (
    KeyDerivationError,
    ProfileID,
    StrikaHeader,
    SuiteID,
    derive_device_keys,
    derive_hybrid_cek,
    derive_iot_message_keys,
    derive_legacy_cek,
    ratchet_iot_key,
)


def test_hybrid_kdf_domain_separation_and_no_xor() -> None:
    hdr = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_HYBRID,
        key_epoch=1,
        timestamp_or_counter=1796745600,
        nonce=b"\x01" * 16,
        sender_id="linux-node-01",
        encap_block=b"\x02" * 1600,
    ).to_bytes()

    ss_c = bytes(range(32))
    ss_pq = bytes(range(32, 64))
    pk_c = bytes([0xAA] * 32)
    pk_pq = bytes([0xBB] * 1568)

    cek_a = derive_hybrid_cek(
        ss_classical=ss_c,
        ss_pq=ss_pq,
        pk_classical=pk_c,
        pk_pq=pk_pq,
        hdr_bytes=hdr,
        suite_id=SuiteID.WAN_HYBRID,
    )
    assert len(cek_a) == 32

    # Swapping classical and PQ shared secrets MUST produce a different CEK (proves non-commutative / non-XOR)
    cek_swapped = derive_hybrid_cek(
        ss_classical=ss_pq,
        ss_pq=ss_c,
        pk_classical=pk_c,
        pk_pq=pk_pq,
        hdr_bytes=hdr,
        suite_id=SuiteID.WAN_HYBRID,
    )
    assert cek_a != cek_swapped

    # Changing Suite_ID or HDR or pk MUST produce a different CEK
    cek_other_suite = derive_hybrid_cek(
        ss_classical=ss_c,
        ss_pq=ss_pq,
        pk_classical=pk_c,
        pk_pq=pk_pq,
        hdr_bytes=hdr,
        suite_id=SuiteID.ONE_HPKE,
    )
    assert cek_a != cek_other_suite

    cek_other_pk = derive_hybrid_cek(
        ss_classical=ss_c,
        ss_pq=ss_pq,
        pk_classical=bytes([0xAC] * 32),
        pk_pq=pk_pq,
        hdr_bytes=hdr,
        suite_id=SuiteID.WAN_HYBRID,
    )
    assert cek_a != cek_other_pk


def test_per_device_key_isolation() -> None:
    k_master = bytes(range(32))
    mac_a1, enc_a1 = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="host-a")
    mac_b1, enc_b1 = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="host-b")
    mac_a2, enc_a2 = derive_device_keys(k_master=k_master, key_epoch=2, sender_id="host-a")

    # Strict domain, host, and epoch isolation
    assert len({mac_a1, enc_a1, mac_b1, enc_b1, mac_a2, enc_a2}) == 6

    with pytest.raises(KeyDerivationError):
        derive_device_keys(k_master=b"too-short", key_epoch=1, sender_id="host-a")


def test_legacy_cek_and_iot_ratchet() -> None:
    k_enc = bytes([0x11] * 32)
    r_eph = bytes([0x22] * 32)
    hdr = b"STRK-test-hdr"

    cek1 = derive_legacy_cek(k_enc_dev=k_enc, r_eph=r_eph, hdr_bytes=hdr)
    cek2 = derive_legacy_cek(k_enc_dev=k_enc, r_eph=bytes([0x23] * 32), hdr_bytes=hdr)
    assert len(cek1) == 32
    assert cek1 != cek2

    k0 = bytes([0x55] * 32)
    cek_iot, mac_iot = derive_iot_message_keys(k_n=k0, hdr_bytes=hdr)
    k1 = ratchet_iot_key(k0, 1)
    k2 = ratchet_iot_key(k1, 2)
    assert len({k0, cek_iot, mac_iot, k1, k2}) == 5

    with pytest.raises(KeyDerivationError):
        ratchet_iot_key(k0, 0)
