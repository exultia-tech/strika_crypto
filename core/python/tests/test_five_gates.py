"""Tests for the 5-Gate Verification State Machine and Mandatory Negative Security Cases.

Explicitly verifies all four mandatory negative test classes from STRIKA-1.0 Part V:
1. Tampered HDR fields (downgrade attempt on Suite_ID or Profile_ID).
2. Replayed (Sender_ID, Nonce) pairs and expired timestamps (> ±300s).
3. Oversized payloads exceeding MAX_POLICY_BYTES (rejected at Gate 1 before decryption).
4. Invalid Auth_Tag (rejected at Gate 4 without invoking Gate 5 or polluting replay cache).
"""

from __future__ import annotations

import struct
import pytest

from strika import (
    FiveGateVerifier,
    Gate1FramingError,
    Gate2FreshnessError,
    Gate3PolicyError,
    Gate4IntegrityError,
    Gate4KeyStore,
    HybridKemKeyPair,
    IsolatedDecryptionWorker,
    PolicyRegistry,
    ProfileID,
    ReplayCache,
    SenderPolicy,
    SuiteID,
    derive_device_keys,
    seal_wan_hybrid,
    seal_wan_legacy,
)

FIXED_NOW = 1796745600


def _build_wan_harness() -> tuple[
    FiveGateVerifier,
    IsolatedDecryptionWorker,
    ReplayCache,
    HybridKemKeyPair,
    bytes,
]:
    k_master = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
    collector_kp = HybridKemKeyPair.generate()

    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id="modern-linux-01",
                allowed_suites=frozenset({SuiteID.WAN_HYBRID}),
                allowed_epochs=frozenset({1, 2}),
                max_policy_bytes=4096,
                drift_window_seconds=300,
            ),
            SenderPolicy(
                sender_id="legacy-hpux-01",
                allowed_suites=frozenset({SuiteID.WAN_LEGACY}),
                allowed_epochs=frozenset({1}),
                max_policy_bytes=4096,
                drift_window_seconds=300,
            ),
        ]
    )

    gate4 = Gate4KeyStore()
    gate4.register_hmac_from_master(k_master, 1, "modern-linux-01")
    gate4.register_hmac_from_master(k_master, 1, "legacy-hpux-01")

    worker = IsolatedDecryptionWorker(hybrid_kem_keys={1: collector_kp})
    worker.register_legacy_enc_from_master(k_master, 1, "legacy-hpux-01")

    cache = ReplayCache()
    verifier = FiveGateVerifier(
        policy_registry=policy,
        gate4_keys=gate4,
        decryption_worker=worker,
        replay_cache=cache,
        global_max_policy_bytes=8192,
        clock=lambda: float(FIXED_NOW),
    )
    return verifier, worker, cache, collector_kp, k_master


def test_profile1_wan_hybrid_and_legacy_happy_paths() -> None:
    verifier, worker, cache, collector_kp, k_master = _build_wan_harness()

    k_mac_mod, _ = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="modern-linux-01")
    env_mod = seal_wan_hybrid(
        plaintext=b"telemetry:cpu=42.5",
        sender_id="modern-linux-01",
        key_epoch=1,
        recipient_pk=collector_kp.public_key,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW,
    )
    res_mod = verifier.verify_and_decrypt(env_mod.to_bytes())
    assert res_mod.plaintext == b"telemetry:cpu=42.5"
    assert worker.invocations == 1
    assert len(cache) == 1

    k_mac_leg, k_enc_leg = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="legacy-hpux-01")
    env_leg = seal_wan_legacy(
        plaintext=b"hpux-audit-record",
        sender_id="legacy-hpux-01",
        key_epoch=1,
        k_enc_dev=k_enc_leg,
        k_mac_dev=k_mac_leg,
        timestamp=FIXED_NOW - 120,
    )
    res_leg = verifier.verify_and_decrypt(env_leg.to_bytes())
    assert res_leg.plaintext == b"hpux-audit-record"
    assert worker.invocations == 2
    assert len(cache) == 2


def test_negative_1_downgrade_and_tampered_hdr_rejected_before_gate5() -> None:
    verifier, worker, cache, collector_kp, k_master = _build_wan_harness()

    # Case 1A: Modern host attempts downgrade to 0x0102 legacy suite (even with valid keys!)
    k_mac_mod, k_enc_mod = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="modern-linux-01")
    downgraded = seal_wan_legacy(
        plaintext=b"downgrade-payload",
        sender_id="modern-linux-01",
        key_epoch=1,
        k_enc_dev=k_enc_mod,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW,
    )
    with pytest.raises(Gate3PolicyError, match="downgrade"):
        verifier.verify_and_decrypt(downgraded.to_bytes())
    assert worker.invocations == 0
    assert len(cache) == 0

    # Case 1B: MITM flips Profile_ID or Suite_ID or Key_Epoch in raw wire HDR
    valid_env = seal_wan_hybrid(
        plaintext=b"authentic",
        sender_id="modern-linux-01",
        key_epoch=1,
        recipient_pk=collector_kp.public_key,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW,
    )
    raw = bytearray(valid_env.to_bytes())

    # Flip Profile_ID (byte 5) -> Gate 3 rejects mismatch
    tampered_profile = bytearray(raw)
    tampered_profile[5] = ProfileID.ONE
    with pytest.raises(Gate3PolicyError):
        verifier.verify_and_decrypt(bytes(tampered_profile))
    assert worker.invocations == 0
    assert len(cache) == 0

    # Flip Key_Epoch (byte 11: 1 -> 2, which IS allowed in policy, so it reaches Gate 4 and fails MAC!)
    tampered_epoch = bytearray(raw)
    struct.pack_into(">I", tampered_epoch, 8, 2)
    with pytest.raises(Gate4IntegrityError):
        verifier.verify_and_decrypt(bytes(tampered_epoch))
    assert worker.invocations == 0
    assert len(cache) == 0


def test_negative_2_replay_and_expired_timestamp_rejected() -> None:
    verifier, worker, cache, collector_kp, k_master = _build_wan_harness()
    k_mac_mod, _ = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="modern-linux-01")

    # Expired past timestamp (> 300s)
    expired_past = seal_wan_hybrid(
        plaintext=b"stale",
        sender_id="modern-linux-01",
        key_epoch=1,
        recipient_pk=collector_kp.public_key,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW - 301,
    )
    with pytest.raises(Gate2FreshnessError, match="drift"):
        verifier.verify_and_decrypt(expired_past.to_bytes())
    assert worker.invocations == 0
    assert len(cache) == 0

    # Future skewed timestamp (> +300s)
    expired_future = seal_wan_hybrid(
        plaintext=b"future",
        sender_id="modern-linux-01",
        key_epoch=1,
        recipient_pk=collector_kp.public_key,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW + 301,
    )
    with pytest.raises(Gate2FreshnessError, match="drift"):
        verifier.verify_and_decrypt(expired_future.to_bytes())
    assert worker.invocations == 0

    # Valid message accepted once, replay rejected at Gate 2
    good = seal_wan_hybrid(
        plaintext=b"once-only",
        sender_id="modern-linux-01",
        key_epoch=1,
        recipient_pk=collector_kp.public_key,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW,
    )
    wire = good.to_bytes()
    assert verifier.verify_and_decrypt(wire).plaintext == b"once-only"
    assert worker.invocations == 1

    with pytest.raises(Gate2FreshnessError, match="Replay"):
        verifier.verify_and_decrypt(wire)
    assert worker.invocations == 1  # Gate 5 NOT invoked on replay


def test_negative_3_oversized_payload_rejected_at_gate1() -> None:
    verifier, worker, cache, _, k_master = _build_wan_harness()
    k_mac_leg, k_enc_leg = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="legacy-hpux-01")

    # Exceeds sender cap (4096) and global cap (8192)
    oversized = seal_wan_legacy(
        plaintext=b"A" * 10000,
        sender_id="legacy-hpux-01",
        key_epoch=1,
        k_enc_dev=k_enc_leg,
        k_mac_dev=k_mac_leg,
        timestamp=FIXED_NOW,
    )
    with pytest.raises(Gate1FramingError, match="MAX_POLICY_BYTES"):
        verifier.verify_and_decrypt(oversized.to_bytes())
    assert worker.invocations == 0
    assert len(cache) == 0


def test_negative_4_invalid_auth_tag_never_invokes_gate5_or_pollutes_replay_cache() -> None:
    verifier, worker, cache, _, k_master = _build_wan_harness()
    k_mac_leg, k_enc_leg = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="legacy-hpux-01")

    good = seal_wan_legacy(
        plaintext=b"sensitive-cbc-plaintext",
        sender_id="legacy-hpux-01",
        key_epoch=1,
        k_enc_dev=k_enc_leg,
        k_mac_dev=k_mac_leg,
        timestamp=FIXED_NOW,
    )
    wire = good.to_bytes()

    # Corrupt last byte of Auth_Tag
    bad_tag = bytearray(wire)
    bad_tag[-1] ^= 0xFF
    with pytest.raises(Gate4IntegrityError):
        verifier.verify_and_decrypt(bytes(bad_tag))

    # Critical invariants: Gate 5 NEVER invoked (padding oracle impossible) AND replay cache NOT polluted!
    assert worker.invocations == 0
    assert len(cache) == 0

    # Because replay cache was NOT polluted by the forged packet, the legitimate packet still succeeds!
    res = verifier.verify_and_decrypt(wire)
    assert res.plaintext == b"sensitive-cbc-plaintext"
    assert worker.invocations == 1
    assert len(cache) == 1
