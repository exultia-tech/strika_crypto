"""Tests for Profile 5 (STRIKA-IOT, 0x0501): symmetric forward ratchet & anti-desync."""

from __future__ import annotations

import pytest

from strika import (
    FiveGateVerifier,
    Gate2FreshnessError,
    Gate4IntegrityError,
    Gate4KeyStore,
    IotRatchetSender,
    IsolatedDecryptionWorker,
    PolicyRegistry,
    SenderPolicy,
    SuiteID,
    derive_device_keys,
)


def test_profile5_iot_ratchet_skip_and_anti_desync() -> None:
    k_master = bytes([0x42] * 32)
    _, k_dev = derive_device_keys(k_master=k_master, key_epoch=3, sender_id="esp32-scada-07")

    sender = IotRatchetSender(sender_id="esp32-scada-07", key_epoch=3, k_dev=k_dev, counter=1)
    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id="esp32-scada-07",
                allowed_suites=frozenset({SuiteID.IOT_SYM}),
                allowed_epochs=frozenset({3}),
            )
        ]
    )
    gate4 = Gate4KeyStore()
    gate4.register_iot_device("esp32-scada-07", key_epoch=3, k_dev=k_dev, max_skip=16)
    worker = IsolatedDecryptionWorker()
    verifier = FiveGateVerifier(policy_registry=policy, gate4_keys=gate4, decryption_worker=worker)

    # Counter 1 normal delivery
    m1 = sender.seal(b"temp=21.4C").to_bytes()
    assert verifier.verify_and_decrypt(m1).plaintext == b"temp=21.4C"

    # Replaying counter 1 MUST fail at Gate 2
    with pytest.raises(Gate2FreshnessError, match="rollback"):
        verifier.verify_and_decrypt(m1)
    assert worker.invocations == 1

    # Simulate lost packets (counters 2 and 3 dropped on RF link), counter 4 arrives
    _m2_lost = sender.seal(b"lost-2")
    _m3_lost = sender.seal(b"lost-3")
    m4 = sender.seal(b"temp=22.1C").to_bytes()

    # First, inject a FORGED counter 4 packet (corrupted Auth_Tag) -> MUST NOT desync receiver ratchet!
    forged_m4 = bytearray(m4)
    forged_m4[-1] ^= 0x01
    with pytest.raises(Gate4IntegrityError):
        verifier.verify_and_decrypt(bytes(forged_m4))
    assert gate4.iot_states["esp32-scada-07"].next_expected_counter == 2
    assert worker.invocations == 1

    # Now genuine counter 4 arrives and succeeds!
    assert verifier.verify_and_decrypt(m4).plaintext == b"temp=22.1C"
    assert gate4.iot_states["esp32-scada-07"].next_expected_counter == 5
    assert worker.invocations == 2

    # Excess jump beyond MAX_SKIP fails at Gate 2
    for _ in range(20):
        last_msg = sender.seal(b"burst")
    with pytest.raises(Gate2FreshnessError, match="MAX_SKIP"):
        verifier.verify_and_decrypt(last_msg.to_bytes())
    assert worker.invocations == 2
