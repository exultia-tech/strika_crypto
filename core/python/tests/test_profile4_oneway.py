"""Tests for Profile 4 (STRIKA-ONE): 0x0401 Hybrid HPKE and 0x0402 SLH-DSA-SHA2-256s."""

from __future__ import annotations

from pathlib import Path
import pytest

from strika import (
    FiveGateVerifier,
    Gate4IntegrityError,
    Gate4KeyStore,
    HybridKemKeyPair,
    HybridSignKeyPair,
    IsolatedDecryptionWorker,
    PolicyRegistry,
    SenderPolicy,
    SlhDsaKeyPair,
    SuiteID,
    cli,
    seal_oneway_hash,
    seal_oneway_hpke,
)


def test_profile4_0x0401_hybrid_hpke_and_dual_sig_enforcement() -> None:
    recipient_kp = HybridKemKeyPair.generate()
    sender_sign_kp = HybridSignKeyPair.generate()

    env = seal_oneway_hpke(
        plaintext=b"air-gapped intelligence drop 0x0401",
        sender_id="field-agent-alpha",
        key_epoch=2026,
        recipient_pk=recipient_kp.public_key,
        signing_kp=sender_sign_kp,
        timestamp=1700000000,  # Years old -> allowed for store-and-forward Profile 4!
    )
    raw = env.to_bytes()

    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id="field-agent-alpha",
                allowed_suites=frozenset({SuiteID.ONE_HPKE}),
                drift_window_seconds=None,
            )
        ]
    )
    gate4 = Gate4KeyStore()
    gate4.register_hybrid_sign_pubkey("field-agent-alpha", sender_sign_kp.public_key)
    worker = IsolatedDecryptionWorker(hybrid_kem_keys={2026: recipient_kp})
    verifier = FiveGateVerifier(policy_registry=policy, gate4_keys=gate4, decryption_worker=worker)

    # Corrupt ONLY Ed25519 portion of Auth_Tag (first 64 bytes of tag) -> MUST fail at Gate 4
    tag_start = len(raw) - len(env.auth_tag)
    bad_ed = bytearray(raw)
    bad_ed[tag_start + 5] ^= 0x01
    with pytest.raises(Gate4IntegrityError):
        verifier.verify_and_decrypt(bytes(bad_ed))
    assert worker.invocations == 0

    # Corrupt ONLY ML-DSA-87 portion of Auth_Tag (after first 64 bytes) -> MUST fail at Gate 4
    bad_ml = bytearray(raw)
    bad_ml[tag_start + 100] ^= 0x01
    with pytest.raises(Gate4IntegrityError):
        verifier.verify_and_decrypt(bytes(bad_ml))
    assert worker.invocations == 0

    # Authentic envelope verifies & decrypts
    res = verifier.verify_and_decrypt(raw)
    assert res.plaintext == b"air-gapped intelligence drop 0x0401"
    assert worker.invocations == 1


def test_profile4_0x0402_slh_dsa_cold_drop() -> None:
    recipient_kp = HybridKemKeyPair.generate()
    slh_kp = SlhDsaKeyPair.generate()

    env = seal_oneway_hash(
        plaintext=b"multi-decade archival drop 0x0402",
        sender_id="archive-root-vault",
        key_epoch=2026,
        recipient_pk=recipient_kp.public_key,
        slh_kp=slh_kp,
        timestamp=1600000000,
    )
    assert len(env.auth_tag) == 29792
    raw = env.to_bytes()

    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id="archive-root-vault",
                allowed_suites=frozenset({SuiteID.ONE_HASH}),
                drift_window_seconds=None,
            )
        ]
    )
    gate4 = Gate4KeyStore()
    gate4.register_slh_dsa_pubkey("archive-root-vault", slh_kp.public_key)
    worker = IsolatedDecryptionWorker(hybrid_kem_keys={2026: recipient_kp})
    verifier = FiveGateVerifier(policy_registry=policy, gate4_keys=gate4, decryption_worker=worker)

    # Tampered SLH-DSA signature fails Gate 4 without invoking Gate 5
    bad = bytearray(raw)
    bad[-10] ^= 0x80
    with pytest.raises(Gate4IntegrityError):
        verifier.verify_and_decrypt(bytes(bad))
    assert worker.invocations == 0

    # Valid SLH-DSA-SHA2-256s envelope verifies & decrypts
    res = verifier.verify_and_decrypt(raw)
    assert res.plaintext == b"multi-decade archival drop 0x0402"
    assert worker.invocations == 1


def test_profile4_cli_roundtrip_0x0401_and_0x0402(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    assert cli.main(["keygen", "--type", "hybrid-kem", "--name", "bob", "--out-dir", str(keys_dir)]) == 0
    assert cli.main(["keygen", "--type", "hybrid-sign", "--name", "alice", "--out-dir", str(keys_dir)]) == 0
    assert cli.main(["keygen", "--type", "slh-dsa", "--name", "vault", "--out-dir", str(keys_dir)]) == 0

    src = tmp_path / "secret.bin"
    src.write_bytes(b"classified-offline-transfer-payload")

    # 0x0401 CLI seal -> inspect -> open
    drop_0401 = tmp_path / "drop_0401.strk"
    out_0401 = tmp_path / "out_0401.bin"
    assert (
        cli.main(
            [
                "oneway",
                "seal",
                "--suite",
                "0x0401",
                "--sender",
                "alice@exultia",
                "--epoch",
                "1",
                "--recipient-pub",
                str(keys_dir / "bob.kem.pub.json"),
                "--sender-sec",
                str(keys_dir / "alice.sign.sec.json"),
                "-i",
                str(src),
                "-o",
                str(drop_0401),
            ]
        )
        == 0
    )
    assert cli.main(["inspect", str(drop_0401)]) == 0
    assert (
        cli.main(
            [
                "oneway",
                "open",
                "--expected-suite",
                "0x0401",
                "--recipient-sec",
                str(keys_dir / "bob.kem.sec.json"),
                "--sender-pub",
                str(keys_dir / "alice.sign.pub.json"),
                "-i",
                str(drop_0401),
                "-o",
                str(out_0401),
            ]
        )
        == 0
    )
    assert out_0401.read_bytes() == src.read_bytes()

    # 0x0402 CLI seal -> open
    drop_0402 = tmp_path / "drop_0402.strk"
    out_0402 = tmp_path / "out_0402.bin"
    assert (
        cli.main(
            [
                "oneway",
                "seal",
                "--suite",
                "0x0402",
                "--sender",
                "vault@exultia",
                "--epoch",
                "1",
                "--recipient-pub",
                str(keys_dir / "bob.kem.pub.json"),
                "--sender-sec",
                str(keys_dir / "vault.slh.sec.json"),
                "-i",
                str(src),
                "-o",
                str(drop_0402),
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "oneway",
                "open",
                "--expected-suite",
                "0x0402",
                "--recipient-sec",
                str(keys_dir / "bob.kem.sec.json"),
                "--sender-pub",
                str(keys_dir / "vault.slh.pub.json"),
                "-i",
                str(drop_0402),
                "-o",
                str(out_0402),
            ]
        )
        == 0
    )
    assert out_0402.read_bytes() == src.read_bytes()
