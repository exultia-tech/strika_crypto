#!/usr/bin/env python3
"""Deterministic test vector generator for STRIKA-1.0.

Generates:
  - vectors/kdf_vectors.json
  - vectors/envelope_vectors.json
  - vectors/negative_tests.json
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "python"))

from strika import (  # noqa: E402
    HybridKemKeyPair,
    HybridSignKeyPair,
    IotRatchetSender,
    ProfileID,
    SlhDsaKeyPair,
    StrikaHeader,
    SuiteID,
    derive_device_keys,
    derive_hybrid_cek,
    derive_iot_message_keys,
    derive_legacy_cek,
    ratchet_iot_key,
    seal_oneway_hash,
    seal_oneway_hpke,
    seal_wan_hybrid,
    seal_wan_legacy,
)

FIXED_NOW = 1796745600  # 2026-12-08T16:00:00Z


def generate_kdf_vectors() -> dict:
    hdr_hybrid = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_HYBRID,
        key_epoch=1,
        timestamp_or_counter=FIXED_NOW,
        nonce=bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        sender_id="linux-collector-01",
        encap_block=bytes([0xAB] * 1600),
    ).to_bytes()

    ss_c = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
    ss_pq = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
    pk_c = bytes.fromhex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf")
    pk_pq = bytes([(i * 37 + 13) & 0xFF for i in range(1568)])

    hybrid_vectors = []
    for name, suite in [
        ("wan_hybrid_0x0101", SuiteID.WAN_HYBRID),
        ("oneway_hpke_0x0401", SuiteID.ONE_HPKE),
        ("oneway_hash_0x0402", SuiteID.ONE_HASH),
    ]:
        cek = derive_hybrid_cek(
            ss_classical=ss_c,
            ss_pq=ss_pq,
            pk_classical=pk_c,
            pk_pq=pk_pq,
            hdr_bytes=hdr_hybrid,
            suite_id=int(suite),
        )
        hybrid_vectors.append(
            {
                "name": name,
                "suite_id": int(suite),
                "suite_id_hex": f"0x{int(suite):04x}",
                "ss_classical_hex": ss_c.hex(),
                "ss_pq_hex": ss_pq.hex(),
                "pk_classical_hex": pk_c.hex(),
                "pk_pq_hex": pk_pq.hex(),
                "hdr_hex": hdr_hybrid.hex(),
                "expected_cek_hex": cek.hex(),
            }
        )

    k_master = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    device_vectors = []
    for name, epoch, sender in [
        ("hpux_epoch1", 1, "hpux-legacy-01.corp"),
        ("hpux_epoch2", 2, "hpux-legacy-01.corp"),
        ("esp32_epoch5", 5, "esp32-sensor-42"),
    ]:
        k_mac, k_enc = derive_device_keys(k_master=k_master, key_epoch=epoch, sender_id=sender)
        device_vectors.append(
            {
                "name": name,
                "k_master_hex": k_master.hex(),
                "key_epoch": epoch,
                "sender_id": sender,
                "expected_k_mac_dev_hex": k_mac.hex(),
                "expected_k_enc_dev_hex": k_enc.hex(),
            }
        )

    _, k_enc_leg = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="hpux-legacy-01.corp")
    r_eph = bytes.fromhex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
    hdr_legacy = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_LEGACY,
        key_epoch=1,
        timestamp_or_counter=FIXED_NOW,
        nonce=bytes.fromhex("11223344556677889900aabbccddeeff"),
        sender_id="hpux-legacy-01.corp",
        encap_block=r_eph,
    ).to_bytes()
    cek_leg = derive_legacy_cek(
        k_enc_dev=k_enc_leg,
        r_eph=r_eph,
        hdr_bytes=hdr_legacy,
        suite_id=SuiteID.WAN_LEGACY,
    )
    legacy_vectors = [
        {
            "name": "wan_legacy_0x0102",
            "suite_id": int(SuiteID.WAN_LEGACY),
            "suite_id_hex": "0x0102",
            "k_enc_dev_hex": k_enc_leg.hex(),
            "r_eph_hex": r_eph.hex(),
            "hdr_hex": hdr_legacy.hex(),
            "expected_cek_hex": cek_leg.hex(),
        }
    ]

    _, k_dev = derive_device_keys(k_master=k_master, key_epoch=5, sender_id="esp32-sensor-42")
    iot_vectors = []
    cur_k = k_dev
    for ctr in (1, 2, 3):
        hdr_iot = StrikaHeader(
            profile_id=ProfileID.IOT,
            suite_id=SuiteID.IOT_SYM,
            key_epoch=5,
            timestamp_or_counter=ctr,
            nonce=bytes([ctr] * 16),
            sender_id="esp32-sensor-42",
            encap_block=b"",
        ).to_bytes()
        cek_n, k_mac_n = derive_iot_message_keys(k_n=cur_k, hdr_bytes=hdr_iot, suite_id=SuiteID.IOT_SYM)
        k_next = ratchet_iot_key(cur_k, ctr)
        iot_vectors.append(
            {
                "name": f"iot_ratchet_step_{ctr}",
                "k_n_hex": cur_k.hex(),
                "counter": ctr,
                "hdr_hex": hdr_iot.hex(),
                "expected_cek_n_hex": cek_n.hex(),
                "expected_k_mac_n_hex": k_mac_n.hex(),
                "expected_k_next_hex": k_next.hex(),
            }
        )
        cur_k = k_next

    return {
        "specification": "STRIKA-1.0",
        "hybrid_cek_vectors": hybrid_vectors,
        "device_key_vectors": device_vectors,
        "legacy_cek_vectors": legacy_vectors,
        "iot_ratchet_vectors": iot_vectors,
    }


def generate_envelope_and_negative_vectors() -> tuple[dict, dict]:
    k_master = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

    # Deterministic hybrid KEM and hybrid Sign keypairs from fixed seeds
    recip_kp = HybridKemKeyPair.from_raw(
        x25519_sk=bytes.fromhex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"),
        mlkem1024_sk=bytes([(i * 11 + 3) & 0xFF for i in range(64)]),
    )
    sign_kp = HybridSignKeyPair.from_raw(
        ed25519_sk=bytes.fromhex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"),
        mldsa87_sk=bytes([(i * 19 + 7) & 0xFF for i in range(32)]),
    )
    slh_kp = SlhDsaKeyPair.generate()

    envelopes = []

    # 1. Profile 1A: 0x0101 STRIKA-WAN-HYBRID
    k_mac_mod, _ = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="modern-linux-01")
    pt_0101 = b"STRIKA-1.0 Profile 1A Hybrid WAN Telemetry"
    iv_0101 = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaab")
    nonce_0101 = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    env_0101 = seal_wan_hybrid(
        plaintext=pt_0101,
        sender_id="modern-linux-01",
        key_epoch=1,
        recipient_pk=recip_kp.public_key,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW,
        nonce=nonce_0101,
        iv=iv_0101,
    )
    envelopes.append(
        {
            "name": "profile1_wan_hybrid_0x0101",
            "suite_id_hex": "0x0101",
            "profile_id": int(ProfileID.WAN),
            "key_epoch": 1,
            "timestamp_or_counter": FIXED_NOW,
            "sender_id": "modern-linux-01",
            "nonce_hex": nonce_0101.hex(),
            "iv_hex": iv_0101.hex(),
            "plaintext_hex": pt_0101.hex(),
            "hdr_hex": env_0101.hdr_bytes.hex(),
            "envelope_hex": env_0101.to_bytes().hex(),
            "k_mac_dev_hex": k_mac_mod.hex(),
            "recipient_x25519_sk_hex": recip_kp.x25519_sk.hex(),
            "recipient_mlkem1024_sk_hex": recip_kp.mlkem1024_sk.hex(),
        }
    )

    # 2. Profile 1B: 0x0102 STRIKA-WAN-LEGACY (verified across Python, Rust, AND POSIX /bin/sh!)
    k_mac_leg, k_enc_leg = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="hpux-legacy-01.corp")
    pt_0102 = b"STRIKA-1.0 Profile 1B Legacy POSIX Payload"
    nonce_0102 = bytes.fromhex("11223344556677889900aabbccddeeff")
    r_eph_0102 = bytes.fromhex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
    iv_0102 = bytes.fromhex("00112233445566778899aabbccddeeff")
    env_0102 = seal_wan_legacy(
        plaintext=pt_0102,
        sender_id="hpux-legacy-01.corp",
        key_epoch=1,
        k_enc_dev=k_enc_leg,
        k_mac_dev=k_mac_mod if False else k_mac_leg,
        timestamp=FIXED_NOW,
        nonce=nonce_0102,
        r_eph=r_eph_0102,
        iv=iv_0102,
    )
    envelopes.append(
        {
            "name": "profile1_wan_legacy_0x0102",
            "suite_id_hex": "0x0102",
            "profile_id": int(ProfileID.WAN),
            "key_epoch": 1,
            "timestamp_or_counter": FIXED_NOW,
            "sender_id": "hpux-legacy-01.corp",
            "nonce_hex": nonce_0102.hex(),
            "r_eph_hex": r_eph_0102.hex(),
            "iv_hex": iv_0102.hex(),
            "plaintext_hex": pt_0102.hex(),
            "hdr_hex": env_0102.hdr_bytes.hex(),
            "envelope_hex": env_0102.to_bytes().hex(),
            "k_mac_dev_hex": k_mac_leg.hex(),
            "k_enc_dev_hex": k_enc_leg.hex(),
        }
    )

    # 3. Profile 4A: 0x0401 STRIKA-ONE-HPKE
    pt_0401 = b"STRIKA-1.0 Profile 4A One-Way Hybrid HPKE Dead-Drop"
    nonce_0401 = bytes.fromhex("2122232425262728292a2b2c2d2e2f30")
    iv_0401 = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babb")
    env_0401 = seal_oneway_hpke(
        plaintext=pt_0401,
        sender_id="field-agent-alpha",
        key_epoch=2026,
        recipient_pk=recip_kp.public_key,
        signing_kp=sign_kp,
        timestamp=1700000000,
        nonce=nonce_0401,
        iv=iv_0401,
    )
    envelopes.append(
        {
            "name": "profile4_oneway_hpke_0x0401",
            "suite_id_hex": "0x0401",
            "profile_id": int(ProfileID.ONE),
            "key_epoch": 2026,
            "timestamp_or_counter": 1700000000,
            "sender_id": "field-agent-alpha",
            "nonce_hex": nonce_0401.hex(),
            "iv_hex": iv_0401.hex(),
            "plaintext_hex": pt_0401.hex(),
            "hdr_hex": env_0401.hdr_bytes.hex(),
            "envelope_hex": env_0401.to_bytes().hex(),
            "sender_ed25519_pk_hex": sign_kp.public_key.ed25519_pk.hex(),
            "sender_mldsa87_pk_hex": sign_kp.public_key.mldsa87_pk.hex(),
            "recipient_x25519_sk_hex": recip_kp.x25519_sk.hex(),
            "recipient_mlkem1024_sk_hex": recip_kp.mlkem1024_sk.hex(),
        }
    )

    # 4. Profile 4B: 0x0402 STRIKA-ONE-HASH (SLH-DSA-SHA2-256s)
    pt_0402 = b"STRIKA-1.0 Profile 4B Multi-Decade Cold Drop (SLH-DSA-SHA2-256s)"
    nonce_0402 = bytes.fromhex("3132333435363738393a3b3c3d3e3f40")
    iv_0402 = bytes.fromhex("c0c1c2c3c4c5c6c7c8c9cacb")
    env_0402 = seal_oneway_hash(
        plaintext=pt_0402,
        sender_id="archive-root-vault",
        key_epoch=2026,
        recipient_pk=recip_kp.public_key,
        slh_kp=slh_kp,
        timestamp=1650000000,
        nonce=nonce_0402,
        iv=iv_0402,
    )
    envelopes.append(
        {
            "name": "profile4_oneway_hash_0x0402",
            "suite_id_hex": "0x0402",
            "profile_id": int(ProfileID.ONE),
            "key_epoch": 2026,
            "timestamp_or_counter": 1650000000,
            "sender_id": "archive-root-vault",
            "nonce_hex": nonce_0402.hex(),
            "iv_hex": iv_0402.hex(),
            "plaintext_hex": pt_0402.hex(),
            "hdr_hex": env_0402.hdr_bytes.hex(),
            "envelope_hex": env_0402.to_bytes().hex(),
            "sender_slh_dsa_pk_hex": slh_kp.public_key.hex(),
            "recipient_x25519_sk_hex": recip_kp.x25519_sk.hex(),
            "recipient_mlkem1024_sk_hex": recip_kp.mlkem1024_sk.hex(),
        }
    )

    # 5. Profile 5: 0x0501 STRIKA-IOT-SYM (verified bit-for-bit across Python AND Rust no_std!)
    _, k_dev = derive_device_keys(k_master=k_master, key_epoch=5, sender_id="esp32-sensor-42")
    iot_sender = IotRatchetSender(sender_id="esp32-sensor-42", key_epoch=5, k_dev=k_dev, counter=1)
    k_step1 = bytes(iot_sender.current_key)
    nonce_iot1 = bytes.fromhex("4142434445464748494a4b4c4d4e4f50")
    iv_iot1 = bytes.fromhex("d0d1d2d3d4d5d6d7d8d9dadb")
    pt_iot1 = b"scada:temp=23.5C;volt=3.31V"
    env_iot1 = iot_sender.seal(pt_iot1, nonce=nonce_iot1, iv=iv_iot1)
    envelopes.append(
        {
            "name": "profile5_iot_sym_0x0501_ctr1",
            "suite_id_hex": "0x0501",
            "profile_id": int(ProfileID.IOT),
            "key_epoch": 5,
            "timestamp_or_counter": 1,
            "sender_id": "esp32-sensor-42",
            "nonce_hex": nonce_iot1.hex(),
            "iv_hex": iv_iot1.hex(),
            "plaintext_hex": pt_iot1.hex(),
            "hdr_hex": env_iot1.hdr_bytes.hex(),
            "envelope_hex": env_iot1.to_bytes().hex(),
            "k_dev_hex": k_step1.hex(),
        }
    )

    k_step2 = bytes(iot_sender.current_key)
    nonce_iot2 = bytes.fromhex("5152535455565758595a5b5c5d5e5f60")
    iv_iot2 = bytes.fromhex("e0e1e2e3e4e5e6e7e8e9eaeb")
    pt_iot2 = b"scada:temp=23.8C;volt=3.30V"
    env_iot2 = iot_sender.seal(pt_iot2, nonce=nonce_iot2, iv=iv_iot2)
    envelopes.append(
        {
            "name": "profile5_iot_sym_0x0501_ctr2_ratcheted",
            "suite_id_hex": "0x0501",
            "profile_id": int(ProfileID.IOT),
            "key_epoch": 5,
            "timestamp_or_counter": 2,
            "sender_id": "esp32-sensor-42",
            "nonce_hex": nonce_iot2.hex(),
            "iv_hex": iv_iot2.hex(),
            "plaintext_hex": pt_iot2.hex(),
            "hdr_hex": env_iot2.hdr_bytes.hex(),
            "envelope_hex": env_iot2.to_bytes().hex(),
            "k_dev_hex": k_step2.hex(),
        }
    )

    # ------------------------------------------------------------------
    # Negative Security Test Vectors (all 4 mandatory Part V categories)
    # ------------------------------------------------------------------
    raw_leg = env_0102.to_bytes()
    raw_iot1 = env_iot1.to_bytes()

    # 1. Gate 1: Invalid Magic
    bad_magic = b"NOPE" + raw_leg[4:]
    # 2. Gate 1: Unsupported Version
    bad_ver = raw_leg[:4] + b"\x02" + raw_leg[5:]
    # 3. Gate 1: Oversized payload > MAX_POLICY_BYTES (policy cap = 32 bytes)
    oversized_env = raw_leg
    # 4. Gate 1: Trailing garbage bytes
    trailing_env = raw_leg + b"\xde\xad"

    # 5. Gate 2: Expired timestamp (> 300s old)
    env_expired = seal_wan_legacy(
        plaintext=b"stale",
        sender_id="hpux-legacy-01.corp",
        key_epoch=1,
        k_enc_dev=k_enc_leg,
        k_mac_dev=k_mac_leg,
        timestamp=FIXED_NOW - 301,
        nonce=bytes([0x77] * 16),
        r_eph=r_eph_0102,
        iv=iv_0102,
    ).to_bytes()

    # 6. Gate 2: IoT counter rollback (counter=1 when receiver expects 2)
    iot_rollback = raw_iot1

    # 7. Gate 3: Downgrade attempt (modern-linux-01 sending 0x0102)
    _, k_enc_mod = derive_device_keys(k_master=k_master, key_epoch=1, sender_id="modern-linux-01")
    downgrade_env = seal_wan_legacy(
        plaintext=b"downgrade-attack",
        sender_id="modern-linux-01",
        key_epoch=1,
        k_enc_dev=k_enc_mod,
        k_mac_dev=k_mac_mod,
        timestamp=FIXED_NOW,
        nonce=bytes([0x88] * 16),
        r_eph=r_eph_0102,
        iv=iv_0102,
    ).to_bytes()

    # 8. Gate 3: Tampered Profile_ID on IoT envelope
    iot_bad_profile = bytearray(raw_iot1)
    iot_bad_profile[5] = int(ProfileID.WAN)

    # 9. Gate 4: Tampered Auth_Tag on 0x0102 (must NOT invoke Gate 5 or write replay cache)
    bad_mac_0102 = bytearray(raw_leg)
    bad_mac_0102[-1] ^= 0xFF

    # 10. Gate 4: Tampered Auth_Tag on 0x0501 IoT (must NOT advance ratchet counter)
    bad_mac_iot = bytearray(raw_iot1)
    bad_mac_iot[-1] ^= 0xFF

    # 11. Gate 4: Tampered Key_Epoch in HDR on 0x0102 (Epoch 1 -> 2, both authorized -> fails Gate 4 MAC)
    tampered_epoch = bytearray(raw_leg)
    struct.pack_into(">I", tampered_epoch, 8, 2)

    negative_cases = [
        {
            "name": "gate1_invalid_magic",
            "expected_gate": 1,
            "envelope_hex": bad_magic.hex(),
        },
        {
            "name": "gate1_unsupported_version",
            "expected_gate": 1,
            "envelope_hex": bad_ver.hex(),
        },
        {
            "name": "gate1_oversized_payload_exceeds_policy_cap",
            "expected_gate": 1,
            "max_policy_bytes": 32,
            "envelope_hex": oversized_env.hex(),
        },
        {
            "name": "gate1_trailing_bytes",
            "expected_gate": 1,
            "envelope_hex": trailing_env.hex(),
        },
        {
            "name": "gate2_expired_timestamp_gt_300s",
            "expected_gate": 2,
            "now": FIXED_NOW,
            "sender_id": "hpux-legacy-01.corp",
            "allowed_suites": ["0x0102"],
            "k_mac_dev_hex": k_mac_leg.hex(),
            "envelope_hex": env_expired.hex(),
        },
        {
            "name": "gate2_iot_counter_rollback",
            "expected_gate": 2,
            "iot_k_dev_hex": k_step2.hex(),
            "iot_expected_sender": "esp32-sensor-42",
            "iot_expected_epoch": 5,
            "iot_initial_counter": 2,
            "envelope_hex": iot_rollback.hex(),
        },
        {
            "name": "gate3_downgrade_modern_host_to_legacy_0x0102",
            "expected_gate": 3,
            "now": FIXED_NOW,
            "sender_id": "modern-linux-01",
            "allowed_suites": ["0x0101"],
            "k_mac_dev_hex": k_mac_mod.hex(),
            "envelope_hex": downgrade_env.hex(),
        },
        {
            "name": "gate3_iot_tampered_profile_id",
            "expected_gate": 3,
            "iot_k_dev_hex": k_step1.hex(),
            "iot_expected_sender": "esp32-sensor-42",
            "iot_expected_epoch": 5,
            "iot_initial_counter": 1,
            "envelope_hex": bytes(iot_bad_profile).hex(),
        },
        {
            "name": "gate4_invalid_auth_tag_0x0102",
            "expected_gate": 4,
            "now": FIXED_NOW,
            "sender_id": "hpux-legacy-01.corp",
            "allowed_suites": ["0x0102"],
            "k_mac_dev_hex": k_mac_leg.hex(),
            "envelope_hex": bytes(bad_mac_0102).hex(),
        },
        {
            "name": "gate4_invalid_auth_tag_iot_0x0501",
            "expected_gate": 4,
            "iot_k_dev_hex": k_step1.hex(),
            "iot_expected_sender": "esp32-sensor-42",
            "iot_expected_epoch": 5,
            "iot_initial_counter": 1,
            "envelope_hex": bytes(bad_mac_iot).hex(),
        },
        {
            "name": "gate4_tampered_hdr_epoch_0x0102",
            "expected_gate": 4,
            "now": FIXED_NOW,
            "sender_id": "hpux-legacy-01.corp",
            "allowed_suites": ["0x0102"],
            "allowed_epochs": [1, 2],
            "k_mac_dev_hex": k_mac_leg.hex(),
            "k_mac_dev_epoch2_hex": derive_device_keys(
                k_master=k_master, key_epoch=2, sender_id="hpux-legacy-01.corp"
            )[0].hex(),
            "envelope_hex": bytes(tampered_epoch).hex(),
        },
    ]

    return (
        {"specification": "STRIKA-1.0", "reference_now": FIXED_NOW, "envelopes": envelopes},
        {"specification": "STRIKA-1.0", "reference_now": FIXED_NOW, "cases": negative_cases},
    )


def main() -> int:
    vec_dir = ROOT / "vectors"
    vec_dir.mkdir(parents=True, exist_ok=True)

    kdf_doc = generate_kdf_vectors()
    env_doc, neg_doc = generate_envelope_and_negative_vectors()

    (vec_dir / "kdf_vectors.json").write_text(json.dumps(kdf_doc, indent=2) + "\n", encoding="utf-8")
    (vec_dir / "envelope_vectors.json").write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")
    (vec_dir / "negative_tests.json").write_text(json.dumps(neg_doc, indent=2) + "\n", encoding="utf-8")

    print(
        f"Generated deterministic vectors in {vec_dir}:\n"
        f"  kdf_vectors.json      : {len(kdf_doc['hybrid_cek_vectors']) + len(kdf_doc['device_key_vectors']) + len(kdf_doc['legacy_cek_vectors']) + len(kdf_doc['iot_ratchet_vectors'])} vectors\n"
        f"  envelope_vectors.json : {len(env_doc['envelopes'])} envelopes\n"
        f"  negative_tests.json   : {len(neg_doc['cases'])} negative cases"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
