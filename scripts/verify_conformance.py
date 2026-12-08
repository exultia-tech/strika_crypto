#!/usr/bin/env python3
"""Cross-implementation STRIKA-1.0 conformance harness (Python + Rust no_std + POSIX /bin/sh)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "python"))

from strika import (  # noqa: E402
    FiveGateVerifier,
    Gate4KeyStore,
    HybridKemKeyPair,
    HybridSignPublicKey,
    IotRatchetSender,
    IsolatedDecryptionWorker,
    PolicyRegistry,
    ReplayCache,
    SenderPolicy,
    StrikaError,
    SuiteID,
    derive_device_keys,
    derive_hybrid_cek,
    derive_iot_message_keys,
    derive_legacy_cek,
    load_suite_registry,
    parse_envelope,
    ratchet_iot_key,
    seal_wan_legacy,
)


def _to_posix_path(path: Path) -> str:
    if os.name == "nt":
        resolved = path.resolve()
        drive = resolved.drive.rstrip(":").lower()
        rest = resolved.as_posix().split(":", 1)[1]
        return f"/{drive}{rest}"
    return str(path.resolve())


def verify_registry() -> None:
    reg = load_suite_registry(ROOT / "spec" / "SUITE_REGISTRY.json")
    assert reg["specification"] == "STRIKA-1.0"
    assert reg["magic"] == "STRK"
    assert reg["security_floor_pq_bits"] >= 128
    assert len(reg["suites"]) == 8
    print("[PASS] spec/SUITE_REGISTRY.json (8 official suites verified)")


def verify_python_kdf(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    count = 0

    for v in doc["hybrid_cek_vectors"]:
        cek = derive_hybrid_cek(
            ss_classical=bytes.fromhex(v["ss_classical_hex"]),
            ss_pq=bytes.fromhex(v["ss_pq_hex"]),
            pk_classical=bytes.fromhex(v["pk_classical_hex"]),
            pk_pq=bytes.fromhex(v["pk_pq_hex"]),
            hdr_bytes=bytes.fromhex(v["hdr_hex"]),
            suite_id=v["suite_id"],
        )
        assert cek.hex() == v["expected_cek_hex"], f"Hybrid CEK mismatch: {v['name']}"
        count += 1

    for v in doc["device_key_vectors"]:
        k_mac, k_enc = derive_device_keys(
            k_master=bytes.fromhex(v["k_master_hex"]),
            key_epoch=v["key_epoch"],
            sender_id=v["sender_id"],
        )
        assert k_mac.hex() == v["expected_k_mac_dev_hex"], f"K_mac mismatch: {v['name']}"
        assert k_enc.hex() == v["expected_k_enc_dev_hex"], f"K_enc mismatch: {v['name']}"
        count += 1

    for v in doc["legacy_cek_vectors"]:
        cek = derive_legacy_cek(
            k_enc_dev=bytes.fromhex(v["k_enc_dev_hex"]),
            r_eph=bytes.fromhex(v["r_eph_hex"]),
            hdr_bytes=bytes.fromhex(v["hdr_hex"]),
            suite_id=v["suite_id"],
        )
        assert cek.hex() == v["expected_cek_hex"], f"Legacy CEK mismatch: {v['name']}"
        count += 1

    for v in doc["iot_ratchet_vectors"]:
        k_n = bytes.fromhex(v["k_n_hex"])
        cek_n, k_mac_n = derive_iot_message_keys(
            k_n=k_n,
            hdr_bytes=bytes.fromhex(v["hdr_hex"]),
            suite_id=SuiteID.IOT_SYM,
        )
        k_next = ratchet_iot_key(k_n, v["counter"])
        assert cek_n.hex() == v["expected_cek_n_hex"], f"IoT CEK mismatch: {v['name']}"
        assert k_mac_n.hex() == v["expected_k_mac_n_hex"], f"IoT MAC mismatch: {v['name']}"
        assert k_next.hex() == v["expected_k_next_hex"], f"IoT next key mismatch: {v['name']}"
        count += 1

    print(f"[PASS] Python KDF vectors ({count} vectors verified)")


def verify_python_envelopes(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    ref_now = float(doc["reference_now"])
    count = 0

    for v in doc["envelopes"]:
        raw = bytes.fromhex(v["envelope_hex"])
        expected_pt = bytes.fromhex(v["plaintext_hex"])
        suite_id = int(v["suite_id_hex"], 16)
        parsed = parse_envelope(raw)
        assert parsed.hdr_bytes.hex() == v["hdr_hex"], f"HDR mismatch: {v['name']}"

        drift = None if suite_id in (SuiteID.ONE_HPKE, SuiteID.ONE_HASH, SuiteID.IOT_SYM) else 300
        policy = PolicyRegistry(
            [
                SenderPolicy(
                    sender_id=v["sender_id"],
                    allowed_suites=frozenset({suite_id}),
                    allowed_epochs=frozenset({v["key_epoch"]}),
                    drift_window_seconds=drift,
                )
            ]
        )
        gate4 = Gate4KeyStore()
        worker = IsolatedDecryptionWorker()

        if suite_id == SuiteID.WAN_HYBRID:
            gate4.register_hmac_key(v["sender_id"], v["key_epoch"], bytes.fromhex(v["k_mac_dev_hex"]))
            kp = HybridKemKeyPair.from_raw(
                bytes.fromhex(v["recipient_x25519_sk_hex"]),
                bytes.fromhex(v["recipient_mlkem1024_sk_hex"]),
            )
            worker.register_hybrid_kem_key(v["key_epoch"], kp)
        elif suite_id == SuiteID.WAN_LEGACY:
            gate4.register_hmac_key(v["sender_id"], v["key_epoch"], bytes.fromhex(v["k_mac_dev_hex"]))
            worker.register_legacy_enc_key(v["sender_id"], v["key_epoch"], bytes.fromhex(v["k_enc_dev_hex"]))
            # Also verify deterministic re-seal bit-for-bit
            re_sealed = seal_wan_legacy(
                plaintext=expected_pt,
                sender_id=v["sender_id"],
                key_epoch=v["key_epoch"],
                k_enc_dev=bytes.fromhex(v["k_enc_dev_hex"]),
                k_mac_dev=bytes.fromhex(v["k_mac_dev_hex"]),
                timestamp=v["timestamp_or_counter"],
                nonce=bytes.fromhex(v["nonce_hex"]),
                r_eph=bytes.fromhex(v["r_eph_hex"]),
                iv=bytes.fromhex(v["iv_hex"]),
            )
            assert re_sealed.to_bytes() == raw
        elif suite_id == SuiteID.ONE_HPKE:
            gate4.register_hybrid_sign_pubkey(
                v["sender_id"],
                HybridSignPublicKey(
                    ed25519_pk=bytes.fromhex(v["sender_ed25519_pk_hex"]),
                    mldsa87_pk=bytes.fromhex(v["sender_mldsa87_pk_hex"]),
                ),
            )
            kp = HybridKemKeyPair.from_raw(
                bytes.fromhex(v["recipient_x25519_sk_hex"]),
                bytes.fromhex(v["recipient_mlkem1024_sk_hex"]),
            )
            worker.register_hybrid_kem_key(v["key_epoch"], kp)
        elif suite_id == SuiteID.ONE_HASH:
            gate4.register_slh_dsa_pubkey(v["sender_id"], bytes.fromhex(v["sender_slh_dsa_pk_hex"]))
            kp = HybridKemKeyPair.from_raw(
                bytes.fromhex(v["recipient_x25519_sk_hex"]),
                bytes.fromhex(v["recipient_mlkem1024_sk_hex"]),
            )
            worker.register_hybrid_kem_key(v["key_epoch"], kp)
        elif suite_id == SuiteID.IOT_SYM:
            k_dev = bytes.fromhex(v["k_dev_hex"])
            gate4.register_iot_device(
                v["sender_id"],
                key_epoch=v["key_epoch"],
                k_dev=k_dev,
                next_expected_counter=v["timestamp_or_counter"],
            )
            # Also verify deterministic IoT re-seal bit-for-bit
            sender = IotRatchetSender(
                sender_id=v["sender_id"],
                key_epoch=v["key_epoch"],
                k_dev=k_dev,
                counter=v["timestamp_or_counter"],
            )
            re_sealed = sender.seal(
                expected_pt,
                nonce=bytes.fromhex(v["nonce_hex"]),
                iv=bytes.fromhex(v["iv_hex"]),
            )
            assert re_sealed.to_bytes() == raw

        verifier = FiveGateVerifier(
            policy_registry=policy,
            gate4_keys=gate4,
            decryption_worker=worker,
            clock=lambda: ref_now,
        )
        res = verifier.verify_and_decrypt(raw)
        assert res.plaintext == expected_pt, f"Plaintext mismatch: {v['name']}"
        assert worker.invocations == 1
        count += 1

    print(f"[PASS] Python 5-Gate envelope vectors ({count} envelopes verified across 0x0101/0x0102/0x0401/0x0402/0x0501)")


def verify_python_negative(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    ref_now = float(doc["reference_now"])
    count = 0

    for c in doc["cases"]:
        raw = bytes.fromhex(c["envelope_hex"])
        expected_gate = c["expected_gate"]
        cap = c.get("max_policy_bytes", 1024 * 1024)
        now = float(c.get("now", ref_now))

        policy = PolicyRegistry()
        gate4 = Gate4KeyStore()
        worker = IsolatedDecryptionWorker()
        cache = ReplayCache()

        if "sender_id" in c:
            allowed_suites = frozenset(int(s, 16) for s in c["allowed_suites"])
            allowed_epochs = frozenset(c["allowed_epochs"]) if "allowed_epochs" in c else None
            policy.register(
                SenderPolicy(
                    sender_id=c["sender_id"],
                    allowed_suites=allowed_suites,
                    allowed_epochs=allowed_epochs,
                    max_policy_bytes=cap,
                    drift_window_seconds=300,
                )
            )
            if "k_mac_dev_hex" in c:
                gate4.register_hmac_key(c["sender_id"], 1, bytes.fromhex(c["k_mac_dev_hex"]))
            if "k_mac_dev_epoch2_hex" in c:
                gate4.register_hmac_key(c["sender_id"], 2, bytes.fromhex(c["k_mac_dev_epoch2_hex"]))

        if "iot_k_dev_hex" in c:
            sid = c["iot_expected_sender"]
            policy.register(
                SenderPolicy(
                    sender_id=sid,
                    allowed_suites=frozenset({SuiteID.IOT_SYM}),
                    allowed_epochs=frozenset({c["iot_expected_epoch"]}),
                    max_policy_bytes=cap,
                )
            )
            gate4.register_iot_device(
                sid,
                key_epoch=c["iot_expected_epoch"],
                k_dev=bytes.fromhex(c["iot_k_dev_hex"]),
                next_expected_counter=c["iot_initial_counter"],
                max_skip=16,
            )

        verifier = FiveGateVerifier(
            policy_registry=policy,
            gate4_keys=gate4,
            decryption_worker=worker,
            replay_cache=cache,
            global_max_policy_bytes=cap,
            clock=lambda: now,
        )

        caught: StrikaError | None = None
        try:
            verifier.verify_and_decrypt(raw)
        except StrikaError as exc:
            caught = exc

        assert caught is not None, f"Negative case {c['name']} unexpectedly succeeded!"
        assert caught.gate == expected_gate, (
            f"Negative case {c['name']} failed at Gate {caught.gate}, expected Gate {expected_gate}: {caught}"
        )
        assert worker.invocations == 0, f"Gate 5 was invoked on rejected negative case {c['name']}!"
        assert len(cache) == 0, f"Replay cache polluted on rejected negative case {c['name']}!"
        if "iot_k_dev_hex" in c:
            assert (
                gate4.iot_states[c["iot_expected_sender"]].next_expected_counter
                == c["iot_initial_counter"]
            ), f"IoT ratchet counter mutated on rejected case {c['name']}!"
        count += 1

    print(f"[PASS] Python negative security vectors ({count} cases rejected before Gate 5)")


def verify_posix_sh(envelope_path: Path) -> None:
    env = os.environ.copy()
    sh_bin: str | None = None
    if os.name == "nt":
        git_usr_bin = Path(r"C:\Program Files\Git\usr\bin")
        if (git_usr_bin / "sh.exe").exists():
            sh_bin = str(git_usr_bin / "sh.exe")
            env["PATH"] = f"{git_usr_bin};{env.get('PATH', '')}"
    if sh_bin is None:
        sh_bin = shutil.which("sh")
    assert sh_bin is not None, "POSIX sh binary not found"

    doc = json.loads(envelope_path.read_text(encoding="utf-8"))
    script = ROOT / "core" / "posix-sh" / "strika_wan_legacy.sh"
    count = 0

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for v in doc["envelopes"]:
            if v["suite_id_hex"] != "0x0102":
                continue
            in_f = td_path / f"{v['name']}.in"
            out_f = td_path / f"{v['name']}.strk"
            key_f = td_path / f"{v['name']}.keys"
            in_f.write_bytes(bytes.fromhex(v["plaintext_hex"]))
            key_f.write_text(
                f"K_MAC_HEX={v['k_mac_dev_hex']}\nK_ENC_HEX={v['k_enc_dev_hex']}\n",
                encoding="utf-8",
            )
            cmd = [
                sh_bin,
                _to_posix_path(script),
                "--sender",
                v["sender_id"],
                "--epoch",
                str(v["key_epoch"]),
                "--key-file",
                _to_posix_path(key_f),
                "--timestamp",
                str(v["timestamp_or_counter"]),
                "--fixed-nonce",
                v["nonce_hex"],
                "--fixed-reph",
                v["r_eph_hex"],
                "--fixed-iv",
                v["iv_hex"],
                "--input",
                _to_posix_path(in_f),
                "--output",
                _to_posix_path(out_f),
            ]
            proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"POSIX sh error:\n{proc.stderr}"
            actual_hex = out_f.read_bytes().hex()
            assert actual_hex == v["envelope_hex"], f"POSIX sh output diverged on {v['name']}"
            count += 1

    print(f"[PASS] POSIX /bin/sh 0x0102 bit-exact conformance ({count} envelopes verified)")


def verify_rust(kdf_path: Path, env_path: Path, neg_path: Path) -> None:
    exe_name = "strika-vectors.exe" if os.name == "nt" else "strika-vectors"
    rust_bin = ROOT / "core" / "rust" / "target" / "debug" / exe_name
    if not rust_bin.exists():
        cargo = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo"))
        subprocess.run(
            [cargo, "build", "--bin", "strika-vectors"],
            cwd=str(ROOT / "core" / "rust"),
            check=True,
        )
    assert rust_bin.exists(), f"Rust binary missing at {rust_bin}"

    for subcmd, target in [
        ("verify-kdf", kdf_path),
        ("verify-envelopes", env_path),
        ("verify-negative", neg_path),
    ]:
        proc = subprocess.run(
            [str(rust_bin), subcmd, str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Rust {subcmd} failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
        print(f"[PASS] {proc.stdout.strip()}")


def main() -> int:
    vec_dir = ROOT / "vectors"
    kdf_path = vec_dir / "kdf_vectors.json"
    env_path = vec_dir / "envelope_vectors.json"
    neg_path = vec_dir / "negative_tests.json"

    verify_registry()
    verify_python_kdf(kdf_path)
    verify_python_envelopes(env_path)
    verify_python_negative(neg_path)
    verify_posix_sh(env_path)
    verify_rust(kdf_path, env_path, neg_path)
    print("\nALL STRIKA-1.0 CROSS-LANGUAGE CONFORMANCE CHECKS PASSED (Python + Rust no_std + POSIX /bin/sh).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
