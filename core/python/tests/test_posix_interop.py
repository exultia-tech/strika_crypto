"""End-to-end interoperability tests between POSIX /bin/sh (0x0102) and Python 5-Gate Collector."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
import pytest

from strika import (
    FiveGateVerifier,
    Gate4KeyStore,
    IsolatedDecryptionWorker,
    PolicyRegistry,
    SenderPolicy,
    SuiteID,
    derive_device_keys,
    seal_wan_legacy,
)
from strika.constants import repo_root

FIXED_TS = 1796745600


def _find_posix_sh() -> tuple[str, dict[str, str]]:
    """Locate a POSIX sh binary alongside OpenSSL (Git usr/bin on Windows or /bin/sh on UNIX)."""
    env = os.environ.copy()
    if os.name == "nt":
        git_usr_bin = Path(r"C:\Program Files\Git\usr\bin")
        sh_exe = git_usr_bin / "sh.exe"
        if sh_exe.exists():
            env["PATH"] = f"{git_usr_bin};{env.get('PATH', '')}"
            return str(sh_exe), env
    sh_path = shutil.which("sh")
    if sh_path:
        return sh_path, env
    pytest.skip("No POSIX sh found on this system")


def _to_posix_path(path: Path) -> str:
    if os.name == "nt":
        resolved = path.resolve()
        drive = resolved.drive.rstrip(":").lower()
        rest = resolved.as_posix().split(":", 1)[1]
        return f"/{drive}{rest}"
    return str(path.resolve())


def test_posix_sh_script_has_zero_bashisms() -> None:
    script = (repo_root() / "core" / "posix-sh" / "strika_wan_legacy.sh").read_text(encoding="utf-8")
    assert script.startswith("#!/bin/sh\n")
    assert "set -eu" in script
    for forbidden in ("[[", "]]", "local ", "source ", "declare ", "function "):
        for line in script.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            assert forbidden not in line, f"Forbidden Bashism {forbidden!r} found in: {line}"


def test_posix_sh_0x0102_bit_exact_and_python_collector_interop(tmp_path: Path) -> None:
    sh_bin, env = _find_posix_sh()
    script_path = repo_root() / "core" / "posix-sh" / "strika_wan_legacy.sh"

    # Server derives isolated per-device keys from K_MASTER; client ONLY receives derived keys
    k_master = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90")
    sender_id = "hpux-11iv3-prod-04"
    epoch = 12
    k_mac_dev, k_enc_dev = derive_device_keys(k_master=k_master, key_epoch=epoch, sender_id=sender_id)

    plaintext = b"STRIKA-1.0 POSIX /bin/sh -> Python Collector interoperability test!\n\x00\x01\xff"
    in_file = tmp_path / "payload.bin"
    out_file = tmp_path / "envelope.strk"
    key_file = tmp_path / "device.keys"
    in_file.write_bytes(plaintext)
    key_file.write_text(
        f"K_MAC_HEX={k_mac_dev.hex()}\nK_ENC_HEX={k_enc_dev.hex()}\n",
        encoding="utf-8",
    )

    fixed_nonce = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    fixed_reph = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    fixed_iv = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f")

    cmd = [
        sh_bin,
        _to_posix_path(script_path),
        "--sender",
        sender_id,
        "--epoch",
        str(epoch),
        "--key-file",
        _to_posix_path(key_file),
        "--timestamp",
        str(FIXED_TS),
        "--fixed-nonce",
        fixed_nonce.hex(),
        "--fixed-reph",
        fixed_reph.hex(),
        "--fixed-iv",
        fixed_iv.hex(),
        "--input",
        _to_posix_path(in_file),
        "--output",
        _to_posix_path(out_file),
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"POSIX sh failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"

    sh_wire = out_file.read_bytes()

    # 1. Bit-for-bit match against Python reference seal_wan_legacy
    py_env = seal_wan_legacy(
        plaintext=plaintext,
        sender_id=sender_id,
        key_epoch=epoch,
        k_enc_dev=k_enc_dev,
        k_mac_dev=k_mac_dev,
        timestamp=FIXED_TS,
        nonce=fixed_nonce,
        r_eph=fixed_reph,
        iv=fixed_iv,
    )
    assert sh_wire == py_env.to_bytes()

    # 2. Full 5-Gate verification and isolated decryption on Python collector
    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id=sender_id,
                allowed_suites=frozenset({SuiteID.WAN_LEGACY}),
                allowed_epochs=frozenset({epoch}),
                drift_window_seconds=300,
            )
        ]
    )
    gate4 = Gate4KeyStore()
    gate4.register_hmac_from_master(k_master, epoch, sender_id)
    worker = IsolatedDecryptionWorker()
    worker.register_legacy_enc_from_master(k_master, epoch, sender_id)
    verifier = FiveGateVerifier(
        policy_registry=policy,
        gate4_keys=gate4,
        decryption_worker=worker,
        clock=lambda: float(FIXED_TS + 15),
    )

    result = verifier.verify_and_decrypt(sh_wire)
    assert result.plaintext == plaintext
    assert result.envelope.header.sender_id == sender_id
    assert result.envelope.header.suite_id == SuiteID.WAN_LEGACY
    assert worker.invocations == 1
