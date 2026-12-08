"""STRIKA-1.0 Reference CLI (Profile 1 WAN, Profile 4 One-Way HPKE/SLH-DSA, Inspection).

Zero telemetry. All cryptographic operations use audited standard libraries.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .constants import ProfileID, SuiteID
from .envelope import parse_envelope
from .kdf import derive_device_keys
from .primitives import (
    HybridKemKeyPair,
    HybridKemPublicKey,
    HybridSignKeyPair,
    HybridSignPublicKey,
    SlhDsaKeyPair,
)
from .suites import seal_oneway_hash, seal_oneway_hpke, seal_wan_hybrid, seal_wan_legacy
from .verifier import (
    FiveGateVerifier,
    Gate4KeyStore,
    IsolatedDecryptionWorker,
    PolicyRegistry,
    SenderPolicy,
)


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    prefix = args.name

    if args.type == "hybrid-kem":
        kp = HybridKemKeyPair.generate()
        pub_path = out_dir / f"{prefix}.kem.pub.json"
        sec_path = out_dir / f"{prefix}.kem.sec.json"
        _write_json(
            pub_path,
            {
                "type": "STRIKA-HYBRID-KEM-PUB",
                "alg": "X25519+ML-KEM-1024",
                "x25519_pk_hex": kp.public_key.x25519_pk.hex(),
                "mlkem1024_pk_hex": kp.public_key.mlkem1024_pk.hex(),
                "fingerprint_sha256": kp.public_key.fingerprint_sha256(),
            },
        )
        _write_json(
            sec_path,
            {
                "type": "STRIKA-HYBRID-KEM-SEC",
                "alg": "X25519+ML-KEM-1024",
                "x25519_sk_hex": kp.x25519_sk.hex(),
                "mlkem1024_sk_hex": kp.mlkem1024_sk.hex(),
                "fingerprint_sha256": kp.public_key.fingerprint_sha256(),
            },
        )
        print(f"Generated Hybrid KEM keypair (fingerprint={kp.public_key.fingerprint_sha256()})")
        print(f"  Public : {pub_path}")
        print(f"  Secret : {sec_path}")
        return 0

    if args.type == "hybrid-sign":
        kp = HybridSignKeyPair.generate()
        pub_path = out_dir / f"{prefix}.sign.pub.json"
        sec_path = out_dir / f"{prefix}.sign.sec.json"
        _write_json(
            pub_path,
            {
                "type": "STRIKA-HYBRID-SIGN-PUB",
                "alg": "Ed25519+ML-DSA-87",
                "ed25519_pk_hex": kp.public_key.ed25519_pk.hex(),
                "mldsa87_pk_hex": kp.public_key.mldsa87_pk.hex(),
                "fingerprint_sha256": kp.public_key.fingerprint_sha256(),
            },
        )
        _write_json(
            sec_path,
            {
                "type": "STRIKA-HYBRID-SIGN-SEC",
                "alg": "Ed25519+ML-DSA-87",
                "ed25519_sk_hex": kp.ed25519_sk.hex(),
                "mldsa87_sk_hex": kp.mldsa87_sk.hex(),
                "fingerprint_sha256": kp.public_key.fingerprint_sha256(),
            },
        )
        print(f"Generated Hybrid Sign keypair (fingerprint={kp.public_key.fingerprint_sha256()})")
        print(f"  Public : {pub_path}")
        print(f"  Secret : {sec_path}")
        return 0

    if args.type == "slh-dsa":
        kp = SlhDsaKeyPair.generate()
        pub_path = out_dir / f"{prefix}.slh.pub.json"
        sec_path = out_dir / f"{prefix}.slh.sec.json"
        _write_json(
            pub_path,
            {
                "type": "STRIKA-SLH-DSA-PUB",
                "alg": "SLH-DSA-SHA2-256s",
                "slh_dsa_pk_hex": kp.public_key.hex(),
                "fingerprint_sha256": kp.fingerprint_sha256(),
            },
        )
        _write_json(
            sec_path,
            {
                "type": "STRIKA-SLH-DSA-SEC",
                "alg": "SLH-DSA-SHA2-256s",
                "slh_dsa_pk_hex": kp.public_key.hex(),
                "slh_dsa_sk_hex": kp.secret_key.hex(),
                "fingerprint_sha256": kp.fingerprint_sha256(),
            },
        )
        print(f"Generated SLH-DSA-SHA2-256s keypair (fingerprint={kp.fingerprint_sha256()})")
        print(f"  Public : {pub_path}")
        print(f"  Secret : {sec_path}")
        return 0

    raise ValueError(f"Unsupported key type: {args.type}")


def _cmd_derive_device_keys(args: argparse.Namespace) -> int:
    k_master = bytes.fromhex(args.master_key_hex)
    k_mac_dev, k_enc_dev = derive_device_keys(
        k_master=k_master,
        key_epoch=args.epoch,
        sender_id=args.sender,
    )
    payload = {
        "sender_id": args.sender,
        "key_epoch": args.epoch,
        "k_mac_dev_hex": k_mac_dev.hex(),
        "k_enc_dev_hex": k_enc_dev.hex(),
        "warning": "PROVISION ONLY THESE DERIVED KEYS TO THE ENDPOINT. NEVER DEPLOY K_MASTER.",
    }
    if args.out:
        _write_json(Path(args.out), payload)
        print(f"Wrote derived device keys to {args.out}")
    else:
        print(json.dumps(payload, indent=2))
    return 0


def _load_kem_pub(path: Path) -> HybridKemPublicKey:
    doc = _read_json(path)
    return HybridKemPublicKey(
        x25519_pk=bytes.fromhex(doc["x25519_pk_hex"]),
        mlkem1024_pk=bytes.fromhex(doc["mlkem1024_pk_hex"]),
    )


def _load_kem_sec(path: Path) -> HybridKemKeyPair:
    doc = _read_json(path)
    return HybridKemKeyPair.from_raw(
        x25519_sk=bytes.fromhex(doc["x25519_sk_hex"]),
        mlkem1024_sk=bytes.fromhex(doc["mlkem1024_sk_hex"]),
    )


def _cmd_oneway_seal(args: argparse.Namespace) -> int:
    recipient_pk = _load_kem_pub(Path(args.recipient_pub))
    if args.expected_fingerprint:
        actual_fp = recipient_pk.fingerprint_sha256()
        if actual_fp.lower() != args.expected_fingerprint.lower():
            print(
                f"ERROR: Recipient public key fingerprint mismatch!\n"
                f"  expected: {args.expected_fingerprint}\n"
                f"  actual  : {actual_fp}",
                file=sys.stderr,
            )
            return 2

    plaintext = Path(args.input).read_bytes()
    suite_id = int(args.suite, 16)

    if suite_id == SuiteID.ONE_HPKE:
        sdoc = _read_json(Path(args.sender_sec))
        signing_kp = HybridSignKeyPair.from_raw(
            ed25519_sk=bytes.fromhex(sdoc["ed25519_sk_hex"]),
            mldsa87_sk=bytes.fromhex(sdoc["mldsa87_sk_hex"]),
        )
        env = seal_oneway_hpke(
            plaintext=plaintext,
            sender_id=args.sender,
            key_epoch=args.epoch,
            recipient_pk=recipient_pk,
            signing_kp=signing_kp,
        )
    elif suite_id == SuiteID.ONE_HASH:
        sdoc = _read_json(Path(args.sender_sec))
        slh_kp = SlhDsaKeyPair(
            public_key=bytes.fromhex(sdoc["slh_dsa_pk_hex"]),
            secret_key=bytes.fromhex(sdoc["slh_dsa_sk_hex"]),
        )
        env = seal_oneway_hash(
            plaintext=plaintext,
            sender_id=args.sender,
            key_epoch=args.epoch,
            recipient_pk=recipient_pk,
            slh_kp=slh_kp,
        )
    else:
        print(f"ERROR: Unsupported Profile 4 suite: {args.suite}", file=sys.stderr)
        return 2

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw = env.to_bytes()
    out_path.write_bytes(raw)
    print(f"Sealed Profile 4 envelope ({args.suite}, {len(raw)} bytes) -> {out_path}")
    return 0


def _cmd_oneway_open(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_bytes()
    parsed = parse_envelope(raw)
    sender_id = parsed.header.sender_id
    suite_id = parsed.header.suite_id

    if args.expected_suite:
        expected = int(args.expected_suite, 16)
        allowed_suites = frozenset({expected})
    else:
        allowed_suites = frozenset({SuiteID.ONE_HPKE, SuiteID.ONE_HASH})

    recipient_kp = _load_kem_sec(Path(args.recipient_sec))
    gate4 = Gate4KeyStore()
    sdoc = _read_json(Path(args.sender_pub))
    if sdoc.get("type") == "STRIKA-HYBRID-SIGN-PUB":
        gate4.register_hybrid_sign_pubkey(
            sender_id,
            HybridSignPublicKey(
                ed25519_pk=bytes.fromhex(sdoc["ed25519_pk_hex"]),
                mldsa87_pk=bytes.fromhex(sdoc["mldsa87_pk_hex"]),
            ),
        )
    elif sdoc.get("type") == "STRIKA-SLH-DSA-PUB":
        gate4.register_slh_dsa_pubkey(sender_id, bytes.fromhex(sdoc["slh_dsa_pk_hex"]))
    else:
        print(f"ERROR: Unrecognized sender public key JSON type: {sdoc.get('type')}", file=sys.stderr)
        return 2

    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id=sender_id,
                allowed_suites=allowed_suites,
                drift_window_seconds=None,  # Store-and-forward offline profile
            )
        ]
    )
    worker = IsolatedDecryptionWorker(hybrid_kem_keys={parsed.header.key_epoch: recipient_kp})
    verifier = FiveGateVerifier(
        policy_registry=policy,
        gate4_keys=gate4,
        decryption_worker=worker,
    )
    result = verifier.verify_and_decrypt(raw)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(result.plaintext)
    print(
        f"Verified & decrypted Profile 4 envelope "
        f"(sender={sender_id}, suite=0x{suite_id:04x}, {len(result.plaintext)} bytes) -> {out_path}"
    )
    return 0


def _cmd_wan_seal(args: argparse.Namespace) -> int:
    plaintext = Path(args.input).read_bytes()
    suite_id = int(args.suite, 16)
    k_mac = bytes.fromhex(args.k_mac_hex)
    if suite_id == SuiteID.WAN_LEGACY:
        k_enc = bytes.fromhex(args.k_enc_hex)
        env = seal_wan_legacy(
            plaintext=plaintext,
            sender_id=args.sender,
            key_epoch=args.epoch,
            k_enc_dev=k_enc,
            k_mac_dev=k_mac,
        )
    elif suite_id == SuiteID.WAN_HYBRID:
        recipient_pk = _load_kem_pub(Path(args.recipient_pub))
        env = seal_wan_hybrid(
            plaintext=plaintext,
            sender_id=args.sender,
            key_epoch=args.epoch,
            recipient_pk=recipient_pk,
            k_mac_dev=k_mac,
        )
    else:
        print(f"ERROR: Unsupported WAN suite: {args.suite}", file=sys.stderr)
        return 2

    Path(args.output).write_bytes(env.to_bytes())
    print(f"Sealed Profile 1 envelope (suite=0x{suite_id:04x}) -> {args.output}")
    return 0


def _cmd_wan_open(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_bytes()
    parsed = parse_envelope(raw)
    sender_id = parsed.header.sender_id
    epoch = parsed.header.key_epoch
    suite_id = parsed.header.suite_id

    allowed = (
        frozenset({int(args.expected_suite, 16)})
        if args.expected_suite
        else frozenset({SuiteID.WAN_HYBRID, SuiteID.WAN_LEGACY})
    )
    policy = PolicyRegistry(
        [
            SenderPolicy(
                sender_id=sender_id,
                allowed_suites=allowed,
                allowed_epochs=frozenset({epoch}),
                drift_window_seconds=None if args.no_drift_check else args.drift_window,
            )
        ]
    )
    gate4 = Gate4KeyStore()
    worker = IsolatedDecryptionWorker()

    if args.master_key_hex:
        k_master = bytes.fromhex(args.master_key_hex)
        gate4.register_hmac_from_master(k_master, epoch, sender_id)
        if suite_id == SuiteID.WAN_LEGACY:
            worker.register_legacy_enc_from_master(k_master, epoch, sender_id)
    else:
        if not args.k_mac_hex:
            print("ERROR: Provide --master-key-hex (collector) or --k-mac-hex", file=sys.stderr)
            return 2
        gate4.register_hmac_key(sender_id, epoch, bytes.fromhex(args.k_mac_hex))
        if suite_id == SuiteID.WAN_LEGACY:
            if not args.k_enc_hex:
                print("ERROR: --k-enc-hex is required for 0x0102 without --master-key-hex", file=sys.stderr)
                return 2
            worker.register_legacy_enc_key(sender_id, epoch, bytes.fromhex(args.k_enc_hex))

    if suite_id == SuiteID.WAN_HYBRID:
        if not args.recipient_sec:
            print("ERROR: --recipient-sec is required to open 0x0101 WAN hybrid envelopes", file=sys.stderr)
            return 2
        worker.register_hybrid_kem_key(epoch, _load_kem_sec(Path(args.recipient_sec)))

    verifier = FiveGateVerifier(
        policy_registry=policy,
        gate4_keys=gate4,
        decryption_worker=worker,
    )
    result = verifier.verify_and_decrypt(raw)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(result.plaintext)
    print(
        f"Verified & decrypted Profile 1 envelope "
        f"(sender={sender_id}, suite=0x{suite_id:04x}, {len(result.plaintext)} bytes) -> {out_path}"
    )
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_bytes()
    env = parse_envelope(raw)
    h = env.header
    info = {
        "magic": h.magic.decode("ascii"),
        "version": h.version,
        "profile_id": h.profile_id,
        "profile_name": ProfileID(h.profile_id).name,
        "suite_id": f"0x{h.suite_id:04x}",
        "key_epoch": h.key_epoch,
        "timestamp_or_counter": h.timestamp_or_counter,
        "nonce_hex": h.nonce.hex(),
        "sender_id": h.sender_id,
        "encap_len": len(h.encap_block),
        "hdr_len": len(env.hdr_bytes),
        "payload_len": len(env.encrypted_payload),
        "auth_tag_len": len(env.auth_tag),
        "total_bytes": len(raw),
    }
    print(json.dumps(info, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="strika",
        description="STRIKA-1.0 Post-Quantum Crypto-Agile Reference CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate audited PQ/hybrid keypairs")
    p_kg.add_argument("--type", choices=["hybrid-kem", "hybrid-sign", "slh-dsa"], required=True)
    p_kg.add_argument("--name", required=True, help="Output file prefix")
    p_kg.add_argument("--out-dir", default=".", help="Output directory")
    p_kg.set_defaults(func=_cmd_keygen)

    p_dk = sub.add_parser(
        "derive-device-keys",
        help="Server-side KMS utility to derive per-device K_mac_dev and K_enc_dev",
    )
    p_dk.add_argument("--master-key-hex", required=True)
    p_dk.add_argument("--epoch", type=int, required=True)
    p_dk.add_argument("--sender", required=True)
    p_dk.add_argument("--out", default=None)
    p_dk.set_defaults(func=_cmd_derive_device_keys)

    p_ow = sub.add_parser("oneway", help="Profile 4 (STRIKA-ONE) 0x0401 / 0x0402 One-Way HPKE CLI")
    ow_sub = p_ow.add_subparsers(dest="oneway_cmd", required=True)

    p_ows = ow_sub.add_parser("seal", help="Encrypt and sign a one-way dead-drop envelope")
    p_ows.add_argument("--suite", choices=["0x0401", "0x0402"], default="0x0401")
    p_ows.add_argument("--sender", required=True)
    p_ows.add_argument("--epoch", type=int, default=1)
    p_ows.add_argument("--recipient-pub", required=True)
    p_ows.add_argument("--expected-fingerprint", default=None)
    p_ows.add_argument("--sender-sec", required=True)
    p_ows.add_argument("-i", "--input", required=True)
    p_ows.add_argument("-o", "--output", required=True)
    p_ows.set_defaults(func=_cmd_oneway_seal)

    p_owo = ow_sub.add_parser("open", help="Verify (5-Gate) and decrypt a one-way dead-drop envelope")
    p_owo.add_argument("--expected-suite", choices=["0x0401", "0x0402"], default=None)
    p_owo.add_argument("--recipient-sec", required=True)
    p_owo.add_argument("--sender-pub", required=True)
    p_owo.add_argument("-i", "--input", required=True)
    p_owo.add_argument("-o", "--output", required=True)
    p_owo.set_defaults(func=_cmd_oneway_open)

    p_wan = sub.add_parser("wan", help="Profile 1 (STRIKA-WAN) 0x0101 / 0x0102")
    wan_sub = p_wan.add_subparsers(dest="wan_cmd", required=True)
    p_ws = wan_sub.add_parser("seal", help="Seal a WAN envelope")
    p_ws.add_argument("--suite", choices=["0x0101", "0x0102"], required=True)
    p_ws.add_argument("--sender", required=True)
    p_ws.add_argument("--epoch", type=int, default=1)
    p_ws.add_argument("--k-mac-hex", required=True)
    p_ws.add_argument("--k-enc-hex", default=None)
    p_ws.add_argument("--recipient-pub", default=None)
    p_ws.add_argument("-i", "--input", required=True)
    p_ws.add_argument("-o", "--output", required=True)
    p_ws.set_defaults(func=_cmd_wan_seal)

    p_wo = wan_sub.add_parser("open", help="Verify (5-Gate) and decrypt a Profile 1 WAN envelope")
    p_wo.add_argument("--expected-suite", choices=["0x0101", "0x0102"], default=None)
    p_wo.add_argument("--master-key-hex", default=None, help="Collector-only K_MASTER (never on clients)")
    p_wo.add_argument("--k-mac-hex", default=None)
    p_wo.add_argument("--k-enc-hex", default=None)
    p_wo.add_argument("--recipient-sec", default=None)
    p_wo.add_argument("--drift-window", type=int, default=300)
    p_wo.add_argument("--no-drift-check", action="store_true")
    p_wo.add_argument("-i", "--input", required=True)
    p_wo.add_argument("-o", "--output", required=True)
    p_wo.set_defaults(func=_cmd_wan_open)

    p_ins = sub.add_parser("inspect", help="Inspect STRIKA-1.0 binary envelope framing (Gate 1 only)")
    p_ins.add_argument("input")
    p_ins.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
