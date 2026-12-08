"""Normative constants and suite registry loader for STRIKA-1.0."""

from __future__ import annotations

import json
from enum import IntEnum
from pathlib import Path
from typing import Any

MAGIC = b"STRK"
VERSION = 0x01

NONCE_LEN = 16
FIXED_HEADER_PREFIX_LEN = 36  # Magic(4) + Ver(1) + Prof(1) + Suite(2) + Epoch(4) + Ts(8) + Nonce(16)
MAX_SENDER_ID_LEN = 255

DEFAULT_DRIFT_WINDOW_SECONDS = 300
DEFAULT_MAX_POLICY_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_IOT_MAX_SKIP = 64

# Key & signature sizes (bytes)
X25519_KEY_LEN = 32
ED25519_PK_LEN = 32
ED25519_SK_LEN = 32
ED25519_SIG_LEN = 64

MLKEM768_PK_LEN = 1184
MLKEM768_CT_LEN = 1088
MLKEM1024_PK_LEN = 1568
MLKEM1024_CT_LEN = 1568

MLDSA65_SIG_LEN = 3309
MLDSA87_PK_LEN = 2592
MLDSA87_SIG_LEN = 4627

SLH_DSA_SHA2_256S_PK_LEN = 64
SLH_DSA_SHA2_256S_SK_LEN = 128
SLH_DSA_SHA2_256S_SIG_LEN = 29792

HMAC_SHA256_LEN = 32
AES256_KEY_LEN = 32
AES_GCM_IV_LEN = 12
AES_GCM_TAG_LEN = 16
AES_CBC_IV_LEN = 16
CHACHA20_IV_LEN = 12
CHACHA20_TAG_LEN = 16
R_EPH_LEN = 32


class ProfileID(IntEnum):
    WAN = 0x01
    WEB = 0x02
    MOB = 0x03
    ONE = 0x04
    IOT = 0x05
    ARC = 0x06


class SuiteID(IntEnum):
    WAN_HYBRID = 0x0101
    WAN_LEGACY = 0x0102
    WEB_TLS13 = 0x0201
    MOB_RATCHET = 0x0301
    ONE_HPKE = 0x0401
    ONE_HASH = 0x0402
    IOT_SYM = 0x0501
    ARC_ROOT = 0x0601


SUITE_PROFILE_MAP: dict[int, ProfileID] = {
    SuiteID.WAN_HYBRID: ProfileID.WAN,
    SuiteID.WAN_LEGACY: ProfileID.WAN,
    SuiteID.WEB_TLS13: ProfileID.WEB,
    SuiteID.MOB_RATCHET: ProfileID.MOB,
    SuiteID.ONE_HPKE: ProfileID.ONE,
    SuiteID.ONE_HASH: ProfileID.ONE,
    SuiteID.IOT_SYM: ProfileID.IOT,
    SuiteID.ARC_ROOT: ProfileID.ARC,
}

SUITE_ENCAP_LEN_MAP: dict[int, int] = {
    SuiteID.WAN_HYBRID: X25519_KEY_LEN + MLKEM1024_CT_LEN,  # 1600
    SuiteID.WAN_LEGACY: R_EPH_LEN,                           # 32
    SuiteID.WEB_TLS13: X25519_KEY_LEN + MLKEM768_CT_LEN,     # 1120
    SuiteID.MOB_RATCHET: X25519_KEY_LEN + MLKEM768_CT_LEN,   # 1120
    SuiteID.ONE_HPKE: X25519_KEY_LEN + MLKEM1024_CT_LEN,     # 1600
    SuiteID.ONE_HASH: X25519_KEY_LEN + MLKEM1024_CT_LEN,     # 1600
    SuiteID.IOT_SYM: 0,
    SuiteID.ARC_ROOT: 0,
}

SUITE_AUTH_TAG_LEN_MAP: dict[int, int] = {
    SuiteID.WAN_HYBRID: HMAC_SHA256_LEN,                               # 32
    SuiteID.WAN_LEGACY: HMAC_SHA256_LEN,                               # 32
    SuiteID.WEB_TLS13: ED25519_SIG_LEN + MLDSA65_SIG_LEN,              # 3373
    SuiteID.MOB_RATCHET: HMAC_SHA256_LEN,                              # 32
    SuiteID.ONE_HPKE: ED25519_SIG_LEN + MLDSA87_SIG_LEN,               # 4691
    SuiteID.ONE_HASH: SLH_DSA_SHA2_256S_SIG_LEN,                       # 29792
    SuiteID.IOT_SYM: HMAC_SHA256_LEN,                                  # 32
    SuiteID.ARC_ROOT: SLH_DSA_SHA2_256S_SIG_LEN,                       # 29792
}


def repo_root() -> Path:
    """Resolve the strika_crypto repository root relative to this module."""
    return Path(__file__).resolve().parents[3]


def load_suite_registry(path: Path | None = None) -> dict[str, Any]:
    """Load the machine-readable spec/SUITE_REGISTRY.json."""
    target = path or (repo_root() / "spec" / "SUITE_REGISTRY.json")
    return json.loads(target.read_text(encoding="utf-8"))
