"""High-level seal/open suite implementations for STRIKA-1.0 Profiles 1, 4, and 5."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

from .constants import NONCE_LEN, ProfileID, R_EPH_LEN, SuiteID
from .envelope import StrikaEnvelope, StrikaHeader, compute_outer_auth_input
from .kdf import (
    derive_hybrid_cek,
    derive_iot_message_keys,
    derive_legacy_cek,
    ratchet_iot_key,
)
from .primitives import (
    HybridKemPublicKey,
    HybridSignKeyPair,
    SlhDsaKeyPair,
    aes256_cbc_encrypt,
    aes256_gcm_encrypt,
    chacha20_poly1305_encrypt,
    compute_hmac_sha256,
    hybrid_kem_encapsulate,
    hybrid_sign,
    slh_dsa_sign,
)


def seal_wan_hybrid(
    *,
    plaintext: bytes,
    sender_id: str,
    key_epoch: int,
    recipient_pk: HybridKemPublicKey,
    k_mac_dev: bytes,
    timestamp: int | None = None,
    nonce: bytes | None = None,
    iv: bytes | None = None,
) -> StrikaEnvelope:
    """Seal a Profile 1A (`0x0101` STRIKA-WAN-HYBRID) envelope."""
    ts = int(time.time()) if timestamp is None else timestamp
    nonce_bytes = os.urandom(NONCE_LEN) if nonce is None else nonce

    encap_block, ss_classical, ss_pq = hybrid_kem_encapsulate(recipient_pk)
    header = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_HYBRID,
        key_epoch=key_epoch,
        timestamp_or_counter=ts,
        nonce=nonce_bytes,
        sender_id=sender_id,
        encap_block=encap_block,
    )
    hdr_bytes = header.to_bytes()
    cek = derive_hybrid_cek(
        ss_classical=ss_classical,
        ss_pq=ss_pq,
        pk_classical=recipient_pk.x25519_pk,
        pk_pq=recipient_pk.mlkem1024_pk,
        hdr_bytes=hdr_bytes,
        suite_id=SuiteID.WAN_HYBRID,
    )
    encrypted_payload = aes256_gcm_encrypt(cek, plaintext, hdr_bytes, iv=iv)
    m = compute_outer_auth_input(hdr_bytes, encrypted_payload)
    auth_tag = compute_hmac_sha256(k_mac_dev, m)
    return StrikaEnvelope(
        header=header,
        hdr_bytes=hdr_bytes,
        encrypted_payload=encrypted_payload,
        auth_tag=auth_tag,
    )


def seal_wan_legacy(
    *,
    plaintext: bytes,
    sender_id: str,
    key_epoch: int,
    k_enc_dev: bytes,
    k_mac_dev: bytes,
    timestamp: int | None = None,
    nonce: bytes | None = None,
    r_eph: bytes | None = None,
    iv: bytes | None = None,
) -> StrikaEnvelope:
    """Seal a Profile 1B (`0x0102` STRIKA-WAN-LEGACY) Encrypt-then-MAC envelope.

    Clients hold ONLY pre-derived (k_enc_dev, k_mac_dev); NEVER K_MASTER.
    """
    ts = int(time.time()) if timestamp is None else timestamp
    nonce_bytes = os.urandom(NONCE_LEN) if nonce is None else nonce
    r_eph_bytes = os.urandom(R_EPH_LEN) if r_eph is None else r_eph

    header = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_LEGACY,
        key_epoch=key_epoch,
        timestamp_or_counter=ts,
        nonce=nonce_bytes,
        sender_id=sender_id,
        encap_block=r_eph_bytes,
    )
    hdr_bytes = header.to_bytes()
    cek = derive_legacy_cek(
        k_enc_dev=k_enc_dev,
        r_eph=r_eph_bytes,
        hdr_bytes=hdr_bytes,
        suite_id=SuiteID.WAN_LEGACY,
    )
    encrypted_payload = aes256_cbc_encrypt(cek, plaintext, iv=iv)
    m = compute_outer_auth_input(hdr_bytes, encrypted_payload)
    auth_tag = compute_hmac_sha256(k_mac_dev, m)
    return StrikaEnvelope(
        header=header,
        hdr_bytes=hdr_bytes,
        encrypted_payload=encrypted_payload,
        auth_tag=auth_tag,
    )


def seal_oneway_hpke(
    *,
    plaintext: bytes,
    sender_id: str,
    key_epoch: int,
    recipient_pk: HybridKemPublicKey,
    signing_kp: HybridSignKeyPair,
    timestamp: int | None = None,
    nonce: bytes | None = None,
    iv: bytes | None = None,
) -> StrikaEnvelope:
    """Seal a Profile 4A (`0x0401` STRIKA-ONE-HPKE) non-interactive hybrid envelope.

    Authenticated with detached Ed25519 + ML-DSA-87 over HDR || SHA256(Encrypted_Payload).
    """
    ts = int(time.time()) if timestamp is None else timestamp
    nonce_bytes = os.urandom(NONCE_LEN) if nonce is None else nonce

    encap_block, ss_classical, ss_pq = hybrid_kem_encapsulate(recipient_pk)
    header = StrikaHeader(
        profile_id=ProfileID.ONE,
        suite_id=SuiteID.ONE_HPKE,
        key_epoch=key_epoch,
        timestamp_or_counter=ts,
        nonce=nonce_bytes,
        sender_id=sender_id,
        encap_block=encap_block,
    )
    hdr_bytes = header.to_bytes()
    cek = derive_hybrid_cek(
        ss_classical=ss_classical,
        ss_pq=ss_pq,
        pk_classical=recipient_pk.x25519_pk,
        pk_pq=recipient_pk.mlkem1024_pk,
        hdr_bytes=hdr_bytes,
        suite_id=SuiteID.ONE_HPKE,
    )
    encrypted_payload = aes256_gcm_encrypt(cek, plaintext, hdr_bytes, iv=iv)
    m = compute_outer_auth_input(hdr_bytes, encrypted_payload)
    auth_tag = hybrid_sign(signing_kp, m)
    return StrikaEnvelope(
        header=header,
        hdr_bytes=hdr_bytes,
        encrypted_payload=encrypted_payload,
        auth_tag=auth_tag,
    )


def seal_oneway_hash(
    *,
    plaintext: bytes,
    sender_id: str,
    key_epoch: int,
    recipient_pk: HybridKemPublicKey,
    slh_kp: SlhDsaKeyPair,
    timestamp: int | None = None,
    nonce: bytes | None = None,
    iv: bytes | None = None,
) -> StrikaEnvelope:
    """Seal a Profile 4B (`0x0402` STRIKA-ONE-HASH) multi-decade cold-drop envelope.

    Authenticated with NIST FIPS 205 stateless hash-based SLH-DSA-SHA2-256s.
    """
    ts = int(time.time()) if timestamp is None else timestamp
    nonce_bytes = os.urandom(NONCE_LEN) if nonce is None else nonce

    encap_block, ss_classical, ss_pq = hybrid_kem_encapsulate(recipient_pk)
    header = StrikaHeader(
        profile_id=ProfileID.ONE,
        suite_id=SuiteID.ONE_HASH,
        key_epoch=key_epoch,
        timestamp_or_counter=ts,
        nonce=nonce_bytes,
        sender_id=sender_id,
        encap_block=encap_block,
    )
    hdr_bytes = header.to_bytes()
    cek = derive_hybrid_cek(
        ss_classical=ss_classical,
        ss_pq=ss_pq,
        pk_classical=recipient_pk.x25519_pk,
        pk_pq=recipient_pk.mlkem1024_pk,
        hdr_bytes=hdr_bytes,
        suite_id=SuiteID.ONE_HASH,
    )
    encrypted_payload = aes256_gcm_encrypt(cek, plaintext, hdr_bytes, iv=iv)
    m = compute_outer_auth_input(hdr_bytes, encrypted_payload)
    auth_tag = slh_dsa_sign(slh_kp.secret_key, m)
    return StrikaEnvelope(
        header=header,
        hdr_bytes=hdr_bytes,
        encrypted_payload=encrypted_payload,
        auth_tag=auth_tag,
    )


@dataclass
class IotRatchetSender:
    """Profile 5 (`0x0501` STRIKA-IOT-SYM) stateful forward-ratcheting sender."""

    sender_id: str
    key_epoch: int
    current_key: bytearray
    counter: int = 1

    def __init__(self, sender_id: str, key_epoch: int, k_dev: bytes, counter: int = 1) -> None:
        self.sender_id = sender_id
        self.key_epoch = key_epoch
        self.current_key = bytearray(k_dev)
        self.counter = counter

    def seal(
        self,
        plaintext: bytes,
        *,
        nonce: bytes | None = None,
        iv: bytes | None = None,
    ) -> StrikaEnvelope:
        """Seal next monotonic message and ratchet K_n -> K_{n+1}, zeroing K_n."""
        nonce_bytes = os.urandom(NONCE_LEN) if nonce is None else nonce
        ctr = self.counter
        header = StrikaHeader(
            profile_id=ProfileID.IOT,
            suite_id=SuiteID.IOT_SYM,
            key_epoch=self.key_epoch,
            timestamp_or_counter=ctr,
            nonce=nonce_bytes,
            sender_id=self.sender_id,
            encap_block=b"",
        )
        hdr_bytes = header.to_bytes()
        k_n = bytes(self.current_key)
        cek_n, k_mac_n = derive_iot_message_keys(k_n=k_n, hdr_bytes=hdr_bytes, suite_id=SuiteID.IOT_SYM)
        next_key = ratchet_iot_key(k_n, ctr)

        # Explicitly zeroize prior mutable key buffer before advancing
        for i in range(len(self.current_key)):
            self.current_key[i] = 0
        self.current_key[:] = next_key
        self.counter = ctr + 1

        encrypted_payload = chacha20_poly1305_encrypt(cek_n, plaintext, hdr_bytes, iv=iv)
        m = compute_outer_auth_input(hdr_bytes, encrypted_payload)
        auth_tag = compute_hmac_sha256(k_mac_n, m)
        return StrikaEnvelope(
            header=header,
            hdr_bytes=hdr_bytes,
            encrypted_payload=encrypted_payload,
            auth_tag=auth_tag,
        )
