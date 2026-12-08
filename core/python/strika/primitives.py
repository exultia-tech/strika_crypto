"""Audited cryptographic primitive wrappers for STRIKA-1.0.

Uses exclusively standard audited libraries:
- `cryptography` (OpenSSL 4.x backend): X25519, ML-KEM-1024, Ed25519, ML-DSA-87,
  AES-256-GCM, AES-256-CBC (PKCS#7), ChaCha20-Poly1305, HMAC-SHA256.
- `pqcrypto`: NIST FIPS 205 SLH-DSA-SHA2-256s.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from pqcrypto import InvalidSignatureError as PqInvalidSignatureError
from pqcrypto.sign import slh_dsa_sha2_256s

from .constants import (
    AES256_KEY_LEN,
    AES_CBC_IV_LEN,
    AES_GCM_IV_LEN,
    AES_GCM_TAG_LEN,
    CHACHA20_IV_LEN,
    CHACHA20_TAG_LEN,
    ED25519_PK_LEN,
    ED25519_SIG_LEN,
    HMAC_SHA256_LEN,
    MLDSA87_PK_LEN,
    MLDSA87_SIG_LEN,
    MLKEM1024_CT_LEN,
    MLKEM1024_PK_LEN,
    SLH_DSA_SHA2_256S_PK_LEN,
    SLH_DSA_SHA2_256S_SIG_LEN,
    SLH_DSA_SHA2_256S_SK_LEN,
    X25519_KEY_LEN,
)
from .exceptions import Gate4IntegrityError, Gate5DecryptionError

# ---------------------------------------------------------------------------
# Constant-time HMAC-SHA256
# ---------------------------------------------------------------------------


def compute_hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Compute 32-byte HMAC-SHA256."""
    if len(key) < AES256_KEY_LEN:
        raise Gate4IntegrityError("HMAC key must be at least 32 bytes")
    return hmac.new(key, message, hashlib.sha256).digest()


def verify_hmac_sha256(key: bytes, message: bytes, expected_tag: bytes) -> None:
    """Verify HMAC-SHA256 in constant time; raise Gate4IntegrityError on failure."""
    if len(expected_tag) != HMAC_SHA256_LEN:
        raise Gate4IntegrityError(
            f"Invalid HMAC-SHA256 tag length: expected {HMAC_SHA256_LEN}, got {len(expected_tag)}"
        )
    actual = compute_hmac_sha256(key, message)
    if not hmac.compare_digest(actual, expected_tag):
        raise Gate4IntegrityError("HMAC-SHA256 verification failed")


# ---------------------------------------------------------------------------
# Hybrid KEM: X25519 + ML-KEM-1024 (Suites 0x0101, 0x0401, 0x0402)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HybridKemPublicKey:
    """Recipient static hybrid public key: X25519 (32B) || ML-KEM-1024 (1568B)."""

    x25519_pk: bytes
    mlkem1024_pk: bytes

    def to_bytes(self) -> bytes:
        if len(self.x25519_pk) != X25519_KEY_LEN or len(self.mlkem1024_pk) != MLKEM1024_PK_LEN:
            raise ValueError("Invalid HybridKemPublicKey component lengths")
        return self.x25519_pk + self.mlkem1024_pk

    @classmethod
    def from_bytes(cls, data: bytes) -> HybridKemPublicKey:
        expected = X25519_KEY_LEN + MLKEM1024_PK_LEN
        if len(data) != expected:
            raise ValueError(f"HybridKemPublicKey must be {expected} bytes, got {len(data)}")
        return cls(x25519_pk=data[:X25519_KEY_LEN], mlkem1024_pk=data[X25519_KEY_LEN:])

    def fingerprint_sha256(self) -> str:
        """Pinned SHA-256 fingerprint of recipient hybrid public key."""
        return hashlib.sha256(self.to_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class HybridKemKeyPair:
    """Recipient static hybrid KEM keypair (PAYLOAD_KEY)."""

    x25519_sk: bytes
    mlkem1024_sk: bytes
    public_key: HybridKemPublicKey

    @classmethod
    def generate(cls) -> HybridKemKeyPair:
        x_priv = x25519.X25519PrivateKey.generate()
        m_priv = mlkem.MLKEM1024PrivateKey.generate()
        pub = HybridKemPublicKey(
            x25519_pk=x_priv.public_key().public_bytes_raw(),
            mlkem1024_pk=m_priv.public_key().public_bytes_raw(),
        )
        return cls(
            x25519_sk=x_priv.private_bytes_raw(),
            mlkem1024_sk=m_priv.private_bytes_raw(),
            public_key=pub,
        )

    @classmethod
    def from_raw(cls, x25519_sk: bytes, mlkem1024_sk: bytes) -> HybridKemKeyPair:
        x_priv = x25519.X25519PrivateKey.from_private_bytes(x25519_sk)
        m_priv = mlkem.MLKEM1024PrivateKey.from_seed_bytes(mlkem1024_sk)
        pub = HybridKemPublicKey(
            x25519_pk=x_priv.public_key().public_bytes_raw(),
            mlkem1024_pk=m_priv.public_key().public_bytes_raw(),
        )
        return cls(
            x25519_sk=x_priv.private_bytes_raw(),
            mlkem1024_sk=m_priv.private_bytes_raw(),
            public_key=pub,
        )


def hybrid_kem_encapsulate(
    recipient_pk: HybridKemPublicKey,
) -> tuple[bytes, bytes, bytes]:
    """Perform X25519 ephemeral + ML-KEM-1024 encapsulation.

    Returns (encap_block, ss_classical, ss_pq), where
    encap_block = eph_x25519_pk(32B) || mlkem1024_ct(1568B).
    """
    eph_sk = x25519.X25519PrivateKey.generate()
    eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
    peer_x_pk = x25519.X25519PublicKey.from_public_bytes(recipient_pk.x25519_pk)
    ss_classical = eph_sk.exchange(peer_x_pk)

    peer_m_pk = mlkem.MLKEM1024PublicKey.from_public_bytes(recipient_pk.mlkem1024_pk)
    ss_pq, mlkem_ct = peer_m_pk.encapsulate()

    return eph_pk_bytes + mlkem_ct, ss_classical, ss_pq


def hybrid_kem_decapsulate(
    recipient_kp: HybridKemKeyPair,
    encap_block: bytes,
) -> tuple[bytes, bytes]:
    """Decapsulate X25519 + ML-KEM-1024 encap_block into (ss_classical, ss_pq)."""
    expected = X25519_KEY_LEN + MLKEM1024_CT_LEN
    if len(encap_block) != expected:
        raise Gate5DecryptionError(
            f"Invalid hybrid Encap_Block length: expected {expected}, got {len(encap_block)}"
        )
    eph_pk_bytes = encap_block[:X25519_KEY_LEN]
    mlkem_ct = encap_block[X25519_KEY_LEN:]
    try:
        x_priv = x25519.X25519PrivateKey.from_private_bytes(recipient_kp.x25519_sk)
        eph_pk = x25519.X25519PublicKey.from_public_bytes(eph_pk_bytes)
        ss_classical = x_priv.exchange(eph_pk)

        m_priv = mlkem.MLKEM1024PrivateKey.from_seed_bytes(recipient_kp.mlkem1024_sk)
        ss_pq = m_priv.decapsulate(mlkem_ct)
    except Exception as exc:
        raise Gate5DecryptionError(f"Hybrid KEM decapsulation failed: {exc}") from exc

    return ss_classical, ss_pq


# ---------------------------------------------------------------------------
# Hybrid Signature: Ed25519 + ML-DSA-87 (Suite 0x0401)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HybridSignPublicKey:
    """Sender hybrid verification key: Ed25519 (32B) || ML-DSA-87 (2592B)."""

    ed25519_pk: bytes
    mldsa87_pk: bytes

    def to_bytes(self) -> bytes:
        return self.ed25519_pk + self.mldsa87_pk

    @classmethod
    def from_bytes(cls, data: bytes) -> HybridSignPublicKey:
        expected = ED25519_PK_LEN + MLDSA87_PK_LEN
        if len(data) != expected:
            raise ValueError(f"HybridSignPublicKey must be {expected} bytes, got {len(data)}")
        return cls(ed25519_pk=data[:ED25519_PK_LEN], mldsa87_pk=data[ED25519_PK_LEN:])

    def fingerprint_sha256(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class HybridSignKeyPair:
    """Sender hybrid identity signing keypair (SIGN_KEY)."""

    ed25519_sk: bytes
    mldsa87_sk: bytes
    public_key: HybridSignPublicKey

    @classmethod
    def generate(cls) -> HybridSignKeyPair:
        e_priv = ed25519.Ed25519PrivateKey.generate()
        d_priv = mldsa.MLDSA87PrivateKey.generate()
        pub = HybridSignPublicKey(
            ed25519_pk=e_priv.public_key().public_bytes_raw(),
            mldsa87_pk=d_priv.public_key().public_bytes_raw(),
        )
        return cls(
            ed25519_sk=e_priv.private_bytes_raw(),
            mldsa87_sk=d_priv.private_bytes_raw(),
            public_key=pub,
        )

    @classmethod
    def from_raw(cls, ed25519_sk: bytes, mldsa87_sk: bytes) -> HybridSignKeyPair:
        e_priv = ed25519.Ed25519PrivateKey.from_private_bytes(ed25519_sk)
        d_priv = mldsa.MLDSA87PrivateKey.from_seed_bytes(mldsa87_sk)
        pub = HybridSignPublicKey(
            ed25519_pk=e_priv.public_key().public_bytes_raw(),
            mldsa87_pk=d_priv.public_key().public_bytes_raw(),
        )
        return cls(
            ed25519_sk=e_priv.private_bytes_raw(),
            mldsa87_sk=d_priv.private_bytes_raw(),
            public_key=pub,
        )


def hybrid_sign(signing_kp: HybridSignKeyPair, message: bytes) -> bytes:
    """Produce Ed25519(64B) || ML-DSA-87(4627B) detached signature over M."""
    e_priv = ed25519.Ed25519PrivateKey.from_private_bytes(signing_kp.ed25519_sk)
    d_priv = mldsa.MLDSA87PrivateKey.from_seed_bytes(signing_kp.mldsa87_sk)
    return e_priv.sign(message) + d_priv.sign(message)


def hybrid_verify(signing_pk: HybridSignPublicKey, message: bytes, signature: bytes) -> None:
    """Verify BOTH Ed25519 and ML-DSA-87 signatures; raise Gate4IntegrityError if either fails."""
    expected = ED25519_SIG_LEN + MLDSA87_SIG_LEN
    if len(signature) != expected:
        raise Gate4IntegrityError(
            f"Invalid Ed25519+ML-DSA-87 signature length: expected {expected}, got {len(signature)}"
        )
    e_sig = signature[:ED25519_SIG_LEN]
    d_sig = signature[ED25519_SIG_LEN:]

    e_ok = False
    d_ok = False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(signing_pk.ed25519_pk).verify(e_sig, message)
        e_ok = True
    except (InvalidSignature, ValueError):
        e_ok = False

    try:
        mldsa.MLDSA87PublicKey.from_public_bytes(signing_pk.mldsa87_pk).verify(d_sig, message)
        d_ok = True
    except (InvalidSignature, ValueError):
        d_ok = False

    if not (e_ok and d_ok):
        raise Gate4IntegrityError("Hybrid Ed25519 + ML-DSA-87 signature verification failed")


# ---------------------------------------------------------------------------
# Stateless Hash-Based Signature: SLH-DSA-SHA2-256s (Suite 0x0402 / 0x0601)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SlhDsaKeyPair:
    """NIST FIPS 205 SLH-DSA-SHA2-256s signing keypair."""

    public_key: bytes
    secret_key: bytes

    @classmethod
    def generate(cls) -> SlhDsaKeyPair:
        pk, sk = slh_dsa_sha2_256s.keygen()
        return cls(public_key=bytes(pk), secret_key=bytes(sk))

    def fingerprint_sha256(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()


def slh_dsa_sign(secret_key: bytes, message: bytes) -> bytes:
    """Sign message with SLH-DSA-SHA2-256s (29792-byte signature)."""
    if len(secret_key) != SLH_DSA_SHA2_256S_SK_LEN:
        raise ValueError(
            f"SLH-DSA-SHA2-256s secret key must be {SLH_DSA_SHA2_256S_SK_LEN} bytes, got {len(secret_key)}"
        )
    return bytes(slh_dsa_sha2_256s.sign(secret_key, message))


def slh_dsa_verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Verify SLH-DSA-SHA2-256s signature; raise Gate4IntegrityError on failure."""
    if len(public_key) != SLH_DSA_SHA2_256S_PK_LEN:
        raise Gate4IntegrityError("Invalid SLH-DSA-SHA2-256s public key length")
    if len(signature) != SLH_DSA_SHA2_256S_SIG_LEN:
        raise Gate4IntegrityError(
            f"Invalid SLH-DSA-SHA2-256s signature length: expected {SLH_DSA_SHA2_256S_SIG_LEN}, got {len(signature)}"
        )
    try:
        slh_dsa_sha2_256s.verify(public_key, message, signature)
    except (PqInvalidSignatureError, ValueError) as exc:
        raise Gate4IntegrityError("SLH-DSA-SHA2-256s signature verification failed") from exc


# ---------------------------------------------------------------------------
# Symmetric Bulk Ciphers (>= 256-bit keys)
# ---------------------------------------------------------------------------


def aes256_gcm_encrypt(cek: bytes, plaintext: bytes, aad: bytes, *, iv: bytes | None = None) -> bytes:
    """Encrypt with AES-256-GCM; returns iv(12B) || ciphertext || tag(16B)."""
    if len(cek) != AES256_KEY_LEN:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(AES_GCM_IV_LEN) if iv is None else iv
    if len(nonce) != AES_GCM_IV_LEN:
        raise ValueError(f"AES-256-GCM IV must be {AES_GCM_IV_LEN} bytes")
    return nonce + AESGCM(cek).encrypt(nonce, plaintext, aad)


def aes256_gcm_decrypt(cek: bytes, encrypted_payload: bytes, aad: bytes) -> bytes:
    """Decrypt iv(12B) || ciphertext || tag(16B) with AES-256-GCM."""
    if len(cek) != AES256_KEY_LEN:
        raise Gate5DecryptionError("AES-256-GCM requires a 32-byte key")
    if len(encrypted_payload) < AES_GCM_IV_LEN + AES_GCM_TAG_LEN:
        raise Gate5DecryptionError("AES-256-GCM payload too short")
    iv = encrypted_payload[:AES_GCM_IV_LEN]
    ct_and_tag = encrypted_payload[AES_GCM_IV_LEN:]
    try:
        return AESGCM(cek).decrypt(iv, ct_and_tag, aad)
    except InvalidTag as exc:
        raise Gate5DecryptionError("AES-256-GCM authentication tag verification failed") from exc


def aes256_cbc_encrypt(cek: bytes, plaintext: bytes, *, iv: bytes | None = None) -> bytes:
    """Encrypt with AES-256-CBC + PKCS#7 padding; returns iv(16B) || ciphertext."""
    if len(cek) != AES256_KEY_LEN:
        raise ValueError("AES-256-CBC requires a 32-byte key")
    iv_bytes = os.urandom(AES_CBC_IV_LEN) if iv is None else iv
    if len(iv_bytes) != AES_CBC_IV_LEN:
        raise ValueError(f"AES-256-CBC IV must be {AES_CBC_IV_LEN} bytes")
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(cek), modes.CBC(iv_bytes)).encryptor()
    return iv_bytes + encryptor.update(padded) + encryptor.finalize()


def aes256_cbc_decrypt(cek: bytes, encrypted_payload: bytes) -> bytes:
    """Decrypt iv(16B) || AES-256-CBC-PKCS7 ciphertext (ONLY after Gate 4 EtM passes)."""
    if len(cek) != AES256_KEY_LEN:
        raise Gate5DecryptionError("AES-256-CBC requires a 32-byte key")
    if len(encrypted_payload) < AES_CBC_IV_LEN + 16 or (len(encrypted_payload) - AES_CBC_IV_LEN) % 16 != 0:
        raise Gate5DecryptionError("AES-256-CBC payload length invalid")
    iv_bytes = encrypted_payload[:AES_CBC_IV_LEN]
    ct = encrypted_payload[AES_CBC_IV_LEN:]
    try:
        decryptor = Cipher(algorithms.AES(cek), modes.CBC(iv_bytes)).decryptor()
        padded = decryptor.update(ct) + decryptor.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise Gate5DecryptionError("AES-256-CBC PKCS#7 unpadding failed") from exc


def chacha20_poly1305_encrypt(cek: bytes, plaintext: bytes, aad: bytes, *, iv: bytes | None = None) -> bytes:
    """Encrypt with ChaCha20-Poly1305; returns iv(12B) || ciphertext || tag(16B)."""
    if len(cek) != AES256_KEY_LEN:
        raise ValueError("ChaCha20-Poly1305 requires a 32-byte key")
    nonce = os.urandom(CHACHA20_IV_LEN) if iv is None else iv
    if len(nonce) != CHACHA20_IV_LEN:
        raise ValueError(f"ChaCha20-Poly1305 IV must be {CHACHA20_IV_LEN} bytes")
    return nonce + ChaCha20Poly1305(cek).encrypt(nonce, plaintext, aad)


def chacha20_poly1305_decrypt(cek: bytes, encrypted_payload: bytes, aad: bytes) -> bytes:
    """Decrypt iv(12B) || ciphertext || tag(16B) with ChaCha20-Poly1305."""
    if len(cek) != AES256_KEY_LEN:
        raise Gate5DecryptionError("ChaCha20-Poly1305 requires a 32-byte key")
    if len(encrypted_payload) < CHACHA20_IV_LEN + CHACHA20_TAG_LEN:
        raise Gate5DecryptionError("ChaCha20-Poly1305 payload too short")
    iv = encrypted_payload[:CHACHA20_IV_LEN]
    ct_and_tag = encrypted_payload[CHACHA20_IV_LEN:]
    try:
        return ChaCha20Poly1305(cek).decrypt(iv, ct_and_tag, aad)
    except InvalidTag as exc:
        raise Gate5DecryptionError("ChaCha20-Poly1305 authentication tag verification failed") from exc
