"""STRIKA-1.0 Mandatory 5-Gate Verification State Machine.

Architectural Key Isolation:
- Gates 1-4 operate strictly on framing, freshness/replay, CMDB policy, and
  pre-decryption authentication keys (`K_mac_dev`, sender public signing keys,
  or IoT candidate ratchet state). They NEVER hold `PAYLOAD_KEY` or `K_enc_dev`.
- Replay cache entries and IoT ratchet advances are committed ONLY AFTER Gate 4
  passes in constant time.
- Gate 5 (`IsolatedDecryptionWorker`) is NEVER invoked if any of Gates 1-4 fail.
"""

from __future__ import annotations

import io
import threading
import time
from dataclasses import dataclass, field
from typing import BinaryIO, Callable, Iterable

from .constants import (
    DEFAULT_DRIFT_WINDOW_SECONDS,
    DEFAULT_IOT_MAX_SKIP,
    DEFAULT_MAX_POLICY_BYTES,
    ProfileID,
    SUITE_AUTH_TAG_LEN_MAP,
    SUITE_ENCAP_LEN_MAP,
    SUITE_PROFILE_MAP,
    SuiteID,
)
from .envelope import StrikaEnvelope, parse_envelope_stream
from .exceptions import (
    Gate1FramingError,
    Gate2FreshnessError,
    Gate3PolicyError,
    Gate4IntegrityError,
    Gate5DecryptionError,
)
from .kdf import (
    derive_device_keys,
    derive_hybrid_cek,
    derive_iot_message_keys,
    derive_legacy_cek,
    ratchet_iot_key,
)
from .primitives import (
    HybridKemKeyPair,
    HybridSignPublicKey,
    aes256_cbc_decrypt,
    aes256_gcm_decrypt,
    chacha20_poly1305_decrypt,
    hybrid_kem_decapsulate,
    hybrid_verify,
    slh_dsa_verify,
    verify_hmac_sha256,
)


class ReplayCache:
    """Thread-safe replay cache keyed by (sender_id, nonce) with TTL pruning."""

    def __init__(self, default_ttl_seconds: int = DEFAULT_DRIFT_WINDOW_SECONDS * 2) -> None:
        self._default_ttl = default_ttl_seconds
        self._entries: dict[tuple[str, bytes], float] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, exp in self._entries.items() if exp <= now]
        for k in expired:
            del self._entries[k]

    def contains(self, sender_id: str, nonce: bytes, *, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        with self._lock:
            self._prune_locked(ts)
            return (sender_id, nonce) in self._entries

    def commit(
        self,
        sender_id: str,
        nonce: bytes,
        *,
        now: float | None = None,
        ttl_seconds: int | None = None,
    ) -> None:
        """Record (sender_id, nonce) ONLY after Gate 4 integrity verification passes."""
        ts = time.time() if now is None else now
        ttl = self._default_ttl if ttl_seconds is None else ttl_seconds
        with self._lock:
            self._prune_locked(ts)
            self._entries[(sender_id, nonce)] = ts + max(ttl, 1)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


@dataclass(frozen=True, slots=True)
class SenderPolicy:
    """CMDB / DBoR policy authorizing suites and bounds for a Sender_ID."""

    sender_id: str
    allowed_suites: frozenset[int]
    allowed_epochs: frozenset[int] | None = None
    max_policy_bytes: int = DEFAULT_MAX_POLICY_BYTES
    drift_window_seconds: int | None = DEFAULT_DRIFT_WINDOW_SECONDS


class PolicyRegistry:
    """CMDB / policy lookup enforcing Gate 3 anti-downgrade controls."""

    def __init__(self, policies: Iterable[SenderPolicy] = ()) -> None:
        self._policies: dict[str, SenderPolicy] = {p.sender_id: p for p in policies}

    def register(self, policy: SenderPolicy) -> None:
        self._policies[policy.sender_id] = policy

    def get(self, sender_id: str) -> SenderPolicy | None:
        return self._policies.get(sender_id)


@dataclass
class IotRatchetReceiverState:
    """Receiver-side state for Profile 5 (0x0501) symmetric ratchet."""

    key_epoch: int
    current_key: bytes
    next_expected_counter: int = 1
    max_skip: int = DEFAULT_IOT_MAX_SKIP


@dataclass
class Gate4KeyStore:
    """Isolated Gate 4 authentication material (NEVER holds PAYLOAD_KEY or K_enc_dev)."""

    hmac_keys: dict[tuple[str, int], bytes] = field(default_factory=dict)
    hybrid_sign_pubkeys: dict[str, HybridSignPublicKey] = field(default_factory=dict)
    slh_dsa_pubkeys: dict[str, bytes] = field(default_factory=dict)
    iot_states: dict[str, IotRatchetReceiverState] = field(default_factory=dict)

    def register_hmac_key(self, sender_id: str, key_epoch: int, k_mac_dev: bytes) -> None:
        self.hmac_keys[(sender_id, key_epoch)] = k_mac_dev

    def register_hmac_from_master(self, k_master: bytes, key_epoch: int, sender_id: str) -> None:
        """Server-side helper: derives and registers ONLY K_mac_dev in Gate 4."""
        k_mac_dev, _ = derive_device_keys(k_master=k_master, key_epoch=key_epoch, sender_id=sender_id)
        self.hmac_keys[(sender_id, key_epoch)] = k_mac_dev

    def register_hybrid_sign_pubkey(self, sender_id: str, pubkey: HybridSignPublicKey) -> None:
        self.hybrid_sign_pubkeys[sender_id] = pubkey

    def register_slh_dsa_pubkey(self, sender_id: str, pubkey: bytes) -> None:
        self.slh_dsa_pubkeys[sender_id] = pubkey

    def register_iot_device(
        self,
        sender_id: str,
        key_epoch: int,
        k_dev: bytes,
        *,
        next_expected_counter: int = 1,
        max_skip: int = DEFAULT_IOT_MAX_SKIP,
    ) -> None:
        self.iot_states[sender_id] = IotRatchetReceiverState(
            key_epoch=key_epoch,
            current_key=bytes(k_dev),
            next_expected_counter=next_expected_counter,
            max_skip=max_skip,
        )


@dataclass(frozen=True, slots=True)
class Gate5Context:
    """Authenticated handoff passed from Gate 4 to isolated Gate 5 worker."""

    envelope: StrikaEnvelope
    iot_cek: bytes | None = None


class IsolatedDecryptionWorker:
    """Gate 5 isolated decryption worker holding PAYLOAD_KEY / K_enc_dev exclusively.

    Tracks `invocations` so security tests can assert Gate 5 was NEVER called
    when Gates 1-4 reject an envelope.
    """

    def __init__(
        self,
        *,
        hybrid_kem_keys: dict[int, HybridKemKeyPair] | None = None,
        legacy_enc_keys: dict[tuple[str, int], bytes] | None = None,
        inner_validator: Callable[[StrikaEnvelope, bytes], None] | None = None,
    ) -> None:
        self._hybrid_kem_keys: dict[int, HybridKemKeyPair] = dict(hybrid_kem_keys or {})
        self._legacy_enc_keys: dict[tuple[str, int], bytes] = dict(legacy_enc_keys or {})
        self._inner_validator = inner_validator
        self.invocations: int = 0

    def register_hybrid_kem_key(self, key_epoch: int, keypair: HybridKemKeyPair) -> None:
        self._hybrid_kem_keys[key_epoch] = keypair

    def register_legacy_enc_key(self, sender_id: str, key_epoch: int, k_enc_dev: bytes) -> None:
        self._legacy_enc_keys[(sender_id, key_epoch)] = k_enc_dev

    def register_legacy_enc_from_master(self, k_master: bytes, key_epoch: int, sender_id: str) -> None:
        """Server-side helper: derives and registers ONLY K_enc_dev in Gate 5."""
        _, k_enc_dev = derive_device_keys(k_master=k_master, key_epoch=key_epoch, sender_id=sender_id)
        self._legacy_enc_keys[(sender_id, key_epoch)] = k_enc_dev

    def decrypt(self, ctx: Gate5Context) -> bytes:
        """Execute Gate 5 decryption on an already-authenticated envelope."""
        self.invocations += 1
        env = ctx.envelope
        h = env.header
        suite = h.suite_id

        if suite in (SuiteID.WAN_HYBRID, SuiteID.ONE_HPKE, SuiteID.ONE_HASH):
            kp = self._hybrid_kem_keys.get(h.key_epoch)
            if kp is None:
                raise Gate5DecryptionError(f"No PAYLOAD_KEY registered for Key_Epoch {h.key_epoch}")
            ss_classical, ss_pq = hybrid_kem_decapsulate(kp, h.encap_block)
            cek = derive_hybrid_cek(
                ss_classical=ss_classical,
                ss_pq=ss_pq,
                pk_classical=kp.public_key.x25519_pk,
                pk_pq=kp.public_key.mlkem1024_pk,
                hdr_bytes=env.hdr_bytes,
                suite_id=suite,
            )
            plaintext = aes256_gcm_decrypt(cek, env.encrypted_payload, env.hdr_bytes)
        elif suite == SuiteID.WAN_LEGACY:
            k_enc_dev = self._legacy_enc_keys.get((h.sender_id, h.key_epoch))
            if k_enc_dev is None:
                raise Gate5DecryptionError(
                    f"No K_enc_dev registered for ({h.sender_id!r}, epoch={h.key_epoch})"
                )
            cek = derive_legacy_cek(
                k_enc_dev=k_enc_dev,
                r_eph=h.encap_block,
                hdr_bytes=env.hdr_bytes,
                suite_id=suite,
            )
            plaintext = aes256_cbc_decrypt(cek, env.encrypted_payload)
        elif suite == SuiteID.IOT_SYM:
            if ctx.iot_cek is None:
                raise Gate5DecryptionError("Missing per-message IoT CEK from authenticated ratchet step")
            plaintext = chacha20_poly1305_decrypt(ctx.iot_cek, env.encrypted_payload, env.hdr_bytes)
        else:
            raise Gate5DecryptionError(f"Suite 0x{suite:04x} decryption is not implemented in Gate 5 worker")

        if self._inner_validator is not None:
            try:
                self._inner_validator(env, plaintext)
            except Gate5DecryptionError:
                raise
            except Exception as exc:
                raise Gate5DecryptionError(f"Inner payload validation failed: {exc}") from exc

        return plaintext


@dataclass(frozen=True, slots=True)
class VerifiedResult:
    """Output of a complete 5-Gate verification and isolated decryption."""

    envelope: StrikaEnvelope
    plaintext: bytes


class FiveGateVerifier:
    """Enforces the mandatory sequential 5-Gate Verification State Machine."""

    def __init__(
        self,
        *,
        policy_registry: PolicyRegistry,
        gate4_keys: Gate4KeyStore,
        decryption_worker: IsolatedDecryptionWorker,
        replay_cache: ReplayCache | None = None,
        global_max_policy_bytes: int = DEFAULT_MAX_POLICY_BYTES,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.policy_registry = policy_registry
        self.gate4_keys = gate4_keys
        self.decryption_worker = decryption_worker
        self.replay_cache = replay_cache if replay_cache is not None else ReplayCache()
        self.global_max_policy_bytes = global_max_policy_bytes
        self._clock = clock if clock is not None else time.time

    def verify_and_decrypt_stream(self, stream: BinaryIO) -> VerifiedResult:
        """Execute Gates 1 -> 2 -> 3 -> 4 -> 5 on a binary stream."""
        # Gate 1: Framing & Resource Cap BEFORE buffering payload
        envelope = parse_envelope_stream(stream, max_policy_bytes=self.global_max_policy_bytes)
        return self.verify_and_decrypt_envelope(envelope)

    def verify_and_decrypt(self, raw: bytes | bytearray | memoryview) -> VerifiedResult:
        """Execute Gates 1 -> 2 -> 3 -> 4 -> 5 on raw binary envelope bytes."""
        return self.verify_and_decrypt_stream(io.BytesIO(raw))

    def verify_and_decrypt_envelope(self, envelope: StrikaEnvelope) -> VerifiedResult:
        """Execute Gates 1 (re-check cap) -> 2 -> 3 -> 4 -> 5 on a parsed StrikaEnvelope."""
        now = self._clock()
        h = envelope.header

        # Gate 1: Enforce global cap even when caller supplied a pre-constructed envelope (e.g. HTTP)
        if len(envelope.encrypted_payload) > self.global_max_policy_bytes:
            raise Gate1FramingError(
                f"Payload_Len {len(envelope.encrypted_payload)} exceeds global MAX_POLICY_BYTES "
                f"({self.global_max_policy_bytes})"
            )

        # Look up sender policy (used for per-sender drift window in Gate 2 and authorization in Gate 3)
        policy = self.policy_registry.get(h.sender_id)
        if policy is not None and len(envelope.encrypted_payload) > policy.max_policy_bytes:
            raise Gate1FramingError(
                f"Payload_Len {len(envelope.encrypted_payload)} exceeds sender policy cap "
                f"({policy.max_policy_bytes})"
            )

        # Gate 2: Freshness & Replay Check (DO NOT write to replay cache here!)
        self._gate2_freshness_and_replay(envelope, policy, now)

        # Gate 3: Policy & Downgrade Enforcement
        self._gate3_policy_and_downgrade(envelope, policy)

        # Gate 4: Pre-Decryption Integrity (constant-time MAC or PQ/hybrid signature)
        iot_commit, iot_cek = self._gate4_pre_decryption_integrity(envelope)

        # Commit replay cache / IoT ratchet state ONLY AFTER Gate 4 passes!
        if h.profile_id == ProfileID.IOT:
            assert iot_commit is not None
            state, new_key, next_counter = iot_commit
            state.current_key = new_key
            state.next_expected_counter = next_counter
        else:
            ttl = (
                policy.drift_window_seconds * 2
                if (policy is not None and policy.drift_window_seconds is not None)
                else DEFAULT_DRIFT_WINDOW_SECONDS * 2
            )
            self.replay_cache.commit(h.sender_id, h.nonce, now=now, ttl_seconds=ttl)

        # Gate 5: Isolated Decryption
        plaintext = self.decryption_worker.decrypt(Gate5Context(envelope=envelope, iot_cek=iot_cek))
        return VerifiedResult(envelope=envelope, plaintext=plaintext)

    def _gate2_freshness_and_replay(
        self,
        envelope: StrikaEnvelope,
        policy: SenderPolicy | None,
        now: float,
    ) -> None:
        h = envelope.header
        if h.profile_id == ProfileID.IOT or h.sender_id in self.gate4_keys.iot_states:
            state = self.gate4_keys.iot_states.get(h.sender_id)
            if state is None:
                raise Gate2FreshnessError(f"Unknown IoT device state for Sender_ID {h.sender_id!r}")
            counter = h.timestamp_or_counter
            if counter < state.next_expected_counter:
                raise Gate2FreshnessError(
                    f"IoT counter replay/rollback: got {counter}, expected >= {state.next_expected_counter}"
                )
            if counter > state.next_expected_counter + state.max_skip:
                raise Gate2FreshnessError(
                    f"IoT counter jump {counter - state.next_expected_counter} exceeds MAX_SKIP ({state.max_skip})"
                )
            return

        # Online / store-and-forward timestamp drift validation
        if h.profile_id in (ProfileID.ONE, ProfileID.ARC):
            drift_window = policy.drift_window_seconds if policy is not None else None
        else:
            drift_window = (
                policy.drift_window_seconds if policy is not None else DEFAULT_DRIFT_WINDOW_SECONDS
            )

        if drift_window is not None:
            delta = abs(now - float(h.timestamp_or_counter))
            if delta > drift_window:
                raise Gate2FreshnessError(
                    f"Timestamp drift {delta:.1f}s exceeds DRIFT_WINDOW (±{drift_window}s)"
                )

        if self.replay_cache.contains(h.sender_id, h.nonce, now=now):
            raise Gate2FreshnessError(
                f"Replay detected for Sender_ID={h.sender_id!r}, Nonce={h.nonce.hex()}"
            )

    def _gate3_policy_and_downgrade(
        self,
        envelope: StrikaEnvelope,
        policy: SenderPolicy | None,
    ) -> None:
        h = envelope.header

        if h.suite_id not in SUITE_PROFILE_MAP:
            raise Gate3PolicyError(f"Unregistered Suite_ID: 0x{h.suite_id:04x}")

        expected_profile = SUITE_PROFILE_MAP[h.suite_id]
        if h.profile_id != expected_profile:
            raise Gate3PolicyError(
                f"Profile/Suite mismatch: Profile_ID 0x{h.profile_id:02x} does not match "
                f"Suite_ID 0x{h.suite_id:04x} (expected Profile_ID 0x{expected_profile:02x})"
            )

        expected_encap_len = SUITE_ENCAP_LEN_MAP.get(h.suite_id)
        if expected_encap_len is not None and len(h.encap_block) != expected_encap_len:
            raise Gate3PolicyError(
                f"Invalid Encap_Len for Suite 0x{h.suite_id:04x}: expected {expected_encap_len}, "
                f"got {len(h.encap_block)}"
            )

        expected_tag_len = SUITE_AUTH_TAG_LEN_MAP.get(h.suite_id)
        if expected_tag_len is not None and len(envelope.auth_tag) != expected_tag_len:
            raise Gate3PolicyError(
                f"Invalid Auth_Tag_Len for Suite 0x{h.suite_id:04x}: expected {expected_tag_len}, "
                f"got {len(envelope.auth_tag)}"
            )

        if policy is None:
            raise Gate3PolicyError(f"No policy registered for Sender_ID {h.sender_id!r}")

        if h.suite_id not in policy.allowed_suites:
            raise Gate3PolicyError(
                f"Suite 0x{h.suite_id:04x} is NOT authorized for Sender_ID {h.sender_id!r} "
                f"(possible algorithm downgrade)"
            )

        if policy.allowed_epochs is not None and h.key_epoch not in policy.allowed_epochs:
            raise Gate3PolicyError(
                f"Key_Epoch {h.key_epoch} is NOT authorized for Sender_ID {h.sender_id!r}"
            )

    def _gate4_pre_decryption_integrity(
        self,
        envelope: StrikaEnvelope,
    ) -> tuple[tuple[IotRatchetReceiverState, bytes, int] | None, bytes | None]:
        h = envelope.header
        m = envelope.outer_auth_input()
        suite = h.suite_id

        if suite in (SuiteID.WAN_HYBRID, SuiteID.WAN_LEGACY):
            k_mac = self.gate4_keys.hmac_keys.get((h.sender_id, h.key_epoch))
            if k_mac is None:
                raise Gate4IntegrityError(
                    f"No K_mac_dev registered for ({h.sender_id!r}, epoch={h.key_epoch})"
                )
            verify_hmac_sha256(k_mac, m, envelope.auth_tag)
            return None, None

        if suite == SuiteID.ONE_HPKE:
            pk = self.gate4_keys.hybrid_sign_pubkeys.get(h.sender_id)
            if pk is None:
                raise Gate4IntegrityError(
                    f"No Ed25519+ML-DSA-87 public key registered for {h.sender_id!r}"
                )
            hybrid_verify(pk, m, envelope.auth_tag)
            return None, None

        if suite == SuiteID.ONE_HASH:
            pk = self.gate4_keys.slh_dsa_pubkeys.get(h.sender_id)
            if pk is None:
                raise Gate4IntegrityError(
                    f"No SLH-DSA-SHA2-256s public key registered for {h.sender_id!r}"
                )
            slh_dsa_verify(pk, m, envelope.auth_tag)
            return None, None

        if suite == SuiteID.IOT_SYM:
            state = self.gate4_keys.iot_states.get(h.sender_id)
            if state is None:
                raise Gate4IntegrityError(f"No IoT state registered for {h.sender_id!r}")
            if h.key_epoch != state.key_epoch:
                raise Gate4IntegrityError(
                    f"IoT Key_Epoch mismatch: got {h.key_epoch}, expected {state.key_epoch}"
                )
            # Advance a temporary candidate key (never mutating persistent state before MAC passes)
            candidate_key = state.current_key
            for skipped_ctr in range(state.next_expected_counter, h.timestamp_or_counter):
                candidate_key = ratchet_iot_key(candidate_key, skipped_ctr)

            cek_n, k_mac_n = derive_iot_message_keys(
                k_n=candidate_key,
                hdr_bytes=envelope.hdr_bytes,
                suite_id=suite,
            )
            verify_hmac_sha256(k_mac_n, m, envelope.auth_tag)
            next_key = ratchet_iot_key(candidate_key, h.timestamp_or_counter)
            return (state, next_key, h.timestamp_or_counter + 1), cek_n

        raise Gate4IntegrityError(f"Unsupported Gate 4 verifier for Suite 0x{suite:04x}")
