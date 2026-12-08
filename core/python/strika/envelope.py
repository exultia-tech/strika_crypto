"""Canonical big-endian STRIKA-1.0 binary envelope and HTTP header mapping."""

from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass
from typing import BinaryIO, Mapping

from .constants import (
    DEFAULT_MAX_POLICY_BYTES,
    FIXED_HEADER_PREFIX_LEN,
    MAGIC,
    MAX_SENDER_ID_LEN,
    NONCE_LEN,
    ProfileID,
    VERSION,
)
from .exceptions import Gate1FramingError

_FIXED_PREFIX_STRUCT = struct.Struct(">4sBBHIQ16s")  # 36 bytes
_U16_STRUCT = struct.Struct(">H")
_U32_STRUCT = struct.Struct(">I")


@dataclass(frozen=True, slots=True)
class StrikaHeader:
    """Canonical STRIKA-1.0 authenticated header (HDR)."""

    profile_id: int
    suite_id: int
    key_epoch: int
    timestamp_or_counter: int
    nonce: bytes
    sender_id: str
    encap_block: bytes = b""
    version: int = VERSION
    magic: bytes = MAGIC

    def validate_fields(self) -> bytes:
        """Validate field types and bounds; return UTF-8 encoded sender_id."""
        if self.magic != MAGIC:
            raise Gate1FramingError(f"Invalid magic: expected {MAGIC!r}, got {self.magic!r}")
        if self.version != VERSION:
            raise Gate1FramingError(f"Unsupported version: expected {VERSION:#04x}, got {self.version:#04x}")
        try:
            ProfileID(self.profile_id)
        except ValueError as exc:
            raise Gate1FramingError(f"Invalid Profile_ID: {self.profile_id:#04x}") from exc
        if not (0 <= self.suite_id <= 0xFFFF):
            raise Gate1FramingError(f"Suite_ID out of u16 range: {self.suite_id}")
        if not (0 <= self.key_epoch <= 0xFFFFFFFF):
            raise Gate1FramingError(f"Key_Epoch out of u32 range: {self.key_epoch}")
        if not (0 <= self.timestamp_or_counter <= 0xFFFFFFFFFFFFFFFF):
            raise Gate1FramingError(f"Timestamp/Counter out of u64 range: {self.timestamp_or_counter}")
        if not isinstance(self.nonce, (bytes, bytearray)) or len(self.nonce) != NONCE_LEN:
            raise Gate1FramingError(f"Nonce must be exactly {NONCE_LEN} bytes")
        if not isinstance(self.sender_id, str) or not self.sender_id:
            raise Gate1FramingError("Sender_ID must be a non-empty UTF-8 string")
        if "\x00" in self.sender_id:
            raise Gate1FramingError("Sender_ID must not contain NUL bytes")
        sender_bytes = self.sender_id.encode("utf-8")
        if not (1 <= len(sender_bytes) <= MAX_SENDER_ID_LEN):
            raise Gate1FramingError(
                f"Sender_ID UTF-8 byte length {len(sender_bytes)} exceeds limit {MAX_SENDER_ID_LEN}"
            )
        if not isinstance(self.encap_block, (bytes, bytearray)) or len(self.encap_block) > 0xFFFF:
            raise Gate1FramingError("Encap_Block must be bytes with length <= 65535")
        return sender_bytes

    def to_bytes(self) -> bytes:
        """Serialize canonical HDR (Magic through Encap_Block)."""
        sender_bytes = self.validate_fields()
        return b"".join(
            [
                _FIXED_PREFIX_STRUCT.pack(
                    self.magic,
                    self.version,
                    self.profile_id,
                    self.suite_id,
                    self.key_epoch,
                    self.timestamp_or_counter,
                    bytes(self.nonce),
                ),
                _U16_STRUCT.pack(len(sender_bytes)),
                sender_bytes,
                _U16_STRUCT.pack(len(self.encap_block)),
                bytes(self.encap_block),
            ]
        )


@dataclass(frozen=True, slots=True)
class StrikaEnvelope:
    """Parsed canonical STRIKA-1.0 wire envelope."""

    header: StrikaHeader
    hdr_bytes: bytes
    encrypted_payload: bytes
    auth_tag: bytes

    def to_bytes(self) -> bytes:
        """Serialize complete canonical binary envelope."""
        return serialize_envelope(self.header, self.encrypted_payload, self.auth_tag)

    def outer_auth_input(self) -> bytes:
        """Compute canonical M = HDR || SHA256(Encrypted_Payload)."""
        return compute_outer_auth_input(self.hdr_bytes, self.encrypted_payload)


def compute_outer_auth_input(hdr_bytes: bytes, encrypted_payload: bytes) -> bytes:
    """Compute M = HDR || SHA256(Encrypted_Payload) per STRIKA-1.0 Section 3.3."""
    return hdr_bytes + hashlib.sha256(encrypted_payload).digest()


def serialize_envelope(
    header: StrikaHeader,
    encrypted_payload: bytes,
    auth_tag: bytes,
) -> bytes:
    """Serialize a STRIKA-1.0 binary envelope in big-endian wire format."""
    hdr_bytes = header.to_bytes()
    if len(encrypted_payload) > 0xFFFFFFFF:
        raise Gate1FramingError("Encrypted_Payload exceeds u32 length limit")
    if len(auth_tag) > 0xFFFF:
        raise Gate1FramingError("Auth_Tag exceeds u16 length limit")
    return b"".join(
        [
            hdr_bytes,
            _U32_STRUCT.pack(len(encrypted_payload)),
            encrypted_payload,
            _U16_STRUCT.pack(len(auth_tag)),
            auth_tag,
        ]
    )


def _read_exact(stream: BinaryIO, n: int, field_name: str) -> bytes:
    data = stream.read(n)
    if len(data) != n:
        raise Gate1FramingError(f"Truncated {field_name}: expected {n} bytes, got {len(data)}")
    return data


def parse_envelope_stream(
    stream: BinaryIO,
    *,
    max_policy_bytes: int = DEFAULT_MAX_POLICY_BYTES,
) -> StrikaEnvelope:
    """Parse a STRIKA-1.0 binary envelope from a stream with strict Gate 1 bounds.

    Enforces Magic, Version, Profile_ID, and Payload_Len <= max_policy_bytes
    BEFORE reading Encrypted_Payload from the underlying stream.
    """
    if max_policy_bytes < 0:
        raise Gate1FramingError("max_policy_bytes must be non-negative")

    prefix = _read_exact(stream, FIXED_HEADER_PREFIX_LEN, "fixed header prefix")
    magic, version, profile_id, suite_id, key_epoch, ts_ctr, nonce = _FIXED_PREFIX_STRUCT.unpack(prefix)

    if magic != MAGIC:
        raise Gate1FramingError(f"Invalid Magic: expected {MAGIC!r}, got {magic!r}")
    if version != VERSION:
        raise Gate1FramingError(f"Unsupported Version: expected {VERSION:#04x}, got {version:#04x}")
    try:
        ProfileID(profile_id)
    except ValueError as exc:
        raise Gate1FramingError(f"Invalid Profile_ID: {profile_id:#04x}") from exc

    sender_len_bytes = _read_exact(stream, 2, "Sender_ID_Len")
    (sender_len,) = _U16_STRUCT.unpack(sender_len_bytes)
    if sender_len == 0 or sender_len > MAX_SENDER_ID_LEN:
        raise Gate1FramingError(f"Invalid Sender_ID_Len: {sender_len}")
    sender_raw = _read_exact(stream, sender_len, "Sender_ID")
    try:
        sender_id = sender_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Gate1FramingError("Sender_ID is not valid UTF-8") from exc
    if "\x00" in sender_id:
        raise Gate1FramingError("Sender_ID must not contain NUL bytes")

    encap_len_bytes = _read_exact(stream, 2, "Encap_Len")
    (encap_len,) = _U16_STRUCT.unpack(encap_len_bytes)
    encap_block = _read_exact(stream, encap_len, "Encap_Block") if encap_len else b""

    hdr_bytes = b"".join([prefix, sender_len_bytes, sender_raw, encap_len_bytes, encap_block])

    payload_len_bytes = _read_exact(stream, 4, "Payload_Len")
    (payload_len,) = _U32_STRUCT.unpack(payload_len_bytes)
    if payload_len > max_policy_bytes:
        raise Gate1FramingError(
            f"Payload_Len {payload_len} exceeds MAX_POLICY_BYTES ({max_policy_bytes})"
        )

    encrypted_payload = _read_exact(stream, payload_len, "Encrypted_Payload") if payload_len else b""

    auth_tag_len_bytes = _read_exact(stream, 2, "Auth_Tag_Len")
    (auth_tag_len,) = _U16_STRUCT.unpack(auth_tag_len_bytes)
    auth_tag = _read_exact(stream, auth_tag_len, "Auth_Tag") if auth_tag_len else b""

    trailing = stream.read(1)
    if trailing:
        raise Gate1FramingError("Envelope contains unexpected trailing bytes after Auth_Tag")

    header = StrikaHeader(
        profile_id=profile_id,
        suite_id=suite_id,
        key_epoch=key_epoch,
        timestamp_or_counter=ts_ctr,
        nonce=nonce,
        sender_id=sender_id,
        encap_block=encap_block,
        version=version,
        magic=magic,
    )
    return StrikaEnvelope(
        header=header,
        hdr_bytes=hdr_bytes,
        encrypted_payload=encrypted_payload,
        auth_tag=auth_tag,
    )


def parse_envelope(
    raw: bytes | bytearray | memoryview,
    *,
    max_policy_bytes: int = DEFAULT_MAX_POLICY_BYTES,
) -> StrikaEnvelope:
    """Parse a STRIKA-1.0 binary envelope from a byte buffer."""
    return parse_envelope_stream(io.BytesIO(raw), max_policy_bytes=max_policy_bytes)


def envelope_to_http_headers(envelope: StrikaEnvelope) -> tuple[dict[str, str], bytes]:
    """Map a STRIKA-1.0 envelope 1:1 to REST X-STRIKA-* headers + raw body."""
    h = envelope.header
    headers = {
        "Content-Type": "application/octet-stream",
        "X-STRIKA-Version": str(h.version),
        "X-STRIKA-Profile": str(h.profile_id),
        "X-STRIKA-Suite": f"0x{h.suite_id:04x}",
        "X-STRIKA-Epoch": str(h.key_epoch),
        "X-STRIKA-Sender": h.sender_id,
        "X-STRIKA-Timestamp": str(h.timestamp_or_counter),
        "X-STRIKA-Nonce": h.nonce.hex(),
        "X-STRIKA-Signature": envelope.auth_tag.hex(),
    }
    if h.encap_block:
        headers["X-STRIKA-Encap"] = h.encap_block.hex()
    return headers, envelope.encrypted_payload


def http_headers_to_envelope(
    headers: Mapping[str, str],
    body: bytes,
    *,
    max_policy_bytes: int = DEFAULT_MAX_POLICY_BYTES,
) -> StrikaEnvelope:
    """Reconstruct a canonical STRIKA-1.0 envelope from HTTP X-STRIKA-* headers and body."""
    if len(body) > max_policy_bytes:
        raise Gate1FramingError(
            f"HTTP body length {len(body)} exceeds MAX_POLICY_BYTES ({max_policy_bytes})"
        )
    ci = {k.lower(): v.strip() for k, v in headers.items()}

    def _req(name: str) -> str:
        val = ci.get(name.lower())
        if val is None or val == "":
            raise Gate1FramingError(f"Missing required HTTP header: {name}")
        return val

    try:
        version = int(_req("X-STRIKA-Version"), 10)
        profile_id = int(_req("X-STRIKA-Profile"), 10)
        suite_str = _req("X-STRIKA-Suite")
        suite_id = int(suite_str, 16) if suite_str.lower().startswith("0x") else int(suite_str, 10)
        key_epoch = int(_req("X-STRIKA-Epoch"), 10)
        ts_ctr = int(_req("X-STRIKA-Timestamp"), 10)
        nonce = bytes.fromhex(_req("X-STRIKA-Nonce"))
        sender_id = _req("X-STRIKA-Sender")
        encap_hex = ci.get("x-strika-encap", "")
        encap_block = bytes.fromhex(encap_hex) if encap_hex else b""
        auth_tag = bytes.fromhex(_req("X-STRIKA-Signature"))
    except ValueError as exc:
        raise Gate1FramingError(f"Malformed X-STRIKA-* HTTP header: {exc}") from exc

    header = StrikaHeader(
        profile_id=profile_id,
        suite_id=suite_id,
        key_epoch=key_epoch,
        timestamp_or_counter=ts_ctr,
        nonce=nonce,
        sender_id=sender_id,
        encap_block=encap_block,
        version=version,
    )
    hdr_bytes = header.to_bytes()
    return StrikaEnvelope(
        header=header,
        hdr_bytes=hdr_bytes,
        encrypted_payload=body,
        auth_tag=auth_tag,
    )
