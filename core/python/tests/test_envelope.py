"""Unit tests for canonical STRIKA-1.0 binary framing and HTTP header mapping."""

from __future__ import annotations

import io
import struct
import pytest

from strika import (
    Gate1FramingError,
    MAGIC,
    ProfileID,
    StrikaEnvelope,
    StrikaHeader,
    SuiteID,
    VERSION,
    compute_outer_auth_input,
    envelope_to_http_headers,
    http_headers_to_envelope,
    load_suite_registry,
    parse_envelope,
    parse_envelope_stream,
    serialize_envelope,
)


def test_suite_registry_consistency() -> None:
    reg = load_suite_registry()
    assert reg["specification"] == "STRIKA-1.0"
    assert reg["magic"] == "STRK"
    assert reg["security_floor_pq_bits"] >= 128
    assert set(reg["suites"].keys()) == {
        "0x0101",
        "0x0102",
        "0x0201",
        "0x0301",
        "0x0401",
        "0x0402",
        "0x0501",
        "0x0601",
    }


def test_binary_envelope_roundtrip_big_endian() -> None:
    nonce = bytes(range(16))
    encap = b"\xaa" * 32
    payload = b"\xbb" * 48
    auth_tag = b"\xcc" * 32

    hdr = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_LEGACY,
        key_epoch=7,
        timestamp_or_counter=1796745600,
        nonce=nonce,
        sender_id="hpux-db-01.corp.internal",
        encap_block=encap,
    )
    raw = serialize_envelope(hdr, payload, auth_tag)

    # Check exact big-endian wire offsets
    assert raw[0:4] == MAGIC
    assert raw[4] == VERSION
    assert raw[5] == 0x01
    assert struct.unpack(">H", raw[6:8])[0] == 0x0102
    assert struct.unpack(">I", raw[8:12])[0] == 7
    assert struct.unpack(">Q", raw[12:20])[0] == 1796745600
    assert raw[20:36] == nonce

    parsed = parse_envelope(raw)
    assert parsed.header == hdr
    assert parsed.hdr_bytes == hdr.to_bytes()
    assert parsed.encrypted_payload == payload
    assert parsed.auth_tag == auth_tag
    assert parsed.to_bytes() == raw
    assert len(parsed.outer_auth_input()) == len(parsed.hdr_bytes) + 32


def test_http_header_mapping_roundtrip() -> None:
    hdr = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_LEGACY,
        key_epoch=42,
        timestamp_or_counter=1796745600,
        nonce=b"\x11" * 16,
        sender_id="aix-erp-02",
        encap_block=b"\x22" * 32,
    )
    env = StrikaEnvelope(
        header=hdr,
        hdr_bytes=hdr.to_bytes(),
        encrypted_payload=b"\x33" * 64,
        auth_tag=b"\x44" * 32,
    )
    headers, body = envelope_to_http_headers(env)
    assert headers["X-STRIKA-Version"] == "1"
    assert headers["X-STRIKA-Profile"] == "1"
    assert headers["X-STRIKA-Suite"] == "0x0102"
    assert headers["X-STRIKA-Epoch"] == "42"
    assert headers["X-STRIKA-Sender"] == "aix-erp-02"
    assert body == env.encrypted_payload

    rebuilt = http_headers_to_envelope(headers, body)
    assert rebuilt.to_bytes() == env.to_bytes()
    assert rebuilt.outer_auth_input() == compute_outer_auth_input(env.hdr_bytes, env.encrypted_payload)


def test_gate1_rejects_oversized_payload_before_buffering() -> None:
    hdr = StrikaHeader(
        profile_id=ProfileID.WAN,
        suite_id=SuiteID.WAN_LEGACY,
        key_epoch=1,
        timestamp_or_counter=1796745600,
        nonce=b"\x00" * 16,
        sender_id="oversize-host",
        encap_block=b"\x01" * 32,
    )
    hdr_bytes = hdr.to_bytes()
    declared_huge_len = 50_000_000  # 50 MB claimed in header
    # Only provide header + Payload_Len; a stream reader that tries to buffer payload would fail or read huge bytes
    class GuardedStream(io.BytesIO):
        def read(self, size: int = -1) -> bytes:
            if size > 1024:
                raise AssertionError(f"Gate 1 attempted to buffer {size} bytes before cap check!")
            return super().read(size)

    stream = GuardedStream(hdr_bytes + struct.pack(">I", declared_huge_len))
    with pytest.raises(Gate1FramingError, match="MAX_POLICY_BYTES"):
        parse_envelope_stream(stream, max_policy_bytes=4096)


def test_gate1_rejects_bad_magic_version_trailing() -> None:
    hdr = StrikaHeader(
        profile_id=ProfileID.IOT,
        suite_id=SuiteID.IOT_SYM,
        key_epoch=1,
        timestamp_or_counter=1,
        nonce=b"\x99" * 16,
        sender_id="esp32-01",
        encap_block=b"",
    )
    raw = serialize_envelope(hdr, b"\x00" * 28, b"\x11" * 32)

    with pytest.raises(Gate1FramingError, match="Magic"):
        parse_envelope(b"XXXX" + raw[4:])

    with pytest.raises(Gate1FramingError, match="Version"):
        parse_envelope(raw[:4] + b"\x02" + raw[5:])

    with pytest.raises(Gate1FramingError, match="trailing"):
        parse_envelope(raw + b"\x00")
