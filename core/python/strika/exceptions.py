"""Gate-specific exception hierarchy for STRIKA-1.0."""

from __future__ import annotations


class StrikaError(Exception):
    """Base error for all STRIKA-1.0 failures."""

    gate: int | None = None


class Gate1FramingError(StrikaError):
    """Gate 1 failure: invalid magic, version, framing, or payload cap exceeded."""

    gate = 1


class Gate2FreshnessError(StrikaError):
    """Gate 2 failure: timestamp outside drift window, replay detected, or counter rollback."""

    gate = 2


class Gate3PolicyError(StrikaError):
    """Gate 3 failure: unregistered suite, profile mismatch, or unauthorized downgrade."""

    gate = 3


class Gate4IntegrityError(StrikaError):
    """Gate 4 failure: invalid Auth_Tag MAC or detached PQ/hybrid signature."""

    gate = 4


class Gate5DecryptionError(StrikaError):
    """Gate 5 failure: isolated payload decryption or inner bounds failure."""

    gate = 5


class KeyDerivationError(StrikaError):
    """Invalid input parameters for STRIKA-KDF or key schedule derivation."""
