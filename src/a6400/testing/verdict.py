"""Read-only verification verdicts, binary SHA-256 pins, and reboot/uptime checks.

Standard-library only so CI and offline tests can run without emulation packages.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Mapping, Sequence


class VerdictLevel(str, Enum):
    """Canonical binary or diagnostic verdict levels."""

    READY = "READY"
    NOT_READY = "NOT_READY"
    CONFIRMED = "CONFIRMED"
    NOT_MATCHING = "NOT_MATCHING"
    UNVERIFIED = "UNVERIFIED"


@dataclass(frozen=True)
class ReadOnlyVerdict:
    """Result of a non-destructive read-only check."""

    level: VerdictLevel
    target: str
    summary: str
    checks: Mapping[str, str] = field(default_factory=dict)

    @property
    def is_ready(self) -> bool:
        return self.level in (VerdictLevel.READY, VerdictLevel.CONFIRMED)


@dataclass(frozen=True)
class BinaryPin:
    """SHA-256 and optional size bounds for a binary helper or firmware image."""

    name: str
    sha256: str
    min_size: int = 1
    max_size: int | None = None

    def __post_init__(self) -> None:
        if len(self.sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in self.sha256):
            raise ValueError(f"BinaryPin {self.name!r} requires a 64-char hex SHA-256")
        if self.min_size < 0:
            raise ValueError(f"BinaryPin {self.name!r} min_size must be non-negative")
        if self.max_size is not None and self.max_size < self.min_size:
            raise ValueError(f"BinaryPin {self.name!r} max_size < min_size")

    def verify_bytes(self, data: bytes) -> tuple[bool, str]:
        """Verify raw bytes against size bounds and SHA-256 (fail-closed)."""
        size = len(data)
        if size < self.min_size:
            return False, f"{self.name}: size {size} < min_size {self.min_size}"
        if self.max_size is not None and size > self.max_size:
            return False, f"{self.name}: size {size} > max_size {self.max_size}"
        digest = hashlib.sha256(data).hexdigest().lower()
        expected = self.sha256.lower()
        if digest != expected:
            return False, f"{self.name}: sha256 {digest[:16]}... != expected {expected[:16]}..."
        return True, f"{self.name}: sha256={digest[:16]}... size={size} OK"

    def verify_path(self, path: Path) -> tuple[bool, str]:
        """Verify a file on disk against this pin (fail-closed if missing)."""
        if not path.is_file():
            return False, f"{self.name}: missing file {path}"
        return self.verify_bytes(path.read_bytes())


def check_uptime_monotonic(before_sec: float, after_sec: float) -> tuple[bool, str]:
    """Verify camera uptime increased across a probe (detects silent warm reboots)."""
    if before_sec < 0 or after_sec < 0:
        return False, f"negative uptime reading: before={before_sec}, after={after_sec}"
    if after_sec < before_sec:
        return False, f"uptime regressed ({before_sec:.3f}s -> {after_sec:.3f}s): silent reboot suspected"
    return True, f"uptime monotonic ({before_sec:.3f}s -> {after_sec:.3f}s)"


def check_rbuf_header(data: bytes, expected_magic: bytes = b"RBUF") -> tuple[bool, str]:
    """Check whether a captured kernel/core log buffer starts with its expected ring header."""
    if len(data) < len(expected_magic):
        return False, f"log buffer too short ({len(data)} bytes)"
    actual = data[: len(expected_magic)]
    if actual != expected_magic:
        return False, f"unexpected ring header {actual!r} != {expected_magic!r}"
    return True, f"ring header {expected_magic!r} OK ({len(data)} bytes)"


def verify_all_pins(items: Sequence[tuple[BinaryPin, bytes]]) -> tuple[bool, list[str]]:
    """Verify a sequence of (BinaryPin, data) pairs, returning (all_ok, messages)."""
    messages: list[str] = []
    all_ok = True
    for pin, data in items:
        ok, msg = pin.verify_bytes(data)
        messages.append(msg)
        if not ok:
            all_ok = False
    return all_ok, messages
