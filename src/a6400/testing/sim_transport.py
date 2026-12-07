"""Simulated transport layer with an explicit `unexpected` guard and devmem_policy integration."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, FrozenSet, Iterable

from tools.devmem_policy import Verdict as DevmemVerdict
from tools.devmem_policy import classify as classify_devmem


class UnexpectedActionError(AssertionError):
    """Raised in strict mode when a test attempts a disallowed transport or /dev/mem action."""


@dataclass(frozen=True)
class RecordedOp:
    """One operation observed by SimTransport."""

    op: str
    detail: str
    allowed: bool


class SimTransport:
    """Mock USB/debugger/devmem transport that records every disallowed action in `unexpected`."""

    def __init__(
        self,
        allowed_ops: Iterable[str] = (),
        devmem_go_pages: FrozenSet[int] = frozenset(),
        devmem_catching: bool = False,
        strict: bool = False,
    ) -> None:
        self.allowed_ops = frozenset(allowed_ops)
        self.devmem_go_pages = frozenset(devmem_go_pages)
        self.devmem_catching = devmem_catching
        self.strict = strict
        self.history: list[RecordedOp] = []
        self.unexpected: list[RecordedOp] = []

    def record_op(self, op: str, detail: Any = "") -> bool:
        """Record a transport operation; returns False and logs to `unexpected` if disallowed."""
        allowed = op in self.allowed_ops
        entry = RecordedOp(op=op, detail=str(detail), allowed=allowed)
        self.history.append(entry)
        if not allowed:
            self.unexpected.append(entry)
            if self.strict:
                raise UnexpectedActionError(f"Unexpected transport op {op!r}: {detail}")
        return allowed

    def check_devmem_access(
        self,
        pa: int,
        size: int = 0x1000,
        method: str = "mmap",
    ) -> tuple[bool, DevmemVerdict]:
        """Validate a /dev/mem read against `tools.devmem_policy.classify`."""
        verdict = classify_devmem(pa, size=size, method=method, catching=self.devmem_catching)
        permitted = verdict.level == "ALLOWED" or (
            verdict.level == "GO" and pa in self.devmem_go_pages
        )
        entry = RecordedOp(
            op=f"devmem:{method}",
            detail=f"pa=0x{pa:08X} size={size} level={verdict.level} reason={verdict.reason}",
            allowed=permitted,
        )
        self.history.append(entry)
        if not permitted:
            self.unexpected.append(entry)
            if self.strict:
                raise UnexpectedActionError(entry.detail)
        return permitted, verdict

    def assert_clean(self) -> None:
        """Fail if any disallowed operation or /dev/mem access was recorded."""
        if self.unexpected:
            lines = [f"  - {u.op}: {u.detail}" for u in self.unexpected]
            raise AssertionError("SimTransport recorded unexpected actions:\n" + "\n".join(lines))
