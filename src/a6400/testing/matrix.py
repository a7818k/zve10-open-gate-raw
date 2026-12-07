"""State-matrix, bit-exact putback, and cross-body fail-closed helpers."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

from src.a6400.targets.catalog import DEFAULT_REGISTRY
from src.a6400.targets.profile import TargetRegistry
from src.a6400.testing.verdict import ReadOnlyVerdict, VerdictLevel


@dataclass(frozen=True)
class StateCase:
    """One named state in a patch/read-only verification matrix."""

    name: str
    expected_level: VerdictLevel
    expected_detail_substr: str = ""


def assert_verdict(verdict: ReadOnlyVerdict, case: StateCase) -> None:
    """Assert that `verdict` matches `case` level and optional detail substring."""
    if verdict.level != case.expected_level:
        raise AssertionError(
            f"StateCase {case.name!r}: expected {case.expected_level.value}, "
            f"got {verdict.level.value} ({verdict.summary})"
        )
    if case.expected_detail_substr and case.expected_detail_substr not in verdict.summary:
        raise AssertionError(
            f"StateCase {case.name!r}: expected {case.expected_detail_substr!r} in {verdict.summary!r}"
        )


def assert_putback_exact(
    stock_bytes: bytes,
    apply_fn: Callable[[bytes], bytes],
    putback_fn: Callable[[bytes], bytes],
    wrong_putback_fn: Callable[[bytes], bytes] | None = None,
) -> None:
    """Verify apply modifies stock, putback restores bit-exact stock, and wrong putback refuses."""
    applied = apply_fn(stock_bytes)
    if applied == stock_bytes:
        raise AssertionError("apply_fn produced no changes against stock_bytes")
    if len(applied) != len(stock_bytes):
        raise AssertionError(f"apply_fn changed length: {len(stock_bytes)} -> {len(applied)}")

    restored = putback_fn(applied)
    if restored != stock_bytes:
        diff_idx = next(
            (i for i, (a, b) in enumerate(zip(stock_bytes, restored)) if a != b),
            None,
        )
        raise AssertionError(f"putback_fn did not restore bit-exact stock (first diff at offset {diff_idx:#x})")

    if wrong_putback_fn is not None:
        try:
            wrong_putback_fn(applied)
        except ValueError:
            return
        raise AssertionError("wrong_putback_fn unexpectedly succeeded on mismatched variant")


def build_foreign_body_cases(
    own_target_id: str,
    registry: TargetRegistry = DEFAULT_REGISTRY,
    exclude_ids: Iterable[str] = (),
) -> tuple[str, ...]:
    """Return all foreign target IDs in `registry` for cross-body fail-closed checks."""
    excluded = {own_target_id, *exclude_ids}
    return tuple(sorted(tid for tid in registry.ids() if tid not in excluded))


def run_state_matrix(
    cases: Sequence[tuple[StateCase, Callable[[], ReadOnlyVerdict]]],
) -> list[ReadOnlyVerdict]:
    """Execute and assert every (StateCase, evaluator) pair in order."""
    verdicts: list[ReadOnlyVerdict] = []
    for case, evaluator in cases:
        verdict = evaluator()
        assert_verdict(verdict, case)
        verdicts.append(verdict)
    return verdicts
