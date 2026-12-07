"""Structural invariant linter framework with 3-way verification (stock + working + failed).

Inspired by firmware-derived structural linters that reject broken patch designs
before any command reaches physical hardware.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Generic, Mapping, Sequence, Tuple, TypeVar

T = TypeVar("T")


@dataclass(frozen=True)
class InvariantRule(Generic[T]):
    """A single named invariant rule evaluated against a subject."""

    rule_id: str
    description: str
    check_fn: Callable[[T], Tuple[bool, str]]

    def evaluate(self, subject: T) -> tuple[bool, str]:
        return self.check_fn(subject)


@dataclass(frozen=True)
class LintReport:
    """Outcome of running an InvariantSuite on one subject."""

    passed: bool
    failures: Mapping[str, str]
    results: Mapping[str, tuple[bool, str]]


class InvariantSuite(Generic[T]):
    """Ordered collection of named invariant rules."""

    def __init__(self, name: str, rules: Sequence[InvariantRule[T]]) -> None:
        ids = [r.rule_id for r in rules]
        if len(ids) != len(set(ids)):
            raise ValueError(f"Duplicate rule_id in InvariantSuite {name!r}")
        self.name = name
        self.rules = tuple(rules)

    def lint(self, subject: T) -> LintReport:
        """Evaluate all rules on `subject` and return a structured LintReport."""
        results: dict[str, tuple[bool, str]] = {}
        failures: dict[str, str] = {}
        for rule in self.rules:
            ok, detail = rule.evaluate(subject)
            results[rule.rule_id] = (ok, detail)
            if not ok:
                failures[rule.rule_id] = detail
        return LintReport(passed=not failures, failures=failures, results=results)

    def verify_three_way(
        self,
        stock_cases: Sequence[tuple[str, T]],
        working_cases: Sequence[tuple[str, T]],
        failed_cases: Sequence[tuple[str, T, str]],
    ) -> None:
        """Assert 100% pass on stock + working cases and exact rule failure on failed cases."""
        for label, case in stock_cases:
            rep = self.lint(case)
            if not rep.passed:
                raise AssertionError(f"{self.name}: stock case {label!r} failed: {rep.failures}")

        for label, case in working_cases:
            rep = self.lint(case)
            if not rep.passed:
                raise AssertionError(f"{self.name}: working case {label!r} failed: {rep.failures}")

        for label, case, expected_rule_id in failed_cases:
            rep = self.lint(case)
            if rep.passed:
                raise AssertionError(
                    f"{self.name}: failed case {label!r} unexpectedly passed (expected {expected_rule_id})"
                )
            if expected_rule_id not in rep.failures:
                raise AssertionError(
                    f"{self.name}: failed case {label!r} failed on {sorted(rep.failures)} "
                    f"instead of expected {expected_rule_id!r}"
                )
