"""Reusable verification and diagnostic building blocks for BIONZ X/XR tests."""
from src.a6400.testing.invariants import InvariantRule, InvariantSuite, LintReport
from src.a6400.testing.matrix import (
    StateCase,
    assert_putback_exact,
    assert_verdict,
    build_foreign_body_cases,
    run_state_matrix,
)
from src.a6400.testing.predictions import (
    DEFAULT_REDACTED_KEYS,
    Prediction,
    PredictionOutcome,
    PredictionStatus,
    evaluate_predictions,
    redact_private_fields,
)
from src.a6400.testing.sim_transport import RecordedOp, SimTransport, UnexpectedActionError
from src.a6400.testing.verdict import (
    BinaryPin,
    ReadOnlyVerdict,
    VerdictLevel,
    check_rbuf_header,
    check_uptime_monotonic,
    verify_all_pins,
)

__all__ = [
    "BinaryPin",
    "DEFAULT_REDACTED_KEYS",
    "InvariantRule",
    "InvariantSuite",
    "LintReport",
    "Prediction",
    "PredictionOutcome",
    "PredictionStatus",
    "ReadOnlyVerdict",
    "RecordedOp",
    "SimTransport",
    "StateCase",
    "UnexpectedActionError",
    "VerdictLevel",
    "assert_putback_exact",
    "assert_verdict",
    "build_foreign_body_cases",
    "check_rbuf_header",
    "check_uptime_monotonic",
    "evaluate_predictions",
    "redact_private_fields",
    "run_state_matrix",
    "verify_all_pins",
]
