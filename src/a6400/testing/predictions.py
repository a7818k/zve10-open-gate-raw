"""Frozen prediction evaluation and PII redaction for diagnostic snapshots."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence


class PredictionStatus(str, Enum):
    """Outcome of comparing a frozen prediction against a captured snapshot."""

    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    NOT_RUN = "not_run"


@dataclass(frozen=True)
class Prediction:
    """A pre-declared falsifiable hypothesis (P1..Pn)."""

    pid: str
    description: str
    predicate: Callable[[Mapping[str, Any]], tuple[PredictionStatus, str]]


@dataclass(frozen=True)
class PredictionOutcome:
    """Evaluated result of one Prediction."""

    pid: str
    status: PredictionStatus
    detail: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.pid,
            "outcome": self.status.value,
            "description": self.description,
            "detail": self.detail,
        }


DEFAULT_REDACTED_KEYS = frozenset({
    "serial",
    "serial_number",
    "device_serial",
    "wifi_key",
    "wifi_password",
    "password",
    "passphrase",
    "mac",
    "mac_address",
    "ssid",
    "owner_name",
    "user_name",
})


def evaluate_predictions(
    predictions: Sequence[Prediction],
    snapshot: Mapping[str, Any] | None,
) -> list[PredictionOutcome]:
    """Evaluate all predictions against `snapshot` (all `not_run` if snapshot is None)."""
    outcomes: list[PredictionOutcome] = []
    for pred in predictions:
        if snapshot is None:
            outcomes.append(
                PredictionOutcome(
                    pid=pred.pid,
                    status=PredictionStatus.NOT_RUN,
                    detail="snapshot not provided",
                    description=pred.description,
                )
            )
            continue
        status, detail = pred.predicate(snapshot)
        outcomes.append(
            PredictionOutcome(
                pid=pred.pid,
                status=status,
                detail=detail,
                description=pred.description,
            )
        )
    return outcomes


def redact_private_fields(
    value: Any,
    extra_keys: Iterable[str] = (),
    replacement: str = "[REDACTED]",
) -> Any:
    """Recursively redact sensitive keys (serials, Wi-Fi keys, owner names) from diagnostics."""
    sensitive = DEFAULT_REDACTED_KEYS | {k.lower() for k in extra_keys}
    if isinstance(value, Mapping):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in sensitive:
                out[k] = replacement
            else:
                out[k] = redact_private_fields(v, extra_keys=extra_keys, replacement=replacement)
        return out
    if isinstance(value, list):
        return [redact_private_fields(item, extra_keys=extra_keys, replacement=replacement) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_private_fields(item, extra_keys=extra_keys, replacement=replacement) for item in value)
    return value
