# BIONZ Verification & Test Standard v1

This document defines the six-tier verification and diagnostic standard for new tests,
patch planners, and hardware probe kits in `a6400 project`. It combines the offline
rigor of ArcaneLantern's test kits (`predictions.json`, `SimDriver.unexpected`, 3-way
structural linters, cross-body/state matrices, and `check_readonly` vs `dump_info`) with
our repository's `TargetProfile`, `devmem_policy`, and Unicorn/QEMU contracts.

All helpers live in `src/a6400/testing/` and depend **only on the Python standard library**
so CI can run them without emulation packages or proprietary firmware files.

## The Six Verification Tiers

| Tier | Goal | Primary Helper (`src.a6400.testing`) | Required Proof |
| --- | --- | --- | --- |
| **1. Invariant Linter** | Catch structural/math bugs before emulation or hardware | `InvariantSuite`, `InvariantRule` | `verify_three_way(stock, working, failed)` passes all stock & working cases and fails each negative case on its exact `rule_id`. |
| **2. State Matrix & Putback** | Prove reversibility and partial-state handling | `StateCase`, `assert_putback_exact`, `run_state_matrix` | `stock`, `stock_pal`, `applied`, `partial`, and `apply -> putback == stock` bit-exact; mismatched rollback variant refuses. |
| **3. Cross-Body Fail-Closed** | Prevent running on wrong camera or wrong firmware | `build_foreign_body_cases`, `BinaryPin`, `ReadOnlyVerdict` | Foreign bodies, wrong SHA-256, truncated images, or corrupted headers return `NOT_READY` or `NOT_MATCHING`. |
| **4. SimTransport Guard** | Guarantee no forbidden USB or `/dev/mem` access | `SimTransport`, `UnexpectedActionError` | `unexpected == []` across the full flow; all `/dev/mem` pages pass `tools.devmem_policy.classify()`. |
| **5. Emulation Contract** | Verify real firmware execution bounds | Unicorn / QEMU harnesses | No silent zero/success stubs, unexpected imports, or out-of-range DMA/MMIO accesses. |
| **6. Frozen Predictions & Redaction** | Falsifiable hardware claims without PII leaks | `Prediction`, `evaluate_predictions`, `redact_private_fields` | Pre-declared `P1..Pn` evaluate to `confirmed` / `refuted` / `not_run`; serials/Wi-Fi keys redacted; `uptime` monotonic / `RBUF` intact. |

## Hardware Probe Separation

Hardware-facing kits must separate four distinct operations:
1. `--selftest` (offline, no camera): runs Tiers 1–4 and must exit with 0 failures.
2. `check_readonly`: non-destructive read-only check returning a binary `ReadOnlyVerdict` (`READY` / `NOT_READY` / `CONFIRMED` / `NOT_MATCHING` / `UNVERIFIED`) after verifying all `BinaryPin` SHA-256 digests.
3. `dump_info`: read-only diagnostic dump including `check_uptime_monotonic()` and `check_rbuf_header()` to detect silent warm reboots, sanitized via `redact_private_fields()`.
4. `apply` / `putback`: gated behind a passing `check_readonly` and explicit user authorization; `putback` must be tested with the same rigor as `apply`.

## Minimal Template (<40 lines)

```python
import unittest
from src.a6400.testing import (
    InvariantRule, InvariantSuite, Prediction, PredictionStatus,
    SimTransport, assert_putback_exact, evaluate_predictions,
)

class MyFeatureStandardTests(unittest.TestCase):
    def test_invariants_three_way(self):
        suite = InvariantSuite("demo", [
            InvariantRule("R1", "even alignment", lambda x: (x % 2 == 0, f"val={x}")),
        ])
        suite.verify_three_way(
            stock_cases=[("stock", 4)],
            working_cases=[("target", 8)],
            failed_cases=[("odd", 3, "R1")],
        )

    def test_transport_and_putback(self):
        tx = SimTransport(allowed_ops={"read_info"}, devmem_go_pages=frozenset({0x035C6000}), devmem_catching=True)
        tx.record_op("read_info", "ok")
        ok, _ = tx.check_devmem_access(0x035C6000)
        self.assertTrue(ok)
        tx.assert_clean()
        assert_putback_exact(b"\x01\x02", lambda b: b"\x03\x02", lambda b: b"\x01\x02")
```
