"""Parse a bofwatch trace (E8158) and write its compact JSON summary.

The trace is the file `tools/native_camera/bofwatch_readonly.c` writes to
/tmp_bt/bofwatch.bin on the camera. The summary keeps per-register statistics, the
DFE acquire transition and the first frame cycles after it, plus the raw file's
SHA-256, so the raw trace itself does not need to be committed.

usage: python -m tools.research.bofwatch_summary TRACE.bin OUT.json [--label TEXT]
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import struct
from pathlib import Path

MAGIC = 0x57464F42
REGISTERS = (
    ("dfetop_enables", 0xFC0A0000), ("dfetop_mwrap_control", 0xFC0A0200),
    ("lnksgc0_bof", 0xFC0A13DC), ("lnksgc0_start", 0xFC0A1310), ("rcvsgc0_start", 0xFC0A1210),
    ("lnksgc0_enable", 0xFC0A1300), ("mwrap0_enable", 0xFC0A7000), ("mwrap0_0x40", 0xFC0A7040),
    ("mwrap0_0x44", 0xFC0A7044), ("mwrap0_0x4c", 0xFC0A704C), ("mwrap0_0x50", 0xFC0A7050),
    ("mwrap0_0x54", 0xFC0A7054), ("rdcw0_aif_arm", 0xFC0A9200), ("rdcw0_aif_cursor", 0xFC0A9210),
    ("syncseq_0x100", 0xFC080100), ("syncseq_0x104", 0xFC080104),
)
RECORD = struct.Struct("<4I16I")


def parse(raw: bytes) -> dict:
    magic, nwords, duration, interval = struct.unpack_from("<4I", raw, 0)
    if magic != MAGIC or nwords != len(REGISTERS):
        raise ValueError("not a bofwatch trace")
    body = raw[16:-16]
    if len(body) % RECORD.size:
        raise ValueError("truncated trace")
    tmagic, status, samples, written = struct.unpack_from("<4I", raw, len(raw) - 16)
    if tmagic != MAGIC ^ 0xFFFFFFFF:
        raise ValueError("missing trailer: the sampler did not finish")
    records = [RECORD.unpack_from(body, i) for i in range(0, len(body), RECORD.size)]
    return {"duration_s": duration, "interval_us": interval, "status": status,
            "samples": samples, "bytes_written": written, "records": records}


def summarize(raw: bytes, label: str = "") -> dict:
    t = parse(raw)
    recs = t["records"]
    t0 = recs[0][0] + recs[0][1] / 1e9
    def ts(r):
        return round(r[0] + r[1] / 1e9 - t0, 4)
    span = ts(recs[-1])
    regs = {}
    for k, (name, addr) in enumerate(REGISTERS):
        vals = [r[4 + k] for r in recs]
        counts = collections.Counter(vals)
        regs[name] = {
            "address": f"0x{addr:08x}",
            "distinct": len(counts),
            "changes": sum(1 for i in range(1, len(vals)) if vals[i] != vals[i - 1]),
            "values": {f"0x{v:x}": n for v, n in sorted(counts.items(), key=lambda kv: -kv[1])[:6]},
        }
    acquire = None
    for i in range(1, len(recs)):
        if recs[i][4] != recs[i - 1][4]:
            acquire = {"t_s": ts(recs[i]), "record": i,
                       "before": {n: f"0x{recs[i - 1][4 + k]:x}" for k, (n, _a) in enumerate(REGISTERS)},
                       "after": {n: f"0x{recs[i][4 + k]:x}" for k, (n, _a) in enumerate(REGISTERS)}}
            break
    cycle = []
    if acquire:
        watch = (3, 4, 7, 8, 9)
        for i in range(acquire["record"] + 1, len(recs)):
            ch = [REGISTERS[k][0] for k in watch if recs[i][4 + k] != recs[i - 1][4 + k]]
            if ch:
                cycle.append({"t_s": ts(recs[i]), "changed": ch,
                              "values": {REGISTERS[k][0]: f"0x{recs[i][4 + k]:x}" for k in watch}})
            if len(cycle) >= 24:
                break
    return {
        "label": label,
        "evidence": "E8158",
        "raw_trace_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_trace_bytes": len(raw),
        "duration_s": t["duration_s"],
        "requested_interval_us": t["interval_us"],
        "status": t["status"],
        "samples": t["samples"],
        "records": len(recs),
        "span_s": span,
        "sample_rate_hz": round(t["samples"] / span, 1),
        "registers": regs,
        "acquire_transition": acquire,
        "first_cycles_after_acquire": cycle,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("trace", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    summary = summarize(a.trace.read_bytes(), a.label)
    a.out.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {a.out}: {summary['records']} records, {summary['span_s']} s, "
          f"bof distinct={summary['registers']['lnksgc0_bof']['distinct']}")


if __name__ == "__main__":
    main()
