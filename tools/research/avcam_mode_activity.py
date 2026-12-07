#!/usr/bin/env python3
"""Read-only per-mode activity of av-cam on the live camera: task CPU time and IRQ rates.

The camera is put into a mode (MSC, live view, recording) by the user. This tool takes two
snapshots ``--interval`` seconds apart over the debugger and records, for every
``liro-kliro_<id>`` kernel thread, the CPU ticks (utime+stime), priority, CPU and wait channel, and
for every GIC line the interrupt count. Each snapshot is bracketed by two ``/proc/uptime`` reads.
The rates are deltas over the mean of the two brackets. Only ``/proc`` is read; nothing is written.

``compare`` joins several captures by label and reports the tasks and IRQs whose rate changes
between modes. With ``--roots docs/avcam-map/service-roots.tsv`` it names the map-build entry function
of each task id and the handler of each IRQ (E1895).

Usage::

    python -m tools.research.avcam_mode_activity capture --host 192.168.100.17 --label liveview \\
        --out artifacts/tests/avcam-modes
    python -m tools.research.avcam_mode_activity compare artifacts/tests/avcam-modes \\
        --roots docs/avcam-map/service-roots.tsv
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TASK_LOOP = ("for p in /proc/[0-9]*; do read c < $p/comm 2>/dev/null || continue; case $c in "
             "liro-kliro_*) n=${c#liro-kliro_}; [ $((n % 4)) -eq PART ] || continue; read s < $p/stat; "
             "read w < $p/wchan; set -- $s; echo -n \"$n:${14}:${15}:${18}:${39}:$w \";; esac; done; echo")
IRQ_LINE = re.compile(r"\s*(\d+):((?:\s+\d+)+)\s+GIC\s*(.*)")


def _sh(debugger, command: str) -> str:
    from tools import camera_debugger as cd
    return debugger.request(cd.OP_EXEC, command.encode())["payload"].decode(errors="replace")


def _uptime(debugger) -> float:
    return float(_sh(debugger, "cat /proc/uptime").split()[0])


def snapshot(debugger) -> dict:
    t0 = _uptime(debugger)
    tasks = {}
    for part in range(4):
        for tok in _sh(debugger, TASK_LOOP.replace("PART", str(part))).split():
            fields = tok.split(":")
            if len(fields) == 6 and fields[0].isdigit():
                tid, ut, st, pr, cpu, wchan = fields
                tasks[tid] = {"ticks": int(ut) + int(st), "prio": int(pr), "cpu": int(cpu), "wchan": wchan}
    irqs = {}
    text, _ = debugger.read_all("/proc/interrupts", 1 << 20)
    for line in text.decode(errors="replace").splitlines():
        m = IRQ_LINE.match(line)
        if m:
            irqs[m.group(1)] = {"count": sum(int(x) for x in m.group(2).split()), "name": m.group(3).strip()}
    t1 = _uptime(debugger)
    return {"uptime": (t0 + t1) / 2, "bracket": t1 - t0, "tasks": tasks, "irqs": irqs}


def capture(host: str | None, label: str, out: Path, interval: float) -> dict:
    from tools import camera_debugger as cd
    transport = "tcp" if host else "auto"
    with cd.connect(transport, host=host) as debugger:
        first = snapshot(debugger)
        time.sleep(interval)
        second = snapshot(debugger)
    dt = second["uptime"] - first["uptime"]
    result = {"label": label, "host": host, "dt": dt, "brackets": [first["bracket"], second["bracket"]],
              "uptime": second["uptime"], "tasks": {}, "irqs": {}}
    for tid, b in second["tasks"].items():
        a = first["tasks"].get(tid)
        if a:
            result["tasks"][tid] = {"rate": (b["ticks"] - a["ticks"]) / dt, "prio": b["prio"], "cpu": b["cpu"],
                                    "wchan": b["wchan"]}
    for irq, b in second["irqs"].items():
        a = first["irqs"].get(irq)
        if a:
            result["irqs"][irq] = {"rate": (b["count"] - a["count"]) / dt, "name": b["name"]}
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{label}.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return result


def load_roots(path: Path | None) -> dict[tuple[str, str], str]:
    roots: dict[tuple[str, str], str] = {}
    if path and path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines()[1:]:
            kind, ident, map_va, *_ = line.split("\t")
            if kind in ("task", "irq"):
                roots[(kind, ident)] = map_va
    return roots


def compare(directory: Path, roots_path: Path | None, threshold: float) -> str:
    runs = {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("*.json"))}
    labels = list(runs)
    roots = load_roots(roots_path)
    lines = ["| kind | id | map entry | " + " | ".join(labels) + " |",
             "| --- | --- | --- | " + " | ".join("---:" for _ in labels) + " |"]
    for kind, key in (("task", "tasks"), ("irq", "irqs")):
        ids = sorted({i for r in runs.values() for i in r[key]}, key=lambda s: int(s))
        for i in ids:
            rates = [runs[l][key].get(i, {}).get("rate", 0.0) for l in labels]
            if max(rates) < threshold:
                continue
            if kind == "irq" and not runs[labels[-1]][key].get(i, {}).get("name", "").startswith("liro"):
                continue
            lines.append(f"| {kind} | {i} | {roots.get((kind, i), '')} | " +
                         " | ".join(f"{r:.1f}" for r in rates) + " |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    cap = sub.add_parser("capture")
    cap.add_argument("--host")
    cap.add_argument("--label", required=True)
    cap.add_argument("--out", type=Path, default=ROOT / "artifacts" / "tests" / "avcam-modes")
    cap.add_argument("--interval", type=float, default=20.0)
    cmp_ = sub.add_parser("compare")
    cmp_.add_argument("directory", type=Path)
    cmp_.add_argument("--roots", type=Path, default=ROOT / "docs" / "avcam-map" / "service-roots.tsv")
    cmp_.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args(argv)
    if args.cmd == "capture":
        r = capture(args.host, args.label, args.out, args.interval)
        busy = sorted(r["tasks"].items(), key=lambda kv: -kv[1]["rate"])[:8]
        print(json.dumps({"label": r["label"], "dt": round(r["dt"], 2), "tasks": len(r["tasks"]),
                          "busy_tasks": [(t, round(v["rate"], 1)) for t, v in busy]}, indent=1))
    else:
        print(compare(args.directory, args.roots, args.threshold))
    return 0


if __name__ == "__main__":
    sys.exit(main())
