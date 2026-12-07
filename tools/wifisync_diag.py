"""Read-only WiFiSync diagnostic collector for the native USB debugger.

    python -m tools.wifisync_diag collect --out artifacts/wifisync-diag/<date-time>

Each run needs its own folder: a folder that already holds a diagnostic is refused,
so an earlier ``klog.txt`` is never replaced.

Collects the WiFiSync logs, the kept kernel ring of the previous boot
(``/proc/klog``), a few read-only system facts and the debugger's own dmesg
readout, saves each as a file and writes ``summary.txt``. ``--with-ring`` adds
the debugger's raw klog-ring readout, which reads /dev/mem on the camera.

Safety: only debugger reads are used (file read, a fixed allow-list of
read-only ``exec`` commands, the v2 dmesg and ring readouts). Nothing is ever
written to the camera: no push, no Senser/updater mode, no PMCA writes, no
process-memory access, no mode switch.

Read ``/proc/klog`` BEFORE any mod push, or ON after an unexpected reboot: a
push or a new boot can overwrite the previous boot's kernel messages.

The raw artifacts keep MAC addresses and the access point's SSID (``ap.state``);
only ``summary.txt`` is redacted. Review the artifacts before sharing them.

Run it with the repo venv interpreter by absolute path (also under ``sudo``);
PMCA is located relative to the repo, no environment variable is needed.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import camera_debugger as cd  # noqa: E402


class PmcaNotFound(ValueError):
    """The folder given with --pmca is not a PMCA checkout."""


def _is_pmca(path):
    return (path / "pmca" / "usb" / "sony.py").is_file()


def find_pmca(root=ROOT, explicit=None):
    """Return the PMCA checkout dir, or None when there is none.

    Same convention as tools/camera_debugger.py: ``.cache/Sony-PMCA-RE`` at the repo root.
    The search walks up from ``root`` (the tool's repo), so it also works from a git
    worktree under ``.claude/worktrees/``: walking up reaches the main checkout's ``.cache``.
    Never reads an environment variable (``sudo`` clears them).

    ``explicit`` (--pmca) is used as given or refused (PmcaNotFound): a wrong --pmca never
    falls back to another copy, because that copy would then be imported, often under sudo.
    """
    if explicit:
        if not _is_pmca(Path(explicit)):
            raise PmcaNotFound(f"--pmca {explicit}: not a PMCA checkout (pmca/usb/sony.py is missing)")
        return Path(explicit)
    for base in (root, *root.parents):
        cand = base / ".cache" / "Sony-PMCA-RE"
        if _is_pmca(cand):
            return cand
    return None


def ensure_pmca(root=ROOT, explicit=None):
    """Put PMCA on sys.path and pin it in camera_debugger; return its dir (None: none found).

    The pin makes this the one copy imported: camera_debugger's own search is skipped
    once a copy is pinned, so it cannot insert another one in front later.
    """
    found = find_pmca(root, explicit)
    if found:
        cd.pin_pmca(found)
    return found

ERR_UNSUPPORTED = -38  # ENOSYS: protocol v1 debugger has no dmesg / ring ops
KLOG_LIMIT = 256 * 1024  # the kept ring is 128 KiB; leave headroom

EXEC_CUT = "the camera returns only the first 4 KiB of a command's output: the newest lines are missing"
DMESG_GREP = "dmesg | grep -i -E 'dhd|wlan|sdio|cmd52|suspend|resume|PM:|wake'"
# The only commands exec_readonly() will send. Exact match, no shell expansion.
EXEC_ALLOWLIST = (
    DMESG_GREP,
    "cat /proc/uptime",
    "cat /proc/modules",
    "ls -l /tmp_bt/wifisync",
    "ls -l /tmp_bt/mods",
    "df /tmp_bt",
)

FILES = (
    ("wifisync.log", "/tmp_bt/mods/wifisync.log"),
    ("ap.log", "/tmp_bt/wifisync/ap.log"),
    ("ap.state", "/tmp_bt/wifisync/ap.state"),
    ("klog.txt", "/proc/klog"),
)
# The only paths read_file() will read. /dev/stream, /dev/mem and the settings
# partition are never read, whatever a later edit adds to a caller.
READ_ALLOWLIST = tuple(path for _name, path in FILES)
EXECS = (
    ("dmesg-grep.txt", DMESG_GREP),
    ("uptime.txt", "cat /proc/uptime"),
    ("modules.txt", "cat /proc/modules"),
    ("ls-wifisync.txt", "ls -l /tmp_bt/wifisync"),
    ("ls-mods.txt", "ls -l /tmp_bt/mods"),
    ("df.txt", "df /tmp_bt"),
)

MAC_RE = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
# wifisync_ap.sh writes "state=ACTIVE chanspec=<spec> ssid=<ssid> ip=<ip>" to ap.state.
SSID_RE = re.compile(r"(?m)\bssid=.*?(?=(?: ip=\S*)?$)")
WARMBOOT_RE = re.compile(r"(?m)^\[[ 0-9.]+\] WARMBOOT\b.*$")
EVENT_RE = re.compile(
    r"^(?:\[wifisync\]\s+)?"
    r"(mod_on|mod_off|ap_\w+|wake_detected|worker_\w+|req_end|req|folder_\w+|log_full)\b")
# What wifisync_ap.sh writes to ap.log with say(): "[wifisync] <word> ...".
AP_EVENT_RE = re.compile(
    r"^\[wifisync\]\s+"
    r"(down|bands|chanspec|up|busy|bad_channel|wlan0_missing|5g_unavailable|dhcpd_failed)\b")
FLAGS = (
    ("exception monitor", re.compile(r"Entering exception monitor")),
    ("Oops", re.compile(r"\bOops\b")),
    ("panic", re.compile(r"\bpanic\b", re.I)),
    ("page allocation failure", re.compile(r"page allocation failure")),
)
DF_RE = re.compile(r"(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+\S+\s*$")


# Every file collect() may write. A folder that already holds one of them holds an
# earlier diagnostic: the tool never replaces it and never mixes two runs.
ARTIFACT_NAMES = tuple(name for name, _ in FILES + EXECS) + ("dmesg-op.txt", "klog-ring.bin", "summary.txt")


class OutputDirNotEmpty(ValueError):
    """The output folder already holds a diagnostic."""


def check_out_dir(out_dir):
    """Raise OutputDirNotEmpty when ``out_dir`` holds files of an earlier diagnostic."""
    out = Path(out_dir)
    found = sorted(name for name in ARTIFACT_NAMES if (out / name).exists())
    if found:
        raise OutputDirNotEmpty(
            f"{out} already holds a diagnostic ({', '.join(found)}); choose a new --out folder")


class RefusedCommand(ValueError):
    """An exec command or a file path outside the read-only allow-lists."""


class ReadOnlyDebugger:
    """Facade over a camera_debugger.Debugger exposing read-only operations only."""

    def __init__(self, debugger):
        self._d = debugger

    def read_file(self, path, limit=cd.RING_LIMIT):
        if path not in READ_ALLOWLIST:
            raise RefusedCommand(f"path not in the read allow-list: {path!r}")
        data, truncated = self._d.read_all(path, limit)
        return data, truncated

    def exec_readonly(self, command):
        if command not in EXEC_ALLOWLIST:
            raise RefusedCommand(f"exec command not in the read-only allow-list: {command!r}")
        result = self._d.request(cd.OP_EXEC, command.encode())
        return result["payload"], bool(result["flags"] & 1), result["status"]

    def dmesg_op(self):
        data, _total, _ = self._d.dmesg()
        return data, False

    def ring_op(self):
        raw, _analysis, _receipt, _verification = self._d.ring_capture()
        return raw, False


def redact_macs(text):
    return MAC_RE.sub("xx:xx:xx:xx:xx:xx", text)


def redact_ssid(text):
    return SSID_RE.sub("ssid=<redacted>", text)


def _step(name, how, fetch, out):
    """Run one read, save the artifact, return a receipt dict. Never raises on camera errors."""
    entry = {"name": name, "how": how, "status": "ok", "bytes": 0, "detail": "", "data": b"",
             "exit_status": None}
    try:
        data, truncated, *rest = fetch()   # exec reads add the command's exit status
    except cd.DebuggerError as exc:
        entry["data"] = b""
        if exc.status == ERR_UNSUPPORTED:
            entry["status"] = "unsupported"
            entry["detail"] = "error -38: not supported by this debugger (protocol v1?)"
        else:
            entry["status"] = "missing" if exc.status in (-2, -20) else "error"
            entry["detail"] = f"camera error {exc.status}: {exc.payload.decode(errors='replace').strip()}"
        return entry
    except (cd.ProtocolError, OSError, TimeoutError, ValueError) as exc:
        # ValueError: ring_capture() raises usb_debug_ring.RingFormatError when the kept
        # ring is invalid or changed between its receipt and its dump.
        entry["status"] = "error"
        entry["detail"] = f"{type(exc).__name__}: {exc}"
        return entry
    entry["data"] = data
    entry["bytes"] = len(data)
    if truncated:
        entry["status"] = "truncated"
        # An exec reply is one frame: the daemon keeps the first 4064 bytes and drops the rest.
        entry["detail"] = (EXEC_CUT if how.startswith("exec ") else "output hit the size cap")
    if rest:
        entry["exit_status"] = rest[0]
        if rest[0] and not data and how == "exec " + DMESG_GREP and rest[0] == 1:
            # grep exits 1 when nothing matched: an empty answer, not a failure
            entry["detail"] = "no line matched (grep exit status 1)"
        elif rest[0]:
            entry["status"] = "failed"
            note = f"command exited with exit status {rest[0]}"
            entry["detail"] = f"{note}; {entry['detail']}" if entry["detail"] else note
    (out / name).write_bytes(data)
    return entry


def split_boots(klog_text):
    """Split the kept kernel ring on WARMBOOT markers; returns a list of text segments."""
    marks = list(WARMBOOT_RE.finditer(klog_text))
    if not marks:
        return [klog_text] if klog_text.strip() else []
    segments = []
    head = klog_text[:marks[0].start()]
    if head.strip():
        segments.append(head)  # tail of an older boot whose marker was overwritten
    for index, mark in enumerate(marks):
        end = marks[index + 1].start() if index + 1 < len(marks) else len(klog_text)
        segments.append(klog_text[mark.start():end])
    return segments


def analyze_klog(klog_text):
    boots = []
    for number, segment in enumerate(split_boots(klog_text)):
        lines = segment.splitlines()
        flags = {}
        flag_lines = []
        for line in lines:
            for label, regex in FLAGS:
                if regex.search(line):
                    flags[label] = flags.get(label, 0) + 1
                    if len(flag_lines) < 10:
                        flag_lines.append(line)
        boots.append({
            "index": number,
            "starts_with_warmboot": bool(WARMBOOT_RE.match(segment)),
            "lines": len(lines),
            "cmd52": sum("request_cmd52" in line for line in lines),
            "flags": flags,
            "flag_lines": flag_lines,
        })
    return boots


def extract_events(text):
    """Return (counts, ordered list of event lines) from a WiFiSync log."""
    counts = {}
    lines = []
    for line in text.splitlines():
        match = EVENT_RE.match(line.strip()) or AP_EVENT_RE.match(line.strip())
        if match:
            counts[match.group(1)] = counts.get(match.group(1), 0) + 1
            lines.append(line.strip())
    return counts, lines


def parse_df(text):
    for line in reversed(text.strip().splitlines()):
        match = DF_RE.search(line)
        if match:
            blocks, used, avail, pct = map(int, match.groups())
            return {"blocks_kb": blocks, "used_kb": used, "avail_kb": avail, "use_percent": pct}
    return None


def build_summary(steps):
    by_name = {step["name"]: step for step in steps}
    # A failed command's output is an error message, not data: the facts below ignore it.
    text_of = lambda name: ("" if by_name.get(name, {}).get("status") == "failed"
                            else by_name.get(name, {}).get("data", b"").decode("utf-8", "replace"))
    out = ["WiFiSync diagnostic summary",
           "MAC addresses and the SSID are redacted here; raw artifacts keep them.", ""]
    out.append("Artifacts")
    for step in steps:
        detail = f"  {step['detail']}" if step["detail"] else ""
        out.append(f"  {step['name']:<18} {step['status']:<11} {step['bytes']:>7} bytes{detail}")

    out += ["", "Kept kernel ring of the previous boot (/proc/klog)"]
    klog = by_name.get("klog.txt")
    if not klog or klog["status"] not in ("ok", "truncated"):
        out.append("  not available")
    else:
        boots = analyze_klog(text_of("klog.txt"))
        out.append(f"  {len(boots)} boot segment(s) split on WARMBOOT")
        for boot in boots:
            flags = ", ".join(f"{k} x{v}" for k, v in boot["flags"].items()) or "none"
            origin = "" if boot["starts_with_warmboot"] else " (older boot, start overwritten)"
            out.append(f"  boot {boot['index']}{origin}: {boot['lines']} lines, "
                       f"request_cmd52 x{boot['cmd52']}, flags: {flags}")
            for line in boot["flag_lines"]:
                out.append(f"    ! {line}")

    out += ["", "WiFiSync events"]
    for name in ("wifisync.log", "ap.log"):
        step = by_name.get(name)
        if not step or step["status"] not in ("ok", "truncated"):
            out.append(f"  {name}: not available ({step['status'] if step else 'not read'})")
            continue
        counts, lines = extract_events(text_of(name))
        summary = ", ".join(f"{k} x{v}" for k, v in sorted(counts.items())) or "no events"
        out.append(f"  {name}: {summary}")
        for line in lines[-15:]:
            out.append(f"    {line}")
        if len(lines) > 15:
            out.append(f"    ... {len(lines) - 15} earlier event line(s) in the artifact")
    state = by_name.get("ap.state")
    if state and state["status"] in ("ok", "truncated"):
        out.append(f"  ap.state: {redact_ssid(text_of('ap.state').strip())[:200]!r}")

    out += ["", "System"]
    uptime = text_of("uptime.txt").strip()
    out.append(f"  uptime: {uptime or 'not available'}")
    modules = text_of("modules.txt")
    out.append(f"  loaded modules: {len(modules.splitlines())}" if modules else "  loaded modules: not available")
    df = parse_df(text_of("df.txt"))
    if df:
        out.append(f"  /tmp_bt: {df['used_kb']} of {df['blocks_kb']} KB used ({df['use_percent']}%), "
                   f"{df['avail_kb']} KB free")
    else:
        out.append("  /tmp_bt: usage not available")
    grep = text_of("dmesg-grep.txt")
    grep_line = f"  dmesg grep lines: {len(grep.splitlines())}" if grep else "  dmesg grep lines: not available"
    if by_name.get("dmesg-grep.txt", {}).get("status") == "truncated":
        full = by_name.get("dmesg-op.txt", {}).get("status") in ("ok", "truncated")
        grep_line += " (first 4 KiB only, the newest lines are missing"
        grep_line += "; dmesg-op.txt has the whole log)" if full else ")"
    out.append(grep_line)
    unsupported = [s["name"] for s in steps if s["status"] == "unsupported"]
    if unsupported:
        out += ["", "Not supported by this debugger (error -38, likely protocol v1): " + ", ".join(unsupported)]
    return redact_ssid(redact_macs("\n".join(out) + "\n"))


def collect(debugger, out_dir, with_ring=False):
    """Run every read-only step against ``debugger``; write artifacts and summary.txt.

    ``with_ring`` adds the debugger's raw klog-ring readout. It is off by default: for
    every request of that readout the camera daemon reads the whole 128 KiB ring region
    from /dev/mem, and ``/proc/klog`` already gives the same text.
    """
    out = Path(out_dir)
    check_out_dir(out)
    out.mkdir(parents=True, exist_ok=True)
    ro = debugger if isinstance(debugger, ReadOnlyDebugger) else ReadOnlyDebugger(debugger)
    steps = []
    for name, path in FILES:
        limit = KLOG_LIMIT if name == "klog.txt" else 1024 * 1024
        steps.append(_step(name, f"read {path}", lambda p=path, n=limit: ro.read_file(p, n), out))
    for name, command in EXECS:
        steps.append(_step(name, f"exec {command}", lambda c=command: ro.exec_readonly(c), out))
    steps.append(_step("dmesg-op.txt", "dmesg op", ro.dmesg_op, out))
    if with_ring:
        steps.append(_step("klog-ring.bin", "dump-ring op", ro.ring_op, out))
    summary = build_summary(steps)
    (out / "summary.txt").write_text(summary, encoding="utf-8")
    return steps, summary


NO_CAMERA_MESSAGE = (
    "No camera found. Plug the camera in over USB, set USB Connection to "
    "Mass Storage on the camera, make sure the debugger is running, and try again."
)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m tools.wifisync_diag",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    collect_cmd = sub.add_parser(
        "collect", help="read-only collection of WiFiSync logs, /proc/klog and system facts",
        description="Read-only: saves each artifact into --out and writes summary.txt.")
    collect_cmd.add_argument("--out", type=Path, required=True, help="output directory (created if missing)")
    collect_cmd.add_argument("--transport", choices=("auto", "extcmd", "winusb", "tcp"), default="auto")
    collect_cmd.add_argument("--host", default=None, help="camera IP for the TCP transport")
    collect_cmd.add_argument("--port", type=int, default=4640)
    collect_cmd.add_argument(
        "--with-ring", action="store_true",
        help="also save the raw klog ring (klog-ring.bin); the camera daemon reads it from "
             "/dev/mem in 128 KiB blocks, so it is off by default (/proc/klog has the same text)")
    collect_cmd.add_argument("--pmca", default=None, help="PMCA checkout dir (default: .cache/Sony-PMCA-RE, searched upward from this tool)")
    return parser


def main(argv=None, connect=None):
    args = build_parser().parse_args(argv)
    connect = connect or cd.connect
    # Our own PMCA search only serves the real transport: a caller that brings its own
    # connect (the tests) gets nothing added to sys.path, unless it names a folder.
    # A wrong --pmca is refused before the output folder is created.
    pmca_dir = None
    if connect is cd.connect or args.pmca:
        try:
            pmca_dir = find_pmca(explicit=args.pmca)
        except PmcaNotFound as exc:
            print(f"wifisync_diag: {exc}", file=sys.stderr)
            return 2
    try:
        check_out_dir(args.out)      # before any camera request
        Path(args.out).mkdir(parents=True, exist_ok=True)
    except OutputDirNotEmpty as exc:
        print(f"wifisync_diag: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"wifisync_diag: cannot write to {args.out}: {exc}", file=sys.stderr)
        return 2
    if pmca_dir:
        cd.pin_pmca(pmca_dir)
    try:
        with connect(args.transport, host=args.host, port=args.port) as debugger:
            steps, _summary = collect(debugger, args.out, with_ring=args.with_ring)
    except (RuntimeError, OSError, ImportError, TimeoutError, ValueError) as exc:
        # Only "found 0" means no camera. Two cameras, a busy debugger, a missing PMCA or
        # a TCP transport without --host are other problems and are reported as such.
        if "found 0" in str(exc):
            print(NO_CAMERA_MESSAGE, file=sys.stderr)
        else:
            print(f"wifisync_diag: could not talk to the camera: {exc}", file=sys.stderr)
            if isinstance(exc, ImportError):
                print("PMCA was not found; pass its checkout folder with --pmca.", file=sys.stderr)
        return 2
    print(f"Wrote {len(steps)} artifacts and summary.txt to {args.out}")
    print(f"Review before sharing: raw artifacts keep MAC addresses and the SSID. "
          f"Start with {args.out / 'summary.txt'}")
    return 0 if any(s["status"] in ("ok", "truncated") for s in steps) else 1


if __name__ == "__main__":
    sys.exit(main())
