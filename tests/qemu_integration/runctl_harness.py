"""Host side of the run-controller self-test: starts one QEMU, drives it over QMP, event driven.

No guest-time waits: QEMU starts paused (-S), `cont` is sent, and the harness blocks on the QMP
STOP event (runctl pause stop) or on the process exit (plugin option B).  The only host time is
the guard (`guard_s`): a run that exceeds it is an invalid run, never a guest result.
"""
from __future__ import annotations

import json
import os
import shlex
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path


class GuardTimeout(RuntimeError):
    pass


class Qemu:
    """One QEMU process owned by this object; only its own process group is ever signalled."""

    def __init__(self, qbin: str, rundir: Path, args: list[str], *, guard_s: float = 120.0,
                 qmp: bool = True, serial_unix: bool = False):
        self.qbin = qbin
        self.rundir = rundir
        rundir.mkdir(parents=True, exist_ok=True)
        # AF_UNIX paths are limited to ~104 bytes: sockets live in a short private temp dir.
        self.sockdir = Path(tempfile.mkdtemp(prefix="rc"))
        self.qmp_path = self.sockdir / "q"
        self.serial_path = self.sockdir / "s"
        self.guard_s = guard_s
        self.use_qmp = qmp
        cmd = [qbin, *args]
        if qmp:
            cmd += ["-qmp", f"unix:{self.qmp_path},server=on,wait=off", "-S"]
        if serial_unix:
            cmd += ["-serial", f"unix:{self.serial_path},server=on,wait=off"]
        self.cmd = cmd
        (rundir / "cmd.txt").write_text(" ".join(shlex.quote(c) for c in cmd) + "\n")
        self.log = open(rundir / "qemu.log", "wb")
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
        self.sock: socket.socket | None = None
        self.buf = b""
        self.events: list[dict] = []
        self.serial: socket.socket | None = None

    # -- QMP ---------------------------------------------------------------------------
    def _connect(self, path: Path) -> socket.socket:
        deadline = time.monotonic() + self.guard_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"QEMU exited before listening ({self.proc.returncode}); see {self.rundir}/qemu.log")
            if path.exists():
                s = socket.socket(socket.AF_UNIX)
                try:
                    s.connect(str(path))
                    return s
                except OSError:
                    s.close()
            time.sleep(0.01)          # host guard loop: waiting for the listening socket, not guest time
        raise GuardTimeout(f"socket {path}")

    def _read_json(self) -> dict | None:
        assert self.sock
        self.sock.settimeout(self.guard_s)
        while b"\n" not in self.buf:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout as exc:
                raise GuardTimeout("QMP read") from exc
            if not chunk:
                return None
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def qmp_open(self) -> None:
        self.sock = self._connect(self.qmp_path)
        greeting = self._read_json()
        assert greeting and "QMP" in greeting, greeting
        self.cmd_qmp("qmp_capabilities")

    def cmd_qmp(self, execute: str, **arguments):
        assert self.sock
        req = {"execute": execute}
        if arguments:
            req["arguments"] = arguments
        self.sock.sendall(json.dumps(req).encode() + b"\n")
        while True:
            msg = self._read_json()
            if msg is None:
                raise EOFError("QMP closed")
            if "event" in msg:
                self.events.append(msg)
                continue
            if "error" in msg:
                raise RuntimeError(f"{execute}: {msg['error']}")
            return msg.get("return")

    def wait_event(self, names: tuple[str, ...]) -> str | None:
        """Block until one of the QMP events arrives (or the socket closes -> None)."""
        for ev in self.events:
            if ev["event"] in names:
                return ev["event"]
        while True:
            msg = self._read_json()
            if msg is None:
                return None
            if "event" in msg:
                self.events.append(msg)
                if msg["event"] in names:
                    return msg["event"]

    def qom(self, prop: str, path: str = "/machine"):
        return self.cmd_qmp("qom-get", path=path, property=prop)

    def verdict(self) -> dict:
        return json.loads(self.qom("runctl-verdict"))

    def replay_icount(self) -> int:
        return int(self.cmd_qmp("query-replay").get("icount", 0))

    # -- serial socket --------------------------------------------------------------------
    def serial_open(self) -> None:
        self.serial = self._connect(self.serial_path)

    def serial_read_until(self, marker: bytes) -> bytes:
        assert self.serial
        data = b""
        self.serial.settimeout(self.guard_s)
        while marker not in data:
            try:
                chunk = self.serial.recv(4096)
            except socket.timeout as exc:
                raise GuardTimeout(f"serial: waiting for {marker!r}, have {data!r}") from exc
            if not chunk:
                break
            data += chunk
        return data

    # -- lifecycle --------------------------------------------------------------------------
    def wait_exit(self) -> int:
        try:
            return self.proc.wait(timeout=self.guard_s)
        except subprocess.TimeoutExpired as exc:
            raise GuardTimeout("process exit") from exc

    def stop(self) -> None:
        """SIGTERM this QEMU's own process group (never SIGKILL), then reap it."""
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                raise GuardTimeout("SIGTERM did not stop QEMU")
        for s in (self.sock, self.serial):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self.log.close()
        for p in self.sockdir.glob("*"):
            p.unlink(missing_ok=True)
        try:
            self.sockdir.rmdir()
        except OSError:
            pass

    def alive(self) -> bool:
        return self.proc.poll() is None


def run_to_stop(qemu: Qemu) -> str:
    """qmp_open, cont, block for STOP or process end.  Returns 'STOP' or 'EXIT'."""
    qemu.qmp_open()
    qemu.cmd_qmp("cont")
    ev = qemu.wait_event(("STOP", "SHUTDOWN"))
    return ev or "EXIT"
