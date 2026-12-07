"""Minimal GDB Remote Serial Protocol client for QEMU gdbstub probes.

This module replaces the ``Rsp`` class of ``artifacts/a6700-boot/analysis/hwtimer_probe.py``.
That class had two verified defects, both fixed here:

1. ``read_reg``/``read_mem`` treated any reply whose first character is ``e``/``E`` as an
   error packet.  An RSP error reply is exactly ``E`` plus two hex digits (3 characters), so
   a register whose little-endian hex starts with ``e`` (low byte 0xe0..0xef) was dropped as
   ``None``.  Use :func:`is_error_reply`.
2. QEMU steps and continues ``c_cpu`` (the ``Hc`` thread), not the ``Hg`` thread.  Stepping a
   vCPU that hit a breakpoint needs ``Hc<tid>`` first and ``Hc-1`` afterwards.  The other
   vCPUs run during the step, so the step reply may belong to another thread; those stop
   replies must be surfaced to the caller, not dropped.  Use :meth:`Rsp.step_over`.
"""
from __future__ import annotations

import re
import select
import socket
import time
from typing import Callable, Optional

_ERROR_RE = re.compile(r"E[0-9a-fA-F]{2}")


def parse_tid(stop: Optional[str]) -> Optional[str]:
    """Return the ``thread:<id>;`` value of a stop reply, or None."""
    m = re.search(r"thread:([0-9a-fA-F.]+);", stop or "")
    return m.group(1) if m else None


def is_error_reply(reply: Optional[str]) -> bool:
    """True for no reply or an RSP error packet (exactly ``E`` + 2 hex digits).

    Data replies are lowercase hex of even length, so they never match.
    """
    return reply is None or _ERROR_RE.fullmatch(reply) is not None


class Rsp:
    """RSP client over a connected socket (ack mode, as QEMU defaults to)."""

    def __init__(self, sock: socket.socket) -> None:
        sock.settimeout(None)
        self.sock = sock
        self.buf = b""
        self.ack = True

    @classmethod
    def connect(cls, host: str, port: int, wait: float = 30.0) -> "Rsp":
        """Connect, retrying for up to ``wait`` seconds while the stub starts."""
        deadline = time.time() + wait
        while True:
            try:
                return cls(socket.create_connection((host, port), timeout=5))
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)

    def close(self) -> None:
        self.sock.close()

    def _fill(self, timeout: float) -> bool:
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return False
        d = self.sock.recv(65536)
        if not d:
            raise EOFError("gdbstub closed")
        self.buf += d
        return True

    def send_packet(self, payload: str) -> None:
        data = payload.encode()
        pkt = b"$" + data + b"#" + f"{sum(data) & 0xFF:02x}".encode()
        self.sock.sendall(pkt)
        if not self.ack:
            return
        while True:
            if not self.buf:
                self._fill(10)
            b = self.buf[:1]
            if b == b"+":
                self.buf = self.buf[1:]
                return
            if b == b"-":
                self.buf = self.buf[1:]
                self.sock.sendall(pkt)
                continue
            if b in (b"$", b"\x03"):
                return
            self.buf = self.buf[1:]

    def read_packet(self, timeout: Optional[float]) -> Optional[str]:
        """Next packet payload, or None on timeout (``timeout=None`` waits forever)."""
        end = time.time() + timeout if timeout is not None else None
        while True:
            i = self.buf.find(b"$")
            if i >= 0:
                if i:
                    self.buf = self.buf[i:]
                j = self.buf.find(b"#")
                if j >= 0 and len(self.buf) >= j + 3:
                    payload = self.buf[1:j]
                    csum = self.buf[j + 1:j + 3]
                    self.buf = self.buf[j + 3:]
                    if self.ack:
                        if int(csum, 16) != sum(payload) & 0xFF:
                            self.sock.sendall(b"-")
                            continue
                        self.sock.sendall(b"+")
                    return payload.decode("latin1")
            left = None if end is None else end - time.time()
            if left is not None and left <= 0:
                return None
            self._fill(0.5 if left is None else min(0.5, left))

    def command(self, payload: str, timeout: Optional[float] = 30) -> Optional[str]:
        self.send_packet(payload)
        return self.read_packet(timeout)

    def threads(self) -> list[str]:
        out: list[str] = []
        r = self.command("qfThreadInfo")
        while r and r[0] in "mM":
            out += r[1:].split(",")
            r = self.command("qsThreadInfo")
        return out

    def select(self, tid: str) -> Optional[str]:
        """Select the register/memory thread (``Hg``)."""
        return self.command(f"Hg{tid}")

    def read_reg(self, regno: int) -> Optional[int]:
        r = self.command(f"p{regno:x}")
        if r is None or is_error_reply(r):
            return None
        try:
            return int.from_bytes(bytes.fromhex(r), "little")
        except ValueError:
            return None

    def read_mem(self, addr: int, n: int) -> Optional[bytes]:
        r = self.command(f"m{addr:x},{n:x}")
        if r is None or is_error_reply(r):
            return None
        try:
            return bytes.fromhex(r)
        except ValueError:
            return None

    def insert_breakpoint(self, addr: int, kind: int = 4) -> bool:
        """Software breakpoint (``Z0``) at a guest virtual address."""
        return self.command(f"Z0,{addr:x},{kind}") == "OK"

    def remove_breakpoint(self, addr: int, kind: int = 4) -> bool:
        return self.command(f"z0,{addr:x},{kind}") == "OK"

    def resume_until_stop(self, timeout: float = 60.0) -> Optional[str]:
        """Continue all vCPUs (``vCont;c``) and return the next stop reply."""
        self.send_packet("vCont;c")
        end = time.time() + timeout
        while True:
            left = end - time.time()
            if left <= 0:
                return None
            r = self.read_packet(left)
            if r is None:
                return None
            if r and r[0] in "TSWX":
                return r

    def interrupt(self) -> Optional[str]:
        self.sock.sendall(b"\x03")
        return self.read_packet(20)

    def step_over(self, tid: str,
                  on_foreign_stop: Optional[Callable[[str], None]] = None,
                  timeout: float = 20, max_foreign: int = 16) -> Optional[str]:
        """Single-step vCPU ``tid`` (``Hc<tid>``, ``s``, then ``Hc-1``).

        If the reply belongs to another thread, that vCPU stopped while ours was
        running: pass the stop reply to ``on_foreign_stop`` (never drop it) and
        re-issue the step.  The callback may use this client, including a nested
        ``step_over`` for the foreign thread; ``Hc`` is re-selected on each retry.
        Returns our step reply, or None on timeout; raises RuntimeError after
        ``max_foreign`` foreign stops.
        """
        try:
            for _ in range(max_foreign + 1):
                self.command(f"Hc{tid}")
                self.send_packet("s")
                rep = self.read_packet(timeout)
                t = parse_tid(rep)
                if rep is None or t is None or t == tid:
                    return rep
                if on_foreign_stop is not None:
                    on_foreign_stop(rep)
            raise RuntimeError(f"step_over({tid}): {max_foreign} foreign stops")
        finally:
            self.command("Hc-1")
