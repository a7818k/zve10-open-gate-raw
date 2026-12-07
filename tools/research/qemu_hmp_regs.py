"""Parse QEMU human-monitor (HMP) register and memory dumps for observer sampling.

Pure text helpers, no socket I/O, so they are unit-testable on constructed text. A driver
talks to the monitor socket (POSIX AF_UNIX) and feeds the responses here.

Commands these helpers understand:

* ``info registers -a``: one ``CPU#n`` header per CPU, then ``PC=`` / ``Xnn=`` / ``SP=`` tokens.
* ``x/Ngx ADDR`` and ``x/Nwx ADDR``: ``ADDR: 0x... 0x...`` lines (virtual addresses through the
  current monitor CPU MMU).

Everything here is an observer tool: it reads register and RAM state while the guest runs and
never pauses, writes or single-steps the guest.
"""

from __future__ import annotations

import bisect
import re
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

_CPU_RE = re.compile(r"CPU#(\d+)\s*$")
_REG_RE = re.compile(r"\b(PC|SP|X\d\d)=([0-9a-fA-F]+)\b")
_X_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]+):\s*((?:0x[0-9a-fA-F]+\s*)+)$")
_HEX_RE = re.compile(r"0x([0-9a-fA-F]+)")


def parse_info_registers(text: str) -> Dict[int, Dict[str, int]]:
    """Return ``{cpu: {"PC": v, "SP": v, "X00": v, ..., "X30": v}}`` from ``info registers -a``.

    Tokens are matched by name, so the escape-code echo at the start of a raw monitor response
    (see E9337) does not confuse the parser. CPUs without a ``PC=`` token are omitted.
    """
    result: Dict[int, Dict[str, int]] = {}
    cur: Optional[int] = None
    for line in text.splitlines():
        m = _CPU_RE.search(line.replace("\x1b", "").rstrip())
        if m:
            cur = int(m.group(1))
            continue
        if cur is None:
            continue
        for name, value in _REG_RE.findall(line):
            result.setdefault(cur, {})[name] = int(value, 16)
    return {cpu: regs for cpu, regs in result.items() if "PC" in regs}


def parse_x_output(text: str) -> List[int]:
    """Return the data words of an HMP ``x`` dump, in order.

    Each line is ``ADDR: 0xV [0xV ...]``. The address is dropped; only the values are kept.
    Lines that do not match this shape (prompt echo, errors) are ignored.
    """
    values: List[int] = []
    for line in text.splitlines():
        m = _X_LINE_RE.match(line.replace("\x1b", ""))
        if not m:
            continue
        values.extend(int(v, 16) for v in _HEX_RE.findall(m.group(2)))
    return values


def load_kallsyms(text: str) -> List[Tuple[int, str]]:
    """Parse ``kallsyms`` text (``addr type name`` per line) into a sorted list of text symbols."""
    syms: List[Tuple[int, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1] not in ("t", "T", "w", "W"):
            continue
        try:
            syms.append((int(parts[0], 16), parts[2]))
        except ValueError:
            continue
    syms.sort()
    return syms


class Symbolizer:
    """Map an address to ``name+0xoff`` using a sorted kallsyms list."""

    def __init__(self, syms: Sequence[Tuple[int, str]]):
        self._addrs = [a for a, _ in syms]
        self._names = [n for _, n in syms]

    def name(self, addr: int) -> str:
        i = bisect.bisect_right(self._addrs, addr) - 1
        if i < 0:
            return "?"
        base = self._addrs[i]
        off = addr - base
        name = self._names[i]
        return name if off == 0 else f"{name}+{off:#x}"


def walk_frame_chain(
    read_pair: Callable[[int], Optional[Tuple[int, int]]],
    fp: int,
    lr: Optional[int] = None,
    max_frames: int = 12,
    max_span: int = 0x20000,
) -> List[int]:
    """Walk an AArch64 frame-pointer chain and return return addresses, innermost first.

    ``read_pair(addr)`` returns ``(word_at_addr, word_at_addr+8)`` or ``None``. Frame records
    are ``[fp] = caller fp`` and ``[fp+8] = saved x30``. The walk stops when the chain stops
    moving up the stack, when a frame record is unreadable, or after ``max_frames``. ``lr``
    (the live x30) is prepended when given, because a leaf or early-prologue function may not
    have stored it yet.
    """
    chain: List[int] = [lr] if lr is not None else []
    for _ in range(max_frames):
        pair = read_pair(fp)
        if pair is None:
            break
        next_fp, ret = pair
        if ret:
            chain.append(ret)
        if not (fp < next_fp <= fp + max_span):
            break
        fp = next_fp
    return chain


def top(counter: Dict, n: int) -> List[Tuple[object, int]]:
    """Return the ``n`` most common ``(key, count)`` pairs, ties broken by key string."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:n]


def group_by_symbol(counts: Iterable[Tuple[int, int]], sym: Symbolizer) -> Dict[str, int]:
    """Sum ``(addr, count)`` pairs by the symbol that contains each address."""
    out: Dict[str, int] = {}
    for addr, n in counts:
        key = sym.name(addr).split("+")[0]
        out[key] = out.get(key, 0) + n
    return out
