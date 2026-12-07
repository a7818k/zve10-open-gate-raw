#!/usr/bin/env python3
"""Translate addresses between two builds of the ILCE-6400 ``av-cam.bin``.

The av-cam map indexes the firmware 2.00 package image (``90d515cf...``), but the
physical camera runs ``dd8f8d0c...`` (E1880). Every live read therefore needs the
map address translated first. A constant delta does not work: the code moves
by different amounts in different places.

This module matches functions between the two Phase 0 indexes and derives data
anchors from the matched code. Nothing is guessed from position alone:

1. **Fingerprints.** Each function is decoded as Thumb (``disasm_lite``). The token for one
   instruction is its mnemonic and operands. Values that depend on the build are masked:
   branch targets, ``[pc, #k]`` offsets, ``adr`` immediates and ``movw``/``movt``
   immediates. ``strict`` hashes these tokens. ``loose`` hashes the mnemonics only.
2. **Seeds.** Seeds are command-table handlers (same command id), functions that
   reference a string unique in both images, and functions whose strict hash is
   unique in both images.
3. **Propagation.** For a matched pair, the ordered direct-call targets are paired by
   position when both lists have the same length and the callees' loose hashes agree.
   Gaps between consecutive matched pairs are aligned on loose hashes.
4. **Data anchors.** In matched pairs with identical strict tokens, the PIC addresses
   (``ldr rD,[pc,#k]`` followed by ``add rD, pc``) and in-image literal words are paired in
   instruction order. Unique strings add anchors too. An address is kept only when every
   vote agrees.

A translation is reported with its method. Code inside a function whose strict tokens match
keeps its offset (``function-exact``). Other code is aligned by instruction (``function-aligned``).
Data takes the shared delta of the anchors on either side (``data-bracketed``). In every other
case the result is ``None`` (fail-closed): the caller must not read the camera at a guessed
address.

Usage::

    python -m tools.research.avcam_xbuild build
    python -m tools.research.avcam_xbuild translate 0x63bdf684 0x64407cb0
    python -m tools.research.avcam_xbuild translate --reverse 0x6379d618   # camera -> map
    python -m tools.research.avcam_xbuild validate      # hold out the command table
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass, field
import difflib
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

ROOT = Path(__file__).resolve().parents[2]
ORIL_BASE = 0x635C6000
OLD_IMAGE = ROOT / "artifacts" / "qemu-a6400" / "capture-20261117" / "run" / "av-cam.bin"
OLD_DB = ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"
NEW_IMAGE = ROOT / "artifacts" / "hardware" / "av-cam-camera-original.bin"
NEW_DB = ROOT / "artifacts" / "analysis" / "avcam-map-dd8f8d0c" / "avcam_map.sqlite"
OUT_DIR = ROOT / "artifacts" / "analysis" / "avcam-xbuild"
OLD_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
NEW_SHA256 = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
#: Upper end of the ORIL window used to decide whether a word is an image address (E0765 limit).
IMAGE_LIMIT = 0x648C6000

_BRANCH = re.compile(r"^(b|bl|blx|cbz|cbnz)(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(\.w|\.n)?$")
_IMM = re.compile(r"#-?0x[0-9a-f]+|#-?\d+")
MIN_STRICT_INSNS = 6
MIN_LOOSE_INSNS = 12
SANDWICH_MAX = 4
SANDWICH_SIZE_TOLERANCE = 0.25
#: Bytes compared at a translated in-file data address (reported, never used to pick an address).
DATA_CHECK_BYTES = 16
#: Byte-window fallback: a unique match of this many bytes inside the paired function, the gap between
#: two paired neighbours (at most WINDOW_SPAN bytes) or WINDOW_DATA_RADIUS around a data guess.
WINDOW_BYTES = 16
DATA_WINDOW_BYTES = 32
WINDOW_SPAN = 0x10000
WINDOW_DATA_RADIUS = 0x4000


@dataclass
class Function:
    va: int
    size: int
    tokens: list[str] = field(default_factory=list)
    offsets: list[int] = field(default_factory=list)
    strict: str = ""
    loose: str = ""
    calls: list[int] = field(default_factory=list)
    addresses: list[int] = field(default_factory=list)   # PIC addresses / in-image literals, in order


def _token(mnemonic: str, op_str: str) -> str:
    if _BRANCH.match(mnemonic):
        return mnemonic + " " + _IMM.sub("#T", op_str)
    if "[pc" in op_str:
        return mnemonic + " " + _IMM.sub("#P", op_str)
    if mnemonic in ("adr", "adr.w", "movw", "movt"):
        return mnemonic + " " + _IMM.sub("#M", op_str)
    return mnemonic + " " + op_str


def normalize_text(text: str) -> str:
    """Cut a source path to its file name: the two builds were compiled in different trees."""
    return text.rsplit("/", 1)[-1] if "/" in text else text


def _word(image: bytes, va: int, base: int = ORIL_BASE) -> int | None:
    off = va - base
    if 0 <= off <= len(image) - 4:
        return struct.unpack_from("<I", image, off)[0]
    return None


def fingerprint(image: bytes, va: int, size: int, md: Cs | None = None, base: int = ORIL_BASE) -> Function:
    """Decode one Thumb function and compute its masked fingerprints and ordered references."""
    md = md or Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    fn = Function(va=va, size=size)
    start = va & ~1
    code = image[start - base:start - base + size]
    pending: dict[str, int] = {}
    literal_words: set[int] = set()
    spans: list[tuple[int, int]] = []
    for address, length, mnemonic, op_str in md.disasm_lite(code, start):
        if address in literal_words or (address - 2) in literal_words:
            continue                       # a literal-pool word decoded as code: not an instruction
        fn.tokens.append(_token(mnemonic, op_str))
        fn.offsets.append(address - start)
        spans.append((address, length))
        if _BRANCH.match(mnemonic) and mnemonic.startswith("bl"):
            target = _IMM.search(op_str)
            if target:
                fn.calls.append(int(target.group(0)[1:], 0))
        if mnemonic.startswith("ldr") and "[pc" in op_str:
            m = re.match(r"(\w+), \[pc(?:, #(-?0x[0-9a-f]+|-?\d+))?\]", op_str)
            if m:
                k = int(m.group(2), 0) if m.group(2) else 0
                literal_va = ((address + 4) & ~3) + k
                literal_words.update((literal_va, literal_va + 2))
                literal = _word(image, literal_va, base)
                if literal is not None:
                    pending[m.group(1)] = literal
                    if ORIL_BASE <= literal < IMAGE_LIMIT:
                        fn.addresses.append(literal)
        elif mnemonic == "add":
            m = re.match(r"(\w+), pc$", op_str)
            if m and m.group(1) in pending:
                fn.addresses.append((pending.pop(m.group(1)) + address + 4) & 0xFFFFFFFF)
    fn.strict = hashlib.sha1("\n".join(fn.tokens).encode()).hexdigest()
    fn.loose = hashlib.sha1(" ".join(t.split(" ", 1)[0] for t in fn.tokens).encode()).hexdigest()
    return fn


class Build:
    """One image plus its Phase 0 index."""

    def __init__(self, image: bytes, functions: dict[int, int], strings: dict[int, str] | None = None,
                 string_refs: dict[int, set[int]] | None = None, commands: dict[int, int] | None = None) -> None:
        self.image = image
        self.functions = dict(functions)
        self.starts = sorted(self.functions)
        self.commands = dict(commands or {})
        self.strings = dict(strings or {})
        self.string_refs: dict[int, set[int]] = defaultdict(set, {k: set(v) for k, v in (string_refs or {}).items()})
        #: function -> referenced string texts, with build paths cut to their file name
        self.ref_texts: dict[int, set[str]] = defaultdict(set)
        for sva, fvas in self.string_refs.items():
            text = normalize_text(self.strings.get(sva, ""))
            for fva in fvas:
                self.ref_texts[fva].add(text)
        self.fp: dict[int, Function] = {}

    @classmethod
    def load(cls, image_path: Path, db_path: Path, expected_sha256: str | None = None) -> "Build":
        image = Path(image_path).read_bytes()
        if expected_sha256 and hashlib.sha256(image).hexdigest() != expected_sha256:
            raise ValueError(f"{image_path}: SHA-256 is not {expected_sha256}")
        db = sqlite3.connect(str(Path(db_path).resolve()))
        functions = {va: size for va, size in db.execute("SELECT va, size FROM function")}
        commands = {cid: hva for cid, hva in db.execute("SELECT command_id, handler_va FROM command")}
        strings = {va: text for va, text in db.execute("SELECT va, text FROM string")}
        refs: dict[int, set[int]] = defaultdict(set)
        for fva, sva in db.execute("SELECT function_va, string_va FROM string_ref"):
            refs[sva].add(fva)
        db.close()
        return cls(image, functions, strings, refs, commands)

    def fingerprint_all(self) -> None:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        for va in self.starts:
            self.fp[va] = fingerprint(self.image, va, self.functions[va], md)

    def containing(self, va: int) -> int | None:
        index = bisect.bisect_right(self.starts, va & ~1) - 1
        if index < 0:
            return None
        start = self.starts[index]
        return start if (va & ~1) < start + self.functions[start] else None


class Matcher:
    """One-to-one function matching between an old and a new build."""

    def __init__(self, old: Build, new: Build) -> None:
        self.old, self.new = old, new
        self.pairs: dict[int, int] = {}
        self.reverse: dict[int, int] = {}
        self.method: dict[int, str] = {}
        self.allow_sandwich = True
        self.vetoed = 0

    def _add(self, a: int, b: int, method: str) -> bool:
        if a in self.pairs or b in self.reverse or a not in self.old.fp or b not in self.new.fp:
            return False
        ta, tb = self.old.ref_texts.get(a), self.new.ref_texts.get(b)
        if ta and tb and not (ta & tb):
            self.vetoed += 1
            return False
        self.pairs[a], self.reverse[b], self.method[a] = b, a, method
        return True

    def seed_commands(self) -> None:
        for cid, a in self.old.commands.items():
            b = self.new.commands.get(cid)
            if b is not None and self.old.fp.get(a) and self.new.fp.get(b):
                if self.old.fp[a].loose == self.new.fp[b].loose or self.old.fp[a].strict == self.new.fp[b].strict:
                    self._add(a, b, "command")

    def seed_strings(self) -> None:
        old_by_text = defaultdict(list)
        new_by_text = defaultdict(list)
        for va, text in self.old.strings.items():
            old_by_text[text].append(va)
        for va, text in self.new.strings.items():
            new_by_text[text].append(va)
        votes: dict[int, Counter] = defaultdict(Counter)
        for text, olds in old_by_text.items():
            news = new_by_text.get(text)
            if len(olds) != 1 or not news or len(news) != 1 or len(text) < 4:
                continue
            fa, fb = self.old.string_refs.get(olds[0], set()), self.new.string_refs.get(news[0], set())
            if len(fa) == 1 and len(fb) == 1:
                votes[next(iter(fa))][next(iter(fb))] += 1
        for a, counter in votes.items():
            if len(counter) == 1:
                b = next(iter(counter))
                fa, fb = self.old.fp.get(a), self.new.fp.get(b)
                if fa and fb and (fa.loose == fb.loose or abs(len(fa.tokens) - len(fb.tokens)) <= max(2, len(fa.tokens) // 10)):
                    self._add(a, b, "string")

    def seed_unique_hashes(self) -> None:
        for attr, minimum, label in (("strict", MIN_STRICT_INSNS, "strict-unique"), ("loose", MIN_LOOSE_INSNS, "loose-unique")):
            old_count = Counter(getattr(f, attr) for f in self.old.fp.values())
            new_index = defaultdict(list)
            for f in self.new.fp.values():
                new_index[getattr(f, attr)].append(f.va)
            for f in self.old.fp.values():
                key = getattr(f, attr)
                if old_count[key] == 1 and len(new_index.get(key, ())) == 1 and len(f.tokens) >= minimum:
                    self._add(f.va, new_index[key][0], label)

    def propagate_calls(self) -> int:
        added, queue = 0, list(self.pairs.items())
        while queue:
            a, b = queue.pop()
            ca = [c & ~1 for c in self.old.fp[a].calls]
            cb = [c & ~1 for c in self.new.fp[b].calls]
            if len(ca) == len(cb):
                candidates = list(zip(ca, cb))
            else:
                ha = [self.old.fp[c].loose if c in self.old.fp else c for c in ca]
                hb = [self.new.fp[c].loose if c in self.new.fp else -c for c in cb]
                candidates = [(ca[m.a + i], cb[m.b + i])
                              for m in difflib.SequenceMatcher(None, ha, hb, autojunk=False).get_matching_blocks()
                              for i in range(m.size)]
            for x, y in candidates:
                fx, fy = self.old.fp.get(x), self.new.fp.get(y)
                if fx and fy and fx.loose == fy.loose and self._add(fx.va, fy.va, "call"):
                    queue.append((fx.va, fy.va))
                    added += 1
        return added

    def sandwich(self) -> int:
        """Equal-count gaps between two matched neighbours, paired in order when every size agrees."""
        added = 0
        anchors = sorted(self.pairs.items())
        old_starts, new_starts = self.old.starts, self.new.starts
        for (a1, b1), (a2, b2) in zip(anchors, anchors[1:]):
            if b2 <= b1:
                continue
            olds = old_starts[bisect.bisect_right(old_starts, a1):bisect.bisect_left(old_starts, a2)]
            news = new_starts[bisect.bisect_right(new_starts, b1):bisect.bisect_left(new_starts, b2)]
            if not olds or len(olds) != len(news) or len(olds) > SANDWICH_MAX:
                continue
            if any(v in self.pairs for v in olds) or any(v in self.reverse for v in news):
                continue
            ok = True
            for u, v in zip(olds, news):
                nu, nv = len(self.old.fp[u].tokens), len(self.new.fp[v].tokens)
                if not nu or abs(nu - nv) > max(2, nu * SANDWICH_SIZE_TOLERANCE):
                    ok = False
                    break
            if ok:
                for u, v in zip(olds, news):
                    added += self._add(u, v, "sandwich")
        return added

    def fill_gaps(self) -> int:
        added = 0
        anchors = sorted(self.pairs.items())
        old_starts, new_starts = self.old.starts, self.new.starts
        for (a1, b1), (a2, b2) in zip(anchors, anchors[1:]):
            if b2 <= b1:
                continue
            olds = [v for v in old_starts[bisect.bisect_right(old_starts, a1):bisect.bisect_left(old_starts, a2)] if v not in self.pairs]
            news = [v for v in new_starts[bisect.bisect_right(new_starts, b1):bisect.bisect_left(new_starts, b2)] if v not in self.reverse]
            if not olds or not news or len(olds) > 400 or len(news) > 400:
                continue
            ha = [self.old.fp[v].loose for v in olds]
            hb = [self.new.fp[v].loose for v in news]
            for block in difflib.SequenceMatcher(None, ha, hb, autojunk=False).get_matching_blocks():
                for i in range(block.size):
                    if self._add(olds[block.a + i], news[block.b + i], "gap"):
                        added += 1
        return added

    def run(self, use_commands: bool = True) -> None:
        if use_commands:
            self.seed_commands()
        self.seed_strings()
        self.seed_unique_hashes()
        for _ in range(8):
            if not (self.propagate_calls() + self.fill_gaps()):
                if not (self.sandwich if self.allow_sandwich else (lambda: 0))():
                    break

    def data_anchors(self) -> dict[int, int]:
        """old address -> new address, only where every vote agrees."""
        votes: dict[int, Counter] = defaultdict(Counter)
        for a, b in self.pairs.items():
            fa, fb = self.old.fp[a], self.new.fp[b]
            if fa.strict == fb.strict and len(fa.addresses) == len(fb.addresses):
                for x, y in zip(fa.addresses, fb.addresses):
                    votes[x][y] += 1
        old_by_text = defaultdict(list)
        new_by_text = defaultdict(list)
        for va, text in self.old.strings.items():
            old_by_text[text].append(va)
        for va, text in self.new.strings.items():
            new_by_text[text].append(va)
        for text, olds in old_by_text.items():
            news = new_by_text.get(text)
            if len(olds) == 1 and news and len(news) == 1 and len(text) >= 4:
                votes[olds[0]][news[0]] += 1
        return {x: next(iter(c)) for x, c in votes.items() if len(c) == 1}


@dataclass(frozen=True)
class Translation:
    old: int
    new: int | None
    method: str
    detail: str = ""


class Translator:
    def __init__(self, old: Build, new: Build, pairs: dict[int, int], anchors: dict[int, int]) -> None:
        self.old, self.new, self.pairs = old, new, pairs
        self.anchor_keys = sorted(anchors)
        self.anchors = anchors

    def _bytes(self, old_va: int, new_va: int) -> str:
        a = self.old.image[old_va - ORIL_BASE:old_va - ORIL_BASE + DATA_CHECK_BYTES]
        b = self.new.image[new_va - ORIL_BASE:new_va - ORIL_BASE + DATA_CHECK_BYTES]
        if len(a) < DATA_CHECK_BYTES or len(b) < DATA_CHECK_BYTES:
            return "bytes-outside-file"
        return "bytes-equal" if a == b else "bytes-differ"

    def _unique(self, va: int, lo: int, hi: int, step: int, size: int = 0) -> int | None:
        """The one place in [lo, hi) of the target image where the source window recurs."""
        size = size or WINDOW_BYTES
        window = self.old.image[va - ORIL_BASE:va - ORIL_BASE + size]
        if len(window) < size or len(set(window)) < 4:
            return None
        hay = self.new.image
        lo, hi = max(lo, ORIL_BASE), min(hi, ORIL_BASE + len(hay))
        hits, at = [], hay.find(window, lo - ORIL_BASE, hi - ORIL_BASE)
        while at >= 0 and len(hits) < 2:
            if at % step == 0:
                hits.append(at)
            at = hay.find(window, at + 1, hi - ORIL_BASE)
        return ORIL_BASE + hits[0] if len(hits) == 1 else None

    def _code_window(self, va: int, fa: int, failed: Translation) -> Translation:
        fb = self.pairs.get(fa)
        if fb is not None:
            lo, hi = fb, fb + self.new.functions[fb]
            detail = f"inside 0x{fb:08x}"
        else:
            k = bisect.bisect_left(self.old.starts, fa)
            prev = next((self.old.starts[j] for j in range(k - 1, -1, -1) if self.old.starts[j] in self.pairs), None)
            nxt = next((self.old.starts[j] for j in range(k + 1, len(self.old.starts)) if self.old.starts[j] in self.pairs), None)
            if prev is None or nxt is None:
                return failed
            lo, hi = self.pairs[prev], self.pairs[nxt] + self.new.functions[self.pairs[nxt]]
            if not 0 < hi - lo <= WINDOW_SPAN:
                return failed
            detail = f"between 0x{self.pairs[prev]:08x} and 0x{self.pairs[nxt]:08x}"
        hit = self._unique(va & ~1, lo, hi, 2)
        if hit is None:
            return failed
        return Translation(va, hit | (va & 1), "code-window", f"{failed.method}; unique {WINDOW_BYTES}-byte match {detail}")

    def translate(self, va: int) -> Translation:
        thumb = va & 1
        fa = self.old.containing(va)
        if fa is not None:
            fb = self.pairs.get(fa)
            if fb is None:
                return self._code_window(va, fa, Translation(va, None, "unmatched-function", f"inside 0x{fa:08x}"))
            oa, ob = self.old.fp.get(fa) or fingerprint(self.old.image, fa, self.old.functions[fa]), \
                self.new.fp.get(fb) or fingerprint(self.new.image, fb, self.new.functions[fb])
            delta = (va & ~1) - fa
            if oa.strict == ob.strict:
                return Translation(va, fb + delta | thumb, "function-exact", f"0x{fa:08x}->0x{fb:08x}")
            if delta not in oa.offsets:
                return self._code_window(va, fa, Translation(va, None, "mid-instruction", f"inside 0x{fa:08x}"))
            index = oa.offsets.index(delta)
            for block in difflib.SequenceMatcher(None, oa.tokens, ob.tokens, autojunk=False).get_matching_blocks():
                if block.a <= index < block.a + block.size:
                    return Translation(va, fb + ob.offsets[block.b + index - block.a] | thumb,
                                       "function-aligned", f"0x{fa:08x}->0x{fb:08x}")
            return self._code_window(va, fa, Translation(va, None, "instruction-changed", f"0x{fa:08x}->0x{fb:08x}"))
        if va in self.anchors:
            return Translation(va, self.anchors[va], "data-anchor")
        i = bisect.bisect_right(self.anchor_keys, va)
        if 0 < i < len(self.anchor_keys):
            lo, hi = self.anchor_keys[i - 1], self.anchor_keys[i]
            d_lo, d_hi = self.anchors[lo] - lo, self.anchors[hi] - hi
            if d_lo == d_hi:
                check = self._bytes(va, va + d_lo)
                if check != "bytes-differ":
                    return Translation(va, va + d_lo, "data-bracketed",
                                       f"0x{lo:08x}..0x{hi:08x} delta {d_lo:+#x} {check}")
                failed = Translation(va, va + d_lo, "data-bracketed",
                                     f"0x{lo:08x}..0x{hi:08x} delta {d_lo:+#x} bytes-differ")
                guess = va + d_lo
            else:
                failed = Translation(va, None, "data-delta-changes", f"0x{lo:08x} {d_lo:+#x} / 0x{hi:08x} {d_hi:+#x}")
                guess = va + d_lo
            hit = self._unique(va, guess - WINDOW_DATA_RADIUS, guess + WINDOW_DATA_RADIUS, 1, DATA_WINDOW_BYTES)
            if hit is not None:
                return Translation(va, hit, "data-window",
                                   f"{failed.method}; unique {DATA_WINDOW_BYTES}-byte match within {WINDOW_DATA_RADIUS:#x}")
            return failed
        return Translation(va, None, "no-anchor")


def build(
    out_dir: Path = OUT_DIR,
    use_commands: bool = True,
    *,
    old_image: Path = OLD_IMAGE,
    old_db: Path = OLD_DB,
    old_sha256: str | None = OLD_SHA256,
    new_image: Path = NEW_IMAGE,
    new_db: Path = NEW_DB,
    new_sha256: str | None = NEW_SHA256,
) -> dict:
    old = Build.load(old_image, old_db, old_sha256)
    new = Build.load(new_image, new_db, new_sha256)
    old.fingerprint_all()
    new.fingerprint_all()
    matcher = Matcher(old, new)
    matcher.run(use_commands=use_commands)
    anchors = matcher.data_anchors()
    exact = sum(1 for a, b in matcher.pairs.items() if old.fp[a].strict == new.fp[b].strict)
    report = {
        "old": {"sha256": hashlib.sha256(old.image).hexdigest(), "functions": len(old.functions)},
        "new": {"sha256": hashlib.sha256(new.image).hexdigest(), "functions": len(new.functions)},
        "pairs": len(matcher.pairs),
        "pairs_strict_equal": exact,
        "by_method": dict(Counter(matcher.method.values())),
        "data_anchors": len(anchors),
        "vetoed_by_strings": matcher.vetoed,
        "use_commands": use_commands,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "function_pairs.tsv", "w", encoding="utf-8") as f:
        f.write("old_va\tnew_va\tmethod\tstrict_equal\n")
        for a in sorted(matcher.pairs):
            b = matcher.pairs[a]
            f.write(f"0x{a:08x}\t0x{b:08x}\t{matcher.method[a]}\t{int(old.fp[a].strict == new.fp[b].strict)}\n")
    with open(out_dir / "data_anchors.tsv", "w", encoding="utf-8") as f:
        f.write("old_va\tnew_va\n")
        for x in sorted(anchors):
            f.write(f"0x{x:08x}\t0x{anchors[x]:08x}\n")
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def invert(mapping: dict[int, int]) -> dict[int, int]:
    """Reverse a mapping, dropping every target that more than one source maps to."""
    counts = Counter(mapping.values())
    return {b: a for a, b in mapping.items() if counts[b] == 1}


def load_translator(
    out_dir: Path = OUT_DIR,
    reverse: bool = False,
    *,
    old_image: Path = OLD_IMAGE,
    old_db: Path = OLD_DB,
    old_sha256: str | None = OLD_SHA256,
    new_image: Path = NEW_IMAGE,
    new_db: Path = NEW_DB,
    new_sha256: str | None = NEW_SHA256,
) -> Translator:
    """Old -> new (map build to camera build), or with ``reverse`` new -> old.

    The reverse direction uses the same pairs and anchors. Function pairs are one-to-one
    already. An anchor whose camera address two map addresses share is dropped, so the reverse
    stays fail-closed as well.
    """
    old = Build.load(old_image, old_db, old_sha256)
    new = Build.load(new_image, new_db, new_sha256)
    pairs, anchors = {}, {}
    for line in (out_dir / "function_pairs.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        a, b, *_ = line.split("\t")
        pairs[int(a, 16)] = int(b, 16)
    for line in (out_dir / "data_anchors.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        a, b = line.split("\t")
        anchors[int(a, 16)] = int(b, 16)
    if reverse:
        return Translator(new, old, invert(pairs), invert(anchors))
    return Translator(old, new, pairs, anchors)


def validate(
    out_dir: Path = OUT_DIR,
    *,
    old_image: Path = OLD_IMAGE,
    old_db: Path = OLD_DB,
    old_sha256: str | None = OLD_SHA256,
    new_image: Path = NEW_IMAGE,
    new_db: Path = NEW_DB,
    new_sha256: str | None = NEW_SHA256,
) -> dict:
    """Rebuild without the command table and check every command handler pair against it."""
    held = out_dir / "holdout"
    report = build(
        held,
        use_commands=False,
        old_image=old_image,
        old_db=old_db,
        old_sha256=old_sha256,
        new_image=new_image,
        new_db=new_db,
        new_sha256=new_sha256,
    )
    translator = load_translator(
        held,
        old_image=old_image,
        old_db=old_db,
        old_sha256=old_sha256,
        new_image=new_image,
        new_db=new_db,
        new_sha256=new_sha256,
    )
    agree = disagree = missing = 0
    wrong = []
    for cid, a in translator.old.commands.items():
        b = translator.new.commands.get(cid)
        got = translator.pairs.get(a)
        if b is None or got is None:
            missing += 1
        elif got == b:
            agree += 1
        else:
            disagree += 1
            wrong.append(f"{cid:#x}: 0x{a:08x} -> 0x{got:08x}, table says 0x{b:08x}")
    result = {"holdout_report": report, "commands_agree": agree, "commands_disagree": disagree,
              "commands_unmatched": missing, "disagreements": wrong[:20]}
    (out_dir / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--old-image", type=Path, default=OLD_IMAGE)
    common.add_argument("--old-db", type=Path, default=OLD_DB)
    common.add_argument("--old-sha256", default=OLD_SHA256)
    common.add_argument("--new-image", type=Path, default=NEW_IMAGE)
    common.add_argument("--new-db", type=Path, default=NEW_DB)
    common.add_argument("--new-sha256", default=NEW_SHA256)
    common.add_argument("--out", type=Path, default=OUT_DIR)

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build", parents=[common])
    sub.add_parser("validate", parents=[common])
    tr = sub.add_parser("translate", parents=[common])
    tr.add_argument("--reverse", action="store_true",
                    help="translate camera-build (dd8f8d0c) addresses back to the map build (90d515cf)")
    tr.add_argument("addresses", nargs="+")
    args = parser.parse_args(argv)
    kwargs = dict(
        old_image=args.old_image,
        old_db=args.old_db,
        old_sha256=args.old_sha256 or None,
        new_image=args.new_image,
        new_db=args.new_db,
        new_sha256=args.new_sha256 or None,
    )
    if args.cmd == "build":
        print(json.dumps(build(args.out, **kwargs), indent=2))
    elif args.cmd == "validate":
        print(json.dumps(validate(args.out, **kwargs), indent=2))
    else:
        translator = load_translator(args.out, reverse=args.reverse, **kwargs)
        bad = 0
        for text in args.addresses:
            t = translator.translate(int(text, 0))
            new = f"0x{t.new:08x}" if t.new is not None else "-"
            bad += t.new is None
            print(f"0x{t.old:08x}\t{new}\t{t.method}\t{t.detail}")
        return 1 if bad else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
