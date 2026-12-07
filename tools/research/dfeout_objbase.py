"""Object-base register sites for the DFE output-path map (Phase 1).

The Phase 0 scan (``dfeout_scan``) only sees registers whose address is a literal
in the accessing function. Several DFE blocks keep their register base in a C++
object (``this+4``) and reach registers through vtable methods, or receive their
configuration from ``(address, value)`` register scripts in ``.data``. This module
adds those sites with two separate origins:

``objbase-replay``
    The declared classes in ``CLASSES`` are constructed with their original
    constructor and their declared methods are run on original ``av-cam.bin``
    bytes in Unicorn (Cortex-A9, Thumb). Every access to a dfeout target page is
    recorded with the method VA as ``function_va`` and the accessing instruction
    as ``site_va``. Each method runs twice, with RAM-backed MMIO reading all zeros
    and all ones; a written value is kept only when both runs write the same value
    at that site, so fixture-dependent values are never reported as constants.

    Interceptions (returning 0 unless stated): the logger ``0x6393ff0c``, the
    ``liro.ko`` lock/unlock import stubs ``0x635dcfa4``/``0x635dcfc0``, and the
    ``Ofmt_Mwrap`` pre-check ``0x637856c8`` (return 1). E8100 shows both pre-check
    results give the same register traffic. These are disclosed boundaries, so
    the sites are leads (``LOCATED`` at most from this origin), not replay proofs.
    Values that come from a call's fixture arguments (``MethodCall.fixture_values``)
    are not kept either. Accesses are keyed per instance, so instances that write
    different values at the same site (DfeTop set/clear bits) all keep theirs.

``objbase-script``
    Per-drive-mode DFE header records are obtained by replaying the original
    header lookup ``0x637899bc(_, drive)`` for drive IDs 0..255 (E8101). Each
    declared header slot in ``HEADER_SLOTS`` holds a pointer to a terminated
    array of 8-byte ``(address, value)`` pairs that a replay-verified method plays
    through ``0x63789740`` (E4004, E8100, E8101). Every pair on a target page
    becomes a ``write`` site with ``function_va = 0x63789740``, ``site_va`` = the
    pair's VA and its value. Other pointer-referenced scripts that touch a target
    page are only counted per page (``script_leads``): which code plays them is
    not established, so they add no sites.

Evidence: E4003 (classes, constructors, vtables), E4004 (header scripts of
``Ifmt_LnkSgc`` / ``Img_imgSgc``), E8100 (Mwrap/OutSgc contract and scripts),
E8101 (header lookup, slot players), E8102 (TrsSgc bias, helpers and method contract),
E8108 (the slot [3] player of every header slot). Nothing here claims a register is
written at runtime in a given mode.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import struct

try:
    from tools.research import dfeout_domains as domains
    from tools.research.dfeout_scan import ORIL_BASE, AccessSite
except ImportError:  # pragma: no cover
    import dfeout_domains as domains  # type: ignore
    from dfeout_scan import ORIL_BASE, AccessSite  # type: ignore

LOGGER = 0x6393FF0C
LIRO_LOCK = 0x635DCFA4
LIRO_UNLOCK = 0x635DCFC0
SCRIPT_PLAYER = 0x63789740
HEADER_LOOKUP = 0x637899BC  # (r0 unused, r1 = drive ID) -> header record
HEADER_IDS = range(256)

_STOP = 0x62000000
_STACK = 0x62100000
_SCRATCH = 0x62200000
_OBJ = _SCRATCH + 0x100
_ARG = _SCRATCH + 0x400
_SUB = _SCRATCH + 0x800
_DFE_LO, _DFE_HI = 0xFC000000, 0xFC100000
_MAX_INSNS = 200000  # Mwrap stop gives up after 1,001 status polls
_MAX_SCRIPT_PAIRS = 512


@dataclass(frozen=True)
class MethodCall:
    """One call to replay: a vtable slot (``slot``) or a fixed VA (``va``)."""

    slot: int | None = None
    va: int | None = None
    arg_id: int | None = None  # r1 = object whose id byte (+8) is ``arg_id``
    arg_sub: bool = False  # the r1 object's first word points to a zeroed sub-object
    args: tuple[int, ...] = ()  # plain r1/r2 values (fixtures); excludes ``arg_id``
    fixture_values: bool = False  # written values derive from the arguments: keep none


@dataclass(frozen=True)
class ObjectClass:
    name: str
    ctor: int
    vtable: int
    instances: tuple[tuple[int, ...], ...]  # constructor args after ``this``
    calls: tuple[MethodCall, ...]
    stubs: tuple[tuple[int, int], ...] = ()  # extra (VA, return value) interceptions
    evidence: tuple[str, ...] = ()


CLASSES: tuple[ObjectClass, ...] = (
    ObjectClass(
        name="Camera::DFECore::Ofmt_OutSgc",
        ctor=0x63780AC0,
        vtable=0x644FAC90,
        instances=((0,), (1,)),
        # [0] start, [2] enable, [4] route (dest id 1), [5]/[6] status, [7] dump, [1] stop.
        calls=(MethodCall(slot=0), MethodCall(slot=2), MethodCall(slot=4, arg_id=1),
               MethodCall(slot=5), MethodCall(slot=6), MethodCall(slot=7), MethodCall(slot=1)),
        evidence=("E4003", "E8100"),
    ),
    ObjectClass(
        name="Camera::DFECore::Ofmt_Mwrap",
        ctor=0x63785D98,
        vtable=0x644FAFA0,
        instances=((0, 0), (0, 1), (1, 0), (1, 1)),
        # [0] start, [10] start (no lock), [6] status, [7] dump, then stop 0x63785ddc.
        calls=(MethodCall(slot=0), MethodCall(slot=10), MethodCall(slot=6), MethodCall(slot=7),
               MethodCall(va=0x63785DDC)),
        stubs=((0x637856C8, 1),),
        evidence=("E4003", "E8100"),
    ),
    ObjectClass(
        # this+4 holds a bias, not a base: every helper adds 0xA1500, so ids 0/1/2 reach
        # 0xFC0A1500 / 0xFC0A2500 / 0xFC0AB500 +0x00..+0x2C (dfeout_domains.REGISTER_WINDOWS).
        name="Camera::DFECore::TrsSgc",
        ctor=0x63787264,
        vtable=0x644FB180,
        instances=((0,), (1,), (2,)),
        # [0] start (lock 0x29); the non-virtual size setters 0x63cdaae6(this, a, b) /
        # 0x63cdab18(this, a); guarded start 0x637872b4 (before [2], which sets +0x10
        # bit 0: with that bit clear the zero fill reaches the +0x08 read); [2] frame-start
        # request; [5]/[6] status; [7] dump; [4] route (source id 1; clears [this+9], so
        # it runs after every [this+9]-gated call); [1] stop. [3] is left out: it plays
        # header +0x48/+0x4c, 0 in all 13 E8101 headers, and touches no device memory.
        calls=(MethodCall(slot=0),
               MethodCall(va=0x63CDAAE6, args=(1125, 2000), fixture_values=True),
               MethodCall(va=0x63CDAB18, args=(1125,), fixture_values=True),
               MethodCall(va=0x637872B4), MethodCall(slot=2), MethodCall(slot=5), MethodCall(slot=6),
               MethodCall(slot=7), MethodCall(slot=4, arg_id=1, arg_sub=True, fixture_values=True),
               MethodCall(slot=1)),
        evidence=("E4003", "E8102"),
    ),
)


@dataclass(frozen=True)
class HeaderSlot:
    """A header word holding a register script, and the method that plays it."""

    offset: int
    player_method: int
    owner: str
    evidence: tuple[str, ...]


# Slots whose player was replayed against all lookup headers (E8101, E8108; Mwrap in
# E8100). Every player is vtable slot [3] of its DFECore class (E8108 §3). Slots that
# are 0 in all 13 headers are listed too, so every slot a player reads is declared.
HEADER_SLOTS: tuple[HeaderSlot, ...] = (
    HeaderSlot(0x00, 0x63CD90CE, "Ifmt_RcvSgc[3] unit 0", ("E8108",)),
    HeaderSlot(0x04, 0x63CD90CE, "Ifmt_RcvSgc[3] unit 1", ("E8108",)),
    HeaderSlot(0x08, 0x63783CA4, "Ifmt_LnkSgc[3] unit 0", ("E4004", "E8101")),
    HeaderSlot(0x0C, 0x63783CA4, "Ifmt_LnkSgc[3] unit 1", ("E4004", "E8101")),
    HeaderSlot(0x10, 0x63CD8886, "Ifmt_LnkSgcSub[3] unit 0", ("E8108",)),
    HeaderSlot(0x14, 0x63CD8886, "Ifmt_LnkSgcSub[3] unit 1", ("E8108",)),
    HeaderSlot(0x18, 0x63784C9C, "Img_imgSgc[3] unit 0", ("E4004", "E8101")),
    HeaderSlot(0x1C, 0x63784C9C, "Img_imgSgc[3] unit 1", ("E4004", "E8101")),
    HeaderSlot(0x20, 0x63CD95B6, "Nr_nrSgc[3] unit 0", ("E8108",)),
    HeaderSlot(0x24, 0x63CD9AE2, "Ofmt_OfSgc[3] id 0", ("E8108",)),
    HeaderSlot(0x28, 0x63CD9AE2, "Ofmt_OfSgc[3] id 1", ("E8108",)),
    HeaderSlot(0x2C, 0x63CD9AE2, "Ofmt_OfSgc[3] id 2", ("E8108",)),
    HeaderSlot(0x30, 0x63CD7926, "Ofmt_OutSgc[3] id 0", ("E8108",)),
    HeaderSlot(0x34, 0x63CD7926, "Ofmt_OutSgc[3] id 1", ("E8108",)),
    HeaderSlot(0x38, 0x63CD9906, "Ofmt_Mwrap[3] id 0 sub 0", ("E8100", "E8101")),
    HeaderSlot(0x3C, 0x63CD9906, "Ofmt_Mwrap[3] id 0 sub 1", ("E8100", "E8101")),
    HeaderSlot(0x44, 0x63CD9906, "Ofmt_Mwrap[3] id 1", ("E8100", "E8101")),
    HeaderSlot(0x48, 0x63CDA8FE, "TrsSgc[3] id 0", ("E8102", "E8108")),
    HeaderSlot(0x4C, 0x63CDA8FE, "TrsSgc[3] id 1", ("E8102", "E8108")),
    HeaderSlot(0x54, 0x63CD7C56, "ZpdPre_PreSgc[3]", ("E8108",)),
)


@dataclass
class ObjbaseStats:
    classes: int = 0
    replayed_calls: int = 0
    incomplete_calls: list[str] = field(default_factory=list)
    stub_hits: dict[str, int] = field(default_factory=dict)
    headers: list[str] = field(default_factory=list)
    lookup_failed_ids: list[int] = field(default_factory=list)
    scripts: int = 0
    script_pairs_on_target: int = 0
    script_slots: dict[str, int] = field(default_factory=dict)  # "+0x08" -> distinct scripts
    script_leads: dict[str, int] = field(default_factory=dict)  # page -> referenced scripts


def _u32(data: bytes, base: int, va: int) -> int:
    return struct.unpack_from("<I", data, va - base)[0]


# --------------------------------------------------------------------------- replay
def _replay_class(data: bytes, base: int, cls: ObjectClass, fill: int, stats: ObjbaseStats):
    """Return {(instance, fn, site, addr, kind, width): value-or-None} for one read fill."""
    from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_MEM_WRITE, UC_MODE_THUMB, Uc, UcError)
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A9)

    out: dict[tuple[int, int, int, int, str, int], int | None] = {}
    stubs = {LOGGER: 0, LIRO_LOCK: 0, LIRO_UNLOCK: 0, **dict(cls.stubs)}
    for n_inst, inst in enumerate(cls.instances):
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(_STOP, 0x1000)
        mu.mem_write(_STOP, b"\x00\xbf" * 8)
        mu.mem_map(_STACK, 0x20000)
        mu.mem_map(_SCRATCH, 0x40000)
        mu.mem_map(base, (len(data) + 0xFFFFFF) & ~0xFFFFFF)
        mu.mem_write(base, data)
        mu.mem_map(_DFE_LO, _DFE_HI - _DFE_LO)
        if fill:
            mu.mem_write(_DFE_LO, struct.pack("<I", fill) * ((_DFE_HI - _DFE_LO) // 4))
        state = {"fn": cls.ctor, "fixture": False}

        def on_mem(uc, access, address, size, value, _ud):
            if not domains.is_target(address):
                return
            pc = uc.reg_read(UC_ARM_REG_PC) & ~1
            kind = "write" if access == UC_MEM_WRITE else "read"
            val = value & ((1 << (8 * size)) - 1) if kind == "write" and not state["fixture"] else None
            out[(n_inst, state["fn"], pc, address, kind, size)] = val

        def make_stub(va, ret):
            def hook(uc, _a, _s, _d):
                key = f"{va:#x}"
                stats.stub_hits[key] = stats.stub_hits.get(key, 0) + 1
                uc.reg_write(UC_ARM_REG_R0, ret)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return hook

        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mem, begin=_DFE_LO, end=_DFE_HI - 1)
        for va, ret in stubs.items():
            mu.hook_add(UC_HOOK_CODE, make_stub(va, ret), begin=va, end=va + 1)

        def call(fn: int, r0: int, r1: int = 0, r2: int = 0, fixture: bool = False) -> bool:
            state["fn"], state["fixture"] = fn, fixture
            mu.reg_write(UC_ARM_REG_CPSR, mu.reg_read(UC_ARM_REG_CPSR) & ~((3 << 25) | (0x3F << 10)))
            for reg, v in ((UC_ARM_REG_R0, r0), (UC_ARM_REG_R1, r1), (UC_ARM_REG_R2, r2), (UC_ARM_REG_R3, 0)):
                mu.reg_write(reg, v)
            mu.reg_write(UC_ARM_REG_SP, _STACK + 0x1F000)
            mu.reg_write(UC_ARM_REG_LR, _STOP | 1)
            try:
                mu.emu_start(fn | 1, _STOP, count=_MAX_INSNS)
            except UcError:
                return False
            return mu.reg_read(UC_ARM_REG_PC) & ~1 == _STOP

        mu.mem_write(_SCRATCH, bytes(0x1000))
        mu.mem_write(_OBJ + 8, bytes((inst[0],)))
        args = list(inst) + [0, 0]
        if not call(cls.ctor, _OBJ, args[0], args[1]):
            stats.incomplete_calls.append(f"{cls.name} ctor {inst} fill={fill:#x}")
            continue
        for mc in cls.calls:
            fn = mc.va if mc.va is not None else _u32(data, base, cls.vtable + 4 * mc.slot) & ~1
            regs = list(mc.args) + [0, 0]
            if mc.arg_id is not None:
                mu.mem_write(_ARG + 8, bytes((mc.arg_id,)))
                mu.mem_write(_ARG, struct.pack("<I", _SUB if mc.arg_sub else 0))
                regs[0] = _ARG
            stats.replayed_calls += 1
            if not call(fn, _OBJ, regs[0], regs[1], mc.fixture_values):
                # A poll that never sees its exit bit (all-ones fill) ends here.
                stats.incomplete_calls.append(f"{cls.name} {fn:#x} {inst} fill={fill:#x}")
    return out


def replay_sites(data: bytes, base: int = ORIL_BASE,
                 classes: tuple[ObjectClass, ...] = CLASSES) -> tuple[list[AccessSite], ObjbaseStats]:
    stats = ObjbaseStats(classes=len(classes))
    sites: list[AccessSite] = []
    for cls in classes:
        runs = [_replay_class(data, base, cls, fill, stats) for fill in (0, 0xFFFFFFFF)]
        found: set[AccessSite] = set()
        for key in set(runs[0]) | set(runs[1]):
            _inst, fn, site, addr, kind, width = key
            value = None
            if kind == "write" and key in runs[0] and key in runs[1] and runs[0][key] == runs[1][key]:
                value = runs[0][key]
            found.add(AccessSite(fn, site, addr, kind, width, value, False))
        sites.extend(sorted(found, key=lambda s: (s.function_va, s.site_va, s.address, s.kind,
                                                   s.width, -1 if s.value is None else s.value)))
    return sites, stats


# --------------------------------------------------------------------------- headers
def header_records(data: bytes, base: int = ORIL_BASE, lookup: int = HEADER_LOOKUP,
                   ids=HEADER_IDS) -> tuple[list[int], list[int]]:
    """Replay the header lookup for every ID; return (distinct headers, failed IDs).

    An ID fails if the call faults, does not return, returns a value outside the
    image, or touches device memory (a pure table lookup must not).
    """
    from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc, UcError
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A9)

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
    mu.mem_map(_STOP, 0x1000)
    mu.mem_write(_STOP, b"\x00\xbf" * 8)
    mu.mem_map(_STACK, 0x20000)
    mu.mem_map(base, (len(data) + 0xFFFFFF) & ~0xFFFFFF)
    mu.mem_write(base, data)
    mu.mem_map(_DFE_LO, _DFE_HI - _DFE_LO)
    touched: list[int] = []
    mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                lambda uc, acc, addr, size, val, ud: touched.append(addr), begin=_DFE_LO, end=_DFE_HI - 1)
    headers: set[int] = set()
    failed: list[int] = []
    for i in ids:
        touched.clear()
        mu.reg_write(UC_ARM_REG_CPSR, mu.reg_read(UC_ARM_REG_CPSR) & ~((3 << 25) | (0x3F << 10)))
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_R1, i)
        mu.reg_write(UC_ARM_REG_SP, _STACK + 0x1F000)
        mu.reg_write(UC_ARM_REG_LR, _STOP | 1)
        try:
            mu.emu_start(lookup | 1, _STOP, count=_MAX_INSNS)
        except UcError:
            failed.append(i)
            continue
        ret = mu.reg_read(UC_ARM_REG_R0)
        if (mu.reg_read(UC_ARM_REG_PC) & ~1 != _STOP or touched
                or not base <= ret < base + len(data)):
            failed.append(i)
            continue
        headers.add(ret)
    return sorted(headers), failed


# --------------------------------------------------------------------------- scripts
def _is_dev(a: int) -> bool:
    return a >= 0xF0000000


def _script_at(words, base: int, va: int) -> list[tuple[int, int, int]] | None:
    """Return the (pair VA, address, value) list of a terminated script at ``va``, or None."""
    k = (va - base) // 4
    if va % 4 or not 0 <= k < len(words):
        return None
    pairs = []
    while k + 1 < len(words) and _is_dev(words[k]) and len(pairs) < _MAX_SCRIPT_PAIRS:
        pairs.append((base + 4 * k, words[k], words[k + 1]))
        k += 2
    return pairs if pairs and k < len(words) and words[k] == 0 else None


def script_sites(data: bytes, base: int, headers: list[int],
                 slots: tuple[HeaderSlot, ...] = HEADER_SLOTS) -> tuple[list[AccessSite], ObjbaseStats]:
    """Sites of scripts in declared header slots; other referenced scripts become leads."""
    stats = ObjbaseStats()
    n = len(data) // 4
    words = struct.unpack_from(f"<{n}I", data, 0)
    used: dict[int, list[tuple[int, int, int]]] = {}
    per_slot: dict[str, set[int]] = {}
    for h in headers:
        for slot in slots:
            k = (h + slot.offset - base) // 4
            if not 0 <= k < n:
                continue
            ptr = words[k]
            pairs = _script_at(words, base, ptr)
            if pairs is None:
                continue
            used[ptr] = pairs
            per_slot.setdefault(f"+{slot.offset:#04x}", set()).add(ptr)
    sites: list[AccessSite] = []
    for start in sorted(used):
        for pair_va, addr, value in used[start]:
            if domains.is_target(addr):
                sites.append(AccessSite(SCRIPT_PLAYER, pair_va, addr, "write", 4, value, False))
    # Leads: every other pointer-referenced terminated script that touches a target page.
    starts: set[int] = set()
    for i, w in enumerate(words):
        if domains.is_target(w) and i + 1 < n:
            j = i
            while j - 2 >= 0 and _is_dev(words[j - 2]):
                j -= 2
            starts.add(base + 4 * j)
    candidates = {}
    for s in starts:
        pairs = _script_at(words, base, s)
        if pairs is not None:
            candidates[s] = pairs
    leads: dict[str, int] = {}
    for start in sorted({w for w in words if w in candidates} - set(used)):
        for page in sorted({domains.page_of(a) for _va, a, _v in candidates[start] if domains.is_target(a)}):
            key = f"{page:#x}"
            leads[key] = leads.get(key, 0) + 1
    stats.scripts = len(used)
    stats.script_pairs_on_target = len(sites)
    stats.script_slots = {k: len(v) for k, v in sorted(per_slot.items())}
    stats.script_leads = leads
    return sites, stats


def object_base_sites(data: bytes, base: int = ORIL_BASE) -> tuple[list[AccessSite], list[AccessSite], ObjbaseStats]:
    """Return (replay sites, script sites, stats)."""
    replay, stats = replay_sites(data, base)
    headers, failed = header_records(data, base)
    scripts, sstats = script_sites(data, base, headers)
    stats.headers = [f"{h:#x}" for h in headers]
    stats.lookup_failed_ids = failed
    stats.scripts, stats.script_pairs_on_target = sstats.scripts, sstats.script_pairs_on_target
    stats.script_slots, stats.script_leads = sstats.script_slots, sstats.script_leads
    return replay, scripts, stats
