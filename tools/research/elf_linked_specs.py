#!/usr/bin/env python3
"""Linked replay of the LOCATED exports of libmpr.so and libObj.so (E2749).

E2743 and E2745 prove contracts of functions that stay inside one shared
object; a call through the PLT stops them (``plt-call``). This tool maps the
target library together with every library of its ``DT_NEEDED`` closure, binds
the imports eagerly to their providers and runs the same engines again, so a
call through the PLT runs the provider's original code:

* **Linked set.** The closure is walked breadth-first and every library is
  found by ``DT_SONAME`` (falling back to the file name) in the two updater
  library directories, exactly as E2741 / ``import-providers.json``. Every
  input is pinned by SHA-256 (``PINS``); any other file is refused. The target
  keeps its link-time addresses (load base 0, the map's addresses); every other
  library gets its own page-aligned base (``LAYOUT``).
* **Relocations.** ``R_ARM_RELATIVE``, ``R_ARM_ABS32``, ``R_ARM_GLOB_DAT`` and
  ``R_ARM_JUMP_SLOT`` are applied (``DT_REL`` addend in place). A symbol is
  bound to its first definition in the lookup scope ``[target] + BFS order``
  (the E2741 provider rule). A symbol with no definition is *unbound*: a weak
  data reference reads 0 (glibc), any other reference holds an address in the
  unmapped page ``UNBOUND_BASE`` so that a call or load through it stops. Every
  other relocation type is recorded as not applied.
* **SPEC_READY tier.** The E7001 call-DAG engine (``thumb_dag_contract``) is
  run over the linked image. A ``BLX`` into a ``.plt`` entry decodes the three
  original ARM stub instructions, reads the eagerly bound GOT slot (recorded as
  a literal word) and continues in the provider's original code, Thumb or ARM.
  Everything else is unchanged: any ``SVC``, coprocessor access (TLS),
  indirect call or branch, kernel user helper or unbound import rejects the
  row; the E2743 shared-object rules hold for every executed instruction and
  literal except the PLT stubs and their GOT slots; the replay
  (``thumb_leaf_replay.prove``) runs the entry, the stubs and every provider
  instruction as original bytes with no synthesized return and must witness
  every path and execute every decoded instruction.
* **DECOMPILED tier.** A row the symbolic tier does not prove is decoded
  (recursive descent over its own row: every instruction, branch, direct call
  and PLT call with its bound provider) and run concretely in the linked
  Unicorn machine (target at ``RUN_BASE``, page 0 unmapped) under labelled
  constructed profiles. A run ends at a return to the caller or at a stop
  (``STOPS``: ``svc``, ``tls``, ``kuser-helper``, ``unbound-import``,
  ``indirect-call``, ``indirect-branch``, ``unapplied-relocation``), a fault or
  the instruction budget. As in the accepted av-cam linked grading (E7020,
  E7023), the row is ``DECOMPILED`` when its decode is complete and at least two
  profiles return cleanly (``SP`` and ``r4``-``r11`` restored, no stop).
  Its ledger record carries the exact addresses of the decode (callees,
  branch edges, tails, PLT calls, returns) with ``decode_sha256`` and
  ``body_sha256``, and the flag ``startup_state`` when every clean run reads a
  zero word of the target's own writable segment that it never wrote (the row
  is then graded on the unconstructed startup state; no constructor ran).

Commands::

    elf_linked_specs pins    libmpr TREE                  # print the linked set and hashes
    elf_linked_specs scan    libmpr TREE --db DB --out DIR --jobs N
    elf_linked_specs ledger  libmpr DIR/libmpr_linked_scan.json
    elf_linked_specs apply   libmpr --db DB
    elf_linked_specs verify  libmpr TREE --db DB --jobs N

Internal rows (E2751): the same two tiers over the unnamed ``.ARM.exidx`` rows
that E2745 did not grade, in address order (``--limit`` takes a prefix)::

    elf_linked_specs scan-internal   libmpr TREE --db DB --out DIR --base-rev REV --jobs N
    elf_linked_specs ledger-internal libmpr DIR/libmpr_linked_internal_scan.json
    elf_linked_specs apply-internal  libmpr --db DB
    elf_linked_specs decode-internal libmpr TREE --db DB --out FILE
    elf_linked_specs verify-internal libmpr TREE --db DB --jobs N

``TREE`` is the ``firmware.tar_unpacked/0700_part_image/dev`` directory of the
updater (it holds ``nflasha15_unpacked/lib`` and ``nflasha7_unpacked/lib``).
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import struct

try:  # imported as tools.research.elf_linked_specs
    from tools.research import elf_dag_specs as dagspecs
    from tools.research import elf_leaf_specs as specs
    from tools.research import thumb_dag_contract as dag
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:  # imported with tools/research on sys.path
    import elf_dag_specs as dagspecs  # type: ignore
    import elf_leaf_specs as specs  # type: ignore
    import thumb_dag_contract as dag  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore

EVIDENCE = "E2749"
LEDGER = "linked-functions.jsonl"
LIB_DIRS = ("nflasha15_unpacked/lib", "nflasha7_unpacked/lib")
RANDOM_CASES = specs.RANDOM_CASES
MAX_CONTRACT = specs.MAX_CONTRACT
LIMITS = dag.DagLimits()

R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_RELATIVE = 2, 21, 22, 23
APPLIED = (R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_RELATIVE)
STT_OBJECT, STT_FUNC, STT_TLS, STT_GNU_IFUNC = 1, 2, 6, 10
STB_GLOBAL, STB_WEAK = 1, 2
DT_NEEDED, DT_SONAME = 1, 14

#: First page of the unbound-import sentinels; slot ``k`` holds ``UNBOUND_BASE + 16 * k``.
UNBOUND_BASE = 0xE0000000
#: Linux ARM kernel user helpers (``__kuser_*``), never mapped.
KUSER_LOW, KUSER_HIGH = 0xFFFF0F60, 0xFFFF1000
#: First base for the libraries of the closure; each base is 1 MiB aligned.
PROVIDER_BASE = 0x10000000
#: Base of the target in the concrete runs. The symbolic tier keeps the target at its
#: link-time addresses (base 0, the map's addresses); a run needs page 0 unmapped so
#: that a NULL access faults instead of reading the ELF header.
RUN_BASE = 0x02000000
ALIGN = 0x100000

#: SHA-256 of every file of the two linked sets, by ``DT_SONAME`` (or file name).
PINS = {
    "dataflowInfraFramework.so": "a8319725c8be5d41b2bbd359f1a9003878c005cc211b14aa8f958e9621d31d67",
    "ld-linux.so.3": "7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c",
    "libAK8975.so": "286e684899ecb2806373129c1bf78a7b9f0cd5c8738f4f36e2c63a6fb3abc05c",
    "libBizFw.so": "f2e786235890bd008ea8212741dbcb45bd95979a75b045d23177ecf568dea332",
    "libBizFw2.so": "de69eb5e61f92651d8750dadaa3296479f925f69ce8b43067708836ac43b7525",
    "libGOConnectionManager.so": "1b267eeb73134a16861d9a1685dec72fa7f38447d3e09f7e4f532e03b59fed2e",
    "libInfraFsys.so": "75f24fd03f4a187563622d6320f0690108fa6e231ac6e84cbda9303b8dc9af2c",
    "libInfraMediaCommon.so": "e03083e92240f752959449ccf7aaca185a937d14f34902eda39b9ee76850b86c",
    "libInfraMediaDetect.so": "c983799c8a7647797c6f4072821dbe7c75aca81bcbcdfb41dd4a3ffbf46e7025",
    "libInfraMediaMount.so": "bec1c09e6c56ddcb51c0837ccc1d8fde33cc34f01c2d51a9f8a783ca309f84e4",
    "libInfraUsbCmn.so": "5338bafbb545ebc223fac15c9253a41ac9fe49c01fe32c73af40c3fb50eec0a6",
    "libMWF.so": "a79dc0d558e6454e31e57ea3b026364be924d0e78c1b6101015125a249f7e274",
    "libNetCommon.so": "2eeb3ada40190287c8d5dd75ccc7b64a1ee281e70ad5a4ffc8b34e6516b1607d",
    "libNetContUtil.so": "d58322c2ce0364d4257c76c00543c2656d5dcf6734fb53fd6e768e18782b2f25",
    "libNetRemote.so": "704efc885c90f1f3f1a3baf30fe1c0d26c1ae70b51a668335142ecb6a9d57789",
    "libObj.so": "60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1",
    "libSysDef.so": "4b132f759fd427872de01f25fdc6d4d3d02b3dd294d143436627f32e7c93a6f7",
    "libUsbControl.so": "70cd5742fde9eea78c60905e4015531b4c3ab2668d2cb85c934531f451f1211f",
    "libbackup.so": "ab3ad7b492a1654bfa3f1468106785f933539fffcbe709f808af8dc2c59bbc15",
    "libc.so.6": "bceb5cfb7769b54bf9c9d178b8a5f4579531c0f60e673cbcae872a8c7a3508fb",
    "libclema.so": "aa82e72025c57e5b4c91dd42ec53195c0d4742839fd997ffe872165950fb88f9",
    "libcompassutil.so": "67f6dd3624b8146489d8e043045da8bf507f6275afab02b18a32833495267559",
    "libcrypto.so.1.0.0": "7dd0e53d1e3a7fc9c69228fea06219f9466d7624d48f5c6cc799cf308ab0891a",
    "libdl.so.2": "ec86a3438cf7df1951be3023b3ddc90d5b6360fa48e60d20cc8b497a6345ef35",
    "libexpat.so.1": "93884b6171e954ff5491d60da57a0aa1efd8607dbcc967437257be0a1a6b1a81",
    "libgcc_s.so.1": "8bd5d5090857668a81b23077a662a7749279ff1c729fb205b9c886d2178a51a9",
    "libm.so.6": "242ead6d18e4daf0654e77dacab176a6bda111e2471295a90c41e1808e01dcf2",
    "libmintx.so": "937d68d1e3ca79300d1b8892b0e04e36d1c6d6a52c68ef594f5a43a06dafe252",
    "libmpr.so": "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12",
    "libmprctrl.so": "c2a2512a8c4f59addb2fbd4c8f658fc74b62a3a7eed0e281ce09d03c20e1bdd9",
    "libosal_uipc.so": "b6ded35add9582413b401cf4db78ec2c9a201b632e78c2731d6bbb379249b3eb",
    "libosal_utm.so": "dcdb2ac0cae38fe6a1960e3bc9d9aca9cfdf117068db06fecf76ffbaab1023e8",
    "libpro00.so": "d39d2979917b0e880600e8aafc62e59f39ee93b53bbc805596654e3bd9b7f7b0",
    "libpthread.so.0": "938387093567f5721bdeafa5bf68275d3a8705c8c6536745358e229af27fcab8",
    "libpwinfo.so": "c54bac6587a3b32e1fb3f6a34e3bf9fe56ea154a9b3d26753e5c3fec01cc1f0b",
    "librt.so.1": "99bde73892bff8c0de68cba6945ba3bf7b58841b39f9bfe2576c80a8d194c16c",
    "libsencore.so": "768bf23f48371538a01a681db4e8b24b9910aa2612b9a54133d7cf30f4d0dcc5",
    "libssl.so.1.0.0": "524f9198e5641570494c1f5dba98e4360c3b8de3236200f60d10bdd17b583763",
    "libssp.so.0": "ab8da476bd2511f0b5173adbab0bb72d76e64728f6f2a1af0f8eda80319c6a8e",
    "libstdc++.so.6": "aee778e0f0d6a4dc6031d3e50940ff831a4222d9efa438fcdd28599e07e75918",
    "libtestcmd.so": "73a821223927d905208d64aacbacc1182822b70dc2e272f08e71ed4382d94359",
    "libutil_date.so": "2b8a0b4f24039940ffe55b58ca530b5d18cbdf054a99f1604e9405291bf61143",
}


# --------------------------------------------------------------------------
# ELF modules.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Symbol:
    name: str
    value: int
    size: int
    sym_type: int
    bind: int
    shndx: int


@dataclass
class Module:
    soname: str
    path: str
    sha256: str
    data: bytes
    loads: list            # (vaddr, offset, filesz, memsz, flags)
    needed: list
    symbols: list          # .dynsym in order
    rel: list              # (place, type, symbol index) from DT_REL and DT_JMPREL
    plt: tuple             # (low, high) of .plt or (0, 0)
    text: tuple            # (low, high) of .text or (0, 0)
    base: int = 0
    defined: dict = field(default_factory=dict)

    @property
    def span(self) -> int:
        return max(v + m for v, _o, _f, m, _fl in self.loads)


def _cstr(blob: bytes, offset: int) -> str:
    return blob[offset:blob.index(b"\0", offset)].decode("ascii", "replace")


def parse_module(path: Path) -> Module:
    data = Path(path).read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise ValueError(f"{path}: not ELF32 LE")
    if struct.unpack_from("<H", data, 18)[0] != 40:
        raise ValueError(f"{path}: not ARM")
    phoff, shoff = struct.unpack_from("<II", data, 28)
    phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 42)
    loads, dynamic = [], None
    for number in range(phnum):
        p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, p_flags, _al = \
            struct.unpack_from("<8I", data, phoff + number * phentsize)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))
        elif p_type == 2:
            dynamic = (p_offset, p_filesz)
    sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
    names = data[sections[shstrndx][4]:sections[shstrndx][4] + sections[shstrndx][5]]
    by_name = {_cstr(names, s[0]): s for s in sections}
    symbols: list[Symbol] = []
    dynsym = next((s for s in sections if s[1] == 11), None)
    if dynsym is not None:
        strtab = data[sections[dynsym[6]][4]:sections[dynsym[6]][4] + sections[dynsym[6]][5]]
        blob = data[dynsym[4]:dynsym[4] + dynsym[5]]
        for i in range(len(blob) // 16):
            st_name, st_value, st_size, st_info, _other, st_shndx = \
                struct.unpack_from("<IIIBBH", blob, i * 16)
            symbols.append(Symbol(_cstr(strtab, st_name), st_value, st_size, st_info & 15,
                                  st_info >> 4, st_shndx))
    needed, soname, tags = [], None, {}
    if dynamic is not None:
        dstr = by_name.get(".dynstr")
        dynstr = data[dstr[4]:dstr[4] + dstr[5]] if dstr else b""
        for i in range(dynamic[1] // 8):
            tag, value = struct.unpack_from("<iI", data, dynamic[0] + i * 8)
            if tag == 0:
                break
            if tag == DT_NEEDED:
                needed.append(_cstr(dynstr, value))
            elif tag == DT_SONAME:
                soname = _cstr(dynstr, value)
            tags.setdefault(tag, value)

    def file_offset(vaddr: int) -> int:
        for v, o, f, _m, _fl in loads:
            if v <= vaddr < v + f:
                return o + vaddr - v
        raise ValueError(f"{path}: {vaddr:#x} is not file-backed")

    rel = []
    for start_tag, size_tag in ((17, 18), (23, 2)):   # DT_REL/DT_RELSZ, DT_JMPREL/DT_PLTRELSZ
        if start_tag in tags:
            if start_tag == 23 and tags.get(20, 17) != 17:
                raise ValueError(f"{path}: DT_PLTREL is not DT_REL")
            offset = file_offset(tags[start_tag])
            for k in range(tags.get(size_tag, 0) // 8):
                place, info = struct.unpack_from("<II", data, offset + 8 * k)
                rel.append((place, info & 0xFF, info >> 8))
    plt = by_name.get(".plt")
    text = by_name.get(".text")
    module = Module(soname or Path(path).name, str(path), hashlib.sha256(data).hexdigest(), data,
                    loads, needed, symbols, rel,
                    (plt[3], plt[3] + plt[5]) if plt else (0, 0),
                    (text[3], text[3] + text[5]) if text else (0, 0))
    for sym in symbols:
        if sym.name and sym.shndx != 0 and sym.bind in (STB_GLOBAL, STB_WEAK) \
                and sym.sym_type in (0, STT_OBJECT, STT_FUNC, STT_TLS, STT_GNU_IFUNC):
            module.defined.setdefault(sym.name, sym)
    return module


def library_index(tree: Path) -> dict[str, Path]:
    """``name -> path`` over the two library directories, ``DT_SONAME`` then file name (E2741)."""
    index: dict[str, Path] = {}
    for sub in LIB_DIRS:
        directory = Path(tree) / sub
        for name in sorted(os.listdir(directory)):
            path = directory / name
            if not path.is_file() or path.is_symlink():
                continue
            with open(path, "rb") as handle:
                if handle.read(6) != b"\x7fELF\x01\x01":
                    continue
            try:
                soname = _soname_of(path)
            except (ValueError, struct.error, IndexError):
                continue
            for key in (soname, name):
                if key and key not in index:
                    index[key] = path
    return index


def _soname_of(path: Path) -> str | None:
    data = path.read_bytes()
    phoff, = struct.unpack_from("<I", data, 28)
    phentsize, phnum = struct.unpack_from("<HH", data, 42)
    shoff, = struct.unpack_from("<I", data, 32)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 46)
    sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
    dyn = next((s for s in sections if s[1] == 6), None)
    if dyn is None:
        return None
    dynstr = data[sections[dyn[6]][4]:sections[dyn[6]][4] + sections[dyn[6]][5]]
    for i in range(dyn[5] // 8):
        tag, value = struct.unpack_from("<iI", data, dyn[4] + i * 8)
        if tag == 0:
            break
        if tag == DT_SONAME:
            return _cstr(dynstr, value)
    return None


TARGETS = {"libmpr": "libmpr.so", "libobj": "libObj.so"}


def closure(tree: Path, target: str) -> tuple[list[str], dict[str, Path]]:
    """``(BFS order without the target, index)`` exactly as E2741."""
    index = library_index(tree)
    first = parse_module(index[target])
    order, seen, queue = [], {target}, deque(first.needed)
    while queue:
        name = queue.popleft()
        if name in seen:
            continue
        seen.add(name)
        order.append(name)
        if name in index:
            queue.extend(m for m in parse_module(index[name]).needed if m not in seen)
    return order, index


# --------------------------------------------------------------------------
# The linked image.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Region:
    low: int
    high: int        # file-backed + bss end
    flags: int
    module: str


class LinkedImage(leaf.CodeImage):
    """Every module of the closure at its base, with the applied relocations."""

    def __init__(self, tree: Path, target: str, check_pins: bool = True,
                 target_base: int = 0) -> None:
        order, index = closure(tree, target)
        missing = [name for name in order if name not in index]
        if missing:
            raise SystemExit(f"libraries of the closure not found: {missing}")
        self.order = order
        self.modules: list[Module] = [parse_module(index[target])]
        self.modules += [parse_module(index[name]) for name in order]
        if check_pins:
            for module in self.modules:
                pinned = PINS.get(module.soname)
                if pinned != module.sha256:
                    raise SystemExit(f"{module.path}: SHA-256 {module.sha256} is not pinned "
                                     f"for {module.soname}")
        base = PROVIDER_BASE
        self.modules[0].base = target_base
        for module in self.modules[1:]:
            module.base = base
            base = (base + module.span + ALIGN - 1) // ALIGN * ALIGN + ALIGN
        self.target = self.modules[0]
        if target_base + self.target.span > PROVIDER_BASE:
            raise SystemExit("the target does not fit below PROVIDER_BASE")
        self.by_name = {module.soname: module for module in self.modules}
        self.mem: dict[int, bytearray] = {}
        self.regions: list[Region] = []
        for module in self.modules:
            for vaddr, offset, filesz, memsz, flags in module.loads:
                low = module.base + vaddr
                chunk = module.data[offset:offset + filesz] + bytes(memsz - filesz)
                self.regions.append(Region(low, low + memsz, flags, module.soname))
                self._write(low, chunk)
        self.regions.sort(key=lambda region: region.low)
        self._lows = [region.low for region in self.regions]
        self.base, self.end, self.data = 0, 0xFFFFFFFF, b""
        self.places: dict[int, dict] = {}       # absolute place -> relocation record
        self.unapplied: Counter = Counter()
        self.unbound: dict[str, int] = {}       # symbol -> sentinel address
        self.plt_slots: dict[int, int] = {}     # absolute PLT entry -> absolute GOT slot
        self.thumb_stubs: dict[int, int] = {}   # absolute Thumb stub -> ARM PLT entry
        for module in self.modules:
            self._relocate(module)
            self._plt_entries(module)
        self.set_sha256 = hashlib.sha256("".join(
            f"{module.soname}={module.sha256}@{module.base:#010x}\n"
            for module in self.modules).encode()).hexdigest()

    # ---- memory ------------------------------------------------------------
    def _write(self, address: int, data: bytes) -> None:
        position = 0
        while position < len(data):
            here = address + position
            page, offset = here >> 12, here & 0xFFF
            take = min(4096 - offset, len(data) - position)
            buf = self.mem.get(page)
            if buf is None:
                buf = self.mem[page] = bytearray(4096)
            buf[offset:offset + take] = data[position:position + take]
            position += take

    def write_word(self, address: int, value: int) -> None:
        self._write(address, struct.pack("<I", value & 0xFFFFFFFF))

    def region(self, address: int, size: int = 1) -> Region | None:
        position = bisect.bisect_right(self._lows, address) - 1
        if position >= 0:
            region = self.regions[position]
            if address + size <= region.high:
                return region
        return None

    def read(self, address: int, size: int) -> bytes:
        if self.region(address, size) is None:
            raise leaf.Reject("outside-image", f"{address:#x}+{size}")
        out = bytearray()
        position = 0
        while position < size:
            here = address + position
            offset = here & 0xFFF
            take = min(4096 - offset, size - position)
            out += self.mem[here >> 12][offset:offset + take]
            position += take
        return bytes(out)

    def word(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def executable(self, address: int, size: int = 2) -> bool:
        region = self.region(address, size)
        return region is not None and bool(region.flags & specs.PF_X)

    def module_of(self, address: int) -> Module | None:
        region = self.region(address)
        return self.by_name[region.module] if region else None

    # ---- symbols and relocations --------------------------------------------
    def lookup(self, name: str) -> tuple[Module, Symbol] | None:
        """First definition in ``[target] + BFS order`` (the E2741 provider rule)."""
        for module in self.modules:
            sym = module.defined.get(name)
            if sym is not None:
                return module, sym
        return None

    def _relocate(self, module: Module) -> None:
        for place, rtype, sym_index in module.rel:
            absolute = module.base + place
            sym = module.symbols[sym_index] if sym_index else None
            record = {"module": module.soname, "type": rtype,
                      "symbol": sym.name if sym else None}
            if rtype not in APPLIED:
                self.unapplied[(module.soname, rtype)] += 1
                record["applied"] = False
                self.places[absolute] = record
                continue
            addend = self.word(absolute)
            if rtype == R_ARM_RELATIVE:
                value = module.base + addend
            else:
                found = self.lookup(sym.name) if sym and sym.name else None
                if found is None or found[1].sym_type in (STT_TLS, STT_GNU_IFUNC):
                    weak = sym is not None and sym.bind == STB_WEAK
                    record["unbound"] = True
                    if weak and rtype != R_ARM_JUMP_SLOT:
                        value = 0
                    else:
                        key = sym.name if sym else f"#{sym_index}"
                        value = self.unbound.setdefault(key, UNBOUND_BASE + 16 * len(self.unbound))
                    if found is not None:
                        record["provider_type"] = found[1].sym_type
                else:
                    provider, target = found
                    record["provider"] = provider.soname
                    value = provider.base + target.value
                    if rtype == R_ARM_ABS32:
                        value += addend
            record["applied"] = True
            record["value"] = value & 0xFFFFFFFF
            self.write_word(absolute, value)
            self.places[absolute] = record

    def _plt_entries(self, module: Module) -> None:
        """Map every ARM PLT entry of ``module`` to the GOT slot its three instructions load.

        An entry is ``add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!``. Some
        entries are preceded by the Thumb stub ``bx pc; nop`` (``0x4778 0x46c0``)
        for Thumb branches that cannot interwork; the stub is recorded too.
        """
        low, high = module.plt
        if not high:
            return
        address = (low + 3) & ~3
        while address + 4 <= high:
            if address + 12 <= high:
                words = struct.unpack("<3I", self.read(module.base + address, 12))
                slot = _plt_slot(module.base + address, words)
                if slot is not None:
                    self.plt_slots[module.base + address] = slot
                    address += 12
                    continue
            if self.read(module.base + address, 4) == b"\x78\x47\xc0\x46":
                self.thumb_stubs[module.base + address] = module.base + address + 4
            address += 4

    def where(self, address: int) -> str:
        """A target address as ``0x...``, a provider address as ``soname+offset``."""
        module = self.module_of(address)
        if module is None:
            return f"{address:#x}"
        if module is self.target:
            return f"{address - module.base:#010x}"
        return f"{module.soname}+{address - module.base:#x}"

    def relocated(self, address: int, size: int) -> bool:
        return any(address + index in self.places or (address + index) & ~3 in self.places
                   for index in range(size))

    def plt_entry(self, address: int) -> int | None:
        return self.plt_slots.get(address)


def _plt_slot(address: int, words: tuple[int, int, int]) -> int | None:
    """The GOT slot of ``add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!`` at ``address``."""
    w0, w1, w2 = words
    if (w0 & 0xFFFFF000) != 0xE28FC000 or (w1 & 0xFFFFF000) != 0xE28CC000 \
            or (w2 & 0xFFFFF000) != 0xE5BCF000:
        return None

    def imm(word: int) -> int:
        rot = ((word >> 8) & 0xF) * 2
        value = word & 0xFF
        return ((value >> rot) | (value << (32 - rot))) & 0xFFFFFFFF if rot else value

    return (address + 8 + imm(w0) + imm(w1) + (w2 & 0xFFF)) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# SPEC_READY tier: the E7001 call-DAG engine across the PLT.
# --------------------------------------------------------------------------

class _LinkedDeriver(dag._DagDeriver):
    """``_DagDeriver`` over the linked image; a PLT entry continues in its bound provider."""

    def __init__(self, image: LinkedImage, limits: dag.DagLimits) -> None:
        super().__init__(image, 0, 0xFFFFF000, limits)
        self.linked = image
        self.plt_calls: list[tuple[int, int, str]] = []   # (entry, slot, symbol)
        self.stub_insns: set[int] = set()

    def _ensure_decoded(self, pc: int, jumped: bool, arm_mode: bool = False) -> leaf.Insn:
        if KUSER_LOW <= pc < KUSER_HIGH:
            raise leaf.Reject("kuser-helper", f"{pc:#x}")
        if not self.linked.executable(pc, 4 if arm_mode else 2):
            raise leaf.Reject("target-outside-code", f"{pc:#x}")
        return super()._ensure_decoded(pc, jumped, arm_mode)

    def _exec_dag(self, st, insn: leaf.Insn, events: list):
        address = insn.address
        if not st.arm_mode and address in self.linked.thumb_stubs:
            # bx pc; nop -> ARM state at the next word, which is the PLT entry.
            self.stub_insns.add(address)
            st.arm_mode = True
            return self.linked.thumb_stubs[address], True
        if st.arm_mode and address in self.linked.plt_slots:
            slot = self.linked.plt_slots[address]
            for following in (address + 4, address + 8):
                self._ensure_decoded(following, False, True)
                self.visited_insns.add(following)
            self.stub_insns.update((address, address + 4, address + 8))
            record = self.linked.places.get(slot, {})
            if record.get("type") != R_ARM_JUMP_SLOT:
                raise leaf.Reject("plt-slot-not-jump-slot", f"{address:#x}")
            if record.get("unbound"):
                raise leaf.Reject("unbound-import", record.get("symbol") or f"{slot:#x}")
            self.literals.add((slot, 4))
            self.plt_calls.append((address, slot, record.get("symbol")))
            self._set(st, insn, "r12", leaf.const(slot))
            value = self.linked.word(slot)
            st.arm_mode = not value & 1
            return (value & ~1) if value & 1 else value, True
        return super()._exec_dag(st, insn, events)


def derive_linked(image: LinkedImage, start: int, row_end: int,
                  limits: dag.DagLimits = LIMITS):
    """``thumb_dag_contract.derive_dag`` with the linked deriver; returns (dag, deriver)."""
    if start & 1:
        raise leaf.Reject("odd-entry", f"{start:#x}")
    deriver = _LinkedDeriver(image, limits)
    tree = deriver.explore_dag(dag._DagState(), start, jumped=True)
    if not deriver.return_sites:
        raise leaf.Reject("no-return")
    insns = {pc: deriver.decoded_insns[pc] for pc in sorted(deriver.visited_insns)}
    if len(insns) > limits.max_instructions:
        raise leaf.Reject("body-too-large", f"more than {limits.max_instructions} instructions")
    occupied: set[int] = set()
    for item in insns.values():
        for half in range(item.address, item.end, 2):
            if half in occupied:
                raise leaf.Reject("overlapping-decode", f"{half:#x}")
            occupied.add(half)
    body = leaf.Body(start, max(item.end for item in insns.values()), insns,
                     tuple(sorted(deriver.return_sites)), 0)
    contract = leaf.Contract(start, body, tree, deriver.paths, deriver.loads,
                             tuple(sorted(deriver.literals)), -deriver.low, deriver.pruned,
                             tuple(sorted(deriver.inputs)), limits)
    crosses_row = bool(deriver.callees) or any(not (start <= pc < row_end) for pc in insns)
    found = dag.DagContract(contract, tuple(sorted(deriver.callees)),
                            deriver.max_depth_used, crosses_row)
    return found, deriver


def check_linked_load_base(image: LinkedImage, deriver: _LinkedDeriver, contract) -> None:
    """The E2743 shared-object rules over every executed instruction and literal,
    except the PLT stubs and the GOT slots they load (eagerly bound ``R_ARM_JUMP_SLOT``)."""
    slots = {slot for _entry, slot, _name in deriver.plt_calls}
    for insn in contract.body.insns.values():
        if insn.address in deriver.stub_insns:
            continue
        if specs._reads_pc_value(insn):
            raise leaf.Reject("load-base-dependent", f"{insn.address:#x} {insn.text}")
        if image.relocated(insn.address, insn.size):
            raise leaf.Reject("relocated-code", f"{insn.address:#x}")
    for address, size in contract.literals:
        if address in slots and size == 4:
            continue
        home = image.region(address, size)
        if home is None or home.flags & specs.PF_W:
            raise leaf.Reject("literal-outside-read-only-segment", f"{address:#x}")
        if image.relocated(address, size):
            raise leaf.Reject("relocated-literal", f"{address:#x}")


# --------------------------------------------------------------------------
# DECOMPILED tier: complete own-row decode and concrete linked runs.
# --------------------------------------------------------------------------

def _thumb_md():
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    return md


def _is_return(name: str, op_str: str) -> bool:
    if name == "bx":
        return op_str == "lr"
    if name == "pop":
        return "pc" in op_str
    if name == "ldm":
        return op_str.startswith("sp!") and "pc" in op_str
    if name == "ldr":
        return op_str.startswith("pc, [sp], #4")
    if name == "mov":
        return op_str == "pc, lr"
    return False


def _writes_pc(name: str, op_str: str) -> bool:
    if name in ("bx", "tbb", "tbh"):
        return True
    if name in ("pop", "ldm"):
        return "pc" in op_str
    return op_str.startswith("pc,") and name not in ("str", "strb", "strh", "cmp", "tst")


#: Own-row instructions that end the decode, and its size bound, as the accepted av-cam
#: linked decode (E7020 ``decode_local_cfg_v2``).
DECODE_SYSTEM = ("svc", "udf", "bkpt", "mrc", "mcr", "mrs", "msr")
DECODE_MAX = 480


def decode_row(image: LinkedImage, va: int, end: int, max_instructions: int = DECODE_MAX) -> dict:
    """Recursive-descent decode of the Thumb row ``[va, end)`` from ``va``.

    Records every reached instruction, conditional branch, in-row branch edge
    (``branches``: site -> target), direct call, PLT call (with its bound provider
    or ``unbound``), indirect call, tail transfer and return. The decode is *complete* when no reached byte is undecodable, no
    path leaves the row or goes through an indirect or table branch, no
    instruction overlaps another, no system instruction (``DECODE_SYSTEM``) is
    reached and at most ``DECODE_MAX`` instructions are reached. Raises
    ``Reject`` otherwise.
    """
    from capstone import arm as cs_arm
    md = _thumb_md()
    insns: dict[int, int] = {}
    conditional, calls, plt, indirect_calls, tails, returns = [], {}, {}, [], {}, []
    branches: dict[int, int] = {}
    queue = [va]
    while queue:
        pc = queue.pop()
        if pc in insns:
            continue
        if pc & 1 or not va <= pc < end:
            raise leaf.Reject("decode-leaves-row", f"{pc:#x}")
        decoded = leaf._decode_block(md, image, pc, end)
        falls = True
        for ins in decoded:
            insns[ins.address] = ins.size
            if len(insns) > max_instructions:
                raise leaf.Reject("decode-too-large", f"{va:#x}")
            name, ops = ins.insn_name(), ins.op_str
            cond = (ins.cc or leaf.AL) != leaf.AL and name != "it"
            target = next((op.imm & 0xFFFFFFFF for op in ins.operands
                           if op.type == cs_arm.ARM_OP_IMM), None)
            if name in DECODE_SYSTEM:
                raise leaf.Reject("decode-system-instruction",
                                  f"{ins.address:#x} {ins.mnemonic} {ops}")
            if name == "bl" and target is not None:
                calls[ins.address] = target
            elif name == "blx" and target is not None:
                target &= ~3
                if target in image.plt_slots:
                    plt[ins.address] = target
                else:
                    calls[ins.address] = target
            elif name == "blx":
                indirect_calls.append(ins.address)
            elif name in ("cbz", "cbnz"):
                conditional.append(ins.address)
                branches[ins.address] = target
                queue.append(target)
            elif name == "b" and target is not None:
                if cond:
                    conditional.append(ins.address)
                if va <= target < end:
                    branches[ins.address] = target
                    queue.append(target)
                else:
                    tails[ins.address] = target
                falls = cond
            elif _is_return(name, ops):
                returns.append(ins.address)
                falls = cond
            elif _writes_pc(name, ops):
                raise leaf.Reject("decode-indirect-branch", f"{ins.address:#x} {ins.mnemonic} {ops}")
        if falls:
            last = decoded[-1]
            queue.append(last.address + last.size)
    occupied: set[int] = set()
    for address, size in insns.items():
        for half in range(address, address + size, 2):
            if half in occupied:
                raise leaf.Reject("decode-overlap", f"{half:#x}")
            occupied.add(half)
    for site, target in list(calls.items()) + list(tails.items()):
        if not image.executable(target & ~1, 2):
            raise leaf.Reject("decode-target-not-code", f"{site:#x} -> {target:#x}")
    return {"insns": insns, "conditional": sorted(conditional), "branches": branches,
            "calls": calls, "plt": plt, "indirect_calls": sorted(indirect_calls),
            "tails": tails, "returns": sorted(returns)}


STACK_LOW, STACK_SIZE = 0x7F000000, 0x40000
SENTINEL = 0x7FFF0000
ARENA_LOW, OBJECT_SIZE, OBJECTS = 0x40000000, 0x10000, 8
MARKERS = {f"r{n}": 0xC0DE0000 | n for n in range(4, 12)}
RUN_BUDGET = 200000
#: Labelled constructed states. Nothing else is constructed: the modules hold their
#: relocated file bytes and zero .bss (no initializer ran), r4-r11 hold markers.
PROFILES = (
    ("args-zero", "r0-r3 and the first 16 stack words are 0"),
    ("this-object-zero", "r0 points 0x8000 into a zero-filled 64 KiB object; r1-r3 and the "
                         "first 16 stack words are 0"),
    ("args-object-zero", "r0-r3 and the first 16 stack words point 0x8000 into eight distinct "
                         "zero-filled 64 KiB objects"),
    ("args-object-self", "as args-object-zero, but every aligned word of each object holds "
                         "its own address"),
)
#: Run stops (a run that reaches one ends there and does not count as clean).
STOPS = ("svc", "tls", "kuser-helper", "unbound-import", "indirect-call", "indirect-branch",
         "unapplied-relocation")


class Machine:
    """One Unicorn ARM machine holding the linked image; restored after each run."""

    def __init__(self, image: LinkedImage) -> None:
        import unicorn
        from unicorn import arm_const
        self.unicorn, self.arm = unicorn, arm_const
        self.image = image
        uc = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
        perms: dict[int, int] = {}
        for region in image.regions:
            prot = unicorn.UC_PROT_READ
            if region.flags & specs.PF_W:
                prot |= unicorn.UC_PROT_WRITE
            if region.flags & specs.PF_X:
                prot |= unicorn.UC_PROT_EXEC
            for page in range(region.low >> 12, (region.high + 0xFFF) >> 12):
                perms[page] = perms.get(page, 0) | prot
        pages = sorted(perms)
        start = 0
        while start < len(pages):
            stop = start
            while stop + 1 < len(pages) and pages[stop + 1] == pages[stop] + 1 \
                    and perms[pages[stop + 1]] == perms[pages[start]]:
                stop += 1
            uc.mem_map(pages[start] << 12, (stop - start + 1) << 12, perms[pages[start]])
            start = stop + 1
        for page in pages:
            uc.mem_write(page << 12, bytes(image.mem.get(page, bytes(4096))))
        uc.mem_map(STACK_LOW, STACK_SIZE, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(ARENA_LOW, OBJECT_SIZE * OBJECTS, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
        uc.mem_map(SENTINEL, 0x1000, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        # VFP/NEON on (CPACR cp10/cp11 full access, FPEXC.EN).
        uc.reg_write(arm_const.UC_ARM_REG_C1_C0_2, uc.reg_read(arm_const.UC_ARM_REG_C1_C0_2)
                     | (0xF << 20))
        uc.reg_write(arm_const.UC_ARM_REG_FPEXC, 0x40000000)
        # Fixed start state: Thumb, NZCV, Q, GE and IT clear.
        self.cpsr0 = (uc.reg_read(arm_const.UC_ARM_REG_CPSR) & ~0xFF0FFC00 & ~replay.ITSTATE_MASK) \
            | 0x20
        self.uc = uc
        self.pages = set(pages)
        self.md = {True: _thumb_md()}
        from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
        arm_md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md[False] = arm_md
        self.classes: dict[tuple[int, bool], str] = {}
        self.unapplied = sorted(place for place, record in image.places.items()
                                if not record.get("applied"))
        self.unbound_names = {address: name for name, address in image.unbound.items()}
        self.state: dict = {}
        # The target's own writable PT_LOAD segments (``.data``, ``.bss``, GOT) in the run
        # layout. A data read there of bytes the run never wrote shows that the run depends
        # on the startup state (relocated file bytes, zero ``.bss``, no constructor ran).
        target = image.target
        self.own_writable = [(target.base + vaddr, target.base + vaddr + memsz)
                             for vaddr, _offset, _filesz, memsz, flags in target.loads
                             if flags & specs.PF_W]
        uc.hook_add(unicorn.UC_HOOK_CODE, self._on_code)
        uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, self._on_write)
        uc.hook_add(unicorn.UC_HOOK_MEM_INVALID, self._on_invalid)
        uc.hook_add(unicorn.UC_HOOK_INTR, self._on_intr)
        for place in self.unapplied:
            uc.hook_add(unicorn.UC_HOOK_MEM_READ, self._on_unapplied, begin=place, end=place + 3)
        for low, high in self.own_writable:
            uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, self._on_own_write, begin=low, end=high - 1)
            uc.hook_add(unicorn.UC_HOOK_MEM_READ, self._on_own_read, begin=low, end=high - 1)

    # ---- classification of one instruction ----------------------------------
    def _classify(self, address: int, thumb: bool) -> str:
        key = (address, thumb)
        found = self.classes.get(key)
        if found is not None:
            return found
        raw = b""
        for size in (4, 2):
            if self.image.region(address, size) is not None:
                raw = self.image.read(address, size)
                break
        decoded = list(self.md[thumb].disasm(raw, address, count=1))
        kind = "ok"
        if not decoded:
            kind = "undecodable"
        else:
            ins = decoded[0]
            name, ops = ins.mnemonic.split(".")[0], ins.op_str
            base = ins.insn_name() if hasattr(ins, "insn_name") else name
            if base == "svc":
                kind = "svc"
            elif base in ("mrc", "mcr", "mrrc", "mcrr") and "c13" in ops:
                kind = "tls"
            elif base == "blx" and not ops.startswith("#"):
                kind = "indirect-call"
            elif address in self.image.plt_slots or address - 4 in self.image.plt_slots \
                    or address - 8 in self.image.plt_slots or address in self.image.thumb_stubs:
                kind = "ok"            # original PLT stub, GOT slot bound eagerly
            elif _is_return(base, ops):
                kind = "ok"
            elif base in ("tbb", "tbh"):
                kind = "ok"            # table in the original code
            elif _writes_pc(base, ops):
                kind = "indirect-branch"
        self.classes[key] = kind
        return kind

    # ---- hooks -----------------------------------------------------------------
    def _stop(self, reason: str, address: int, detail: str = "") -> None:
        if self.state.get("stop") is None:
            self.state["stop"] = (reason, address, detail)
        self.uc.emu_stop()

    def _on_code(self, uc, address, size, _user):
        state = self.state
        if address == SENTINEL:
            state["returned"] = True
            uc.emu_stop()
            return
        state["count"] += 1
        if state["low"] <= address < state["high"]:
            state["own"].add(address)
        if address >= PROVIDER_BASE:
            state["provider"] += 1
        thumb = bool(uc.reg_read(self.arm.UC_ARM_REG_CPSR) >> 5 & 1)
        state["digest"].update(struct.pack("<IB", address, thumb))
        state["last"] = address
        kind = self._classify(address, thumb)
        if kind != "ok":
            detail = ""
            if kind in ("indirect-call", "indirect-branch"):
                ins = next(self.md[thumb].disasm(self.image.read(address, 2 if size == 2 else 4),
                                                 address, count=1), None)
                reg = ins.op_str.split(",")[0].strip() if ins is not None else ""
                number = {"sb": 9, "sl": 10, "fp": 11, "ip": 12, "lr": 14}.get(
                    reg, int(reg[1:]) if reg[:1] == "r" and reg[1:].isdigit() else None)
                if ins is not None and ins.insn_name() in ("blx", "bx") and number is not None:
                    target = uc.reg_read(self.arm.UC_ARM_REG_LR if number == 14 else
                                         getattr(self.arm, f"UC_ARM_REG_R{number}"))
                    if KUSER_LOW <= target < KUSER_HIGH:
                        kind = "kuser-helper"
                    detail = "target " + self._where(target & ~1)
            self._stop(kind, address, detail)

    def _clear_itstate(self) -> None:
        cpsr = self.uc.reg_read(self.arm.UC_ARM_REG_CPSR)
        if cpsr & replay.ITSTATE_MASK:
            self.uc.reg_write(self.arm.UC_ARM_REG_CPSR, cpsr & ~replay.ITSTATE_MASK)
            self.state["itstate_repairs"] += 1

    def _on_write(self, uc, _access, address, size, _value, _user):
        self._clear_itstate()
        page = address >> 12
        if page in self.pages:
            self.state["dirty"].add(page)
            if (address + size - 1) >> 12 != page:
                self.state["dirty"].add(page + 1)

    def _on_own_write(self, uc, _access, address, size, _value, _user):
        self._clear_itstate()
        self.state["own_written"].update(range(address, address + size))

    def _on_own_read(self, uc, _access, address, size, _value, _user):
        """Record a read of the target's writable segment that the run never wrote.

        Relocation places are left out (their value is the linker's, not the
        startup state's). The read hook fires before the access, so the bytes in
        memory now are the bytes read. Zero reads (an unconstructed global or a
        zero ``.bss`` word) and non-zero reads (file-initialized data) are kept apart.
        """
        self._clear_itstate()
        state = self.state
        written = state["own_written"]
        if any(address + index in written for index in range(size)) \
                or self.image.relocated(address, size):
            return
        if any(bytes(uc.mem_read(address, size))):
            state["startup_data_reads"].add(address)
        elif address not in state["startup_zero_reads"]:
            state["startup_zero_reads"][address] = None

    def _on_unapplied(self, uc, _access, address, _size, _value, _user):
        self._clear_itstate()
        self._stop("unapplied-relocation", self.state.get("last", 0), self._where(address))

    def _on_invalid(self, uc, access, address, _size, _value, _user):
        pc = self.state.get("last", uc.reg_read(self.arm.UC_ARM_REG_PC))
        if UNBOUND_BASE <= address < UNBOUND_BASE + 16 * max(1, len(self.unbound_names)):
            name = self.unbound_names.get(address & ~15, "?")
            self._stop("unbound-import", pc, name)
        elif KUSER_LOW <= address < KUSER_HIGH:
            self._stop("kuser-helper", address)
        else:
            self._stop("fault", pc, f"access {access} at {address:#x}")
        return False

    def _on_intr(self, uc, intno, _user):
        self._stop("svc" if intno == 2 else f"exception-{intno}", self.state.get("last", 0))

    def _where(self, address: int) -> str:
        module = self.image.module_of(address)
        if module is not None:
            return f"{module.soname}+{address - module.base:#x}"
        if ARENA_LOW <= address < ARENA_LOW + OBJECT_SIZE * OBJECTS:
            return "constructed-object"
        if STACK_LOW <= address < STACK_LOW + STACK_SIZE:
            return "constructed-stack"
        return f"{address:#x}"

    # ---- one run ---------------------------------------------------------------
    def _prepare(self, profile: str) -> list[int]:
        uc = self.uc
        objects = [ARENA_LOW + OBJECT_SIZE * n for n in range(OBJECTS)]
        if profile == "args-object-self":
            blob = b"".join(struct.pack("<I", ARENA_LOW + 4 * n)
                            for n in range(OBJECT_SIZE * OBJECTS // 4))
        else:
            blob = bytes(OBJECT_SIZE * OBJECTS)
        uc.mem_write(ARENA_LOW, blob)
        uc.mem_write(STACK_LOW, bytes(STACK_SIZE))
        pointers = [base + 0x8000 for base in objects]
        if profile == "args-zero":
            return [0] * 20
        if profile == "this-object-zero":
            return [pointers[0]] + [0] * 19
        return [pointers[n % OBJECTS] for n in range(20)]

    def run(self, va: int, end: int, profile: str) -> dict:
        uc, arm = self.uc, self.arm
        values = self._prepare(profile)
        sp = STACK_LOW + STACK_SIZE - 0x1000
        uc.mem_write(sp, b"".join(struct.pack("<I", value) for value in values[4:]))
        for n in range(4):
            uc.reg_write(getattr(arm, f"UC_ARM_REG_R{n}"), values[n])
        for name, value in MARKERS.items():
            uc.reg_write(getattr(arm, f"UC_ARM_REG_{name.upper()}"), value)
        uc.reg_write(arm.UC_ARM_REG_R12, 0)
        uc.reg_write(arm.UC_ARM_REG_SP, sp)
        uc.reg_write(arm.UC_ARM_REG_LR, SENTINEL | 1)
        uc.reg_write(arm.UC_ARM_REG_CPSR, self.cpsr0)
        for n in range(32):
            uc.reg_write(getattr(arm, f"UC_ARM_REG_D{n}"), 0)
        uc.reg_write(arm.UC_ARM_REG_FPSCR, 0)
        self.state = {"count": 0, "provider": 0, "own": set(), "low": va, "high": end, "stop": None,
                      "returned": False, "dirty": set(), "digest": hashlib.sha256(),
                      "itstate_repairs": 0, "own_written": set(), "startup_zero_reads": {},
                      "startup_data_reads": set()}
        error = None
        try:
            uc.emu_start(va | 1, SENTINEL, count=RUN_BUDGET)
        except self.unicorn.UcError as exc:
            error = str(exc)
        state = self.state
        if uc.reg_read(arm.UC_ARM_REG_PC) == SENTINEL and state["stop"] is None and error is None:
            state["returned"] = True
        if state["returned"]:
            preserved = uc.reg_read(arm.UC_ARM_REG_SP) == sp and all(
                uc.reg_read(getattr(arm, f"UC_ARM_REG_{name.upper()}")) == value
                for name, value in MARKERS.items())
            outcome, address, detail = ("return" if preserved else "return-abi-violation",
                                        SENTINEL, "")
        elif state["stop"] is not None:
            outcome, address, detail = state["stop"]
        elif error is not None:
            outcome, address, detail = "fault", uc.reg_read(arm.UC_ARM_REG_PC), error
        else:
            outcome, address, detail = "instruction-budget", uc.reg_read(arm.UC_ARM_REG_PC), ""
        result_regs = [uc.reg_read(getattr(arm, f"UC_ARM_REG_R{n}")) for n in range(2)]
        for page in state["dirty"]:
            uc.mem_write(page << 12, bytes(self.image.mem.get(page, bytes(4096))))
        record = {"profile": profile, "outcome": outcome, "at": self._where(address),
                  "instructions": state["count"], "provider_instructions": state["provider"],
                  "own_executed": len(state["own"])}
        if detail and outcome != "return":
            record["detail"] = detail
        if outcome == "return":
            record["r0_r1"] = [f"{value:#x}" for value in result_regs]
        # Reads of the target's own writable segment of bytes this run never wrote
        # (distinct addresses; link-time addresses of the target).
        shift = self.image.target.base
        zero_reads = list(state["startup_zero_reads"])
        record["startup_zero_reads"] = len(zero_reads)
        if zero_reads:
            record["first_startup_zero_read"] = f"{zero_reads[0] - shift:#010x}"
        record["startup_data_reads"] = len(state["startup_data_reads"])
        record["trace_sha256"] = state["digest"].hexdigest()
        record["own"] = state["own"]
        return record


# --------------------------------------------------------------------------
# Examination of one LOCATED export.
# --------------------------------------------------------------------------

STATE_SPEC, STATE_DECOMPILED, STATE_KEPT = "SPEC_READY", "DECOMPILED", "LOCATED"
CLEAN_RUNS = 2


def _digest(payload) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                          ).hexdigest()


def _relative_detail(image: LinkedImage, detail: str) -> str:
    """Write a leading provider address of a rejection detail as ``soname+offset``."""
    head, _sep, rest = (detail or "").partition(" ")
    if head.startswith("0x"):
        try:
            address = int(head, 16)
        except ValueError:
            return detail
        if address >= PROVIDER_BASE:
            return " ".join(part for part in (image.where(address), rest) if part)
    return detail


def symbolic_tier(image: LinkedImage, va: int, size: int) -> dict:
    """SPEC_READY tier; returns a ``proven`` record or ``{"status": "rejected", ...}``."""
    try:
        found, deriver = derive_linked(image, va, va + size)
        contract = found.contract
        check_linked_load_base(image, deriver, contract)
        if not deriver.plt_calls:
            raise leaf.Reject("no-plt-call")
        proof = replay.prove(image, va, va + size, seed=va, random_cases=RANDOM_CASES,
                             limits=LIMITS, contract=contract)
        if len(proof.text) > MAX_CONTRACT:
            raise leaf.Reject("proven-but-contract-longer-than-480")
        if any(term in proof.text for term in specs.RAW_FLAG_TERMS):
            raise leaf.Reject("proven-but-raw-carry-term")
    except leaf.Reject as reject:
        return {"status": "rejected", "reason": reject.reason,
                "detail": _relative_detail(image, reject.detail)}
    except Exception as error:  # noqa: BLE001 - an engine error is a rejection, never a proof
        return {"status": "rejected", "reason": "engine-error", "detail": repr(error)[:160]}
    body = contract.body
    plt = sorted({(entry, slot, name) for entry, slot, name in deriver.plt_calls})
    return {
        "status": "proven",
        "callees": [image.where(callee) for callee in found.callees],
        "max_call_depth": found.max_call_depth_used,
        "body_instruction_count": len(body.insns),
        "own_instruction_count": sum(1 for pc in body.insns if va <= pc < va + size),
        "provider_instruction_count": sum(1 for pc in body.insns if pc >= PROVIDER_BASE),
        "return_sites": [f"{site:#010x}" for site in body.returns],
        "body_sha256": proof.receipt["body_sha256"],
        "literal_sha256": proof.receipt["literal_sha256"],
        "plt_calls": [{"entry": f"{entry:#010x}", "symbol": name,
                       "provider": image.places[slot].get("provider")}
                      for entry, slot, name in plt],
        "shape": proof.shape,
        "paths": len(contract.paths),
        "stack_bytes": contract.stack_bytes,
        "contract": proof.text,
        "receipt": proof.receipt,
        "receipt_sha256": proof.receipt_sha256,
        "own_halfwords": sorted({half for pc, insn in body.insns.items()
                                 if va <= pc < va + size
                                 for half in range(insn.address, insn.end, 2)}),
    }


def concrete_tier(image: LinkedImage, machine: Machine, va: int, size: int) -> dict:
    """DECOMPILED tier: complete own-row decode and one run per labelled profile.

    ``image`` holds the target at base 0 (decode, map addresses); ``machine`` runs a
    second copy of the linked set with the target at ``RUN_BASE``.
    """
    shift = machine.image.target.base
    try:
        decoded = decode_row(image, va, va + size)
    except leaf.Reject as reject:
        return {"status": "rejected", "reason": reject.reason, "detail": reject.detail}
    plt_providers: Counter = Counter()
    plt_list = []
    for site, entry in sorted(decoded["plt"].items()):
        record = image.places.get(image.plt_slots[entry], {})
        provider = "unbound" if record.get("unbound") else record.get("provider")
        plt_providers[provider] += 1
        plt_list.append([f"{site:#010x}", f"{entry:#010x}", record.get("symbol"), provider])
    summary = {
        "instructions": len(decoded["insns"]),
        "conditional_branches": len(decoded["conditional"]),
        "direct_calls": len(decoded["calls"]),
        "plt_calls": len(decoded["plt"]),
        "indirect_calls": len(decoded["indirect_calls"]),
        "tail_branches": len(decoded["tails"]),
        "plt_providers": dict(sorted(plt_providers.items(), key=lambda kv: str(kv[0]))),
    }
    canonical = {
        "insns": [[f"{a:#010x}", n] for a, n in sorted(decoded["insns"].items())],
        "conditional": [f"{a:#010x}" for a in decoded["conditional"]],
        "branches": [[f"{a:#010x}", f"{t:#010x}"] for a, t in sorted(decoded["branches"].items())],
        "calls": [[f"{a:#010x}", f"{t:#010x}"] for a, t in sorted(decoded["calls"].items())],
        "plt": plt_list,
        "indirect_calls": [f"{a:#010x}" for a in decoded["indirect_calls"]],
        "tails": [[f"{a:#010x}", f"{t:#010x}"] for a, t in sorted(decoded["tails"].items())],
        "returns": [f"{a:#010x}" for a in decoded["returns"]],
    }
    # Exact addresses of the decode (link-time addresses of the target), and the
    # SHA-256 of the decoded own-row instruction bytes in address order.
    body = b"".join(image.read(address, length) for address, length in
                    sorted(decoded["insns"].items()))
    addresses = {
        "decode_sha256": _digest(canonical),
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "direct_callees": sorted({target for _site, target in canonical["calls"]}
                                 | {entry for _site, entry, _sym, _prov in plt_list}),
        "branches": canonical["branches"],
        "tail_branches": canonical["tails"],
        "plt_calls": plt_list,
        "indirect_call_sites": canonical["indirect_calls"],
        "return_sites": canonical["returns"],
    }
    runs, covered = [], set()
    for profile, _text in PROFILES:
        run = machine.run(va + shift, va + size + shift, profile)
        own = {address - shift for address in run.pop("own")}
        if run["outcome"] == "return":
            covered |= own
        runs.append(run)
    clean = sum(1 for run in runs if run["outcome"] == "return")
    own_decoded = set(decoded["insns"])
    stray = covered - own_decoded
    status = "decompiled" if clean >= CLEAN_RUNS and not stray else "rejected"
    reason = None if status == "decompiled" else (
        "executed-outside-decode" if stray else f"clean-runs-{clean}-of-{len(PROFILES)}")
    receipt = {"entry": f"{va:#010x}", "decode_sha256": _digest(canonical), "summary": summary,
               "runs": runs, "profiles": [name for name, _ in PROFILES],
               "run_budget": RUN_BUDGET, "linked_set_sha256": machine.image.set_sha256}
    clean_runs = [run for run in runs if run["outcome"] == "return"]
    startup = None
    if clean_runs and all(run["startup_zero_reads"] for run in clean_runs):
        # Every clean run reads a zero word of the target's own writable segment
        # that it never wrote: the row is graded on the unconstructed-state path.
        # ``zero_reads`` and ``first_zero_read`` are those of the first clean run in
        # profile order (distinct addresses; first in execution order).
        startup = {"clean_runs": len(clean_runs),
                   "zero_reads": clean_runs[0]["startup_zero_reads"],
                   "first_zero_read": clean_runs[0]["first_startup_zero_read"]}
    out = {"status": status, "decode": summary, "decode_sha256": receipt["decode_sha256"],
           "addresses": addresses, "startup_state": startup,
           "return_sites": canonical["returns"], "runs": runs,
           "own_executed_clean": len(covered & own_decoded), "receipt": receipt,
           "receipt_sha256": _digest(receipt),
           "own_halfwords": sorted({half for address, length in decoded["insns"].items()
                                    for half in range(address, address + length, 2)})}
    if reason:
        out["reason"] = reason
    return out


@dataclass
class Context:
    library: str
    image: LinkedImage
    machine: Machine
    index: object
    states: dict


def examine(ctx: Context, va: int) -> dict:
    index = ctx.index
    entry = index.entries[va]
    owners = sorted({ctx.states.get(name, ("?", "?"))[0] for name in entry.symbols})
    row = {"va": f"{va:#010x}", "shard": owners[0] if len(owners) == 1 else ",".join(owners),
           "index_size": entry.size, "symbols": list(entry.symbols)}
    row["region"] = _segment_label(ctx.image, va)
    sym = symbolic_tier(ctx.image, va, entry.size)
    con = concrete_tier(ctx.image, ctx.machine, va, entry.size)
    row["symbolic"] = sym
    row["concrete"] = con
    if sym["status"] == "proven":
        row["state"] = STATE_SPEC
    elif con["status"] == "decompiled":
        row["state"] = STATE_DECOMPILED
    else:
        row["state"] = STATE_KEPT
    return row


def _segment_label(image: LinkedImage, va: int) -> str:
    for number, (vaddr, _o, _f, memsz, flags) in enumerate(image.target.loads):
        if vaddr <= va < vaddr + memsz:
            return specs.Segment(number, vaddr, 0, memsz, flags, b"").label
    return "?"


_WORKER: dict = {}


def _init(library: str, tree: str, database: str, map_dir: str) -> None:
    image = LinkedImage(Path(tree), TARGETS[library])
    lib = specs.LIBRARIES[library]
    run_image = LinkedImage(Path(tree), TARGETS[library], target_base=RUN_BASE)
    _WORKER["ctx"] = Context(library, image, Machine(run_image),
                             specs.RowIndex(lib, image.target.data, Path(database)),
                             specs.map_states(Path(map_dir)))


def _worker(va: int) -> dict:
    return examine(_WORKER["ctx"], va)


# --------------------------------------------------------------------------
# Scan, ledger, apply, verify.
# --------------------------------------------------------------------------

def states_before(map_dir: Path) -> dict[str, tuple[str, str]]:
    """Export states before E2749 (its own items read as ``LOCATED``)."""
    out = {}
    for name, (shard, state, evidence) in dagspecs.export_items(map_dir).items():
        out[name] = (shard, "LOCATED" if evidence == [EVIDENCE] else state)
    return out


def check_providers(image: LinkedImage, map_dir: Path) -> int:
    """Every import of the target binds to the provider ``import-providers.json`` names."""
    recorded = json.loads((Path(map_dir) / "import-providers.json").read_text(encoding="utf-8"))
    if recorded["search_order"] != image.order:
        raise SystemExit("the closure order differs from import-providers.json")
    checked = 0
    for name, provider in recorded["providers"].items():
        found = image.lookup(name)
        bound = found[0].soname if found and found[1].sym_type not in (STT_TLS, STT_GNU_IFUNC) \
            else None
        if bound != provider:
            raise SystemExit(f"{name}: bound to {bound}, import-providers.json names {provider}")
        checked += 1
    return checked


def candidates_of(index, states: dict) -> tuple[list[int], Counter]:
    """Exported Thumb rows with a size whose items are all LOCATED in one shard."""
    chosen, skipped = [], Counter()
    for va in sorted(index.entries):
        entry = index.entries[va]
        found = [states.get(name, ("?", "MISSING")) for name in entry.symbols]
        if any(state != "LOCATED" for _shard, state in found):
            skipped["not-all-located"] += 1
            continue
        if not entry.thumb or entry.size <= 0:
            skipped["not-thumb-or-no-size"] += 1
            continue
        if len({shard for shard, _state in found}) != 1:
            skipped["several-shards"] += 1
            continue
        chosen.append(va)
    return chosen, skipped


def recorded_halfwords(library: specs.Library, data: bytes, map_dir: Path) -> set[int]:
    """Own-row halfwords of every body recorded by E2743 and E2745 (leaves and call DAGs)."""
    image = specs.ElfImage(data)
    taken: set[int] = set()
    for name in ("leaf-functions.jsonl", specs.INTERNAL_LEDGER):
        path = Path(map_dir) / name
        if path.is_file():
            taken |= specs.ledger_halfwords(image, specs.read_ledger(path))
    path = Path(map_dir) / specs.DAG_LEDGER
    if path.is_file():
        low, high = specs.text_bounds(data)
        for record in specs.read_ledger(path):
            va = int(record["va"], 16)
            end = va + record["index_size"]
            found = dag.derive_dag(image, va, end, low, high, dagspecs.LIMITS)
            taken |= {half for pc, insn in found.contract.body.insns.items() if va <= pc < end
                      for half in range(insn.address, insn.end, 2)}
    return taken


def settle(rows: list[dict], taken: set[int]) -> None:
    """A graded body may not share a halfword with a recorded body or another graded one."""
    owner: dict[int, list[int]] = {}
    for position, row in enumerate(rows):
        if row["state"] == STATE_KEPT:
            continue
        tier = row["symbolic"] if row["state"] == STATE_SPEC else row["concrete"]
        for half in tier["own_halfwords"]:
            owner.setdefault(half, []).append(position)
    shared = {position for half, owners in owner.items()
              if len(owners) > 1 or half in taken for position in owners}
    for position in sorted(shared):
        rows[position]["state"] = STATE_KEPT
        rows[position]["overlap"] = True


def run_rows(library: str, tree: Path, database: Path, map_dir: Path, vas: list[int],
             jobs: int) -> list[dict]:
    initargs = (library, str(tree), str(database), str(map_dir))
    with ProcessPoolExecutor(max_workers=jobs, initializer=_init, initargs=initargs) as pool:
        return list(pool.map(_worker, vas, chunksize=8))


def scan(library: str, tree: Path, database: Path, out_dir: Path, map_dir: Path,
         jobs: int) -> dict:
    lib = specs.LIBRARIES[library]
    image = LinkedImage(tree, TARGETS[library])
    if image.target.sha256 != lib.image_sha256:
        raise SystemExit("target image is not the mapped library")
    providers_checked = check_providers(image, map_dir)
    index = specs.RowIndex(lib, image.target.data, database)
    states = states_before(map_dir)
    vas, skipped = candidates_of(index, states)
    rows = run_rows(library, tree, database, map_dir, vas, jobs)
    settle(rows, recorded_halfwords(lib, image.target.data, map_dir))
    for row in rows:
        for tier in ("symbolic", "concrete"):
            row[tier].pop("own_halfwords", None)
    outcome = Counter(row["state"] for row in rows)
    payload = {
        "schema_version": 1,
        "library": library,
        "image_sha256": lib.image_sha256,
        "linked_set": [{"soname": m.soname, "sha256": m.sha256, "base": f"{m.base:#010x}",
                        "file": str(Path(m.path).relative_to(tree))} for m in image.modules],
        "linked_set_sha256": image.set_sha256,
        "run_target_base": f"{RUN_BASE:#010x}",
        "run_linked_set_sha256": LinkedImage(tree, TARGETS[library],
                                             target_base=RUN_BASE).set_sha256,
        "relocations_unapplied": {f"{k[0]} type {k[1]}": v
                                  for k, v in sorted(image.unapplied.items())},
        "unbound_symbols": len(image.unbound),
        "plt_entries": len(image.plt_slots),
        "imports_checked_against_e2741": providers_checked,
        "exports_skipped": dict(sorted(skipped.items())),
        "candidates": len(vas),
        "profiles": [list(profile) for profile in PROFILES],
        "run_budget": RUN_BUDGET,
        "limits": vars(LIMITS),
        "outcomes": dict(sorted(outcome.items())),
        "symbolic_outcomes": dict(Counter(row["symbolic"].get("reason", "proven")
                                          for row in rows).most_common()),
        "concrete_outcomes": dict(Counter(row["concrete"].get("reason", "decompiled")
                                          for row in rows).most_common()),
        "decompiled_startup_state_rows": sum(1 for row in rows if row["state"] == STATE_DECOMPILED
                                             and row["concrete"].get("startup_state")),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{library}_linked_scan.json"
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


SPEC_METHOD = ("E7001 call-DAG decode across the eagerly bound PLT into the provider's original "
               "code, symbolic execution of every path, Unicorn replay of the original bytes "
               "(target, PLT stubs, providers) on path, boundary, alias and random inputs with "
               "zero synthesized returns")
DECOMPILED_METHOD = "own-row decode; linked Unicorn runs of original code, labelled profiles"


def _run_line(run: dict) -> list:
    """``[profile, outcome, instructions, provider instructions, own instructions, stop site,
    startup zero reads]`` (the last: distinct addresses of the target's writable segment
    read as zero and never written by the run)."""
    return [run["profile"], run["outcome"], run["instructions"], run["provider_instructions"],
            run["own_executed"], "" if run["outcome"] == "return" else run["at"],
            run["startup_zero_reads"]]


#: Exact-address fields of the own-row decode copied into the ledger.
ADDRESS_FIELDS = ("decode_sha256", "body_sha256", "direct_callees", "branches", "tail_branches",
                  "plt_calls", "indirect_call_sites", "return_sites")


def _blocker(tier: dict) -> str:
    detail = tier.get("detail") or ""
    return tier["reason"] + (f" {detail[:56]}" if detail else "")


def ledger_record(row: dict) -> dict:
    sym, con = row["symbolic"], row["concrete"]
    if row["state"] == STATE_KEPT:
        out = {"va": row["va"], "shard": row["shard"], "symbols": row["symbols"],
               "state": STATE_KEPT, "spec_ready_blocker": _blocker(sym),
               "decompiled_blocker": ("body-overlaps-recorded-body" if row.get("overlap")
                                      else _blocker(con))}
        if "runs" in con:
            out["runs"] = ",".join(run["outcome"] for run in con["runs"])
        return out
    base = {"va": row["va"], "roles": {"linked": [EVIDENCE]}, "shard": row["shard"],
            "index_size": row["index_size"], "region": row["region"],
            "origins": ["dynsym-export"], "symbols": row["symbols"], "state": row["state"]}
    if row["state"] == STATE_SPEC:
        receipt = sym["receipt"]
        proof = (f"{SPEC_METHOD}; {sym['paths']} path(s), all replayed; inputs: "
                 + ", ".join(f"{count} {label}" for label, count in receipt["cases"].items())
                 + f"; {receipt['accesses_compared']} memory accesses and every register "
                 f"compared; receipt sha256 {sym['receipt_sha256']}")
        base.update({key: sym[key] for key in (
            "callees", "max_call_depth", "body_instruction_count", "own_instruction_count",
            "provider_instruction_count", "return_sites", "body_sha256", "literal_sha256",
            "plt_calls", "shape", "paths", "stack_bytes", "contract")})
        base["proof"] = [proof]
        base["receipt_sha256"] = sym["receipt_sha256"]
        if "addresses" in con:
            base["own_decode"] = {key: con["addresses"][key] for key in ADDRESS_FIELDS}
        else:
            base["own_decode"] = {"incomplete": _blocker(con)}
        return base
    clean = sum(1 for run in con["runs"] if run["outcome"] == "return")
    base.update({
        "spec_ready_blocker": _blocker(sym),
        "decode": con["decode"],
    })
    base.update({key: con["addresses"][key] for key in ADDRESS_FIELDS})
    if con["startup_state"] is not None:
        base["startup_state"] = con["startup_state"]
    base.update({
        "runs": [_run_line(run) for run in con["runs"]],
        "own_executed_clean": con["own_executed_clean"],
        "proof": [f"{DECOMPILED_METHOD}; {clean}/{len(con['runs'])} returned; receipt sha256 "
                  f"{con['receipt_sha256']}"],
        "receipt_sha256": con["receipt_sha256"],
    })
    return base


def check_ledger(records: list[dict]) -> Counter:
    counts: Counter = Counter()
    last = -1
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        state = record["state"]
        if state != STATE_KEPT and (record["roles"] != {"linked": [EVIDENCE]}
                                    or record["origins"] != ["dynsym-export"]):
            raise ValueError(f"{record['va']}: unexpected role or origin")
        if state in (STATE_SPEC, STATE_DECOMPILED):
            if record["receipt_sha256"] not in record["proof"][0]:
                raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if state == STATE_SPEC:
            if not record["plt_calls"] or len(record["contract"]) > MAX_CONTRACT or any(
                    term in record["contract"] for term in specs.RAW_FLAG_TERMS):
                raise ValueError(f"{record['va']}: SPEC_READY row outside the admission rules")
        elif state == STATE_DECOMPILED:
            clean = [run for run in record["runs"] if run[1] == "return"]
            if len(clean) < CLEAN_RUNS:
                raise ValueError(f"{record['va']}: fewer than {CLEAN_RUNS} clean runs")
            if any(key not in record for key in ADDRESS_FIELDS):
                raise ValueError(f"{record['va']}: DECOMPILED row without its decode addresses")
            flagged = all(run[6] for run in clean)
            if flagged != ("startup_state" in record):
                raise ValueError(f"{record['va']}: startup_state flag disagrees with the runs")
        elif state != STATE_KEPT:
            raise ValueError(f"{record['va']}: unknown state {state}")
        counts[(record["shard"], state)] += 1
    return counts


def apply(records: list[dict], map_dir: Path, database: Path) -> dict[str, dict]:
    """Move graded export items ``LOCATED -> SPEC_READY / DECOMPILED`` and their function rows.

    As E2745: a function row moves only where the shard's ``located`` count
    equals its number of addresses whose items are all ``LOCATED``. Idempotent.
    """
    graded = {record["va"]: record for record in records
              if record["state"] in (STATE_SPEC, STATE_DECOMPILED)}
    table = specs.function_rows(database)
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        states_at: dict[str, set] = {}
        for item in shard["exports"]:
            states_at.setdefault(item["vaddr"], set()).add(item["state"])
        settled = shard["functions"]["located"] == sum(
            1 for states in states_at.values() if states == {"LOCATED"})
        moved: dict[str, set] = {STATE_SPEC: set(), STATE_DECOMPILED: set()}
        items = 0
        for item in shard["exports"]:
            record = graded.get(item["vaddr"])
            if record is None or item["symbol"] not in record["symbols"]:
                continue
            if record["shard"] != domain:
                raise SystemExit(f"{item['symbol']}: ledger shard {record['shard']} != {domain}")
            if item["state"] == record["state"] and item["evidence"] == [EVIDENCE]:
                continue
            if item["state"] != "LOCATED":
                raise SystemExit(f"{item['symbol']} is {item['state']}, not LOCATED")
            item["state"] = record["state"]
            item["evidence"] = [EVIDENCE]
            items += 1
            moved[record["state"]].add(item["vaddr"])
        entry = {"exports": items, "function_rows_spec_ready": 0,
                 "function_rows_decompiled": 0, "function_rows_left": 0}
        if items:
            if not settled:
                entry["function_rows_left"] = len(moved[STATE_SPEC] | moved[STATE_DECOMPILED])
                entry["why"] = "located/decompiled split of the function rows is not known row by row"
            else:
                block = shard["functions"]
                for state, key in ((STATE_SPEC, "spec_ready"), (STATE_DECOMPILED, "decompiled")):
                    for vaddr in sorted(moved[state]):
                        name, row_domain = table.get(int(vaddr, 16), (None, None))
                        if row_domain != domain or name != graded[vaddr]["symbols"][0]:
                            raise SystemExit(f"{vaddr}: function row {name!r} in {row_domain} "
                                             f"does not match {graded[vaddr]['symbols'][0]!r}")
                    block["located"] -= len(moved[state])
                    block[key] += len(moved[state])
                    entry[f"function_rows_{key}"] = len(moved[state])
            path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
        report[domain] = entry
    return report


def verify(library: str, tree: Path, map_dir: Path, database: Path, jobs: int) -> Counter:
    """Re-run every candidate from the pinned inputs; require the tracked ledger and shards."""
    lib = specs.LIBRARIES[library]
    records = specs.read_ledger(map_dir / LEDGER)
    counts = check_ledger(records)
    image = LinkedImage(tree, TARGETS[library])
    check_providers(image, map_dir)
    index = specs.RowIndex(lib, image.target.data, database)
    vas, _skipped = candidates_of(index, states_before(map_dir))
    if [int(record["va"], 16) for record in records] != vas:
        raise SystemExit("the ledger does not hold exactly the LOCATED candidates")
    rows = run_rows(library, tree, database, map_dir, vas, jobs)
    settle(rows, recorded_halfwords(lib, image.target.data, map_dir))
    for row, record in zip(rows, records):
        fresh = ledger_record(row)
        if fresh != record:
            keys = sorted(key for key in set(fresh) | set(record)
                          if fresh.get(key) != record.get(key))
            raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
    items = dagspecs.export_items(map_dir)
    for record in records:
        for name in record["symbols"]:
            shard, state, evidence = items[name]
            want = (record["state"], [EVIDENCE]) if record["state"] != STATE_KEPT else (
                "LOCATED", [])
            if shard != record["shard"] or (state, evidence) != want:
                raise SystemExit(f"{name}: {shard} {state} {evidence} in the map, ledger "
                                 f"{record['shard']} {want}")
    return counts


# --------------------------------------------------------------------------
# Internal rows (E2751): the same two tiers over the unnamed .ARM.exidx rows.
# --------------------------------------------------------------------------

INTERNAL_EVIDENCE = "E2751"
INTERNAL_INDEX = specs.LINKED_INTERNAL_INDEX
INTERNAL_SPEC_LEDGER = "linked-internal-spec-ready.jsonl"
#: Rows per ledger part; a part line is about 300 bytes, so a part stays well under 2 MiB.
PART_ROWS = 5000
#: The "already cited" set: E2745's (every tracked text file at its cited commit) and every
#: tracked text file at the base commit outside the generated map directories.
E2745_CITED_REV = "6935d039a8780735c88ee8114f748cd235360945"
GENERATED_MAP_DIRS = ("docs/libmpr-map/", "docs/libobj-map/")
#: One character per run outcome, in profile order (``PROFILES``).
OUTCOME_CODES = {"return": "R", "return-abi-violation": "A", "fault": "F",
                 "instruction-budget": "X", "svc": "S", "tls": "T", "kuser-helper": "K",
                 "unbound-import": "U", "indirect-call": "I", "indirect-branch": "B",
                 "unapplied-relocation": "Z"}
#: Columns of one ledger line (a JSON array).
INTERNAL_COLUMNS = ("va", "state", "witness", "decoded_instructions", "own_executed_clean",
                    "decode_sha256", "body_sha256", "outcomes", "startup_state",
                    "receipt_sha256")
SHORT_STATE_NAME = {"D": STATE_DECOMPILED, "S": STATE_SPEC}
#: An internal row that is not graded keeps its map state: the residue shards count
#: every internal row not graded by E2745 as ``unmapped``.
STATE_UNGRADED = "UNMAPPED"


def _outcome_code(outcome: str) -> str:
    return OUTCOME_CODES.get(outcome, "E")       # E: an exception number other than svc


def tracked_texts_outside(root: Path, revision: str, excluded: tuple[str, ...]) -> tuple[str, list]:
    """``(commit, texts)`` of the tracked text files at ``revision`` outside ``excluded``."""
    import subprocess
    try:
        from tools.research import avcam_leaf_specs as avcam
    except ImportError:  # pragma: no cover
        import avcam_leaf_specs as avcam  # type: ignore
    git = ["git", "-C", str(root)]
    commit = subprocess.run([*git, "rev-parse", revision], capture_output=True, check=True,
                            text=True).stdout.strip()
    listing = subprocess.run([*git, "ls-tree", "-r", "-z", "--name-only", commit],
                             capture_output=True, check=True).stdout.split(b"\0")
    names = [raw.decode("utf-8") for raw in listing if raw]
    names = [name for name in names if Path(name).suffix.lower() in avcam._TEXT_SUFFIXES
             and not name.startswith(excluded)]
    request = "".join(f"{commit}:{name}\n" for name in names).encode("utf-8")
    stream = subprocess.run([*git, "cat-file", "--batch"], input=request, capture_output=True,
                            check=True).stdout
    texts, position = [], 0
    for name in names:
        end = stream.index(b"\n", position)
        header = stream[position:end].split()
        if len(header) != 3 or header[1] != b"blob":
            raise SystemExit(f"cannot read {name} at {commit}")
        size = int(header[2])
        texts.append(stream[end + 1:end + 1 + size].decode("utf-8", errors="replace"))
        position = end + 1 + size + 1
    return commit, texts


def internal_cited(root: Path, base_rev: str, low: int, high: int) -> dict:
    """The cited code addresses: E2745's set, and the base commit outside the generated maps."""
    e2745_commit, e2745_files, e2745 = specs.repository_cited(root, E2745_CITED_REV, low, high)
    base_commit, texts = tracked_texts_outside(root, base_rev, GENERATED_MAP_DIRS)
    base = specs.cited_code_addresses(texts, low, high)
    return {"e2745_revision": e2745_commit, "e2745_text_files": e2745_files,
            "e2745_addresses": len(e2745), "base_revision": base_commit,
            "base_text_files": len(texts), "base_excluded_paths": list(GENERATED_MAP_DIRS),
            "base_addresses": len(base), "addresses": sorted(set(e2745) | set(base))}


def exidx_starts(data: bytes) -> set[int]:
    try:
        from tools.research import libmpr_image as img
    except ImportError:  # pragma: no cover
        import libmpr_image as img  # type: ignore
    return set(img.decode_exidx_functions(data, img.parse_sections(data)))


@dataclass
class InternalContext:
    image: LinkedImage
    machine: Machine
    index: object
    exidx: set
    witnesses: dict      # va -> "bl 0x<site>" (E2745 direct-BL witness)
    pointers: dict       # va -> "ptr 0x<place>" (R_ARM_RELATIVE Thumb pointer)
    cited: list


def _kept(row: dict, reason: str) -> dict:
    row.update(state=STATE_UNGRADED, reason=reason)
    return row


def examine_internal(ctx: InternalContext, va: int) -> dict:
    """Both tiers over one internal row; SPEC_READY needs a direct-BL witness (E2745)."""
    index = ctx.index
    size = index.extent(va)
    row = {"va": f"{va:#010x}", "shard": index.domain(va), "index_size": size}
    if not index.internal(va):
        return _kept(row, "exported-row")
    if va not in ctx.exidx:
        return _kept(row, "not-an-exidx-row-start")
    witness = ctx.witnesses.get(va) or ctx.pointers.get(va)
    if witness is None:
        return _kept(row, "no-entry-witness")
    row["witness"] = witness
    if specs.range_cited(ctx.cited, va, va + size):
        return _kept(row, "already-cited")
    if witness.startswith("bl "):
        sym = symbolic_tier(ctx.image, va, size)
    else:
        sym = {"status": "rejected", "reason": "no-direct-bl-witness", "detail": ""}
    con = concrete_tier(ctx.image, ctx.machine, va, size)
    row["symbolic"], row["concrete"] = sym, con
    if sym["status"] == "proven":
        row["state"] = STATE_SPEC
    elif con["status"] == "decompiled":
        row["state"] = STATE_DECOMPILED
    else:
        row["state"] = STATE_UNGRADED
        row["reason"] = con.get("reason", "?")
    if "addresses" in con:
        low, high = index.text_low, index.text_high
        row["interior_callees"] = sorted(
            target for target in con["addresses"]["direct_callees"]
            if low <= int(target, 16) < high and int(target, 16) not in index.rows)
    return row


_INTERNAL_WORKER: dict = {}


def _internal_init(library: str, tree: str, database: str, witnesses: dict, pointers: dict,
                   cited: list) -> None:
    image = LinkedImage(Path(tree), TARGETS[library])
    run_image = LinkedImage(Path(tree), TARGETS[library], target_base=RUN_BASE)
    lib = specs.LIBRARIES[library]
    _INTERNAL_WORKER["ctx"] = InternalContext(
        image, Machine(run_image), specs.RowIndex(lib, image.target.data, Path(database)),
        exidx_starts(image.target.data), witnesses, pointers, cited)


def _internal_worker(va: int) -> dict:
    return examine_internal(_INTERNAL_WORKER["ctx"], va)


def internal_line(row: dict) -> list:
    """The ledger line of a graded row (``INTERNAL_COLUMNS``)."""
    sym, con = row["symbolic"], row["concrete"]
    runs = con.get("runs", [])
    outcomes = "".join(_outcome_code(run["outcome"]) for run in runs)
    startup = con.get("startup_state")
    startup_cell = 0 if not startup else [startup["clean_runs"], startup["zero_reads"],
                                         startup["first_zero_read"]]
    if row["state"] == STATE_SPEC:
        decoded = con.get("decode", {}).get("instructions")
        return [row["va"], "S", row["witness"], decoded, con.get("own_executed_clean"),
                con.get("decode_sha256"), con.get("addresses", {}).get("body_sha256"),
                outcomes, startup_cell, sym["receipt_sha256"]]
    return [row["va"], "D", row["witness"], con["decode"]["instructions"],
            con["own_executed_clean"], con["decode_sha256"], con["addresses"]["body_sha256"],
            outcomes, startup_cell, con["receipt_sha256"]]


def internal_spec_record(row: dict) -> dict:
    """A full record (the E2749 SPEC_READY fields) for a SPEC_READY internal row."""
    sym = row["symbolic"]
    receipt = sym["receipt"]
    proof = (f"{SPEC_METHOD}; {sym['paths']} path(s), all replayed; inputs: "
             + ", ".join(f"{count} {label}" for label, count in receipt["cases"].items())
             + f"; {receipt['accesses_compared']} memory accesses and every register "
             f"compared; receipt sha256 {sym['receipt_sha256']}")
    record = {"va": row["va"], "roles": {"linked": [INTERNAL_EVIDENCE]}, "shard": row["shard"],
              "index_size": row["index_size"], "origins": ["arm-exidx"],
              "entry_witness": row["witness"], "state": STATE_SPEC}
    record.update({key: sym[key] for key in (
        "callees", "max_call_depth", "body_instruction_count", "own_instruction_count",
        "provider_instruction_count", "return_sites", "body_sha256", "literal_sha256",
        "plt_calls", "shape", "paths", "stack_bytes", "contract")})
    record["proof"] = [proof]
    record["receipt_sha256"] = sym["receipt_sha256"]
    return record


def check_internal_lines(lines: list[list]) -> Counter:
    """Structural rules of the ledger lines (no firmware needed); returns state counts."""
    counts: Counter = Counter()
    last = -1
    for line in lines:
        if len(line) != len(INTERNAL_COLUMNS):
            raise ValueError(f"{line[:1]}: expected {len(INTERNAL_COLUMNS)} columns")
        va, state, witness, decoded, own, decode_sha, body_sha, outcomes, startup, receipt = line
        address = int(va, 16)
        if address & 1 or address <= last:
            raise ValueError(f"{va}: addresses must be even, unique and ascending")
        last = address
        if not (witness.startswith("bl 0x") or witness.startswith("ptr 0x")):
            raise ValueError(f"{va}: malformed entry witness")
        if len(receipt) != 64:
            raise ValueError(f"{va}: malformed receipt")
        if state == "D":
            if len(outcomes) != len(PROFILES) or outcomes.count("R") < CLEAN_RUNS:
                raise ValueError(f"{va}: fewer than {CLEAN_RUNS} clean runs")
            if len(decode_sha or "") != 64 or len(body_sha or "") != 64 or not decoded \
                    or own is None or own > decoded:
                raise ValueError(f"{va}: DECOMPILED line without its decode digests")
            if startup and (len(startup) != 3 or startup[0] != outcomes.count("R")
                            or startup[1] < 1):
                raise ValueError(f"{va}: malformed startup_state")
        elif state == "S":
            if not witness.startswith("bl 0x"):
                raise ValueError(f"{va}: SPEC_READY needs a direct-BL witness")
        else:
            raise ValueError(f"{va}: unknown state {state}")
        counts[state] += 1
    return counts


def internal_taken(lib: specs.Library, image: LinkedImage, map_dir: Path) -> set[int]:
    """Halfwords of every recorded body: E2743/E2745 bodies and the rows E2749 graded."""
    taken = recorded_halfwords(lib, image.target.data, map_dir)
    path = Path(map_dir) / LEDGER
    if path.is_file():
        for record in specs.read_ledger(path):
            if record["state"] != STATE_KEPT:
                va = int(record["va"], 16)
                taken |= set(range(va, va + record["index_size"], 2))
    return taken


def settle_internal(rows: list[dict], taken: set[int]) -> None:
    owner: dict[int, list[int]] = {}
    for position, row in enumerate(rows):
        if row["state"] in (STATE_SPEC, STATE_DECOMPILED):
            tier = row["symbolic"] if row["state"] == STATE_SPEC else row["concrete"]
            for half in tier["own_halfwords"]:
                owner.setdefault(half, []).append(position)
    shared = {position for half, owners in owner.items()
              if len(owners) > 1 or half in taken for position in owners}
    for position in sorted(shared):
        _kept(rows[position], "body-overlaps-recorded-body")


def internal_targets(index, map_dir: Path, limit: int | None) -> list[int]:
    """Unnamed rows not graded by E2745, in address order; the first ``limit`` of them."""
    done = {int(record["va"], 16) for record in specs.internal_rows_of(map_dir)}
    rows = [va for va in index.starts if index.internal(va) and va not in done]
    return rows if limit is None else rows[:limit]


def _thumb_width(halfword: int) -> int:
    """Width of a Thumb instruction from its first halfword (32 bits for 0b11101/0b11110/0b11111)."""
    return 4 if halfword >> 11 in (0x1D, 0x1E, 0x1F) else 2


def literal_loads(image: LinkedImage, low: int, high: int) -> dict[int, list[int]]:
    """``{literal word: [sites]}`` of every ``LDR rX, [pc, #imm]`` in a linear Thumb sweep.

    The sweep starts at ``low`` (a row start) and steps by the encoded width of
    each instruction up to ``high`` (the row's bound). Both literal encodings
    are read from the bytes: T1 ``LDR Rt, [pc, #imm8*4]`` and T2
    ``LDR.W Rt, [pc, #+/-imm12]`` with ``Rt`` not ``pc``. The word loaded is
    ``Align(site + 4, 4)`` plus or minus the offset.
    """
    raw = image.read(low, high - low)
    loads: dict[int, list[int]] = {}
    position = 0
    while position + 2 <= len(raw):
        first = raw[position] | raw[position + 1] << 8
        width = _thumb_width(first)
        site = low + position
        base = (site + 4) & ~3
        word = None
        if first & 0xF800 == 0x4800:
            word = base + 4 * (first & 0xFF)
        elif width == 4 and position + 4 <= len(raw) and first & 0xFF7F == 0xF85F:
            second = raw[position + 2] | raw[position + 3] << 8
            if second >> 12 != 15:
                offset = second & 0xFFF
                word = base + offset if first & 0x80 else base - offset
        if word is not None:
            loads.setdefault(word, []).append(site)
        position += width
    return loads


def text_literal_load(image: LinkedImage, index, place: int) -> dict | None:
    """The ``LDR rX, [pc, #imm]`` that loads the ``.text`` word at ``place``, or None.

    The load must be in the row that contains the word (the index row whose
    ``[start, bound)`` holds all four bytes), and Capstone must decode the
    site as an ``ldr`` with base ``pc``. The lowest such site is returned.
    """
    position = bisect.bisect_right(index.starts, place) - 1
    if position < 0:
        return None
    row = index.starts[position]
    bound = row + index.extent(row)
    if not (row <= place and place + 4 <= bound):
        return None
    for site in literal_loads(image, row, bound).get(place, []):
        first = image.read(site, 2)
        width = _thumb_width(first[0] | first[1] << 8)
        insn = next(_thumb_md().disasm(image.read(site, width), site, count=1), None)
        if insn is not None and insn.mnemonic.split(".")[0] == "ldr" \
                and insn.op_str.split(", ", 1)[-1].startswith("[pc"):
            return {"row": f"{row:#010x}", "site": f"{site:#010x}",
                    "insn": f"{insn.mnemonic} {insn.op_str}"}
    return None


def pointer_witnesses(image: LinkedImage, index) -> tuple[dict, dict, list]:
    """``(pointers, loads, failures)`` for the internal rows with an ``R_ARM_RELATIVE`` Thumb pointer.

    The places are those of ``ElfImage.thumb_pointers`` (a relocated word whose
    value is the row address with bit 0 set), tried in address order. A place
    inside ``.text`` is a literal-pool word: it is a witness only when an
    ``LDR rX, [pc, #imm]`` of its containing row loads it (``text_literal_load``,
    kept in ``loads``); otherwise it is listed in ``failures`` and the next place
    is tried. A row with no accepted place has no pointer witness.
    """
    elf = specs.ElfImage(image.target.data)
    places: dict[int, list[int]] = {}
    for place in sorted(elf.relative_places):
        if elf.segment(place, 4) is None:
            continue
        value = elf._word(place)
        if value & 1:
            places.setdefault(value & ~1, []).append(place)
    pointers: dict[int, str] = {}
    loads: dict[int, dict] = {}
    failures: list[tuple[str, str]] = []
    for va, candidates in sorted(places.items()):
        if not index.internal(va):
            continue
        for place in candidates:
            if index.text_low <= place < index.text_high:
                load = text_literal_load(image, index, place)
                if load is None:
                    failures.append((f"{va:#010x}", f"{place:#010x}"))
                    continue
                loads[va] = load
            pointers[va] = f"ptr {place:#010x}"
            break
    return pointers, loads, failures


def _witness_maps(lib: specs.Library, image: LinkedImage, index, database: Path,
                  jobs: int) -> tuple[dict, dict, dict, list]:
    """E2745's direct-BL witnesses, and the internal rows with an ``R_ARM_RELATIVE`` Thumb pointer."""
    witnesses, _stats = specs.closure_with_pool(lib, Path(image.target.path), database, jobs)
    bl = {va: f"bl {witness['site']}" for va, witness in witnesses.items()}
    pointers, loads, failures = pointer_witnesses(image, index)
    return bl, pointers, loads, failures


def run_internal(library: str, tree: Path, database: Path, map_dir: Path, base_rev: str,
                 limit: int | None, jobs: int, root: Path) -> tuple[list[dict], dict]:
    lib = specs.LIBRARIES[library]
    image = LinkedImage(tree, TARGETS[library])
    if image.target.sha256 != lib.image_sha256:
        raise SystemExit("target image is not the mapped library")
    providers_checked = check_providers(image, map_dir)
    index = specs.RowIndex(lib, image.target.data, database)
    vas = internal_targets(index, map_dir, limit)
    bl, pointers, loads, failures = _witness_maps(lib, image, index, database, jobs)
    cited = internal_cited(root, base_rev, index.text_low, index.text_high)
    initargs = (library, str(tree), str(database), bl, pointers, cited["addresses"])
    with ProcessPoolExecutor(max_workers=jobs, initializer=_internal_init,
                             initargs=initargs) as pool:
        rows = list(pool.map(_internal_worker, vas, chunksize=16))
    settle_internal(rows, internal_taken(lib, image, map_dir))
    meta = {"providers_checked": providers_checked, "cited": cited, "image": image,
            "internal_rows": sum(1 for va in index.starts if index.internal(va)),
            "e2745_rows": len(specs.internal_rows_of(map_dir)),
            "pointer_loads": loads, "pointer_load_failures": failures,
            "text_bounds": (index.text_low, index.text_high),
            "next_row": None}
    remaining = internal_targets(index, map_dir, None)
    if limit is not None and len(remaining) > len(vas):
        meta["next_row"] = f"{remaining[len(vas)]:#010x}"
    return rows, meta


def summarize_internal(rows: list[dict]) -> dict:
    graded = [row for row in rows if row["state"] in (STATE_SPEC, STATE_DECOMPILED)]
    decompiled = [row for row in rows if row["state"] == STATE_DECOMPILED]
    runs = Counter()
    clean_hist = Counter()
    for row in rows:
        for run in row.get("concrete", {}).get("runs", []):
            runs[run["outcome"]] += 1
    for row in decompiled:
        clean_hist[sum(1 for run in row["concrete"]["runs"] if run["outcome"] == "return")] += 1
    interior = set()
    for row in graded:
        interior.update(row.get("interior_callees", []))
    any_zero = sum(1 for row in decompiled if any(
        run["startup_zero_reads"] for run in row["concrete"]["runs"] if run["outcome"] == "return"))
    data_only = sum(1 for row in decompiled if not row["concrete"]["startup_state"] and all(
        run["startup_data_reads"] for run in row["concrete"]["runs"] if run["outcome"] == "return"))
    return {
        "examined": len(rows),
        "by_state": dict(sorted(Counter(row["state"] for row in rows).items())),
        "by_shard_state": {f"{shard} {state}": count for (shard, state), count in sorted(
            Counter((row["shard"], row["state"]) for row in rows).items())},
        "kept_reasons": dict(Counter(row["reason"] for row in rows
                                     if row["state"] == STATE_UNGRADED).most_common()),
        "examined_by_witness": dict(sorted(Counter(
            row["witness"].split()[0] if "witness" in row else "none" for row in rows).items())),
        "graded_by_witness": {f"{state} {kind}": count for (state, kind), count in sorted(Counter(
            (row["state"], row["witness"].split()[0]) for row in graded).items())},
        "symbolic_outcomes": dict(Counter(row["symbolic"].get("reason", "proven")
                                          for row in rows if "symbolic" in row).most_common()),
        "concrete_outcomes": dict(Counter(row["concrete"].get("reason", "decompiled")
                                          for row in rows if "concrete" in row).most_common()),
        "run_outcomes": dict(runs.most_common()),
        "decompiled_clean_runs": {str(k): v for k, v in sorted(clean_hist.items())},
        "decompiled_own_executed_clean": sum(row["concrete"]["own_executed_clean"]
                                             for row in decompiled),
        "decompiled_decoded_instructions": sum(row["concrete"]["decode"]["instructions"]
                                               for row in decompiled),
        "decompiled_fully_executed": sum(1 for row in decompiled
                                         if row["concrete"]["own_executed_clean"]
                                         == row["concrete"]["decode"]["instructions"]),
        "decompiled_startup_state": sum(1 for row in decompiled
                                        if row["concrete"]["startup_state"]),
        "decompiled_any_clean_run_startup_zero_read": any_zero,
        "decompiled_unflagged_every_clean_run_reads_startup_data": data_only,
        "decompiled_with_plt_call": sum(1 for row in decompiled
                                        if row["concrete"]["decode"]["plt_calls"]),
        "decompiled_clean_run_in_another_library": sum(1 for row in decompiled if any(
            run["provider_instructions"] for run in row["concrete"]["runs"]
            if run["outcome"] == "return")),
        "graded_interior_callees": len(interior),
    }


def scan_internal(library: str, tree: Path, database: Path, out_dir: Path, map_dir: Path,
                  base_rev: str, limit: int | None, jobs: int, root: Path) -> dict:
    rows, meta = run_internal(library, tree, database, map_dir, base_rev, limit, jobs, root)
    image = meta["image"]
    graded = [row for row in rows if row["state"] in (STATE_SPEC, STATE_DECOMPILED)]
    cited = dict(meta["cited"])
    cited["addresses"] = len(cited["addresses"])
    payload = {
        "schema_version": 1,
        "evidence": INTERNAL_EVIDENCE,
        "library": library,
        "image_sha256": specs.LIBRARIES[library].image_sha256,
        "linked_set_sha256": image.set_sha256,
        "run_linked_set_sha256": LinkedImage(tree, TARGETS[library],
                                             target_base=RUN_BASE).set_sha256,
        "imports_checked_against_e2741": meta["providers_checked"],
        "internal_rows": meta["internal_rows"],
        "e2745_rows": meta["e2745_rows"],
        "cited": cited,
        "prefix": {"rows": len(rows), "first": rows[0]["va"] if rows else None,
                   "last": rows[-1]["va"] if rows else None, "next_row": meta["next_row"]},
        "profiles": [list(profile) for profile in PROFILES],
        "run_budget": RUN_BUDGET,
        "limits": vars(LIMITS),
        "summary": summarize_internal(rows),
        "lines": [internal_line(row) for row in graded],
        "spec_records": [internal_spec_record(row) for row in graded
                         if row["state"] == STATE_SPEC],
        "rows": [{key: row[key] for key in ("va", "shard", "state", "reason", "witness")
                  if key in row} | ({"outcomes": "".join(
                      _outcome_code(run["outcome"]) for run in row["concrete"]["runs"])}
                      if "runs" in row.get("concrete", {}) else {})
                 for row in rows],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{library}_linked_internal_scan.json"
    path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    payload["path"] = str(path)
    return payload


def _lf_sha256(raw: bytes) -> str:
    """SHA-256 of ``raw`` with CRLF line ends read as LF.

    The ledgers are written with LF line ends; a checkout that converts them
    (``core.autocrlf`` on Windows) must still verify against the same digest.
    """
    return hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()


def _sha256_file(path: Path) -> str:
    return _lf_sha256(Path(path).read_bytes())


def _dump_lines(lines: list) -> str:
    return "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines)


def write_internal_ledger(payload: dict, map_dir: Path) -> dict:
    """Write the ledger parts, the SPEC_READY file and the index from a scan payload."""
    lines = payload["lines"]
    counts = check_internal_lines(lines)
    shard = {row["va"]: row["shard"] for row in payload["rows"]}
    shards = sorted({shard[line[0]] for line in lines})
    parts = []
    for domain in shards:
        own = [line for line in lines if shard[line[0]] == domain]
        for number, start in enumerate(range(0, len(own), PART_ROWS), 1):
            chunk = own[start:start + PART_ROWS]
            name = f"linked-internal-{domain}-{number:02d}.jsonl"
            text = _dump_lines(chunk)
            (Path(map_dir) / name).write_text(text, encoding="utf-8", newline="\n")
            parts.append({"file": name, "shard": domain, "rows": len(chunk),
                          "first": chunk[0][0], "last": chunk[-1][0],
                          "states": dict(sorted(Counter(line[1] for line in chunk).items())),
                          "bytes": len(text.encode()),
                          "sha256": hashlib.sha256(text.encode()).hexdigest()})
    spec_text = "".join(json.dumps(record, separators=(",", ":")) + "\n"
                        for record in payload["spec_records"])
    spec_path = Path(map_dir) / INTERNAL_SPEC_LEDGER
    if spec_text:
        spec_path.write_text(spec_text, encoding="utf-8", newline="\n")
    elif spec_path.exists():
        spec_path.unlink()
    by_shard = Counter((shard[line[0]], line[1]) for line in lines)
    index = {
        "evidence": INTERNAL_EVIDENCE,
        "library": payload["library"],
        "image_sha256": payload["image_sha256"],
        "linked_set_sha256": payload["linked_set_sha256"],
        "run_linked_set_sha256": payload["run_linked_set_sha256"],
        "internal_rows": payload["internal_rows"],
        "e2745_rows": payload["e2745_rows"],
        "cited": payload["cited"],
        "prefix": payload["prefix"],
        "columns": list(INTERNAL_COLUMNS),
        "states": {"D": STATE_DECOMPILED, "S": STATE_SPEC},
        "outcome_codes": OUTCOME_CODES | {"exception-N (other than svc)": "E"},
        "profiles": [name for name, _text in PROFILES],
        "run_budget": RUN_BUDGET,
        "method": {"S": SPEC_METHOD, "D": DECOMPILED_METHOD},
        "graded": {f"{domain} {SHORT_STATE_NAME[state]}": count
                   for (domain, state), count in sorted(by_shard.items())},
        "totals": {SHORT_STATE_NAME[state]: count for state, count in sorted(counts.items())},
        "summary": payload["summary"],
        "parts": parts,
        "spec_ready": {"file": INTERNAL_SPEC_LEDGER, "rows": len(payload["spec_records"]),
                       "sha256": hashlib.sha256(spec_text.encode()).hexdigest()}
        if spec_text else None,
    }
    (Path(map_dir) / INTERNAL_INDEX).write_text(json.dumps(index, indent=1) + "\n",
                                                encoding="utf-8", newline="\n")
    return index



def read_internal_ledger(map_dir: Path, check_hashes: bool = True) -> tuple[dict, list[list]]:
    """``(index, lines in address order)``; every part is checked against its SHA-256."""
    path = Path(map_dir) / INTERNAL_INDEX
    index = json.loads(path.read_text(encoding="utf-8"))
    lines: list[list] = []
    for part in index["parts"]:
        raw = (Path(map_dir) / part["file"]).read_bytes()
        if check_hashes and _lf_sha256(raw) != part["sha256"]:
            raise SystemExit(f"{part['file']}: SHA-256 differs from {INTERNAL_INDEX}")
        chunk = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        if len(chunk) != part["rows"] or chunk[0][0] != part["first"] \
                or chunk[-1][0] != part["last"]:
            raise SystemExit(f"{part['file']}: rows or bounds differ from {INTERNAL_INDEX}")
        lines += chunk
    lines.sort(key=lambda line: int(line[0], 16))
    spec = index.get("spec_ready")
    if spec:
        raw = (Path(map_dir) / spec["file"]).read_bytes()
        if check_hashes and _lf_sha256(raw) != spec["sha256"]:
            raise SystemExit(f"{spec['file']}: SHA-256 differs from {INTERNAL_INDEX}")
    return index, lines


def apply_internal(map_dir: Path, database: Path) -> dict[str, dict]:
    """Count the graded internal rows out of ``unmapped`` (``-> decompiled / spec_ready``).

    The shards keep the function rows of the residue shards as counts only (as
    E2745). Before this step a shard holds ``unmapped == unnamed - E2745 rows``;
    after it ``unmapped == unnamed - E2745 rows - E2751 rows``. A shard already
    there is left alone; any other value is refused. Idempotent.
    """
    table = specs.function_rows(database)
    unnamed = Counter(domain for name, domain in table.values() if name is None)
    e2745 = Counter()
    for record in specs.internal_rows_of(map_dir):
        e2745[record["shard"]] += 1
    _index, lines = read_internal_ledger(map_dir)
    check_internal_lines(lines)
    tail = specs.tail_witness_rows(map_dir)
    graded: dict[str, Counter] = {}
    for line in lines:
        name, domain = table.get(int(line[0], 16), ("?", None))
        if name is not None or domain is None:
            raise SystemExit(f"{line[0]}: not an unnamed function row")
        graded.setdefault(domain, Counter())[line[1]] += 1
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        if domain not in graded:
            continue
        block = shard["functions"]
        moved_d, moved_s = graded[domain]["D"], graded[domain]["S"]
        before = unnamed[domain] - e2745[domain]
        after = before - moved_d - moved_s
        if block["unmapped"] in (after, after - tail[domain]):   # after E2751 (and E2753)
            report[domain] = {"decompiled": 0, "spec_ready": 0}
            continue
        if block["unmapped"] != before:
            raise SystemExit(f"{domain}: {block['unmapped']} unmapped rows, expected {before} "
                             f"(before) or {after} (after)")
        block["unmapped"] -= moved_d + moved_s
        block["decompiled"] += moved_d
        block["spec_ready"] += moved_s
        path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8", newline="\n")
        report[domain] = {"decompiled": moved_d, "spec_ready": moved_s}
    return report


def witness_detail(image: LinkedImage, rows, sections: list, witness: str) -> dict:
    """The entry witness of a ledger line, with the section of a pointer place.

    For a place inside ``.text`` (a literal-pool word) it adds the load:
    the containing row, the ``LDR rX, [pc, #imm]`` site and its text
    (``text_literal_load``); a place without one is refused.
    """
    kind, address = witness.split()
    if kind == "bl":
        return {"kind": "bl", "site": address}
    place = int(address, 16)
    names = [section.name for section in sections
             if section.addr and section.addr <= place < section.addr + section.size]
    detail = {"kind": "ptr", "place": address, "section": names[0] if names else None}
    if rows.text_low <= place < rows.text_high:
        load = text_literal_load(image, rows, place)
        if load is None:
            raise SystemExit(f"{address}: .text pointer witness without its LDR")
        detail["load"] = load
    return detail


def decode_internal(library: str, tree: Path, map_dir: Path, database: Path,
                    out: Path) -> tuple[int, int]:
    """Write the exact addresses of every graded row's own-row decode and check its digests.

    One JSON line per ledger line with a decode, in address order: the canonical
    decode (instruction addresses and sizes, conditional sites, in-row branch
    edges, direct calls, PLT calls with provider, indirect call sites, tails and
    returns) whose ``decode_sha256`` and ``body_sha256`` must equal the ledger's,
    and the entry witness (``witness_detail``: the pointer's section, and for a
    ``.text`` literal word the ``LDR`` that loads it).
    """
    try:
        from tools.research import libmpr_image as img
    except ImportError:  # pragma: no cover
        import libmpr_image as img  # type: ignore
    image = LinkedImage(tree, TARGETS[library])
    rows = specs.RowIndex(specs.LIBRARIES[library], image.target.data, database)
    sections = sorted(img.parse_sections(image.target.data).values(), key=lambda item: item.addr)
    _index, lines = read_internal_ledger(map_dir)
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        written = literal = 0
        for line in lines:
            va, decode_sha, body_sha = int(line[0], 16), line[5], line[6]
            if decode_sha is None:
                continue
            size = rows.extent(va)
            decoded = decode_row(image, va, va + size)
            canonical = _canonical(image, decoded)
            body = b"".join(image.read(address, length)
                            for address, length in sorted(decoded["insns"].items()))
            if _digest(canonical) != decode_sha or hashlib.sha256(body).hexdigest() != body_sha:
                raise SystemExit(f"{line[0]}: decode differs from the ledger")
            witness = witness_detail(image, rows, sections, line[2])
            literal += "load" in witness
            handle.write(json.dumps({"va": line[0], "state": line[1], "index_size": size,
                                     "witness": witness,
                                     "decode_sha256": decode_sha, "body_sha256": body_sha,
                                     **canonical}, separators=(",", ":")) + "\n")
            written += 1
    return written, literal


def _canonical(image: LinkedImage, decoded: dict) -> dict:
    """The canonical decode of ``concrete_tier`` (same fields, same order)."""
    plt_list = []
    for site, entry in sorted(decoded["plt"].items()):
        record = image.places.get(image.plt_slots[entry], {})
        provider = "unbound" if record.get("unbound") else record.get("provider")
        plt_list.append([f"{site:#010x}", f"{entry:#010x}", record.get("symbol"), provider])
    return {
        "insns": [[f"{a:#010x}", n] for a, n in sorted(decoded["insns"].items())],
        "conditional": [f"{a:#010x}" for a in decoded["conditional"]],
        "branches": [[f"{a:#010x}", f"{t:#010x}"] for a, t in sorted(decoded["branches"].items())],
        "calls": [[f"{a:#010x}", f"{t:#010x}"] for a, t in sorted(decoded["calls"].items())],
        "plt": plt_list,
        "indirect_calls": [f"{a:#010x}" for a in decoded["indirect_calls"]],
        "tails": [[f"{a:#010x}", f"{t:#010x}"] for a, t in sorted(decoded["tails"].items())],
        "returns": [f"{a:#010x}" for a in decoded["returns"]],
    }


def check_internal_shards(map_dir: Path, index: dict, lines: list[list]) -> None:
    """The residue shard counts hold the E2745, E2751 and E2753 rows out of ``unmapped``."""
    e2745 = Counter(record["shard"] for record in specs.internal_rows_of(map_dir))
    tail = specs.tail_witness_rows(map_dir)
    graded = Counter()
    for part in index["parts"]:
        graded[part["shard"]] += part["rows"]
    if sum(graded.values()) != len(lines):
        raise SystemExit("the parts do not add up to the ledger lines")
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        if domain in graded:
            want = index["internal_rows"] - e2745[domain] - graded[domain] - tail[domain]
            if shard["functions"]["unmapped"] != want:
                raise SystemExit(f"{domain}: unmapped {shard['functions']['unmapped']}, "
                                 f"expected {want}")


def verify_internal(library: str, tree: Path, map_dir: Path, database: Path, base_rev: str,
                    jobs: int, root: Path) -> Counter:
    """Re-run every row of the recorded prefix; require the tracked ledger and shards."""
    index_file, lines = read_internal_ledger(map_dir)
    counts = check_internal_lines(lines)
    if base_rev is None:
        base_rev = index_file["cited"]["base_revision"]
    rows, meta = run_internal(library, tree, database, map_dir, base_rev,
                              index_file["prefix"]["rows"], jobs, root)
    if rows and (rows[0]["va"], rows[-1]["va"]) != (index_file["prefix"]["first"],
                                                    index_file["prefix"]["last"]):
        raise SystemExit("the recorded prefix differs from the rows examined")
    if meta["next_row"] != index_file["prefix"]["next_row"]:
        raise SystemExit("the next row differs from the recorded prefix")
    fresh = [internal_line(row) for row in rows if row["state"] in (STATE_SPEC, STATE_DECOMPILED)]
    if fresh != lines:
        recorded = {line[0]: line for line in lines}
        for line in fresh:
            if recorded.get(line[0]) != line:
                raise SystemExit(f"{line[0]}: ledger line differs: {recorded.get(line[0])} "
                                 f"!= {line}")
        raise SystemExit("the ledger holds rows the re-run does not grade")
    spec = [internal_spec_record(row) for row in rows if row["state"] == STATE_SPEC]
    if spec:
        tracked = specs.read_ledger(Path(map_dir) / INTERNAL_SPEC_LEDGER)
        if tracked != spec:
            raise SystemExit("the SPEC_READY records differ")
    check_internal_shards(map_dir, index_file, lines)
    literal = text_pointer_lines(lines, meta["text_bounds"])
    missing = [line[0] for line in literal if int(line[0], 16) not in meta["pointer_loads"]]
    if missing:
        raise SystemExit(f"{missing[0]}: .text pointer witness without its LDR")
    counts["text_literal_loads"] = len(literal)
    counts["text_literal_refused"] = len(meta["pointer_load_failures"])
    return counts


def text_pointer_lines(lines: list[list], bounds: tuple[int, int]) -> list:
    """The ledger lines whose witness is a ``ptr`` place inside ``.text`` (a literal-pool word)."""
    low, high = bounds
    return [line for line in lines if line[2].startswith("ptr ")
            and low <= int(line[2].split()[1], 16) < high]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    pins = sub.add_parser("pins", help="print the linked set with its hashes and bases")
    pins.add_argument("library", choices=sorted(TARGETS))
    pins.add_argument("tree", type=Path)
    scan_parser = sub.add_parser("scan", help="examine every LOCATED export")
    scan_parser.add_argument("library", choices=sorted(TARGETS))
    scan_parser.add_argument("tree", type=Path)
    scan_parser.add_argument("--db", type=Path, required=True)
    scan_parser.add_argument("--out", type=Path, required=True)
    scan_parser.add_argument("--map", type=Path)
    scan_parser.add_argument("--jobs", type=int, default=4)
    ledger_parser = sub.add_parser("ledger", help="write the linked ledger from a scan")
    ledger_parser.add_argument("library", choices=sorted(TARGETS))
    ledger_parser.add_argument("scan", type=Path)
    ledger_parser.add_argument("--map", type=Path)
    apply_parser = sub.add_parser("apply", help="grade the ledger rows in the shards")
    apply_parser.add_argument("library", choices=sorted(TARGETS))
    apply_parser.add_argument("--db", type=Path, required=True)
    apply_parser.add_argument("--map", type=Path)
    verify_parser = sub.add_parser("verify", help="re-run every row and check the shards")
    verify_parser.add_argument("library", choices=sorted(TARGETS))
    verify_parser.add_argument("tree", type=Path)
    verify_parser.add_argument("--db", type=Path, required=True)
    verify_parser.add_argument("--map", type=Path)
    verify_parser.add_argument("--jobs", type=int, default=4)
    for name, text in (("scan-internal", "examine the internal rows (E2751)"),
                       ("verify-internal", "re-run the recorded internal prefix (E2751)")):
        internal = sub.add_parser(name, help=text)
        internal.add_argument("library", choices=sorted(TARGETS))
        internal.add_argument("tree", type=Path)
        internal.add_argument("--db", type=Path, required=True)
        internal.add_argument("--map", type=Path)
        internal.add_argument("--jobs", type=int, default=4)
        internal.add_argument("--base-rev", default=None,
                              help="commit of the cited text outside the generated maps")
        internal.add_argument("--root", type=Path, default=Path("."))
        if name == "scan-internal":
            internal.add_argument("--out", type=Path, required=True)
            internal.add_argument("--limit", type=int, default=None,
                                  help="examine only the first N rows in address order")
    ledger_internal = sub.add_parser("ledger-internal", help="write the internal ledger parts")
    ledger_internal.add_argument("library", choices=sorted(TARGETS))
    ledger_internal.add_argument("scan", type=Path)
    ledger_internal.add_argument("--map", type=Path)
    apply_internal_parser = sub.add_parser("apply-internal", help="count the graded internal rows")
    apply_internal_parser.add_argument("library", choices=sorted(TARGETS))
    apply_internal_parser.add_argument("--db", type=Path, required=True)
    apply_internal_parser.add_argument("--map", type=Path)
    decode_parser = sub.add_parser("decode-internal",
                                   help="write the exact decode addresses of the graded rows")
    decode_parser.add_argument("library", choices=sorted(TARGETS))
    decode_parser.add_argument("tree", type=Path)
    decode_parser.add_argument("--db", type=Path, required=True)
    decode_parser.add_argument("--map", type=Path)
    decode_parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    map_dir = getattr(args, "map", None) or specs.LIBRARIES[args.library].map_dir

    if args.command == "pins":
        image = LinkedImage(args.tree, TARGETS[args.library])
        for module in image.modules:
            print(f"{module.soname} {module.sha256} {module.base:#010x} "
                  f"{Path(module.path).relative_to(args.tree)}")
        print(f"linked set sha256 {image.set_sha256}")
        return 0
    if args.command == "scan":
        payload = scan(args.library, args.tree, args.db, args.out, map_dir, args.jobs)
        print(f"{payload['candidates']} candidates: {payload['outcomes']} -> {payload['path']}")
        return 0
    if args.command == "ledger":
        payload = json.loads(Path(args.scan).read_text(encoding="utf-8"))
        records = [ledger_record(row) for row in payload["rows"]]
        counts = check_ledger(records)
        specs.write_ledger(map_dir / LEDGER, records)
        print(f"wrote {len(records)} records to {map_dir / LEDGER}: "
              f"{dict(Counter(state for (_shard, state) in counts.elements()))}")
        return 0
    if args.command == "apply":
        records = specs.read_ledger(map_dir / LEDGER)
        check_ledger(records)
        for domain, entry in sorted(apply(records, map_dir, args.db).items()):
            if entry["exports"]:
                print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        return 0
    if args.command == "scan-internal":
        if args.base_rev is None:
            raise SystemExit("scan-internal needs --base-rev")
        payload = scan_internal(args.library, args.tree, args.db, args.out, map_dir,
                                args.base_rev, args.limit, args.jobs, args.root)
        print(f"{payload['prefix']['rows']} internal rows {payload['prefix']['first']}.."
              f"{payload['prefix']['last']} (next {payload['prefix']['next_row']}): "
              f"{payload['summary']['by_state']} -> {payload['path']}")
        return 0
    if args.command == "ledger-internal":
        payload = json.loads(Path(args.scan).read_text(encoding="utf-8"))
        index = write_internal_ledger(payload, map_dir)
        print(f"wrote {len(index['parts'])} parts to {map_dir}: {index['totals']}")
        return 0
    if args.command == "apply-internal":
        for domain, entry in sorted(apply_internal(map_dir, args.db).items()):
            if entry["decompiled"] or entry["spec_ready"]:
                print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        return 0
    if args.command == "decode-internal":
        written, literal = decode_internal(args.library, args.tree, map_dir, args.db, args.out)
        print(f"wrote {written} decodes to {args.out} (sha256 {_sha256_file(args.out)}); "
              f"{literal} .text literal witnesses with their LDR")
        return 0
    if args.command == "verify-internal":
        counts = verify_internal(args.library, args.tree, map_dir, args.db, args.base_rev,
                                 args.jobs, args.root)
        literal = counts.pop("text_literal_loads")
        refused = counts.pop("text_literal_refused")
        print(f"verified {sum(counts.values())} internal ledger lines: "
              f"{ {SHORT_STATE_NAME[k]: v for k, v in sorted(counts.items())} }; "
              f"{literal} graded .text literal pointer witnesses, each loaded by an LDR of "
              f"its row; {refused} .text pointer places refused")
        return 0
    counts = verify(args.library, args.tree, map_dir, args.db, args.jobs)
    by_state = Counter()
    for (_shard, state), count in counts.items():
        by_state[state] += count
    print(f"verified {sum(counts.values())} linked ledger rows: {dict(sorted(by_state.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
