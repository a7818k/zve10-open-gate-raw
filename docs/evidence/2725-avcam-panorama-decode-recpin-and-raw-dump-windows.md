# E2725 - Panorama clipping-decode gate and RAW decompression dump windows, with a RECPin report-window control

- **Date:** 2026-11-29

The input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin`, 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Instructions were decoded with capstone (Thumb) from the start of each enclosing function or from a branch target; the Phase 0 SQLite index served as a lead only. Replays use Python with Unicorn, original image pages mapped read/execute, private constructed state, and explicit stop addresses.

Provenance of the three tags on main (`seq_panoramaClippingDecode` and `MemAreaMSDebug_RAW` LOCATED before this record; `RECPin` already DECOMPILED):

- `seq_panoramaClippingDecode` (shard S2A): located by the shard note added in commit `68ef9441`, which cites `E1841`; after renumbering, `docs/evidence/1841-avcam-stop-frame-report-tag.md` is about a different tag, and E1913 had recorded the string as unreferenced. E2001 (`docs/evidence/2001-avcam-panorama-callback-registration-and-consumers.md`, row `seqClippingDecCallback`) replays the caller's callback setup (`0x638bdbc0..0x638bdbdc`) and the four zero-halfword gates of `0x638bd480` up to the callback and its first stores, and stops at `0x638bd4ae` when all four halfwords are nonzero. E2001 keeps the tag LOCATED. E2725 adds the geometry check `0x63d2aeec`, the argument sets of the two JPEG callees and the report reached with a staged callee result.
- `RECPin` (shard S2A): located by E1913 (`docs/evidence/1913-avcam-2a-2b-tags-and-dfe-mmio.md`, PIC reference at `0x6392bbb2` in `0x6392add4`). On main, E1989 already grades it DECOMPILED (native descriptor producer to report window). E2154 and E2218 reuse the window as a control and keep RECPin DECOMPILED. E2725 changes neither its grade nor its note. Its 84 RECPin cases below are supporting evidence only.
- `MemAreaMSDebug_RAW` (shard S1C): located by E1912 (`docs/evidence/1912-avcam-1c-tags-and-mmio-audit.md`, PIC references at `0x638dd41a` and `0x638dd49e` in `0x638dd294`). The shard note cites `E1840`, which now names an unrelated record.

## Grading rule applied

The grades follow E1947 and E0771. E1947 starts its replays after an earlier native call with the call result staged ("Each replay begins at entry+10, after the earlier native call"). E0771 grades a tag's own diagnostic decision code, replayed with constructed inputs and stopped at the logger, DECOMPILED. Together they support DECOMPILED for a replay of a tag's own decision code that starts with a staged callee result and stops before the logger. SPEC_READY needs every path of the tag's own code to run as original code without any staged or synthesized callee result (E0776: "No logger return or external callback is synthesized"). Neither graded tag meets that: each tagged report is reachable only after a native callee result that this record stages. What would raise each grade is stated in its section.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| `seq_panoramaClippingDecode` | Function `0x638bd480`: four zero-halfword gates, geometry check via original `0x63d2aeec`, argument marshalling of the two JPEG callees, error report and success callback | 17 | DECOMPILED |
| `RECPin` | Window `0x6392bb8a..0x6392bbd8` of `0x6392add4`: two gates and the selector-1 (`RECPin`) and selector-2 (`PROXYPin`) report operands | 84 | DECOMPILED on main by E1989; no change here (supporting cases only) |
| `MemAreaMSDebug_RAW` | Windows `0x638dd402..0x638dd41e` and `0x638dd492..0x638dd4b2` of `0x638dd294`: both tagged reports and their gates | 8 | DECOMPILED |

## seq_panoramaClippingDecode

Function `0x638bd480` (`push.w {r4-r11,lr}` at `0x638bd480`, `sub sp,#0x2c` at `0x638bd486`, `pop.w` at `0x638bd510`) keeps r0/r1/r2 in r8/sl/fp, the record pointer r3 in r5 (`0x638bd484`) and stack argument 5 (`[sp,#0x50]`) in sb (`0x638bd490`). Stack argument 6 is `[sp,#0x54]`, stack argument 7 (a code pointer) is `[sp,#0x58]`.

- Gates: LDRH/CBZ at `0x638bd488`/`0x638bd494`, `0x638bd496`/`0x638bd498`, `0x638bd49a`/`0x638bd49c` and LDRH/CBNZ at `0x638bd49e`/`0x638bd4a0` test halfwords +0x1c, +0x1e, +0x24, +0x26. If any is zero, `0x638bd4a2..0x638bd4aa` sets r0 = record, r1 = 0, r4 = 0 and calls stack argument 7 with BLX r3 at `0x638bd4aa`. Replayed: each of the four zero cases stops at the supplied callback entry with r0 = record pointer and r1 = 0, and the geometry callee is not executed.
- Geometry check: BL at `0x638bd4b0` calls `0x63d2aeec`, which runs as original code in the replay. It loads the halfwords zero-extended (LDRH) and returns 1 when +0x14 < +0x18 + +0x1c (`0x63d2aef4`/BLT `0x63d2aef8`), +0x16 < +0x1a + +0x1e (`0x63d2af02`/`0x63d2af04`), +0x1c < +0x20 + +0x24 (`0x63d2af0c`/`0x63d2af0e`) or +0x1e < +0x22 + +0x26 (CMP at `0x63d2af16`, then ITE GE at `0x63d2af18`: MOVGE r0,#0 at `0x63d2af1a`, else MOVLT r0,#1 at `0x63d2af1c`), else 0. A nonzero result is returned (BNE `0x638bd4b8` to `0x638bd50c`). Replayed: four cases each violating one inequality by one return r0 = 1 through the original epilogue, with r4-r11 and sp restored; an equality case (`0xffff` = `0x8000` + `0x7fff` on both axes) passes, which a sign-extending load would not; a sum of `0x10000` against `0xffff` fails.
- First JPEG callee: BL at `0x638bd4ca` to `0x63d2a7fa` (a B.W to `0x638bbb08`) with r0 = original r0, r1 = stack argument 5 + 0x10, r2 = sp + 0x14 (a local buffer), r3 = the word at `0x6432e5e4` (LDR r6 literal `0x638bd514` = `0x00a7111c`, ADD r6,pc at `0x638bd4c4`, LDR r3,[r6] at `0x638bd4c8`). Replayed arguments match. A staged nonzero result (1, `0xffffffff`) is returned unchanged (CBNZ `0x638bd4d0`).
- Second JPEG callee: with a staged zero result, BL at `0x638bd4e8` to `0x63d2a7fe` (tail branch B.W at `0x63d2a806` to `0x638bbbe0`) receives r0 = original r0, r1 = record, r2 = original r1, r3 = original r2, and stack words [sp] = argument 5, [sp+4] = argument 6, [sp+8] = sp + 0x14 buffer, [sp+0xc] = the `0x6432e5e4` word (`0x638bd4d2..0x638bd4e6`). Replayed values match.
- Tagged report: a staged nonzero second result (1, `0x80000000`, `0xffffffff`) takes CBZ `0x638bd4ee` not taken and stops at the logger entry `0x638bb910` (BL at `0x638bd4fe`) with r0 = `0x63f095f1` ("[seq_panoramaClippingDecode] cmp_decode Err: 0x%08x : %s:%d"; LDR `0x638bd4f0`, literal `0x638bd518` = `0x0064c0f3`, ADD r0,pc at `0x638bd4fa`), r1 = the result, r2 = `0x63f0962d` ("still_seq_panoramaStitch.cpp"; LDR `0x638bd4f4`, ADD r2,pc `0x638bd4fc`) and r3 = `0x767` (MOVW `0x638bd4f6`). A staged zero result reaches BLX r3 at `0x638bd50a` with r0 = word +0 of the record and r1 = 0 (stop at the callback entry).
- Not replayed: the single branch `B 0x638bd50c` at `0x638bd4ac` and `0x638bd502` after the callback or logger returns; the epilogue `0x638bd50c..0x638bd510` it reaches is replayed by the geometry-failure and staged-analyze cases.

Raising this tag to SPEC_READY would need the two JPEG callees `0x638bbb08` and `0x638bbbe0` (and their own callees, e.g. BL `0x63d2b05e` at `0x638bbb56`) to run as original code to a nonzero result.

## RECPin (supporting evidence, no grade change)

E1989 grades RECPin DECOMPILED on main; E2154 and E2218 use the same window as a control. The cases in this section add an independent replay of the window with a staged `0x63d3d98e` result and change no grade or note.

Window `0x6392bb8a..0x6392bbd8` in function `0x6392add4`, replayed from `0x6392bb8a`, the instruction after BL `0x63d3d98e` at `0x6392bb86`, with that call's result staged in r0, sb pointing to a private record and r5 the selector:

- CMP r0,#0 / BEQ `0x6392bc02` at `0x6392bb8a`/`0x6392bb8c`; LDRSB.W r3,[sb,#3] at `0x6392bb8e` and BGE `0x6392bc02` at `0x6392bb94`. The report window is entered only when the staged result is nonzero and the signed byte +3 is negative.
- CMP r5,#1 / BNE at `0x6392bb96`/`0x6392bb98`: selector exactly 1 resolves base `0x64359a08` (literal `0x6392bed4` = `0x00a2de68`, ADD r0,pc at `0x6392bb9c`), loads halfwords +0x5c, +0x5e, +0x50 into r1, r2, r3 and +0x52 into [sp] (`0x6392bb9e..0x6392bbae`), sets r0 = `0x63f18b0a` ("FW: [RECPin] vx[%d] vy[%d] rx[%d] ry[%d]"; literal `0x6392bed8`, ADD r0,pc `0x6392bbb2`) and branches (`0x6392bbb4`) to BL `0x6392bbd4` (print helper `0x6393ff0c`).
- CMP r5,#2 / BNE `0x6392bbd8` at `0x6392bbb6`/`0x6392bbb8`: selector exactly 2 resolves the same base (literal `0x6392bedc` = `0x00a2de48`, ADD r0,pc `0x6392bbbc`), loads +0x98, +0x9a, +0x8c into r1-r3 and +0x8e into [sp], and sets r0 = `0x63f18b33` (`PROXYPin` format, literal `0x6392bee0`, ADD r0,pc `0x6392bbd2`) before the same BL. Any other selector reaches `0x6392bbd8` with no data read and no stack write.

Cases: staged r0 in {0, 1, `0x80000000`} x byte +3 in {`0x00`, `0x7f`, `0x80`, `0xff`} x selector in {0, 1, 2, 3, `0x101`, `0x102`, `0xffffffff`} = 84. Result: 56 stop at `0x6392bc02`, 8 reach the print BL (selectors 1 and 2 with nonzero r0 and negative byte), 20 reach `0x6392bbd8`. Selectors `0x101`/`0x102` do not print, so the compare uses the full register. The constructed global page holds `0x8000 | offset` at each halfword, and the outgoing r1-r3 and [sp] equal `0x805c`, `0x805e`, `0x8050`, `0x8052` (selector 1) and `0x8098`, `0x809a`, `0x808c`, `0x808e` (selector 2): zero-extended loads from the cited addresses. The verifier records every non-stack read with PC, address and width.

Branches into the window: a linear capstone pass over `0x6392add4..0x6392bf44` found branch targets inside `0x6392bb8a..0x6392bbd8` only at `0x6392bb98` and `0x6392bbb4` (inside the window), plus `B 0x6392bbd8` at `0x6392ba1c` (the continuation, not the report). Two further hits, at `0x6392b99c` and `0x6392b9a0`, lie in a run of 32-bit data words (each followed by halfword `0x00a2`) and target mid-instruction addresses `0x6392bba0` and `0x6392bb90`, so they are not code. Raising RECPin to SPEC_READY would need the producer of the selector and of the `0x64359a08` fields and the callee `0x63d3d98e` to run as original code.

## MemAreaMSDebug_RAW

Both tagged reports are in function `0x638dd294` (epilogue `add.w sp,sp,#0x234` at `0x638dd4e0`, `pop.w` at `0x638dd4e4`).

- Window 1, replayed from `0x638dd402` (after BL `0x63d37fa0` at `0x638dd3fe`), result staged in r0, r5 = private record, r6 = id: MOV r1,r0 / CBZ at `0x638dd402`/`0x638dd404`. A nonzero result loads `0x63f0ee68` ("FW: MemAreaMSDebug_RAW: CamCore Release Error!: %02x"; literal `0x638dd510`, ADD r0,pc `0x638dd408`) with r1 = the result and stops at BL `0x638dd40a` (print helper `0x6393ff0c`, a call site shared with three earlier error branches at `0x638dd2de`, `0x638dd35e`, `0x638dd3ec`). A zero result reaches `0x638dd410..0x638dd41e`: r1 = r6, r2 = word +0x60, r3 = word +0x34, [sp] = word +0x38, r0 = `0x63f0ee9d` ("FW: [MemAreaMSDebug_RAW]Raw decomp inputImage: ..."; literal `0x638dd514` = `0x00631a7f`, ADD r0,pc `0x638dd41a`), stop at BL `0x638dd41e`. Cases: staged r0 in {0, 1, `0x80000000`, `0xffffffff`}.
- Window 2, replayed from `0x638dd492` (CBZ r0 after BL `0x638dd178` at `0x638dd478` or `0x638dd48a`; the linear pass found `B 0x638dd492` at `0x638dd47c` as the only branch into `0x638dd492..0x638dd4ae`), result staged in r0, r6 = id, frame words at sp+0xcc, +0xd0, +0xe4, +0xe8, +0xec, +0xf0 constructed. A zero result reaches `0x638dd4b2` with no read and no write. A nonzero result sets r1 = r6, r2 = [sp+0xcc], r3 = [sp+0xd0], stores [sp+0xe4], [sp+0xe8], [sp+0xec], [sp+0xf0] to [sp], [sp+4], [sp+8], [sp+0xc] (`0x638dd494..0x638dd4aa`), r0 = `0x63f0eefe` ("FW: [MemAreaMSDebug_RAW]IMAGE_SIZE_INFO: ..."; literal `0x638dd518` = `0x00631a5c`, ADD r0,pc `0x638dd49e`), and stops at BL `0x638dd4ae`. Cases: staged r0 in {0, 1, `0x80000000`, `0xffffffff`}.

The pairing of r2/r3/stack words with the placeholders in each format is read from the printf-style text and is not proven by code. Raising this tag to SPEC_READY would need the producers of the record fields and frame words (the code before `0x638dd402` and the size computation at `0x638dd42e..0x638dd46c`, which uses VFP) and the callees `0x63d37fa0` and `0x638dd178` to run as original code.

## Standalone verification

From the repository root, with Python and Unicorn installed, pass the path of a locally extracted `av-cam.bin` (the script checks its length and SHA-256). Every executed PC must lie in the listed windows, every non-stack read in the mapped image pages, the private record page or the constructed global page, and every write on the private stack. Staged callee results are recorded in the output under `staged_r0`; those callees are never executed.

```sh
python verify_e2725.py /path/to/av-cam.bin > receipt-1.jsonl
python verify_e2725.py /path/to/copy-of-av-cam.bin > receipt-2.jsonl
shasum -a 256 receipt-1.jsonl receipt-2.jsonl
```

### verify_e2725.py

```python
"""E2725: replay three tagged diagnostic windows of av-cam.bin in private RAM."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(sys.argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, REC, SENT = 0x10000000, 0x20000000, 0x30000000
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
        UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
        UC_ARM_REG_R10, UC_ARM_REG_R11]


def cstr(addr):
    off = addr - BASE
    return data[off:data.index(b"\0", off)].decode("ascii")


def machine(code, globals_, rec=b""):
    """code: (first, last) executable instruction addresses; globals_: {page: bytes}."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = sorted({p for s, e in code for p in range(s & ~0xfff, e + 1, 0x1000)})
    for p in pages:
        vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p, data[p - BASE:p - BASE + 0x1000])
    vm.mem_map(STACK, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(REC, 0x1000, u.UC_PROT_READ)
    vm.mem_write(REC, rec.ljust(0x1000, b"\0"))
    vm.mem_map(SENT, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
    for page, blob in globals_.items():
        vm.mem_map(page, 0x1000, u.UC_PROT_READ)
        vm.mem_write(page, blob)
    log = {"pcs": [], "reads": [], "writes": []}

    def on_code(m, pc, n, _):
        log["pcs"].append(pc)
        assert pc >= SENT and pc < SENT + 0x1000 or any(s <= pc <= e for s, e in code), hex(pc)
        if len(log["pcs"]) > 400:
            m.emu_stop()

    def on_read(m, acc, addr, n, val, _):
        pc = m.reg_read(UC_ARM_REG_PC)
        inside = (STACK <= addr < STACK + 0x2000 or REC <= addr < REC + 0x1000
                  or any(p <= addr < p + 0x1000 for p in globals_)
                  or any(p <= addr < p + 0x1000 for p in pages))
        assert inside, (hex(pc), hex(addr))
        if not (STACK <= addr < STACK + 0x2000):
            log["reads"].append((hex(pc), hex(addr), n))

    def on_write(m, acc, addr, n, val, _):
        assert STACK <= addr < STACK + 0x2000, hex(addr)
        log["writes"].append((hex(m.reg_read(UC_ARM_REG_PC)), hex(addr - m.reg_read(UC_ARM_REG_SP)), n))

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    return vm, log


def run(vm, log, entry, stops, staged=None):
    """Run original code from entry until a stop. staged maps a callee entry to a
    list of constructed r0 results: the callee is NOT executed; its arguments are
    recorded and execution resumes at LR with the staged r0 (labelled in output)."""
    staged = dict(staged or {})
    calls = []
    pc = entry
    while True:
        def on_stop(m, a, n, _):
            if a in stops or a in staged:
                m.emu_stop()
        h = vm.hook_add(u.UC_HOOK_CODE, on_stop)
        vm.emu_start(pc | 1, 0, count=400)
        vm.hook_del(h)
        pc = vm.reg_read(UC_ARM_REG_PC)
        if pc in staged and staged[pc]:
            sp = vm.reg_read(UC_ARM_REG_SP)
            args = [vm.reg_read(r) for r in REGS[:4]]
            stack = list(unpack("<4I", vm.mem_read(sp, 16)))
            value = staged[pc].pop(0)
            calls.append({"callee": hex(pc), "r0_r3": [hex(x) for x in args],
                          "sp0_c": [hex(x) for x in stack], "staged_r0": hex(value)})
            vm.reg_write(UC_ARM_REG_R0, value)
            pc = vm.reg_read(UC_ARM_REG_LR) & ~1
            continue
        return pc, calls


def regs(vm, n=4):
    return [hex(vm.reg_read(r)) for r in REGS[:n]]


out = []

# ---- seq_panoramaClippingDecode: function 0x638bd480 ----
GW = 0x6432e5e4  # word passed to both JPEG callees
LOGGER, ANALYZE, DECODE, CB = 0x638bb910, 0x63d2a7fa, 0x63d2a7fe, SENT + 0x100
PANO = [(0x638bd480, 0x638bd510), (0x63d2aeec, 0x63d2af26),
        (LOGGER, LOGGER), (ANALYZE, ANALYZE), (DECODE, DECODE)]


def pano(h, staged_a=(), staged_d=()):
    fields = dict(zip((0x14, 0x16, 0x18, 0x1a, 0x1c, 0x1e, 0x20, 0x22, 0x24, 0x26), h))
    rec = bytearray(0x40)
    rec[0:4] = pack("<I", 0x5a5a1234)
    for off, val in fields.items():
        rec[off:off + 2] = pack("<H", val)
    g = bytearray(0x1000)
    g[GW & 0xfff:(GW & 0xfff) + 4] = pack("<I", 0xc0ffee11)
    vm, log = machine(PANO, {GW & ~0xfff: bytes(g)}, bytes(rec))
    sp = STACK + 0x1000
    vm.mem_write(sp, pack("<3I", 0x21000000, 0x22000000, CB | 1))  # args 5, 6, 7
    for i, r in enumerate(REGS):
        vm.reg_write(r, 0xa0000000 + i)
    vm.reg_write(UC_ARM_REG_R0, 0x11110000)
    vm.reg_write(UC_ARM_REG_R1, 0x22220000)
    vm.reg_write(UC_ARM_REG_R2, 0x33330000)
    vm.reg_write(UC_ARM_REG_R3, REC)
    vm.reg_write(UC_ARM_REG_SP, sp)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    stop, calls = run(vm, log, 0x638bd480, {SENT, CB, LOGGER, ANALYZE, DECODE},
                      {ANALYZE: list(staged_a), DECODE: list(staged_d)})
    case = {"tag": "seq_panoramaClippingDecode", "halfwords": [hex(x) for x in h],
            "stop": hex(stop), "r0_r3": regs(vm), "calls": calls,
            "geometry_callee_ran": any(0x63d2aeec <= p < 0x63d2af28 for p in log["pcs"])}
    if stop == SENT:
        case["restored_r4_r11"] = all(vm.reg_read(REGS[i]) == 0xa0000000 + i for i in range(4, 12))
        case["sp_restored"] = vm.reg_read(UC_ARM_REG_SP) == sp
    if stop == LOGGER:
        case["format"] = cstr(vm.reg_read(UC_ARM_REG_R0))
        case["file"] = cstr(vm.reg_read(UC_ARM_REG_R2))
    if stop in (ANALYZE, DECODE):
        case["sp0_c"] = [hex(x) for x in unpack("<4I", vm.mem_read(vm.reg_read(UC_ARM_REG_SP), 16))]
    out.append(case)


ok = (100, 80, 10, 10, 90, 70, 5, 5, 85, 65)          # passes all four inequalities
pano(ok, [0])                                          # stop at decode entry (arguments)
for z in (0x1c, 0x1e, 0x24, 0x26):                     # each tested halfword zero
    h = list(ok); h[(z - 0x14) // 2] = 0; pano(h)
for bad in ((100, 80, 11, 10, 90, 70, 5, 5, 85, 65),   # +0x14 < +0x18 + +0x1c
            (100, 80, 10, 11, 90, 70, 5, 5, 85, 65),   # +0x16 < +0x1a + +0x1e
            (100, 80, 10, 10, 90, 70, 6, 5, 85, 65),   # +0x1c < +0x20 + +0x24
            (100, 80, 10, 10, 90, 70, 5, 6, 85, 65)):  # +0x1e < +0x22 + +0x26
    pano(bad)
pano((0xffff, 0xffff, 0x8000, 0x8000, 0x7fff, 0x7fff, 0x0001, 0x0001, 0x7ffe, 0x7ffe))
pano((0xffff, 80, 0x8000, 10, 0x8000, 70, 5, 5, 85, 65))  # 0x10000 > 0xffff: fail
for a in (1, 0xffffffff):
    pano(ok, [a])                                      # staged analyze failure
for d in (1, 0x80000000, 0xffffffff):
    pano(ok, [0], [d])                                 # staged decode failure -> logger
pano(ok, [0], [0])                                     # staged decode success -> callback

# ---- RECPin: window 0x6392bb8a..0x6392bbd8 of function 0x6392add4 ----
RECW = [(0x6392bb8a, 0x6392bbd8), (0x6392bc02, 0x6392bc02)]
GBASE = 0x64359a08
g = bytearray(0x1000)
for off in range(0, 0x100, 2):
    g[(GBASE & 0xfff) + off:(GBASE & 0xfff) + off + 2] = pack("<H", 0x8000 | off)
for r0 in (0, 1, 0x80000000):
    for b3 in (0x00, 0x7f, 0x80, 0xff):
        for sel in (0, 1, 2, 3, 0x101, 0x102, 0xffffffff):
            vm, log = machine(RECW, {GBASE & ~0xfff: bytes(g)}, bytes([1, 2, 3, b3]))
            sp = STACK + 0x1000
            vm.reg_write(UC_ARM_REG_SP, sp)
            vm.reg_write(UC_ARM_REG_R0, r0)
            vm.reg_write(UC_ARM_REG_R9, REC)
            vm.reg_write(UC_ARM_REG_R5, sel)
            stop, _ = run(vm, log, 0x6392bb8a, {0x6392bc02, 0x6392bbd4, 0x6392bbd8})
            case = {"tag": "RECPin", "r0": hex(r0), "byte3": hex(b3), "sel": hex(sel),
                    "stop": hex(stop), "reads": log["reads"], "writes": log["writes"]}
            if stop == 0x6392bbd4:
                case["r0_r3"] = regs(vm)
                case["sp0"] = hex(unpack("<I", vm.mem_read(sp, 4))[0])
                case["format"] = cstr(vm.reg_read(UC_ARM_REG_R0))
            out.append(case)

# ---- MemAreaMSDebug_RAW: two windows of function 0x638dd294 ----
MEMW = [(0x638dd402, 0x638dd41e), (0x638dd492, 0x638dd4b2)]
for r0 in (0, 1, 0x80000000, 0xffffffff):
    rec = bytearray(0x80)
    for off in (0x34, 0x38, 0x60):
        rec[off:off + 4] = pack("<I", 0x0b000000 | off)
    vm, log = machine(MEMW, {}, bytes(rec))
    sp = STACK + 0x800
    vm.reg_write(UC_ARM_REG_SP, sp)
    vm.reg_write(UC_ARM_REG_R0, r0)
    vm.reg_write(UC_ARM_REG_R5, REC)
    vm.reg_write(UC_ARM_REG_R6, 0x0a)
    stop, _ = run(vm, log, 0x638dd402, {0x638dd40a, 0x638dd41e})
    case = {"tag": "MemAreaMSDebug_RAW", "window": "0x638dd402", "r0": hex(r0), "stop": hex(stop),
            "r0_r3": regs(vm), "sp0": hex(unpack("<I", vm.mem_read(sp, 4))[0]),
            "format": cstr(vm.reg_read(UC_ARM_REG_R0)), "reads": log["reads"], "writes": log["writes"]}
    out.append(case)
for r0 in (0, 1, 0x80000000, 0xffffffff):
    vm, log = machine(MEMW, {})
    sp = STACK + 0x800
    for off in (0xcc, 0xd0, 0xe4, 0xe8, 0xec, 0xf0):
        vm.mem_write(sp + off, pack("<I", 0x0c000000 | off))
    vm.reg_write(UC_ARM_REG_SP, sp)
    vm.reg_write(UC_ARM_REG_R0, r0)
    vm.reg_write(UC_ARM_REG_R6, 0x0b)
    stop, _ = run(vm, log, 0x638dd492, {0x638dd4ae, 0x638dd4b2})
    case = {"tag": "MemAreaMSDebug_RAW", "window": "0x638dd492", "r0": hex(r0), "stop": hex(stop),
            "reads": log["reads"], "writes": log["writes"]}
    if stop == 0x638dd4ae:
        case["r0_r3"] = regs(vm)
        case["sp0_c"] = [hex(x) for x in unpack("<4I", vm.mem_read(sp, 16))]
        case["format"] = cstr(vm.reg_read(UC_ARM_REG_R0))
    out.append(case)

for case in out:
    print(json.dumps(case, sort_keys=True))
print(json.dumps({"cases": len(out)}))
```

## Receipts

Two runs, one on the extracted image and one on a byte copy at another path, printed 110 lines (109 cases plus the count line `{"cases": 109}`) with identical stdout SHA-256 `66b1cf6112ec7dff8aa8a64d4709e09c9278caba02d734f20648f08e1be446d8`. Case split: 17 `seq_panoramaClippingDecode`, 84 `RECPin` (supporting cases), 8 `MemAreaMSDebug_RAW`.

## Assumptions

- Staged r0 values stand in for native callee results (`0x63d2a7fa`/`0x638bbb08`, `0x63d2a7fe`/`0x638bbbe0`, `0x63d3d98e`, `0x63d37fa0`, `0x638dd178`); the replay does not show that those callees can return the staged values.
- Record fields, frame words and the global pages at `0x64359000` and `0x6432e000` are constructed; their runtime contents are unknown.
- The callback of `0x638bd480` is a sentinel; the caller at BL `0x638bdbdc` in `0x638bd9d0` passes `0x638bcb05` (LDR/ADD at `0x638bdbc0`/`0x638bdbd0`, STR at `0x638bdbd2`). E2001 replays that setup; this record does not.
- The RECPin and RAW replays start mid-function at the cited instruction boundaries. The only multiple-register transfers executed are PUSH.W/POP.W of `0x638bd480` and PUSH/POP of `0x63d2aeec`, on a word-aligned private stack; no LDRD/STRD executes.

## Not established

What vx/vy/rx/ry, the `0x64359a08` object, the RAW record fields or the panorama record fields mean; what the JPEG callees do; what the print helper `0x6393ff0c` and the logger `0x638bb910` do with their arguments; the callers and runtime trigger of the three functions; and any hardware effect.
