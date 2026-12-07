# E2713 - av-cam S9R tag functions: SCALAR_INFRA-NOF, SetRswConfigExecGard and SetDfmAVIO

- **Date:** 2026-11-29

Three S9R residue tags whose LOCATED notes each name one short Thumb function. Input is the extracted ILCE-6400 2.00 ORIL image at 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The three tags were located by shard notes on main without an evidence record (commits `191fa00c` for SCALAR_INFRA-NOF, `e4451c97` for SetRswConfigExecGard and `ccfbed6e` for SetDfmAVIO); their string-reference parts stay valid. This record replays each function from its entry with Unicorn 2.1.4 and decodes the cited instructions with capstone from the function entry.

## Provenance and method

- Function entries: 0x63a8c054 (two instructions before the PUSH at 0x63a8c058 where Phase 0 starts a function of size 62; see SCALAR_INFRA-NOF), 0x639e9150 (BL target at 0x639e9242; Phase 0 starts its function two bytes later at the PUSH 0x639e9152, size 62) and 0x635ecc3c (Phase 0 function, size 62). Every address below was re-decoded from these entries.
- Harness: only the 4 KiB original pages that hold each function, its literal pool and the logger 0x63c154f4 are mapped. A code hook rejects any instruction outside the function window and the logger window. Reads are limited to those windows, the stack page and a private state page; writes are limited to the stack and the private page. Private pointers are word-aligned and SP is 8-byte aligned, so no unaligned access is exercised.
- The logger 0x63c154f4 is executed from the original image in every case. In this image it is `PUSH {r0-r3}; MOVS r0,#0; ADD SP,#0x10; BX LR` (as E0776 recorded for EVF), so it returns with r0=0 and no other effect.
- Every callee other than the logger is an unmapped instruction fetch, both for caller-supplied callbacks (pointers read from an argument record or object, set to private addresses) and for fixed firmware callees that are not replayed. At such a fetch the harness records r0-r3 and the word at [sp], writes a chosen r0, overwrites r1-r3 and r12 with junk (AAPCS caller-saved), and resumes at LR. This is a faked return and the chosen r0 is a constructed callee result; each one is named in the tag section and marked FAKED in the snippet.
- Each run ends at the synthetic return sentinel 0x10001001 with SP and r4-r6 restored (asserted). The receipt also asserts that the union of executed addresses inside each function window equals the number of instructions capstone decodes there (28, 21 and 21).

Grading rule (the same words in E2711, E2712, E2713, E2715 and E2716): a tag is SPEC_READY only when every instruction of its own code runs as original code in a case with no synthesized callee return and no constructed callee result ([E0776](0776-avcam-display-sample-and-raw-geometry.md): "No logger return or external callback is synthesized"). A run may stop at the entry of a logger or of another callee whose body is outside the tag. Code after such a call counts only when it is shared code that a case without any synthesized return also executes (the E0776 FOPD continuation). Code reached only after a faked return keeps the tag DECOMPILED (E0776 DepthMap; [E1968](1968-avcam-restart-release-idt-setaf-sync-tags.md) idt_SetAF_sync). Constructed state is allowed, for example a set singleton guard word or the logger suppression byte at singleton+0x1908 that E0776 uses for SFD_IN_A_SAMPLE. Faked-return cases are kept only as labelled supporting evidence.

All three tags stay below SPEC_READY under this rule: in each, own code after a callee runs only behind a faked return or a constructed callee result. The replays below are complete instruction-coverage evidence for DECOMPILED.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| SCALAR_INFRA-NOF | Function 0x63a8c054: three calls through the object's own table, logger with their results, a fourth call, return 0; single path, 28/28 instructions; all four callbacks faked | 6 | DECOMPILED |
| SetRswConfigExecGard | Function 0x639e9150: unsigned `[r1] <= 2` returns 0; otherwise optional callback, two firmware calls, logger, return 0x1001; 21/21 instructions | 32 | DECOMPILED |
| SetDfmAVIO | Function 0x635ecc3c: gate, u16 compare, logger, update call and halfword store; 21/21 instructions | 18 | DECOMPILED |

## SCALAR_INFRA-NOF

Entry 0x63a8c054. Decoding the preceding function from its PUSH at 0x63a8c02c (Phase 0 start) reaches POP {r2,r3,r4,pc} at 0x63a8c046, then the literal pool 0x63a8c048..0x63a8c053 (loaded by the LDRs at 0x63a8c030, 0x63a8c034 and 0x63a8c036), then LDR r3,[r1] at 0x63a8c054 and MOV r0,r1 at 0x63a8c056 before PUSH {r4,r5,r6,lr} at 0x63a8c058, where Phase 0 starts the function. The only reference to the entry is the data word 0x63a8c055 at 0x64500c60, one of six Thumb code-pointer words at 0x64500c50..0x64500c67; the function is reached through that table, not by a direct call. MOV r4,r1 at 0x63a8c05a. LDR r3,[r3,#0x1c] at 0x63a8c05c and BLX r3 at 0x63a8c05e call slot +0x1c of the table at [r1] with r0 = r1, r1 unchanged and r2 unchanged from entry; the result goes to r6 (MOV at 0x63a8c064). LDR r3,[r4] / LDR r3,[r3,#0x20] at 0x63a8c060/0x63a8c062 and BLX at 0x63a8c068 call slot +0x20 with r0=r1; result to r5 (0x63a8c06e). LDR at 0x63a8c06a/0x63a8c06c and BLX at 0x63a8c072 call slot +0x18 with r0=r1. MOVs at 0x63a8c074/0x63a8c076/0x63a8c078 set r1, r2, r3 to the three results in that order; LDR at 0x63a8c07a (literal 0x63a8c090) and ADD r0,pc at 0x63a8c07c give r0=0x63f64211 ("[SCALAR_INFRA-NOF] cid:%x,mid:%x,src:%x"); BL at 0x63a8c07e enters the logger. LDR at 0x63a8c082/0x63a8c086 and BLX at 0x63a8c088 call slot +0x14 with r0=r1; its result is discarded and MOVS r0,#0 at 0x63a8c08a precedes POP at 0x63a8c08c. The function has no conditional branch.

Replay: r1 points at a private object whose first word points at a private table holding four private callback addresses at +0x14..+0x20. All four callbacks get faked returns (constructed callee results). Six cases vary the callback results ((0x11,0x22,0x33,0x44), all zero, (0xffffffff,0x80000000,0x7fffffff,1)) and the pass-through r0/r2 ((0xa0a0a0a0,0xa2a2a2a2) and zero). Every case observes the call order [[r1]+0x1c], [[r1]+0x20], [[r1]+0x18], logger, [[r1]+0x14], r0 = r1 for all four calls (the incoming r0 is overwritten at 0x63a8c056), the logger operands (0x63f64211, result1, result2, result3), and return value 0 with SP and r4-r6 restored. The logger runs from the original image.

Grade: DECOMPILED. Everything from 0x63a8c060 on, including the logger operands and the logger BL at 0x63a8c07e, runs only after a faked callback return, and the function has no branch, so no case reaches that code without a synthesized return. Identifying the class whose table holds 0x63a8c055 and replaying its slots +0x14..+0x20 as original code would raise the grade.

Reference scan: the whole-image scan (BL, BLX, B.W, B<cond>.W, 16-bit B, B<cond> and CBZ encodings at every halfword; aligned data words equal to the address or address|1; 16-bit ADD Rd,PC preceded within 32 halfwords by a PC-relative literal load into Rd; MOVW/MOVT pairs within 32 halfwords) finds the data word at 0x64500c60 for 0x63a8c054 and nothing for 0x63a8c056. For 0x63a8c058 it finds one BL encoding at 0x6360d95e; decoding the enclosing function from its entry 0x6360d8e8 shows 0x6360d95e is the second halfword of BL 0x63a92a5c at 0x6360d95c, so it is not an instruction. Phase 0 has no call edge into 0x63a8c054 or 0x63a8c058.

## SetRswConfigExecGard

Entry 0x639e9150: LDR r3,[r1] precedes PUSH {r0,r1,r2,lr} at 0x639e9152. CMP r3,#2 at 0x639e9154 and BLS at 0x639e9156 branch to MOVS r0,#0 at 0x639e9182 and POP at 0x639e9184 when the word is unsigned <= 2. Otherwise LDR r3,[r1,#4] at 0x639e9158 and CBZ at 0x639e915a skip the callback when the word at r1+4 is zero; when it is nonzero, MOVW r0,#0x1001 at 0x639e915c and BLX r3 at 0x639e9160 call it with r0=0x1001 and r1 unchanged. BL 0x639ed280 at 0x639e9162 follows on both sub-paths. MOVS r2,#0 (0x639e9166), LDR r1 (0x639e9168, literal 0x639e9188 = 0x30401000), MOVW r3,#0x1001 (0x639e916a) and STR r2,[sp] (0x639e916e) set up BL 0x63d65a0e at 0x639e9170, whose r0 is the value 0x639ed280 returned. LDR at 0x639e9174 (literal 0x639e918c) and ADD r0,pc at 0x639e9176 give r0=0x63f5579d for the logger BL at 0x639e9178; MOVW r0,#0x1001 at 0x639e917c and B at 0x639e9180 reach the shared POP.

The same routine is replayed by [E2711](2711-avcam-acquire-drvsgc0start-and-abb-tags.md) for the ABB tag, which runs 0x639ed280 as original code on its guard-set path and stops at 0x63d65a0e; here 0x639ed280 gets a faked return instead.

Replay: r1 points at a private two-word record; the callback at +4 gets a faked return of 0xcb. Faked returns: 0x639ed280 and 0x63d65a0e (two value sets, (0x51,0x52) and (0,0xffffffff)). The 32 cases are words 0, 1, 2, 3, 4, 0x7fffffff, 0x80000000 and 0xffffffff, each with and without a callback and with both faked value sets. Grade: DECOMPILED; the code after BL 0x63d65a0e (0x639e9174..0x639e9180) runs only after a faked return and no branch reaches it. Words 0..2 return 0 with no call, also when a callback is present. Larger words (unsigned) call the callback first when present (r0=0x1001, r1=record), then 0x639ed280 with r0 equal to the callback result or, without a callback, the caller's r0; then 0x63d65a0e with r0 = the faked 0x639ed280 result, r1=0x30401000, r2=0, r3=0x1001 and [sp]=0; then the original logger with r0=0x63f5579d; and return 0x1001. The return value is the same for both faked value sets.

## SetDfmAVIO

Entry 0x635ecc3c (`PUSH {r3,r4,r5,lr}`), MOV r4,r0 at 0x635ecc3e. BL 0x6386137c at 0x635ecc40 (r0 = incoming r0) and MOV r5,r0 at 0x635ecc44 keep its result v. BL 0x63c05fd0 at 0x635ecc48 (r0 = incoming r0) and CBZ at 0x635ecc4c go to POP at 0x635ecc6c when it returns zero. LDRH r3,[r4,#2] at 0x635ecc4e, CMP r3,r5 at 0x635ecc50 and BEQ at 0x635ecc52 compare the zero-extended halfword h with the full 32-bit v; equal goes to STRH r5,[r4,#2] at 0x635ecc6a. Otherwise LDR at 0x635ecc54 (literal 0x635ecc70), MOVS r1,#1 (0x635ecc56), MOV r2,r5 (0x635ecc58) and ADD r0,pc (0x635ecc5a) call the logger at 0x635ecc5c with r0=0x63e862b3 ("[ADF][SetDfmAVIO]:%x, %x, %x"), r1=1, r2=v and r3=h; then MOV r0,r4 / MOVS r1,#1 / MOV r2,r5 (0x635ecc60..0x635ecc64) and BL 0x63c06004 at 0x635ecc66; then the STRH at 0x635ecc6a. The function sets no r0 before POP.

Replay: r0 points at a private 8-byte record (0xaaaa, h, 0xbbbbbbbb). Faked returns: 0x6386137c (returns v), 0x63c05fd0 (returns gate g) and 0x63c06004 (returns 0x63). The 18 cases are g in {0, 1, 0x80000000} times (h,v) in {(5,5), (5,6), (5,0x10005), (0xffff,0xffff), (0,0xffffffff), (0x1234,0)}. Grade: DECOMPILED; the outcomes of CBZ 0x635ecc4c and BEQ 0x635ecc52 depend on the faked returns of 0x63c05fd0 and 0x6386137c. With g=0 the record is unchanged and r0=0 on return. With g nonzero and h equal to v, the only private store is the halfword v at +2 and r0=g. Otherwise the logger operands are (0x63e862b3, 1, v, h), 0x63c06004 receives (record, 1, v), the halfword at +2 becomes v & 0xffff and r0=0x63 (the faked 0x63c06004 result). Case (5,0x10005) shows that a v differing from h only above bit 15 still reaches the logger and 0x63c06004 and stores 5 again. Bytes +0/+1 and +4..+7 are unchanged in every case.

## Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 `av-cam.bin` and a Python environment with Unicorn 2.1.4. The snippet loads only the original pages named above plus private state, and asserts the replay results stated in the three tag sections.

```sh
python - /path/to/av-cam.bin <<'PYTHON'
"""E2713 replay: SCALAR_INFRA-NOF, SetRswConfigExecGard and SetDfmAVIO tag functions.

Usage: python replay.py <path to av-cam.bin>
Loads only explicit original code pages, constructed private state and a stack.
Every non-original callee is an unmapped instruction fetch; the harness records
r0-r3 and [sp] there and resumes at LR with a labelled faked r0 (FAKED RETURN,
a constructed callee result) and r1-r3/r12 clobbered. The logger 0x63c154f4 is
executed from the original image.
"""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
    UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, SENTINEL, PRIV = 0x10000000, 0x10001000, 0x20000000
LOGGER = (0x63c154f4, 0x63c154fc)
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
CLOBBER = 0xC1000000


def cstr(addr):
    off = addr - BASE
    return data[off:data.index(b"\0", off)].decode("ascii")


def run(entry, regs, code, lits, priv, fakes):
    """code: instruction windows; lits: original read-only data windows;
    priv: {addr: bytes} private RW state; fakes: {addr: faked r0}."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {a & ~0xFFF for w in code + lits for a in (w[0], w[1] - 1)}
    for page in sorted(pages):
        vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
    for addr, fake in fakes.items():
        assert addr & ~0xFFF not in pages, hex(addr)
    vm.mem_map(STACK, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(PRIV, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for addr, blob in priv.items():
        vm.mem_write(addr, blob)
    sp0 = STACK + 0x800
    callee_saved = {r: 0x4440 + r for r in (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6)}
    for reg, val in list(regs.items()) + list(callee_saved.items()):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, sp0)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    events, stop = [], []

    def on_code(m, pc, n, _):
        assert any(s <= pc and pc + n <= e for s, e in code), hex(pc)
        COVER.add(pc)
        if pc == LOGGER[0]:
            events.append(("logger", pc) + tuple(vm.reg_read(r) for r in ARGS))

    def on_read(m, acc, addr, n, val, _):
        ok = (STACK <= addr and addr + n <= STACK + 0x1000) or \
             (PRIV <= addr and addr + n <= PRIV + 0x1000) or \
             any(s <= addr and addr + n <= e for s, e in code + lits)
        assert ok, ("read", hex(addr), n)

    def on_write(m, acc, addr, n, val, _):
        ok = (STACK <= addr and addr + n <= STACK + 0x1000) or \
             (PRIV <= addr and addr + n <= PRIV + 0x1000)
        assert ok, ("write", hex(addr), n)
        if PRIV <= addr < PRIV + 0x1000:
            events.append(("store", addr, n, val & ((1 << (8 * n)) - 1)))

    def on_bad(m, kind, addr, n, val, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED, (kind, hex(addr))
        stop.append(addr)
        return False

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, on_bad)
    pc = entry | 1
    for _segment in range(8):
        stop.clear()
        try:
            vm.emu_start(pc, 0, count=200)
        except u.UcError as err:
            assert err.errno == u.UC_ERR_FETCH_UNMAPPED, err
        assert len(stop) == 1, ("no boundary reached", hex(vm.reg_read(UC_ARM_REG_PC)))
        addr = stop[0]
        if addr == SENTINEL:
            assert vm.reg_read(UC_ARM_REG_SP) == sp0
            for reg, val in callee_saved.items():
                assert vm.reg_read(reg) == val
            return vm.reg_read(UC_ARM_REG_R0), events, vm
        assert addr in fakes, hex(addr)
        sp = vm.reg_read(UC_ARM_REG_SP)
        events.append(("call", addr) + tuple(vm.reg_read(r) for r in ARGS)
                      + (unpack("<I", vm.mem_read(sp, 4))[0],))
        vm.reg_write(UC_ARM_REG_R0, fakes[addr])          # faked AAPCS return value
        for k, reg in enumerate((UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12)):
            vm.reg_write(reg, CLOBBER + k)                 # caller-saved registers clobbered
        pc = vm.reg_read(UC_ARM_REG_LR)
        assert pc & 1
    raise AssertionError("segment limit")


def covered(lo, hi, expected):
    """Distinct instruction addresses executed inside the tag function window."""
    got = sorted(pc for pc in COVER if lo <= pc < hi)
    assert len(got) == expected, (hex(lo), len(got))
    return f"{len(got)}/{expected} instructions of 0x{lo:08x}..0x{hi:08x} executed"


out = []

# SCALAR_INFRA-NOF: entry 0x63a8c054 (data word 0x63a8c055 at 0x64500c60)
FMT_NOF = 0x63f64211
assert cstr(FMT_NOF) == "[SCALAR_INFRA-NOF] cid:%x,mid:%x,src:%x"
assert unpack("<I", data[0x64500c60 - BASE:0x64500c64 - BASE])[0] == 0x63a8c055
code = [(0x63a8c054, 0x63a8c08e), LOGGER]
lits = [(0x63a8c090, 0x63a8c094)]
OBJ, VT = PRIV + 0x100, PRIV + 0x200
CB = {"vt+0x1c": 0x30000101, "vt+0x20": 0x30000201, "vt+0x18": 0x30000301, "vt+0x14": 0x30000401}
n = 0
COVER = set()
for vals in ((0x11, 0x22, 0x33, 0x44), (0, 0, 0, 0), (0xFFFFFFFF, 0x80000000, 0x7FFFFFFF, 1)):
    for a0, a2 in ((0xA0A0A0A0, 0xA2A2A2A2), (0, 0)):
        priv = {OBJ: pack("<I", VT),
                VT + 0x14: pack("<IIII", CB["vt+0x14"], CB["vt+0x18"], CB["vt+0x1c"], CB["vt+0x20"])}
        fakes = {CB["vt+0x1c"] & ~1: vals[0], CB["vt+0x20"] & ~1: vals[1],
                 CB["vt+0x18"] & ~1: vals[2], CB["vt+0x14"] & ~1: vals[3]}
        r0, ev, _ = run(0x63a8c054, {UC_ARM_REG_R0: a0, UC_ARM_REG_R1: OBJ,
                                      UC_ARM_REG_R2: a2, UC_ARM_REG_R3: 0xA3A3A3A3}, code, lits, priv, fakes)
        kinds = [(e[0], e[1]) for e in ev]
        assert kinds == [("call", 0x30000100), ("call", 0x30000200), ("call", 0x30000300),
                         ("logger", LOGGER[0]), ("call", 0x30000400)], kinds
        assert ev[0][2:5] == (OBJ, OBJ, a2)
        assert ev[1][2] == OBJ and ev[2][2] == OBJ and ev[4][2] == OBJ
        assert ev[3][2:6] == (FMT_NOF, vals[0], vals[1], vals[2])
        assert r0 == 0
        n += 1
out.append(covered(0x63a8c054, 0x63a8c08e, 28))
out.append(f"SCALAR_INFRA-NOF cases={n} (callbacks FAKED): calls [[r1]+0x1c](r1,r1,r2) -> [[r1]+0x20](r1) -> "
           f"[[r1]+0x18](r1) -> logger(fmt,ret1,ret2,ret3) -> [[r1]+0x14](r1); returns 0")

# SetRswConfigExecGard: 0x639e9150
FMT_RSW = 0x63f5579d
assert cstr(FMT_RSW) == "[ABB][RSW][ERR][SetRswConfigExecGard] Err Param"
code = [(0x639e9150, 0x639e9186), LOGGER]
lits = [(0x639e9188, 0x639e9190)]
REC, CBK = PRIV + 0x100, 0x30000501
F1, F2 = 0x639ed280, 0x63d65a0e
n = 0
COVER = set()
for w0 in (0, 1, 2, 3, 4, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
    for cb in (0, CBK):
        for fr1, fr2 in ((0x51, 0x52), (0, 0xFFFFFFFF)):
            priv = {REC: pack("<II", w0, cb)}
            fakes = {F1: fr1, F2: fr2, CBK & ~1: 0xCB}   # FAKED RETURNS
            r0, ev, _ = run(0x639e9150, {UC_ARM_REG_R0: 0xA0, UC_ARM_REG_R1: REC,
                                          UC_ARM_REG_R2: 0xA2}, code, lits, priv, fakes)
            seq = [(e[0], e[1]) for e in ev]
            if w0 <= 2:
                assert r0 == 0 and seq == [], (w0, seq)
            else:
                want = ([("call", CBK & ~1)] if cb else []) + \
                       [("call", F1), ("call", F2), ("logger", LOGGER[0])]
                assert seq == want and r0 == 0x1001, (w0, cb, seq, hex(r0))
                if cb:
                    assert ev[0][2:4] == (0x1001, REC)
                    ev = ev[1:]
                assert ev[0][2] == (0xCB if cb else 0xA0)
                assert ev[1][2:7] == (fr1, 0x30401000, 0, 0x1001, 0)
                assert ev[2][2] == FMT_RSW
            n += 1
out.append(covered(0x639e9150, 0x639e9186, 21))
out.append(f"SetRswConfigExecGard cases={n}: [r1]<=2 (unsigned) returns 0 with no call; otherwise "
           f"optional [r1+4](0x1001), F1(r0 in), F2(F1 result,0x30401000,0,0x1001,[sp]=0), logger(fmt); returns 0x1001")

# SetDfmAVIO: 0x635ecc3c
FMT_DFM = 0x63e862b3
assert cstr(FMT_DFM) == "[ADF][SetDfmAVIO]:%x, %x, %x"
code = [(0x635ecc3c, 0x635ecc6e), LOGGER]
lits = [(0x635ecc70, 0x635ecc74)]
OBJ = PRIV + 0x100
G1, G2, G3 = 0x6386137c, 0x63c05fd0, 0x63c06004
n = 0
COVER = set()
for gate in (0, 1, 0x80000000):
    for h, v in ((5, 5), (5, 6), (5, 0x10005), (0xFFFF, 0xFFFF), (0, 0xFFFFFFFF), (0x1234, 0)):
        priv = {OBJ: pack("<HHI", 0xAAAA, h, 0xBBBBBBBB)}
        fakes = {G1: v, G2: gate, G3: 0x63}                # FAKED RETURNS
        r0, ev, vm = run(0x635ecc3c, {UC_ARM_REG_R0: OBJ}, code, lits, priv, fakes)
        seq = [(e[0], e[1]) for e in ev]
        after = unpack("<HHI", vm.mem_read(OBJ, 8))
        assert ev[0][2] == OBJ and ev[1][2] == OBJ
        if gate == 0:
            assert seq == [("call", G1), ("call", G2)] and after == (0xAAAA, h, 0xBBBBBBBB) and r0 == 0
        elif h == v:
            assert seq == [("call", G1), ("call", G2), ("store", OBJ + 2)]
            assert after == (0xAAAA, v & 0xFFFF, 0xBBBBBBBB) and r0 == gate
        else:
            assert seq == [("call", G1), ("call", G2), ("logger", LOGGER[0]), ("call", G3),
                           ("store", OBJ + 2)], seq
            assert ev[2][2:6] == (FMT_DFM, 1, v, h)
            assert ev[3][2:5] == (OBJ, 1, v)
            assert ev[4][2:4] == (2, v & 0xFFFF)
            assert after == (0xAAAA, v & 0xFFFF, 0xBBBBBBBB) and r0 == 0x63
        n += 1
out.append(covered(0x635ecc3c, 0x635ecc6e, 21))
out.append(f"SetDfmAVIO cases={n}: G2==0 returns before any store; u16 [r0+2] == full G1 result stores it back; "
           f"otherwise logger(fmt,1,v,h), G3(r0,1,v), strh v; r0 left from last call")

text = "\n".join(out) + "\n"
print(text, end="")
print("stdout-sha256", sha256(text.encode()).hexdigest())
PYTHON
```

## Receipts

Two runs of the snippet on the image above printed identical stdout (7 lines, SHA-256 `bd847dcf6e6156d183c83597c9d94ce211b1d3ef546dcf3b98e3aeb8de86bb74`); its last line reports the SHA-256 of the six preceding lines. The script text between the heredoc markers has SHA-256 `5601fecc1fce35f98dd248f1165c4a8cb5c98b8acd40eb2fc9f48bdb1260ceff`. Total 56 cases: 6 SCALAR_INFRA-NOF, 32 SetRswConfigExecGard, 18 SetDfmAVIO. Coverage lines: 28/28, 21/21 and 21/21 instructions.

```text
28/28 instructions of 0x63a8c054..0x63a8c08e executed
SCALAR_INFRA-NOF cases=6 (callbacks FAKED): calls [[r1]+0x1c](r1,r1,r2) -> [[r1]+0x20](r1) -> [[r1]+0x18](r1) -> logger(fmt,ret1,ret2,ret3) -> [[r1]+0x14](r1); returns 0
21/21 instructions of 0x639e9150..0x639e9186 executed
SetRswConfigExecGard cases=32: [r1]<=2 (unsigned) returns 0 with no call; otherwise optional [r1+4](0x1001), F1(r0 in), F2(F1 result,0x30401000,0,0x1001,[sp]=0), logger(fmt); returns 0x1001
21/21 instructions of 0x635ecc3c..0x635ecc6e executed
SetDfmAVIO cases=18: G2==0 returns before any store; u16 [r0+2] == full G1 result stores it back; otherwise logger(fmt,1,v,h), G3(r0,1,v), strh v; r0 left from last call
stdout-sha256 ed7d1bda990f108536767c965ab64d9d8d6ed8522ebb702f28638d3fc8818b9e
```

Superseded: the first version of this record (an unmerged draft; stdout SHA-256 `0e30864a8c94af08bb24b509b0a5e6310c57e770de8320671fd4a3ff10316d7a`) started SCALAR_INFRA-NOF at 0x63a8c058 with a separate r3 record, a state the real entry cannot produce, and covered 26 of the 28 instructions.

The same whole-image scan gives one BL at 0x639e9242 for 0x639e9150, none for 0x639e9152, and one B.W at 0x63c0603a for 0x635ecc3c, matching the LOCATED notes; it finds no data word, PIC pair, MOVW/MOVT pair or B<cond>.W for either entry.

## Assumptions

- The faked callbacks stand for whatever the caller or the object's class supplies; their identities are not known.
- A faked return models only an AAPCS callee that preserves SP and r4-r11 and returns a value in r0. Side effects of 0x639ed280, 0x63d65a0e, 0x6386137c, 0x63c05fd0 and 0x63c06004 are not modelled.
- The format strings are read as printf-like with r1, r2, r3 as the first three values; the logger in this image discards them, so this is inference from the format text.

## Not established

- SCALAR_INFRA-NOF: the class whose code-pointer table at 0x64500c50 holds 0x63a8c055, and so the class of the r1 object and its slots +0x14..+0x20; what the three values and the +0x14 call mean (cid, mid and src are the format labels only); whether the logger prints in any other build.
- SetRswConfigExecGard: what 0x639ed280 and 0x63d65a0e do, the meaning of 0x1001 and 0x30401000, the type of the record at r1, and the callers of 0x639e923c.
- SetDfmAVIO: what 0x6386137c, 0x63c05fd0 and 0x63c06004 do, whether a caller uses r0 on return, the meaning of "Dfm" and "AVIO", and the callers of 0x63c06030.
- Camera behaviour of any of the three functions.
