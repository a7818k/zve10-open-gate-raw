# E2703 - MemAreaMSDebug YC/MiniRAW print functions and the CODEC_DIAG wrappers

- **ID:** E2703
- **Date:** 2026-11-29
- **Claim:** For three shard tags located earlier (`MemAreaMSDebug_YC`, `MemAreaMSDebug_MiniRAW` by E1912; `CODEC_DIAG` by E0788 and E1914), the original function that references the tag string executed every one of its instructions in bounded Unicorn replays (36 cases). The non-tag callees are faked AAPCS returns, so every tag is graded DECOMPILED, not SPEC_READY.
- **Status:** verified offline (static disassembly plus bounded original-code replay; no camera, no QEMU)
- **Input:** `ILCE-6400` 2.00 `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat ORIL image at base `0x635c6000`, Thumb-2.
- **Tools:** capstone Thumb disassembly; Unicorn for the replay; a whole-image raw branch scan (below); Phase 0 SQLite `call_edge` as a cross-check.
- **Map:** area `qemu-a6400`, claim C1203.

## Provenance and method

E1912 located `MemAreaMSDebug_YC` (string `0x63f0ef6b`, function `0x638dd51c`) and `MemAreaMSDebug_MiniRAW` (string `0x63f0efd7`, function `0x638dd778`). E0788 (section 3.2) and E1914 located `CODEC_DIAG` (string `0x63e9ed15`, wrappers `0x6362f6a0` and `0x6362f700`). The shard notes cited E1840/E1842 for these tags. Those ids now belong to other records, so the updated notes cite E1912 and E0788/E1914.

Each function below was disassembled from its first instruction (`push`) to its return, so every cited address is an instruction boundary. To reproduce one, run `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

Replay rules (see the script):

- Only the function's own byte window, including its literal pool, holds original bytes. Every other byte of a mapped page is `0xde` (UDF). Reads may touch only the code windows, the private stack and one private data block. Writes may touch only the stack below the entry SP. Execution must end at a synthetic LR sentinel with SP and r4-r8 restored.
- Every callee listed in a case is a **faked AAPCS return**. The harness records r0-r3 and the first stack words at the callee entry, sets r0 to the scripted value, poisons r1-r3 and r12 with `0xd00dfeed`, and resumes at LR. No callee instruction runs, except `0x63c144fa` for CODEC_DIAG, whose original 7 instructions run.
- A coverage check decodes each function from entry to its last instruction with capstone. It asserts that the union of the cases executed every decoded instruction.
- No unaligned LDM/STM/LDRD/STRD occurs. The only multi-register stores are the function `push` instructions on the word-aligned private stack.

## Grade table

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| MemAreaMSDebug_YC | All 54 instructions of `0x638dd51c`: the zero-callee exit, the lookup-error print, both size sources (flag byte set or clear, 32-bit wrap), the print gated by `0x638dd178`, the six-halfword print argument order and the return of the result of the final call `0x63d367f0` (BL at `0x638dd594`) | 7 | DECOMPILED |
| MemAreaMSDebug_MiniRAW | All 54 instructions of `0x638dd778`: two zero exits, the lookup-error print returning 0, the low-byte id selection of the halfword pair, the size and byte argument to `0x638dd178`, the gated print and the return of 1 | 15 | DECOMPILED |
| CODEC_DIAG | All 37 instructions of each wrapper `0x6362f6a0` / `0x6362f700` plus the 7 instructions of `0x63c144fa`: r2 = 0 or 3 returns 0 with no other call; any other r2 reaches four callees with the exact arguments, and the last callee's r0 is returned | 14 | DECOMPILED |

Why not SPEC_READY: in each function the replay passes through callees that are not logger stops accepted by a repository record. These are `0x63d358c0`, `0x63d3679a`, `0x638dd178`, `0x638dd0e4` and `0x63d367f0` for the two MemAreaMSDebug functions, and `0x63abea24`, `0x63d5acec`, `0x639d3d68` and `0x63d5ad58` for CODEC_DIAG. These callees run here only as faked returns. `0x6393ff0c` is the YC log emitter ([E1930](1930-avcam-9r-log-error-tags.md)). Other records give roles to some of the other callees: E1930 calls `0x63abea24` vsnprintf-like; [E0788](0788-avcam-2d-prc-block-and-sfra-diagnostic-tags-located.md) section 3.2 says `0x63d5acec` formats again and forwards to `0x639d3af8` with module id 0x57; [E1841](1841-avcam-stop-frame-report-tag.md) stops its replay at the logging callee `0x63d5ad58`. No repository record accepts these callees, or the getter `0x639d3d68`, as SPEC_READY logger stops. The grade would rise to SPEC_READY if these callees were replayed to their own returns, or if a repository record accepted them as logger stops. No switch or table cases exist in these functions, so none are out of scope.

## MemAreaMSDebug_YC: `0x638dd51c`

Entry: `push.w {r4-r8,lr}; sub sp,#0x80`. The function keeps r0 in r5 (printed as `id`), r1 in r6, r2 in r4 (a pointer to six u16 fields) and r3 in r7. The LDRB at `0x638dd52a` loads the low byte of the first stack argument into r8. The replay confirms that only that byte matters: stack word `0x100` takes the zero branch.

1. `0x638dd52e` BL `0x63d358c0`. On r0 == 0, the BEQ at `0x638dd534` goes to the epilogue at `0x638dd598`, and the function returns that 0. Static note, not replayed: `0x63d358c0` returns `0x6393f1dc(1) == 9`.
2. `0x638dd540` BL `0x63d3679a(r6, 0, 0xffffffff, sp+0x10)`. If the result is nonzero, the LDR/ADD pair at `0x638dd548`/`0x638dd54a` loads `0x63f0edac` ("FW: Error : Captuer_MemOpen %d"), with r1 = result, and BL `0x6393ff0c` at `0x638dd54c`. The function then branches to the epilogue without calling `0x63d367f0` and returns the r0 of `0x6393ff0c`.
3. Size: if r8 != 0, size = (u16[r4] * u16[r4+2]) << 1 in 32-bit arithmetic (`0x638dd558`..`0x638dd562`; the replay checks 0xffff * 0xffff * 2 -> `0xfffc0002`). Otherwise the size is the word at `[sp+0x24]` (`0x638dd56a`), assumed to be written by `0x63d3679a` at its r3 argument + 0x14 (the replay fakes that write). In both cases r1 = word `[sp+0x20]` (r3 + 0x10). `0x638dd56e` BL `0x638dd178(r5, [sp+0x20], size, r7)`.
4. If `0x638dd178` returns nonzero (CBZ at `0x638dd572`), the LDR/ADD at `0x638dd576`/`0x638dd57c` loads `0x63f0ef6b` ("FW: [MemAreaMSDebug_YC]IMAGE_SIZE_INFO: id[0x%02x], canvasSize[%d,%d], validOffset[%d,%d], validSize[%d,%d]"). The other arguments are r1 = r5, r2 = u16[r4], r3 = u16[r4+2], and stack words u16[r4+8], u16[r4+0xa], u16[r4+4], u16[r4+6], followed by BL `0x6393ff0c` at `0x638dd58e`. By the format text, the fields are canvasSize = (+0,+2), validOffset = (+8,+0xa) and validSize = (+4,+6).
5. `0x638dd594` BL `0x63d367f0(r6)`. Its r0 is returned unchanged, because no instruction writes r0 between this BL and the `pop` at `0x638dd59a`.

Callers: 30 BL sites in 19 functions in the Phase 0 `call_edge` table. The raw scan below finds the same 30 sites (from `0x635cd3c8` to `0x638dd732`) and no other BL/BLX/B.W/B<cond>.W encoding or data word pointing at `0x638dd51c`.

## MemAreaMSDebug_MiniRAW: `0x638dd778`

Entry: `push.w {r4-r8,lr}; sub sp,#0x70`. The function keeps r0 in r4 (`id`), r1 in r8 and r2 in r7 (a structure base).

1. `0x638dd784` BL `0x63d358c0`. On zero, the function returns 0 through `0x638dd804`.
2. `0x638dd78e` BL `0x638dd0e4(r4)`. On zero, the function returns 0.
3. `0x638dd7a0` BL `0x63d3679a(r8, 0, 0xffffffff, sp)`. If the result is nonzero, the LDR/ADD at `0x638dd7a8`/`0x638dd7aa` loads `0x63f0edcb` ("FW: MemAreaMSDebug_RAW Error : Captuer_MemOpen %d"; this function reuses the RAW error text), with r1 = result. BL `0x6393ff0c` at `0x638dd7ac` follows, then MOVS r0,#0 at `0x638dd7b0`, and the function returns 0.
4. `0x638dd7b4`..`0x638dd7c0`: if `(r4 + 0x7f) & 0xff <= 1`, which means the low byte of id is 0x81 or 0x82, then r6 = u16[r7+0x62fe] and r5 = u16[r7+0x6300] (`0x638dd7c2`, `0x638dd7ca`). Otherwise r6 = u16[r7+0x62f6] and r5 = u16[r7+0x62f8] (`0x638dd7ce`, `0x638dd7d2`). The replay covers ids 0x81, 0x82, 0x181 (low byte 0x81, first pair), 0x80, 0x83 and 0x00. The full 32-bit id is passed on to the callees.
5. `0x638dd7e8` BL `0x638dd178(r4, word [sp+0x10], r5*r6*2, u8[r7+0x7145])`, with the multiply at `0x638dd7d6` and the shift at `0x638dd7e6`.
6. If the result is nonzero (CBZ at `0x638dd7ec`), the LDR/ADD at `0x638dd7ee`/`0x638dd7f6` loads `0x63f0efd7` ("FW: [MemAreaMSDebug_MiniRAW]IMAGE_SIZE_INFO: id[0x%02x], Size[%d,%d]"), with r1 = r4, r2 = r6 and r3 = r5, and BL `0x6393ff0c` at `0x638dd7f8`.
7. `0x638dd7fe` BL `0x63d367f0(r8)`. Then MOVS r0,#1 at `0x638dd802`, and the function returns 1.

Callers: 4 BL sites (`0x638d239c`, `0x638d251e`, `0x638d48cc`, `0x638d48da`) in 3 Phase 0 functions (`0x638d21f0`, `0x638d23dc`, `0x638d4818`) in `call_edge`. The raw scan finds the same 4 and no other encoding or data word.

## CODEC_DIAG: `0x6362f6a0` and `0x6362f700`

The two wrappers are byte-identical in structure, 0x60 bytes apart. Entry: `push {r3}; push {r4,r5,lr}; sub sp,#0x120`, so the entry SP is S and buf = S - 0x114.

1. BL `0x63c144fa` (`0x6362f6a6` / `0x6362f706`) with the caller's r2 unchanged. Original code: `cbz r2` returns 0; otherwise r0 = r2 - 3, then `movne r0,#1`. The replay with r2 = 0, 3, 1, 2, 4, 0x103 and 0xffffffff shows that the full word is compared: only 0 and 3 give 0. On 0, the CBZ at `0x6362f6aa` / `0x6362f70a` goes to the epilogue and the wrapper returns 0 with no other call.
2. BL `0x63abea24(buf, 0x100, fmt, S)` at `0x6362f6be` / `0x6362f71e`. Here fmt is the wrapper's r3, saved by `push {r3}` and reloaded from `[sp+0x12c]` at `0x6362f6b2` / `0x6362f712`. S, the caller's stack arguments, is stored at `[sp+0x11c]` at `0x6362f6bc` / `0x6362f71c`.
3. BL `0x63d5acec(0x63e9ed15 "[CODEC_DIAG]: %s", buf)` at `0x6362f6c6` / `0x6362f726`. The PIC pair is `0x6362f6ac`/`0x6362f6b8` (or `0x6362f70c`/`0x6362f718`).
4. BL `0x639d3d68` at `0x6362f6ca` / `0x6362f72a`. The wrapper sets no arguments for it, and its r0 becomes r0 of the next call.
5. BL `0x63d5ad58` at `0x6362f6ea` / `0x6362f74a` with r1 = 0x57, r2 = 2 and r3 = 6. The stack words are 0, 0xffffffff, `0x63e9ed26` ("CodecDiagLog.cpp"), the line, `0x63e9ed15` and buf. The line is 0x3c (60) for `0x6362f6a0`, set by MOVS r3,#0x3c at `0x6362f6e2`, and 0x2a (42) for `0x6362f700`, set at `0x6362f742`. The following SUBS (`0x6362f6e6` / `0x6362f746`) makes r3 = 6 in both. The r0 of `0x63d5ad58` is returned.
6. The epilogue `add sp,#0x120; pop.w {r4,r5,lr}; add sp,#4; bx lr` (`0x6362f6ee`..`0x6362f6f6`) restores SP to S.

Static fact from the 44 listed instructions: neither wrapper nor `0x63c144fa` reads the incoming r0 or r1. In the wrapper, r1 is first written at `0x6362f6b4` / `0x6362f714` and r0 at `0x6362f6ba` / `0x6362f71a`. `0x63c144fa` writes r0 without reading it. The replay passes r0 = 0x1111 and r1 = 0x2222 and asserts that neither value appears in r0-r3 or the recorded stack words of any callee. Phase 0 `call_edge` lists 187 BL sites in 78 functions to `0x6362f6a0` and 57 sites in 40 functions to `0x6362f700`. A whole-image BL/BLX/B.W/B<cond>.W scan finds 188 references to `0x6362f6a0`: the 187 BL sites and the tail call B.W `0x6362f6a0` at `0x6362e4de`, after `pop.w {r4,lr}` at `0x6362e4da`, with r3 = `0x63e9de39` ("[CDiag CdMemDec][ERR]GetMemParam() Error in memory index", LDR/ADD at `0x6362e4d2`/`0x6362e4d8`). It finds the 57 BL sites to `0x6362f700` and no other branch.

## Whole-image raw branch and data scan

The scan checks every halfword offset of the image. It decodes each 32-bit Thumb-2 BL, BLX, B.W and B<cond>.W encoding, and it reads every halfword-aligned 32-bit data word for a value equal to the target or the target | 1. Its targets were `0x638dd51c`, `0x638dd778`, `0x638dd294` and `0x638dd178`. Data hits: none. Separate whole-image scans for the four entries `0x638dd51c`, `0x638dd778`, `0x6362f6a0` and `0x6362f700` (with and without the Thumb bit) found no MOVW whose immediate is the low half of an entry, and no PIC function pointer: an LDR or LDR.W literal load plus ADD rX,pc within 4,100 bytes builds none of them. The only PIC candidate, for the even `0x6362f6a0` (LDR `0x6362f3aa`, ADD `0x6362f5d0`), is false because r3 is written 55 times in between. For the two tag functions, the 34 branch hits are exactly the 34 Phase 0 `call_edge` site addresses (a sorted diff of the two lists is empty).

## Standalone verification

From the checkout root, run the script below with Python, Unicorn 2.1.4 and capstone installed, and pass the path to your locally extracted ILCE-6400 2.00 `av-cam.bin`. It loads only the listed original byte windows into private memory and asserts every statement in the three tag sections. It also prints the 17 lines summarized under Receipts.

```sh
python - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import *

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, PRIV = 0x635c6000, 0x10000000, 0x10100000, 0x20000000
R = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
SAVED = [UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8]
POISON = 0xD00DFEED


def run(windows, entry, args, stack_args=(), fakes=None, priv=b"", nstack=0):
    """Execute original bytes inside `windows` only; every other byte of a
    mapped page (including the pages of faked callee entries) is 0xde (UDF).
    A callee entry in `fakes` is a FAKED AAPCS return: the call is recorded,
    r0 is set, r1-r3/r12 are poisoned and execution resumes at LR."""
    fakes = fakes or {}
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {p for s, e in windows for p in range(s & ~0xfff, e, 0x1000)}
    pages |= {a & ~0xfff for a in fakes}  # UDF-filled pages so a faked callee entry is hooked
    for p in pages:
        vm.mem_map(p, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p, b"\xde" * 0x1000)
    for s, e in windows:
        vm.mem_write(s, data[s - BASE:e - BASE])
    vm.mem_map(STACK, 0x2000)
    vm.mem_map(PRIV, 0x10000)
    vm.mem_write(PRIV, priv.ljust(0x10000, b"\0"))
    sp = STACK + 0x1800
    vm.mem_write(sp, b"".join(pack("<I", w) for w in stack_args))
    for reg, val in zip(R, args):
        vm.reg_write(reg, val)
    for i, reg in enumerate(SAVED):
        vm.reg_write(reg, 0x5A5A0004 + i)
    vm.reg_write(UC_ARM_REG_SP, sp)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    calls, trace = [], []
    code = [w for w in windows]

    def on_code(m, pc, n, _):
        if pc in fakes:
            regs = [m.reg_read(r) for r in R]
            s = m.reg_read(UC_ARM_REG_SP)
            st = unpack("<%dI" % nstack, m.mem_read(s, 4 * nstack)) if nstack else ()
            ret, effect = fakes[pc](regs, m) if callable(fakes[pc]) else (fakes[pc], None)
            calls.append((pc, tuple(regs), st))
            m.reg_write(UC_ARM_REG_R0, ret)
            for r in R[1:] + [UC_ARM_REG_R12]:
                m.reg_write(r, POISON)
            m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))
            return
        assert any(s <= pc and pc + n <= e for s, e in code), hex(pc)
        trace.append(pc)

    def on_write(m, acc, addr, n, val, _):
        assert STACK <= addr and addr + n <= sp, ("write", hex(addr))

    def on_read(m, acc, addr, n, val, _):
        ok = STACK <= addr and addr + n <= STACK + 0x2000
        ok |= PRIV <= addr and addr + n <= PRIV + 0x10000
        ok |= any(s <= addr and addr + n <= e for s, e in code)
        assert ok, ("read", hex(addr))

    stop = []

    def on_bad(m, kind, addr, n, val, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr == SENT, (kind, hex(addr))
        stop.append(addr)
        return False

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, on_bad)
    try:
        vm.emu_start(entry | 1, 0, count=2000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert stop == [SENT]
    assert vm.reg_read(UC_ARM_REG_SP) == sp
    assert [vm.reg_read(r) for r in SAVED] == [0x5A5A0004 + i for i in range(5)]
    return vm.reg_read(UC_ARM_REG_R0), calls, set(trace)


def coverage(trace, start, end, extra=()):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    insns = {i.address for i in Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(data[start - BASE:end - BASE], start)}
    missing = sorted(insns - trace - set(extra))
    assert not missing, [hex(a) for a in missing]
    return len(insns)


def c679a(out):
    # FAKED 0x63d3679a: returns 0 and writes two marker words at r3+0x10/+0x14
    def f(regs, m):
        m.mem_write(regs[3] + 0x10, pack("<II", *out))
        return 0, None
    return f

out = []
# ---- MemAreaMSDebug_YC: 0x638dd51c..0x638dd59e (literals to 0x638dd5a8)
YC = [(0x638dd51c, 0x638dd5a8)]
C58C0, C679A, LOG, C178, C67F0 = 0x63d358c0, 0x63d3679a, 0x6393ff0c, 0x638dd178, 0x63d367f0  # LOG: E1930 log emitter
st = pack("<6H", 0x1234, 0x0567, 0x0010, 0x0020, 0x0800, 0x0400)
seen = set()
cases = 0
r0, calls, tr = run(YC, 0x638dd51c, (0xAB, 0x77, PRIV, 0x5), (1,), {C58C0: 0}, st)
assert [c[0] for c in calls] == [C58C0] and r0 == 0; seen |= tr; cases += 1
r0, calls, tr = run(YC, 0x638dd51c, (0xAB, 0x77, PRIV, 0x5), (1,), {C58C0: 1, C679A: 0x80000003, LOG: 0x11}, st)
assert [c[0] for c in calls] == [C58C0, C679A, LOG] and r0 == 0x11
assert calls[1][1][:3] == (0x77, 0, 0xffffffff) and calls[2][1][:2] == (0x63f0edac, 0x80000003)
seen |= tr; cases += 1
for flag, h0, h2, ret in ((1, 0x1234, 0x0567, 1), (1, 0x1234, 0x0567, 0), (0x100, 0x1234, 0x0567, 1),
                             (0, 0x1234, 0x0567, 0), (0xff, 0xffff, 0xffff, 1)):
    s = pack("<6H", h0, h2, 0x0010, 0x0020, 0x0800, 0x0400)
    r0, calls, tr = run(YC, 0x638dd51c, (0x1AB, 0x77, PRIV, 0x105), (flag,),
                        {C58C0: 1, C679A: c679a((0x40000000, 0x00ABCDEF)), C178: ret, LOG: 0x22, C67F0: 0x33}, s, nstack=4)
    seen |= tr; cases += 1
    names = [c[0] for c in calls]
    size = (h0 * h2 * 2) & 0xffffffff if flag & 0xff else 0x00ABCDEF
    d = calls[2]
    assert d[0] == C178 and d[1] == (0x1AB, 0x40000000, size, 0x105), (hex(size), d)
    if ret:
        assert names == [C58C0, C679A, C178, LOG, C67F0]
        assert calls[3][1] == (0x63f0ef6b, 0x1AB, h0, h2) and calls[3][2] == (0x800, 0x400, 0x10, 0x20)
    else:
        assert names == [C58C0, C679A, C178, C67F0]
    assert calls[-1][1][0] == 0x77 and r0 == 0x33
    out.append("YC flag=%#x h=%#x,%#x ret178=%d size=%#x calls=%d r0=%#x" % (flag, h0, h2, ret, size, len(calls), r0))
n = coverage(seen, 0x638dd51c, 0x638dd59e)
out.append("YC: %d cases, %d/%d instructions of 0x638dd51c executed" % (cases, n, n))

# ---- MemAreaMSDebug_MiniRAW: 0x638dd778..0x638dd80a (literals to 0x638dd814)
MR = [(0x638dd778, 0x638dd814)]
C0E4 = 0x638dd0e4
priv = bytearray(0x8000)
priv[0x62f6:0x62fa] = pack("<HH", 0x0300, 0x0200)   # read when id low byte not 0x81/0x82
priv[0x62fe:0x6302] = pack("<HH", 0x0780, 0x0438)   # read when id low byte is 0x81/0x82
priv[0x7145] = 0x9C
seen, cases = set(), 0
r0, calls, tr = run(MR, 0x638dd778, (0x81, 0x66, PRIV), (), {C58C0: 0}, bytes(priv))
assert [c[0] for c in calls] == [C58C0] and r0 == 0; seen |= tr; cases += 1
r0, calls, tr = run(MR, 0x638dd778, (0x81, 0x66, PRIV), (), {C58C0: 1, C0E4: 0}, bytes(priv))
assert [c[0] for c in calls] == [C58C0, C0E4] and calls[1][1][0] == 0x81 and r0 == 0; seen |= tr; cases += 1
r0, calls, tr = run(MR, 0x638dd778, (0x81, 0x66, PRIV), (), {C58C0: 1, C0E4: 1, C679A: 7, LOG: 0x22}, bytes(priv))
assert [c[0] for c in calls] == [C58C0, C0E4, C679A, LOG] and calls[3][1][:2] == (0x63f0edcb, 7) and r0 == 0
assert calls[2][1][:3] == (0x66, 0, 0xffffffff); seen |= tr; cases += 1
for ident, near in ((0x81, 1), (0x82, 1), (0x181, 1), (0x80, 0), (0x83, 0), (0x00, 0)):
    for ret in (1, 0):
        r0, calls, tr = run(MR, 0x638dd778, (ident, 0x66, PRIV), (),
                            {C58C0: 1, C0E4: 1, C679A: c679a((0x41000000, 0)), C178: ret, LOG: 0x22, C67F0: 0x33}, bytes(priv))
        seen |= tr; cases += 1
        w, h = (0x0780, 0x0438) if near else (0x0300, 0x0200)
        assert calls[3][0] == C178 and calls[3][1] == (ident, 0x41000000, w * h * 2, 0x9C)
        names = [c[0] for c in calls]
        assert names == ([C58C0, C0E4, C679A, C178, LOG, C67F0] if ret else [C58C0, C0E4, C679A, C178, C67F0])
        if ret:
            assert calls[4][1] == (0x63f0efd7, ident, w, h)
        assert calls[-1][1][0] == 0x66 and r0 == 1
    out.append("MiniRAW id=%#x halfwords=%s size=%#x r0=1" % (ident, "+0x62fe/+0x6300" if near else "+0x62f6/+0x62f8", w * h * 2))
n = coverage(seen, 0x638dd778, 0x638dd80a)
out.append("MiniRAW: %d cases, %d/%d instructions of 0x638dd778 executed" % (cases, n, n))

# ---- CODEC_DIAG wrappers 0x6362f6a0 and 0x6362f700; the callee 0x63c144fa runs original code
FMT, CEA24, CACEC, C3D68, CAD58 = 0x63e9ed15, 0x63abea24, 0x63d5acec, 0x639d3d68, 0x63d5ad58
for entry, line in ((0x6362f6a0, 0x3c), (0x6362f700, 0x2a)):
    win = [(entry, entry + 0x60), (0x63c144fa, 0x63c14508)]
    seen, cases = set(), 0
    for level in (0, 3, 1, 2, 4, 0x103, 0xffffffff):
        S = STACK + 0x1800
        r0, calls, tr = run(win, entry, (0x1111, 0x2222, level, PRIV + 0x100), (0xA1, 0xA2),
                            {CEA24: 0x40, CACEC: 0x50, C3D68: 0x60, CAD58: 0x70}, nstack=6)
        seen |= tr; cases += 1
        assert all(v not in (0x1111, 0x2222) for c in calls for v in c[1] + c[2])
        if level in (0, 3):
            assert calls == [] and r0 == 0
            continue
        assert [c[0] for c in calls] == [CEA24, CACEC, C3D68, CAD58] and r0 == 0x70
        buf = S - 0x114
        assert calls[0][1] == (buf, 0x100, PRIV + 0x100, S)
        assert calls[1][1][:2] == (FMT, buf)
        assert calls[3][1] == (0x60, 0x57, 2, 6)
        assert calls[3][2] == (0, 0xffffffff, 0x63e9ed26, line, FMT, buf)
    out.append("CODEC_DIAG %#x: %d levels, no faked callee reached for r2 = 0 or 3, word [sp+0xc] at 0x63d5ad58 = %d" % (entry, cases, line))
    n = coverage(seen, entry, entry + 0x58)
    g = coverage(seen, 0x63c144fa, 0x63c14508)
    out.append("CODEC_DIAG %#x: %d/%d wrapper and %d/%d 0x63c144fa instructions executed" % (entry, n, n, g, g))
print("\n".join(out))
PYTHON
```

## Receipts

- Two runs of the script above, stdout SHA-256 `e15d46d54fa7e5d905632e27b61a65080e84d194f5b6a009b8d1dcf45726ef03` both times, 17 lines, exit 0 (Unicorn 2.1.4, capstone 5.0.7, Python 3.14).
- Last lines: `YC: 7 cases, 54/54 instructions of 0x638dd51c executed`, `MiniRAW: 15 cases, 54/54 instructions of 0x638dd778 executed`, `CODEC_DIAG 0x6362f6a0: 37/37 wrapper and 7/7 0x63c144fa instructions executed`, and the same for `0x6362f700`.

## Assumptions

- AAPCS: a callee may clobber r0-r3 and r12. The replay poisons r1-r3 and r12 after each faked return, and the asserted results do not depend on them.
- The faked `0x63d3679a` writes two words at its r3 + 0x10 / + 0x14. The functions read exactly those offsets, `[sp+0x20]`/`[sp+0x24]` with r3 = sp+0x10 in YC and `[sp+0x10]` with r3 = sp in MiniRAW. What `0x63d3679a` really stores there is not established.
- The private structure contents (halfwords, `+0x7145` byte) are constructed values, not camera state.

## Not established

- What `0x63d358c0`, `0x63d3679a`, `0x638dd178`, `0x638dd0e4` and `0x63d367f0` do beyond the returns and the two output words consumed here. Also whether the MemAreaMSDebug path writes a file, which id values callers pass, and the meaning of the r7 structure in MiniRAW.
- What `0x63abea24`, `0x63d5acec`, `0x639d3d68` and `0x63d5ad58` do with the CODEC_DIAG arguments, the role of the constants 0x57/2/6 and the 0 / 0xffffffff stack words, and why r2 values 0 and 3 suppress the call chain.
- Any runtime observation on a camera or in QEMU.
