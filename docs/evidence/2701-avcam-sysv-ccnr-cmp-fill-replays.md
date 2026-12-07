# E2701 - Sysv timing block, CCNR timeout report and cmp_fill result report

2026-11-29. Offline replay of three single-format tags. No camera, no USB, no network. Input is the extracted ILCE-6400 2.00 ORIL `av-cam.bin`, 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Tools: Python 3, Unicorn 2.1.4, capstone (through `tools.research.bl_disasm` and a scratch Thumb lister) and the local Phase 0 index `avcam_map.sqlite` (string tags and call edges, not committed). All addresses are av-cam virtual addresses. Every cited instruction was decoded from the start of its enclosing function (`0x636d8844`, `0x636d8624`, `0x636b8b9c`, `0x638b9fb0`, and the callees `0x635dd20c`, `0x635dd228`, `0x635dd420`, `0x63c154f4`, `0x638bb910`).

Locating records on main: Sysv by [E1915](1915-avcam-2e-2f-tags-and-mmio-audit.md) (`0x63ecfc31` in `0x636d8844`), CCNR by [E1914](1914-avcam-2c-2d-tags-and-mmio-audit.md) (`0x63eca1f4`, PIC site `0x636b8ba6` in `0x636b8b9c`), cmp_fill by [E1819](1819-avcam-fill-and-cmr-timing-reports.md) (route helper `0x638b9fb0`, BL `0x638b9fd2`, built on the caller in [E1799](1799-avcam-still-fill-request.md)). The current S2C notes for CCNR and the S2E note for Sysv cite E1842 and E1843; those ids now belong to other records, so this record replaces the citations. S2C already grades cmp_fill DECOMPILED on [E2055](2055-avcam-still-fill-result-and-rejection-text.md); for cmp_fill this record adds evidence only and leaves its shard entry unchanged.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| Sysv | Gate byte `0x6445d286` at both checks, start and end samples through `0x636d8624`, unsigned 64-bit difference, running maximum at `0x640b9248`, format operands, the call after the format call and the branch back to the loop head | 27 | DECOMPILED |
| CCNR | Whole function `0x636b8b9c`: format call first, 13 word-pair calls, three or four converted-word calls selected by byte `+0x28b`, four trailing calls, return 0 | 4 | DECOMPILED |
| cmp_fill | Whole helper `0x638b9fb0`: selector `r3 == 5`, zero and nonzero result, format call, return of the result | 24 | DECOMPILED (unchanged, E2055) |

## Tag membership and scan

The Phase 0 `string_tag` table lists exactly one string for each tag: Sysv `0x63ecfc31` (`[Sysv] Time , %lld , Max , %lld`), CCNR `0x63eca1f4` (`[SDF][CCNR] Timeout! (...going to whole module RETRY)`), cmp_fill `0x63f085c5` (`[cmp_fill] Err: 0x%08x : %s:%d`). A first scan of `0x635c6000..0x63dd6000` for direct literal words and for PIC `ldr rX,[pc,#k]` plus `add rX,pc` pairs (literal within 1,100 bytes) found these real sites: Sysv `0x636d8900`; CCNR `0x636b8ba6`; cmp_fill `0x638b9fce`. The other hits of that scan resolve to different values on decode: `0x636b2db8` gives `0x63ec7486` (`[SDF][INT_ERROR] `), `0x638ba8f6` gives `0x6432d930` and `0x638ba902` gives `0x6432d87c`. Whole-image scans then found no data word equal to any of the three string addresses at any byte alignment, and no `MOVW` whose immediate is the low half of one of them. A whole-image PIC scan, which tests every 4-aligned word as a literal for an `add rX,pc` at the address it implies and confirms an `LDR` or `LDR.W` literal load of that word into the same register within 4,100 bytes before it, found only the three sites above. No other site for the three formats was found by these methods.

## Grade rule

Each tag's code below executes completely in original instructions: every conditional branch of that code is taken both ways in the replay (the one exception, the sampler's null-pointer branch, is stated in the Sysv section), and the code after each call is executed. Calls that leave the tag's code are modelled as AAPCS callees that return (faked returns, listed per tag); each faked call records r0-r3 and four stack words. The stub `0x63c154f4` (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`) is original code and runs unmodified. E0776 grades a tag SPEC_READY when the only code left out is a logger. Here some modelled callees are not loggers (descriptor thunks, the callee at `0x636c8f34`, the renderer calls), and no repository record establishes that modelled non-logger callees suffice for SPEC_READY. Sysv and CCNR are therefore graded DECOMPILED; cmp_fill keeps the DECOMPILED grade of E2055 under the same rule. SPEC_READY would need a replay of those callees or a repository rule that accepts them as declared boundaries.

## Sysv

Function `0x636d8844` (`push {r4,r5,lr}; sub sp,#0x24`) has its loop head at `0x636d887c`: `add r1,sp,#0x1c`, BL `0x635dd43c` with r2 = -1 at `0x636d8884`, and a separate diagnostic at `0x636d8890` (not part of this tag). The tag's code is two blocks.

Start block `0x636d8894..0x636d88a6`. `movs r3,#0; str r3,[sp,#0x18]` at `0x636d8894/0x636d8896`. LDR/ADD at `0x636d8898/0x636d889a` resolve `0x6445d286`; LDRB at `0x636d889c`; CBZ at `0x636d889e` skips to `0x636d88aa` on zero. On nonzero: BL `0x635dd20c` at `0x636d88a0`, `add r0,sp,#0x10`, BL `0x636d8624` at `0x636d88a6`. Replay: gate 0 makes no call and leaves `[sp+0x10]` unchanged; gates 1 and 0xff call both and store the sample at `[sp+0x10]`.

Sampler `0x636d8624` (Phase 0 call edges: only callers `0x636d88a6` and `0x636d88d6`, both in `0x636d8844`). With a nonzero pointer it stores a zero u64 at `[r0]` (STRD `0x636d8634`), clears a 32-byte request on its stack through the ARM routine `0x63ab877c` (BLX at `0x636d863c`, executed in the replay), sets request `+0 = 0x20` and `+0x10 = 1`, and calls `0x635dd420` with r0 = `0x00910042`, r1 = request (BL `0x636d864a`). A zero status makes r0 = request `+0x14` (`0x636d8650`). In both cases the u64 at request `+0x18` is copied to the caller pointer (LDRD/STRD `0x636d8652/0x636d8656`). The replay confirms that a nonzero status still copies whatever the callee left at `+0x18` (zero if it wrote nothing). The null-pointer path (`cbz` at `0x636d862a`, r0 = `0xfffffc00` at `0x636d865c`) is out of scope: both callers pass stack addresses, so it is not reached from this function, and it is not replayed.

End block `0x636d88c8..0x636d8912`, reached when the poll at `0x636d88c0` returns nonzero. LDR/ADD `0x636d88c8/0x636d88ca` resolve the same byte; CMP/BEQ `0x636d88ce/0x636d88d0` return to `0x636d887c` on zero. On nonzero: `add r0,sp,#8`, BL `0x636d8624` at `0x636d88d6`; LDRD start `[sp+0x10]` at `0x636d88da` and end `[sp+8]` at `0x636d88de`; SUBS/SBC at `0x636d88e4/0x636d88e6` form diff = end - start modulo 2^64. LDR/ADD `0x636d88d2/0x636d88e2` give r4 = `0x640b9248`; LDRD at `0x636d88ea` loads the maximum; CMP/SBCS/BHS at `0x636d88ee/0x636d88f0/0x636d88f4` skip the STRD at `0x636d88f6` when maximum >= diff (unsigned 64-bit). LDR/ADD `0x636d88fa/0x636d88fe` give r1 = `0x640b9248`, LDR/ADD `0x636d88fc/0x636d8900` give r0 = `0x63ecfc31`, LDRD/STRD `0x636d8902/0x636d8906` put the (possibly updated) maximum at `[sp]`, r2:r3 still hold diff, and BL `0x63c154f4` at `0x636d890a` runs the original stub. BL `0x635dd228` at `0x636d890e` and `b 0x636d887c` at `0x636d8912` follow.

Replayed outcomes (12 end-block cases): diff greater than the maximum is stored (including diff `0x2` across a 32-bit borrow and diff `0x100000000` over `0xffffffff`); equal or smaller diff is not stored; end < start wraps (start 100, end 40 stores `0xffffffffffffffc4`). Three probes stop at `0x63c154f4` and read r0 = `0x63ecfc31`, r1 = `0x640b9248`, r3:r2 = diff and `[sp+4]:[sp]` = the updated maximum. The gate byte is loaded separately at both checks, so a gate that is zero at the start check and nonzero at the end check subtracts whatever `[sp+0x10]` held; this is a static observation, not a replayed timing scenario.

Faked returns: `0x635dd20c`, `0x635dd228`, `0x635dd420`. Each is a thunk that loads `[0x645a21e4+0x6914]`, then `+0x14`, then the word at `+0x15c`, `+0x160` or `+0x1dc` (LDR.W at `0x635dd218`, `0x635dd234`, `0x635dd42c`), and branches to it with BLX r3 (`0x635dd21c`, `0x635dd238`, `0x635dd430`). [E1965](1965-avcam-dma-cache-maintenance-and-memory-types.md) section 1 describes this `[GOT+0x6914]` descriptor-thunk pattern (citing E1907); the targets of these three slots are not resolved here.

## CCNR

Function `0x636b8b9c` (`push {r4,r5,lr}`, `mov r4,r0`, `sub sp,#0x14`, `movs r5,#0`). LDR at `0x636b8ba0` (literal `0x636b8dfc`) and ADD at `0x636b8ba6` resolve r0 = `0x63eca1f4`; BL `0x63c154f4` at `0x636b8ba8` runs before any object access (probe case). The function then makes 13 calls to `0x636c8f34` (first BL `0x636b8bc6`, last `0x636b8d2e`), each with r0 = `0x80`, r1 = 0, r2 = `0x6012`, r3 = word A, `[sp]` = word B, `[sp+4]` = 0, `[sp+8]` = a constant. The (A, B, constant) triples are (+0x490, +0x494, 0xa17), (+0x498, +0x49c, 0xa18), (+0x4a0, +0x4a4, 0xa19), (+0x4a8, +0x4ac, 0xa1a), (+0x4b0, +0x4b4, 0xa1b), (+0x4b8, +0x4bc, 0xa1c), (+0x4c0, +0x4c4, 0xa1d), (+0x4c8, +0x4cc, 0xa1e), (+0x4d0, +0x4d4, 0xa1f), (+0x4d8, +0x4dc, 0xa20), (+0x478, +0x47c, 0xa22), (+0x480, +0x484, 0xa23) and (+0x488, +0x470, 0xa24); the last pair comes from LDR.W at `0x636b8d2a` (+0x488) and `0x636b8d14` (+0x470). Words +0x474 and +0x48c are not read.

Next, three calls to `0x636b5b54` (BL `0x636b8d38`, `0x636b8d5a`, `0x636b8d7c`) with r0 = object and r1 = word +0x264, +0x26c, +0x268 in that order; each result goes in r3 to `0x636c8f34` (r0 `0x80`, r1 0, r2 `0x6012`, `[sp]` = `[sp+4]` = 0, `[sp+8]` = `0xa27`, `0xa2a`, `0xa2d`). LDRB.W `+0x28b` at `0x636b8d98` and CBZ at `0x636b8d9c`: a nonzero byte adds a fourth pair, `0x636b5b54` with word +0x270 (BL `0x636b8da4`) and `0x636c8f34` with `0xa31` (BL `0x636b8dbc`). Then BL `0x636b5b70` at `0x636b8dc6` (r0 = object, r1 = `0x6012`), BL `0x63c6a734` at `0x636b8dcc` (r0 = object), BL `0x636b89e4` at `0x636b8dd4` (r0 = object; r4 is zeroed at `0x636b8dd2`), and BL `0x636c8ec0` at `0x636b8df2` with r0 = `0x40`, r1 = 0, r2 = `0x6012`, r3 = `0x3f6`, `[sp]` = 4, `[sp+4]` = 0, `[sp+8]` = 0, `[sp+0xc]` = `0xa3e`. The function returns 0 (`mov r0,r4` at `0x636b8df6`, `add sp,#0x14`, `pop {r4,r5,pc}`). No argument register other than r0 is set by the function before the calls at `0x636b8dcc` and `0x636b8dd4`. The replay sees no write to the object; the callees may write it.

Replay: byte `+0x28b` = 0, 1 and 0x80, plus the probe; each run checks the full call sequence, the object read set, return 0 and restored r4, r5 and SP. Faked returns: `0x636c8f34`, `0x636b5b54` (distinct return per call), `0x636b5b70`, `0x63c6a734`, `0x636b89e4`, `0x636c8ec0`. Phase 0 call edges give two callers: `0x636b9120` (in `0x636b8e00`) and `0x636b97ce` (in `0x636b921c`).

## cmp_fill (additional evidence; DECOMPILED by E2055)

Helper `0x638b9fb0`. Phase 0 starts the function at the PUSH `0x638b9fb2` (size 74; the previous row, `0x638b9f2e` with size 132, runs up to it); the entry is the CMP at `0x638b9fb0`, which the Phase 0 call edge from `0x63d2b7aa` (in `0x63d2b78e`, the E1799 caller) targets. `cmp r3,#5` at `0x638b9fb0` precedes `push {r4,lr}` at `0x638b9fb2`; BNE at `0x638b9fb4`. Equal: `ldr r3,[sp,#8]` at `0x638b9fb6` (the caller's fifth argument) and BL `0x638bbce4` at `0x638b9fb8`. Otherwise: BL `0x638bbdb4` at `0x638b9fbe` with r0-r3 unchanged. The comparison uses the full register: r3 = `0x105` and `0xffffffff` take the second callee. `mov r4,r0` at `0x638b9fc2`; CBZ at `0x638b9fc4` skips to `0x638b9fd6` on zero. Nonzero: LDR/ADD `0x638b9fc6/0x638b9fce` give r0 = `0x63f085c5`, r1 = result, LDR/ADD `0x638b9fca/0x638b9fd0` give r2 = `0x63f085e4` (`still_cmp_effect.cpp`), `movs r3,#0x2f` at `0x638b9fcc`, BL `0x638bb910` at `0x638b9fd2`. `mov r0,r4` at `0x638b9fd6` and `pop {r4,pc}` at `0x638b9fd8` return the callee result; the value returned by `0x638bb910` is discarded (the replay returns `0xdeadbeef` from it).

Replay: r3 in {5, 0, 4, 6, 0x105, 0xffffffff} times result in {0, 1, 0x80000000, 0xffffffff}, 24 cases; each checks the callee chosen, its r0-r3, the format call operands, the return value, restored r4 and SP, and no memory access outside the stack and code. Faked returns: `0x638bbce4`, `0x638bbdb4`, `0x638bb910`. The callee at `0x638bb910` pushes r0-r3, reserves `0x94` bytes of stack and calls `0x63abea24` (BL `0x638bb922`) with r0 = a stack buffer and r1 = `0x81`; its later path is not replayed.

E1819 already replayed this helper from the merge at `0x638b9fc2`: the zero and nonzero continuations (stopping at `0x638b9fd6` and at the format call) and the operands of the format call, with supplied renderer results. E2055 also starts at `0x638b9fc2` with staged post-render statuses: zero returns through the original epilogue, and nonzero statuses run the stock formatter inside `0x638bb910` up to its first allocation entry; it graded the tag DECOMPILED. E2701 adds both selector outcomes (CMP/BNE at `0x638b9fb0`/`0x638b9fb4` and the two renderer calls), the fifth-argument load at `0x638b9fb6`, and the return of a nonzero result at `0x638b9fd6`/`0x638b9fd8` after the format call (reached through the faked return of `0x638bb910`, so it is supporting evidence only).

## Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 `av-cam.bin` and a Python environment with Unicorn 2.1.4. The script loads only original image pages and constructed state, asserts every case and prints one line per case.

```sh
python - path/to/av-cam.bin <<'PYTHON'
"""E2701 replay: Sysv timing block, CCNR timeout function, cmp_fill helper.

Usage: python verify_e2701.py <path to av-cam.bin>
Loads only original image pages plus constructed state; every callee that is
not executed is a declared faked AAPCS return and is printed as such.
"""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import *

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, SENT, OBJ = 0x10000000, 0x10008000, 0x10010000
R = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]


def run(entry, regs, code, rw, ro, fakes, stops, mem=(), sp=STACK + 0x800, limit=2000):
    """code: [(lo,hi)] executable original ranges; rw/ro: [(lo,hi)] allowed data;
    fakes: {addr: fn(vm)->r0} faked AAPCS returns; stops: set of stop PCs."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = set()
    for lo, hi in code + rw + ro + [(a, a + 2) for a in fakes]:
        if lo >= BASE:
            pages |= set(range(lo & ~0xfff, hi, 0x1000))
    for p in sorted(pages):
        vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(p, data[p - BASE:p - BASE + 0x1000])
    vm.mem_map(STACK, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(OBJ, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(STACK, b"\xa5" * 0x2000)
    for addr, blob in mem:
        vm.mem_write(addr, blob)
    for reg, val in zip(R, regs):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_R4, 0x44444444)
    vm.reg_write(UC_ARM_REG_R5, 0x55555555)
    vm.reg_write(UC_ARM_REG_SP, sp)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    calls, reads, writes, out = [], set(), [], {}

    def code_hook(m, pc, n, _):
        if pc in stops:
            out["stop"] = pc
            m.emu_stop()
            return
        if pc in fakes:
            args = [m.reg_read(r) for r in R]
            sp_ = m.reg_read(UC_ARM_REG_SP)
            stk = list(unpack("<4I", m.mem_read(sp_, 16)))
            calls.append((pc, args, stk))
            m.reg_write(UC_ARM_REG_R0, fakes[pc](m) & 0xffffffff)
            m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))
            return
        assert any(lo <= pc < pc + n <= hi for lo, hi in code), hex(pc)

    def rd(m, a, addr, n, v, _):
        if STACK <= addr < STACK + 0x2000 or any(lo <= addr < addr + n <= hi for lo, hi in code):
            return
        assert any(lo <= addr < addr + n <= hi for lo, hi in rw + ro), (hex(addr), n)
        reads.add((addr, n))

    def wr(m, a, addr, n, v, _):
        if STACK <= addr < STACK + 0x2000:
            return
        assert any(lo <= addr < addr + n <= hi for lo, hi in rw), (hex(addr), n)
        writes.append((addr, n, v & ((1 << (8 * n)) - 1)))

    def bad(m, kind, addr, n, v, _):
        if kind == u.UC_MEM_FETCH_UNMAPPED and addr == SENT:
            out["stop"] = SENT
            return False
        raise AssertionError(("unmapped", kind, hex(addr)))

    vm.hook_add(u.UC_HOOK_CODE, code_hook)
    vm.hook_add(u.UC_HOOK_MEM_READ, rd)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, wr)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, bad)
    try:
        vm.emu_start(entry | 1, 0, count=limit)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED and out.get("stop") == SENT, err
    assert "stop" in out, "instruction limit"
    return vm, out["stop"], calls, sorted(reads), writes


def h(x):
    return "0x%08x" % x


# ---------------- Sysv ----------------
GATE, MAXW, FMT_SYSV, STUB = 0x6445d286, 0x640b9248, 0x63ecfc31, 0x63c154f4
SYSV_CODE = [(0x636d8894, 0x636d8944), (0x636d8624, 0x636d866c), (STUB, STUB + 8),
             (0x63ab877c, 0x63ab8900)]
SAMPLER_SVC, WR_A, WR_B = 0x635dd420, 0x635dd20c, 0x635dd228


def service(value, status):
    def f(m):
        assert m.reg_read(UC_ARM_REG_R0) == 0x00910042
        req = m.reg_read(UC_ARM_REG_R1)
        assert unpack("<I", m.mem_read(req, 4))[0] == 0x20
        assert unpack("<I", m.mem_read(req + 0x10, 4))[0] == 1
        assert bytes(m.mem_read(req + 4, 12)) == bytes(12) and bytes(m.mem_read(req + 0x14, 12)) == bytes(12)
        if value is not None:
            m.mem_write(req + 0x18, pack("<Q", value))
        m.mem_write(req + 0x14, pack("<I", 0x14141414))
        return status
    return f


print("== Sysv: start block 0x636d8894..0x636d88aa")
for gate in (0, 1, 0xff):
    for value, status in ((0x0000000500000007, 0), (0x123456789abcdef0, 0), (0x0000000500000007, 0xfffffffb), (None, 1)):
        fakes = {WR_A: lambda m: 0xaaaa0000, SAMPLER_SVC: service(value, status)}
        vm, stop, calls, reads, writes = run(
            0x636d8894, (0, 0, 0, 0), SYSV_CODE, [], [(GATE, GATE + 1)], fakes, {0x636d88aa},
            mem=[(GATE, bytes([gate]))])
        sp = STACK + 0x800
        start = unpack("<Q", vm.mem_read(sp + 0x10, 8))[0]
        zero18 = unpack("<I", vm.mem_read(sp + 0x18, 4))[0]
        assert stop == 0x636d88aa and zero18 == 0 and writes == [] and reads == [(GATE, 1)]
        if gate == 0:
            assert calls == [] and start == 0xa5a5a5a5a5a5a5a5
        else:
            assert [c[0] for c in calls] == [WR_A, SAMPLER_SVC]
            assert start == (value or 0)
        print("gate=%02x svc_status=%s svc_value=%s -> calls=%s [sp+0x10]=0x%016x [sp+0x18]=0" % (
            gate, h(status), "none" if value is None else "0x%016x" % value,
            "+".join(h(c[0]) for c in calls) or "none", start))

print("== Sysv: end block 0x636d88c8..0x636d887c")
END_CASES = [  # (gate, start, end, max)
    (0, 10, 20, 0),
    (1, 10, 30, 5), (1, 10, 30, 20), (1, 10, 30, 25),
    (1, 0x00000001ffffffff, 0x0000000200000001, 1), (1, 0x00000001ffffffff, 0x0000000200000001, 2),
    (1, 0x00000001ffffffff, 0x0000000200000001, 3),
    (1, 100, 40, 0x10), (1, 0, 0x0000000100000000, 0x00000000ffffffff),
    (1, 0, 0x00000000ffffffff, 0x0000000100000000), (1, 7, 7, 0), (0xff, 0, 1, 0xffffffffffffffff),
]
for gate, start, end, mx in END_CASES:
    fakes = {SAMPLER_SVC: service(end, 0), WR_B: lambda m: 0xbbbb0000}
    sp = STACK + 0x800
    vm, stop, calls, reads, writes = run(
        0x636d88c8, (0, 0, 0, 0), SYSV_CODE, [(MAXW, MAXW + 8)], [(GATE, GATE + 1)],
        fakes, {0x636d887c},
        mem=[(GATE, bytes([gate])), (MAXW, pack("<Q", mx)), (sp + 0x10, pack("<Q", start))])
    assert stop == 0x636d887c
    final = unpack("<Q", vm.mem_read(MAXW, 8))[0]
    if gate == 0:
        assert calls == [] and writes == [] and reads == [(GATE, 1)] and final == mx
        print("gate=00 -> loop head 0x636d887c, no sample, no log, max unchanged")
        continue
    diff = (end - start) & 0xffffffffffffffff
    assert [c[0] for c in calls] == [SAMPLER_SVC, WR_B]
    expect = diff if diff > mx else mx
    assert final == expect
    assert writes == ([(MAXW, 8, diff)] if diff > mx else []) or \
        writes == ([(MAXW, 4, diff & 0xffffffff), (MAXW + 4, 4, diff >> 32)] if diff > mx else [])
    print("gate=%02x start=0x%016x end=0x%016x max=0x%016x -> diff=0x%016x stored=%s max'=0x%016x" % (
        gate, start, end, mx, diff, "yes" if diff > mx else "no", final))


# The logger stub itself is original code; capture its operands with a non-faking probe.
def sysv_log_operands(start, end, mx):
    fakes = {SAMPLER_SVC: service(end, 0), WR_B: lambda m: 0}
    sp = STACK + 0x800
    vm, stop, calls, reads, writes = run(
        0x636d88c8, (0, 0, 0, 0), SYSV_CODE, [(MAXW, MAXW + 8)], [(GATE, GATE + 1)], fakes,
        {STUB}, mem=[(GATE, b"\x01"), (MAXW, pack("<Q", mx)), (sp + 0x10, pack("<Q", start))])
    assert stop == STUB
    r = [vm.reg_read(x) for x in R]
    s = unpack("<2I", vm.mem_read(vm.reg_read(UC_ARM_REG_SP), 8))
    return r, s


for start, end, mx in ((10, 30, 5), (10, 30, 25), (0x00000001ffffffff, 0x0000000200000003, 1)):
    r, s = sysv_log_operands(start, end, mx)
    diff = end - start
    assert r[0] == FMT_SYSV and r[1] == MAXW and (r[3] << 32 | r[2]) == diff
    assert (s[1] << 32 | s[0]) == max(diff, mx)
    print("log probe start=0x%x end=0x%x max=0x%x -> r0=%s r1=%s r3:r2=0x%08x%08x [sp+4]:[sp]=0x%08x%08x" % (
        start, end, mx, h(r[0]), h(r[1]), r[3], r[2], s[1], s[0]))
assert data[FMT_SYSV - BASE:FMT_SYSV - BASE + 32] == b"[Sysv] Time , %lld , Max , %lld\x00"

# ---------------- CCNR ----------------
print("== CCNR: function 0x636b8b9c")
FMT_CCNR = 0x63eca1f4
CC_CODE = [(0x636b8b9c, 0x636b8e00), (STUB, STUB + 8)]
REC, SUBQ, C1, C2, C3, TAIL = 0x636c8f34, 0x636b5b54, 0x636b5b70, 0x63c6a734, 0x636b89e4, 0x636c8ec0
assert data[FMT_CCNR - BASE:FMT_CCNR - BASE + 54] == b"[SDF][CCNR] Timeout! (...going to whole module RETRY)\x00"
for flag in (0, 1, 0x80):
    obj = bytearray(0x500)
    for off in range(0x260, 0x4e0, 4):
        obj[off:off + 4] = pack("<I", 0xc0000000 | off)
    obj[0x28b] = flag
    seq = iter(range(0x5b540001, 0x5b540010))
    fakes = {REC: lambda m: 0x7777, SUBQ: lambda m: next(seq), C1: lambda m: 0x7171,
             C2: lambda m: 0x7272, C3: lambda m: 0x7373, TAIL: lambda m: 0x7474}
    vm, stop, calls, reads, writes = run(
        0x636b8b9c, (OBJ, 0x11, 0x22, 0x33), CC_CODE, [(OBJ, OBJ + 0x500)], [], fakes, set(),
        mem=[(OBJ, bytes(obj))])
    assert stop == SENT and vm.reg_read(UC_ARM_REG_R0) == 0 and writes == []
    assert vm.reg_read(UC_ARM_REG_R4) == 0x44444444 and vm.reg_read(UC_ARM_REG_R5) == 0x55555555
    assert vm.reg_read(UC_ARM_REG_SP) == STACK + 0x800
    offs = sorted(a - OBJ for a, n in reads)
    print("flag[+0x28b]=0x%02x -> return 0, object reads %s, no object writes" % (
        flag, ",".join("+0x%x" % o for o in offs)))
    for pc, a, stk in calls:
        if pc == REC:
            print("  call %s r0..r3=%s stack=%s" % (h(pc), ",".join(h(x) for x in a), ",".join(h(x) for x in stk[:3])))
        elif pc == TAIL:
            print("  call %s r0..r3=%s stack=%s" % (h(pc), ",".join(h(x) for x in a), ",".join(h(x) for x in stk)))
        elif pc in (SUBQ, C1):
            print("  call %s r0=%s r1=%s" % (h(pc), h(a[0]), h(a[1])))
        else:
            print("  call %s r0=%s" % (h(pc), h(a[0])))
    assert sum(c[0] == SUBQ for c in calls) == (4 if flag else 3)


def ccnr_logger_probe():
    vm, stop, calls, reads, writes = run(0x636b8b9c, (OBJ, 0, 0, 0), CC_CODE, [(OBJ, OBJ + 0x500)], [],
                                         {}, {STUB})
    assert stop == STUB and calls == [] and reads == [] and writes == []
    return vm.reg_read(UC_ARM_REG_R0)


assert ccnr_logger_probe() == FMT_CCNR
print("logger probe: first call is %s with r0=%s before any object access" % (h(STUB), h(FMT_CCNR)))

# ---------------- cmp_fill ----------------
print("== cmp_fill: helper 0x638b9fb0")
FMT_FILL, FILE_FILL = 0x63f085c5, 0x63f085e4
REN5, RENX, PRT = 0x638bbce4, 0x638bbdb4, 0x638bb910
assert data[FMT_FILL - BASE:FMT_FILL - BASE + 31] == b"[cmp_fill] Err: 0x%08x : %s:%d\x00"
assert data[FILE_FILL - BASE:FILE_FILL - BASE + 21] == b"still_cmp_effect.cpp\x00"
for sel in (5, 0, 4, 6, 0x105, 0xffffffff):
    for res in (0, 1, 0x80000000, 0xffffffff):
        fakes = {REN5: lambda m: res, RENX: lambda m: res, PRT: lambda m: 0xdeadbeef}
        sp = STACK + 0x800
        vm, stop, calls, reads, writes = run(
            0x638b9fb0, (0xa0a0a0a0, 0xa1a1a1a1, 0xa2a2a2a2, sel), [(0x638b9fb0, 0x638b9fe4)], [], [],
            fakes, set(), mem=[(sp, pack("<I", 0x5a5a5a5a))])
        assert stop == SENT and vm.reg_read(UC_ARM_REG_R0) == res and writes == [] and reads == []
        assert vm.reg_read(UC_ARM_REG_R4) == 0x44444444 and vm.reg_read(UC_ARM_REG_SP) == sp
        first = calls[0]
        want = (REN5, [0xa0a0a0a0, 0xa1a1a1a1, 0xa2a2a2a2, 0x5a5a5a5a]) if sel == 5 else \
            (RENX, [0xa0a0a0a0, 0xa1a1a1a1, 0xa2a2a2a2, sel])
        assert (first[0], first[1]) == want
        if res:
            assert len(calls) == 2 and calls[1][0] == PRT and calls[1][1] == [FMT_FILL, res, FILE_FILL, 47]
        else:
            assert len(calls) == 1
        print("r3=%s result=%s -> %s r3'=%s%s, return %s" % (
            h(sel), h(res), h(first[0]), h(first[1][3]),
            ", %s(%s,%s,%s,%d)" % (h(PRT), h(FMT_FILL), h(res), h(FILE_FILL), 47) if res else "", h(res)))
print("done")
PYTHON
```

## Receipts

Two runs with Python 3.14 and Unicorn 2.1.4 on macOS printed 133 lines each, exit 0, stdout SHA-256 `8c6bc574568fc25851acc2e6007aa19ae805127e157a2c9b145b23e72454bffa` both times. Selected lines:

```text
gate=00 svc_status=0x00000000 svc_value=0x0000000500000007 -> calls=none [sp+0x10]=0xa5a5a5a5a5a5a5a5 [sp+0x18]=0
gate=01 svc_status=0x00000000 svc_value=0x0000000500000007 -> calls=0x635dd20c+0x635dd420 [sp+0x10]=0x0000000500000007 [sp+0x18]=0
gate=01 svc_status=0x00000001 svc_value=none -> calls=0x635dd20c+0x635dd420 [sp+0x10]=0x0000000000000000 [sp+0x18]=0
gate=01 start=0x000000000000000a end=0x000000000000001e max=0x0000000000000014 -> diff=0x0000000000000014 stored=no max'=0x0000000000000014
gate=01 start=0x0000000000000064 end=0x0000000000000028 max=0x0000000000000010 -> diff=0xffffffffffffffc4 stored=yes max'=0xffffffffffffffc4
log probe start=0xa end=0x1e max=0x5 -> r0=0x63ecfc31 r1=0x640b9248 r3:r2=0x0000000000000014 [sp+4]:[sp]=0x0000000000000014
log probe start=0xa end=0x1e max=0x19 -> r0=0x63ecfc31 r1=0x640b9248 r3:r2=0x0000000000000014 [sp+4]:[sp]=0x0000000000000019
log probe start=0x1ffffffff end=0x200000003 max=0x1 -> r0=0x63ecfc31 r1=0x640b9248 r3:r2=0x0000000000000004 [sp+4]:[sp]=0x0000000000000004
flag[+0x28b]=0x01 -> return 0, object reads +0x264,+0x268,+0x26c,+0x270,+0x28b,+0x470,+0x478,+0x47c,+0x480,+0x484,+0x488,+0x490,+0x494,+0x498,+0x49c,+0x4a0,+0x4a4,+0x4a8,+0x4ac,+0x4b0,+0x4b4,+0x4b8,+0x4bc,+0x4c0,+0x4c4,+0x4c8,+0x4cc,+0x4d0,+0x4d4,+0x4d8,+0x4dc, no object writes
  call 0x636c8f34 r0..r3=0x00000080,0x00000000,0x00006012,0x5b540004 stack=0x00000000,0x00000000,0x00000a31
  call 0x636c8ec0 r0..r3=0x00000040,0x00000000,0x00006012,0x000003f6 stack=0x00000004,0x00000000,0x00000000,0x00000a3e
logger probe: first call is 0x63c154f4 with r0=0x63eca1f4 before any object access
r3=0x00000005 result=0x00000001 -> 0x638bbce4 r3'=0x5a5a5a5a, 0x638bb910(0x63f085c5,0x00000001,0x63f085e4,47), return 0x00000001
r3=0x00000105 result=0x00000000 -> 0x638bbdb4 r3'=0x00000105, return 0x00000000
r3=0x00000105 result=0xffffffff -> 0x638bbdb4 r3'=0x00000105, 0x638bb910(0x63f085c5,0xffffffff,0x63f085e4,47), return 0xffffffff
done
```

## Assumptions

- The faked callees return normally under AAPCS (r4-r11 and SP preserved) and do not write the caller's frame other than through pointers they receive. For Sysv this includes the inner-loop callees between the two blocks (`0x636d8678` with `sp+0x18`, `0x635dd4c8`, `0x635dd43c` with `sp+0x1c`), which the replay does not execute; it assumes they leave `[sp+0x10]` unchanged.
- The gate byte, maximum and object contents are constructed fixtures, not observed camera state.

## Not established

What the `0x00910042` service returns and its time unit, what the two Sysv samples bracket beyond the code shown, and the targets of descriptor slots `0x15c`, `0x160` and `0x1dc`. What CCNR stands for, the role of `0x636c8f34`, `0x636c8ec0`, `0x636b5b54`, `0x636b5b70`, `0x63c6a734` and `0x636b89e4`, and the meaning of the constants `0x6012` and `0xa17..0xa3e`. The behaviour of the cmp_fill renderers `0x638bbce4` and `0x638bbdb4`, what selector 5 means, and the output of `0x638bb910`. No camera effect was tested.
