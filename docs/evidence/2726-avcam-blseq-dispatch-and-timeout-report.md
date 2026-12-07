# E2726 - BLSeq: ten-way dispatch and timeout report

- **Date:** 2026-11-29

One shard 2F tag. The input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Thumb decoding used capstone from the function entry `0x63855504` (the first halfword after the preceding function's literal pool), with the `tbb` table at `0x63855514..0x6385551d` read as data. The Phase 0 SQLite index served as a lead only. The replay used Unicorn 2.1.4.

The tag was LOCATED with the note "Sony E-mount BL lens sequencer (E0700)". E0700 models the E-mount BL bus in QEMU. It does not mention the `BLSeq` string or this function. No record on main cites the string site (grep of `docs/evidence` for `BLSeq`, `BLSequencer`, `0x63855504` and `0x63855506`). This record is the first to cite it.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| BLSeq | Dispatcher `0x63855504..0x638555a7`: the selector subtraction, the unsigned range check, all ten `tbb` cases, the default, gates on seven object fields, one byte store, five tail calls, one return site and the timeout report | 6,048 | SPEC_READY |

## Surface and reference scan

The tag has one string, `LIF: [BLSeq] time out error %d` at `0x63f0132e`. Phase 0 `string_tag` and the shard both count 1 string. A byte search of the whole image for `BLSeq` finds this string and eleven RTTI names `N6Camera4Lens..BLSequencerState..` (`0x63f041be..0x63f04373`). Those names do not contain the `[BLSeq]` tag. One of them, `N6Camera4Lens22BLSequencerState_FocusE`, is the class whose virtual table holds the dispatcher (see Callers).

A whole-image scan found one reference to `0x63f0132e`. The scan covered 4-byte data words at every aligned offset, every 16-bit and 32-bit LDR-literal followed within 64 halfwords by `ADD Rd, PC` on the same register, and MOVW encodings of the low half. The one reference is the PIC pair LDR `0x63855554` / ADD `0x6385555a` in the dispatcher `0x63855504..0x638555ab` (168 bytes). Phase 0 starts this function two bytes late, at the PUSH `0x63855506` (166 bytes). The preceding function `0x638554b8` ends with `pop {r4, r5, r6, pc}` at `0x638554fc` and `nop` at `0x638554fe`, followed by its one-word literal pool `0x63855500..0x63855503` (word `0x00aa92ca`, loaded by LDR r1 at `0x638554c0`). The next halfword, `0x63855504`, is `subs r3, r2, #6` (`931f`), and the PUSH follows it. The literal for `0x63855554` sits at `0x638555a8`, after the last instruction `0x638555a6` (`nop`).

The dispatcher is the complete observed surface of the tag: the function that holds its only string reference.

## BLSeq dispatcher

The entry `0x63855504` computes the selector r3 = r2 - 6 (SUBS). The incoming r3 is overwritten and not used. The PUSH at `0x63855506` saves `{r4, r5, r6, lr}`. The function copies r0 to r5 and r1 to r4. Every tail call later restores them as r0 and r1. r2 is never written and reaches every tail-call target unchanged. CMP at `0x6385550c` and BHI at `0x6385550e` send r3 > 9 (unsigned) to the default, so r2 < 6 or r2 > 15 (unsigned) takes the default. TBB at `0x63855510` indexes the byte table at `0x63855514`. The object fields below are relative to the incoming r1.

| r3 = r2 - 6 (r2) | Code | Gate and result |
| --- | --- | --- |
| 0 (6) | `0x6385551e` | Byte +0x4c zero: return. Otherwise, word +0xc equal to 1, byte +0x4b zero and byte +0x49 nonzero: tail call `0x63d1204a` via `0x63855560`. Otherwise: tail call `0x63855454` (B.W `0x63855540`). |
| 1, 5, 7, > 9 (7, 11, 13, r2 < 6 or > 15) | `0x63855598` | Tail call `0x63d12062` (B.W `0x638555a0`). |
| 2 (8) | `0x6385554a` | Byte +0x4c zero: return. Otherwise tail call `0x63d1204a` (branch `0x63855552` to `0x63855560`). |
| 3 (9) | `0x63855544` | Word +8 equal to 1: return. Otherwise the r3 = 2 code. |
| 4, 6 (10, 12) | `0x6385556c` | Byte +0x47 zero: return. Otherwise tail call `0x638553d4` (B.W `0x6385557c`). |
| 8 (14) | `0x63855580` | Byte +0x59 zero: return. Otherwise STRB at `0x6385558a` writes 1 to byte +0x5a, then tail call `0x63855380` (B.W `0x63855594`). |
| 9 (15) | `0x63855554` | LDR/ADD resolve r0 = `0x63f0132e`, MOVW at `0x63855556` sets r1 = 0x3a9, BL at `0x6385555c` calls `0x6393ff0c`. |

The one return site is `pop {r4, r5, r6, pc}` at `0x638555a4`, the branch target of every "return" row. Every tail call is preceded by `pop.w {r4, r5, r6, lr}`, so the targets receive the caller's LR. The word compares at +8 and +0xc use the full 32-bit word. The byte gates test zero against the full byte. The function writes no memory other than its stack frame and byte +0x5a.

After the logger, selector 9 (r2 = 15) continues at `0x63855560`. It moves r5/r4 to r0/r1 and tail-calls `0x63d1204a` with B.W at `0x63855568`. Selectors 0, 2 and 3 (r2 = 6, 8, 9) replay these same three instructions as original code without a synthesized return. No instruction is reachable only after the logger. The logger `0x6393ff0c` is an accepted stop. It is the target of 6,181 BL/BLX/B.W sites in a whole-image scan of 32-bit branch encodings.

Callers: Phase 0 has no call edge to `0x63855504` or `0x63855506`. A whole-image scan of 32-bit BL/BLX/B.W/B<cond>.W encodings at every halfword offset found no branch to either address. A whole-image scan of data words at every byte offset and of LDR-literal + ADD pc pairs (LDR within 4,100 bytes before the ADD) found no reference to `0x63855504`, `0x63855506` or `0x63855507`, and exactly one data word equal to the Thumb pointer `0x63855505`: the word at `0x644fc548`. That word is slot +8 of the virtual table whose address point is `0x644fc540`. The two words before it are 0 (offset to top, `0x644fc538`) and `0x64538ef0` (typeinfo, `0x644fc53c`). The typeinfo names `N6Camera4Lens22BLSequencerState_FocusE` (name pointer `0x63f04309`). Its base typeinfo `0x64538e7c` names `N6Camera4Lens16BLSequencerStateE`. The neighbouring slots hold `0x6385508d` (+0), `0x63d11ebb` (+4), `0x63d11ec7` (+0xc) and `0x638555ad` (+0x10). So the dispatcher is a virtual method of `Camera::Lens::BLSequencerState_Focus`, reached by an indirect call through that table. No direct caller was found, and which code calls slot +8 is not established.

## Replay

Each case starts at the true entry `0x63855504`, so the SUBS runs on every path. It maps only the original code page `0x63855000`, a private stack and a private 0x60-byte object at the 4-byte aligned address `0x20000100`. The word loads at +8 and +0xc use that aligned base. The instruction hook stops at the first PC outside `0x63855504..0x638555ab`. Unmapped targets stop on the fetch fault. Reads must fall in the function bytes, the stack or the object. Writes must fall in the stack or byte +0x5a. A return goes to a private LR sentinel. No callee runs and no return is synthesized.

The 6,048 cases are the cross product of 21 values of r2 (0..16, 0x7fffffff, 0x80000005, 0x80000006, 0xffffffff, which cover every selector 0..9, both default ranges and the wrap-around of the subtraction) and the field values word +8 in {0, 1, 0x80000001}, word +0xc in {0, 1, 0x101}, and bytes +0x47, +0x49, +0x4b, +0x4c, +0x59 in two values each (one zero, one nonzero). The incoming r3 is the fixed value `0x5a5a0003`, so only the SUBS can produce the selector. Each case is checked against an independent model of the table above, which derives the selector as (r2 - 6) mod 2^32. The checks cover the stop PC, r0/r1, the unchanged r2 and LR at the tail-call targets, r0/r1 at the return, r4-r6 and SP restored on every non-logger stop, and the full object image (only byte +0x5a may change, and only for r2 = 14). At the logger stop the checks cover r0 = `0x63f0132e`, r1 = 0x3a9, LR = `0x63855561` and SP 16 bytes below entry.

### Standalone verification

From the checkout root, supply the locally extracted image and a Python with Unicorn 2.1.4. The run takes about 10 seconds.

```sh
python - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack
from sys import argv
import unicorn as u
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_SP,
    UC_ARM_REG_LR)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, ENTRY, END = 0x635c6000, 0x63855504, 0x638555ac
FMT = 0x63f0132e
assert data[FMT-BASE:FMT-BASE+31] == b"LIF: [BLSeq] time out error %d\x00"
STACK, OBJ, SENT = 0x10000000, 0x20000100, 0x30000000
R0, R3 = 0xa5a50001, 0x5a5a0003
assert data[ENTRY-BASE:ENTRY-BASE+4] == bytes.fromhex("931f70b5")  # subs r3,r2,#6; push
PAGE = ENTRY & ~0xfff

def run(r2, w8, wc, b47, b49, b4b, b4c, b59):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(PAGE, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(PAGE, data[PAGE-BASE:PAGE-BASE+0x1000])
    vm.mem_map(STACK, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(OBJ & ~0xfff, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    obj = bytearray(b"\xcc" * 0x60)
    obj[8:12], obj[0xc:0x10] = pack("<I", w8), pack("<I", wc)
    obj[0x47], obj[0x49], obj[0x4b], obj[0x4c], obj[0x59] = b47, b49, b4b, b4c, b59
    vm.mem_write(OBJ, bytes(obj))
    for reg, val in ((UC_ARM_REG_R0, R0), (UC_ARM_REG_R1, OBJ), (UC_ARM_REG_R2, r2),
                     (UC_ARM_REG_R3, R3), (UC_ARM_REG_R4, 0x44440004),
                     (UC_ARM_REG_R5, 0x55550005), (UC_ARM_REG_R6, 0x66660006),
                     (UC_ARM_REG_SP, STACK + 0x800),
                     (UC_ARM_REG_LR, SENT | 1)):
        vm.reg_write(reg, val)
    stop = []

    def record(pc):
        stop.append((pc, vm.reg_read(UC_ARM_REG_R0), vm.reg_read(UC_ARM_REG_R1),
                     vm.reg_read(UC_ARM_REG_R2), vm.reg_read(UC_ARM_REG_LR),
                     vm.reg_read(UC_ARM_REG_SP), vm.reg_read(UC_ARM_REG_R4),
                     vm.reg_read(UC_ARM_REG_R5), vm.reg_read(UC_ARM_REG_R6)))

    def code(m, pc, n, _):
        if not ENTRY <= pc < END:
            record(pc); m.emu_stop()

    def reads(m, acc, addr, n, val, _):
        assert (STACK <= addr and addr + n <= STACK + 0x1000) or \
               (OBJ <= addr and addr + n <= OBJ + 0x60) or \
               (ENTRY <= addr and addr + n <= END), (hex(addr), n)

    def writes(m, acc, addr, n, val, _):
        assert (STACK <= addr and addr + n <= STACK + 0x1000) or \
               (addr == OBJ + 0x5a and n == 1), (hex(addr), n)

    def invalid(m, kind, addr, n, val, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED, (kind, hex(addr))
        record(addr); return False

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ, reads)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, writes)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, invalid)
    try:
        vm.emu_start(ENTRY | 1, 0, count=64)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert len(stop) == 1
    after = bytes(vm.mem_read(OBJ, 0x60))
    return stop[0], after, obj

def model(r2, w8, wc, b47, b49, b4b, b4c, b59):
    """Independent reading of the dispatcher; returns (stop pc, 0x5a written)."""
    sel = (r2 - 6) & 0xffffffff
    if sel > 9 or sel in (1, 5, 7):
        return 0x63d12062, False
    if sel == 0:
        if b4c == 0: return SENT, False
        if wc == 1 and b4b == 0 and b49 != 0: return 0x63d1204a, False
        return 0x63855454, False
    if sel in (2, 3):
        if sel == 3 and w8 == 1: return SENT, False
        return (SENT if b4c == 0 else 0x63d1204a), False
    if sel in (4, 6):
        return (SENT if b47 == 0 else 0x638553d4), False
    if sel == 8:
        return (SENT, False) if b59 == 0 else (0x63855380, True)
    return 0x6393ff0c, False  # sel == 9

r2s = list(range(17)) + [0x7fffffff, 0x80000005, 0x80000006, 0xffffffff]
grid = product(r2s, (0, 1, 0x80000001), (0, 1, 0x101), (0, 0x80),
               (0, 1), (0, 1), (0, 0xff), (0, 0x80))
counts, log = {}, sha256()
for case in grid:
    (pc, r0, r1, r2, lr, sp, r4, r5, r6), after, before = run(*case)
    want, wrote = model(*case)
    assert pc == want, (case, hex(pc))
    if pc != 0x6393ff0c:
        assert sp == STACK + 0x800 and (r4, r5, r6) == (0x44440004, 0x55550005, 0x66660006)
    expect = bytearray(before)
    if wrote: expect[0x5a] = 1
    assert after == bytes(expect), case
    if pc == SENT:
        assert r0 == R0 and r1 == OBJ
    elif pc == 0x6393ff0c:
        assert (r0, r1, lr, sp, r4, r5) == (FMT, 0x3a9, 0x63855561, STACK + 0x800 - 16, OBJ, R0)
    else:
        assert (r0, r1, r2, lr) == (R0, OBJ, case[0], SENT | 1)
    key = "r2=%#x stop=%#x%s" % (case[0], pc, " +0x5a=1" if wrote else "")
    counts[key] = counts.get(key, 0) + 1
    log.update(pack("<8I", *case) + pack("<IB", pc, wrote))
for key in sorted(counts):
    print(key, counts[key])
print("cases", sum(counts.values()), "outcomes", log.hexdigest())
PYTHON
```

## Receipts

The snippet body between the heredoc markers has SHA-256 `440a52c257fd04fe356c12a7723fd020fea5a044efdb73f51ef66f007d449b8c`. Two runs against the pinned image printed identical stdout (28 outcome lines, then `cases 6048 outcomes 4609dec401529e7b82660e96bc22023cc4ae3d44504e9a5fcae538e101b630e7`). Both stdout files have SHA-256 `21db4f005fa91abe0aecf5b341da90d46a48ab12f632f341ed92204bcfc3cd2b`. Outcome counts: r2 = 15 (selector 9) reaches the logger in all 288 of its cases. Each of the 14 default values of r2 (0..5, 7, 11, 13, 16, 0x7fffffff, 0x80000005, 0x80000006, 0xffffffff) reaches `0x63d12062` in all 288 of its cases. r2 = 6 gives 144 returns, 132 tail calls to `0x63855454` and 12 to `0x63d1204a`. r2 = 8 gives 144 returns and 144 tail calls to `0x63d1204a`; r2 = 9 gives 192 and 96. r2 = 10 and 12 each give 144 returns and 144 tail calls to `0x638553d4`. r2 = 14 gives 144 returns and 144 stores-plus-tail-calls to `0x63855380`.

## Grade

SPEC_READY follows E0776: every path of the tag's own code runs as original code. The logger call is the accepted stop, and no logger return or external callback is synthesized. The only code after the logger (`0x63855560..0x6385556b`) is shared with selectors 0, 2 and 3 (r2 = 6, 8, 9) and is replayed there. The entry instruction `0x63855504` runs in every case. Tail-call targets lie outside the function. The replay stops at their entries and does not credit their code.

## Assumptions

- The logger `0x6393ff0c` preserves r4 and r5 (AAPCS callee-saved) when it returns. Only then do r0/r1 at the selector 9 tail call equal the incoming r0/r1. r2 after the logger is not established.
- The function is entered at `0x63855504` in Thumb state. The virtual-table word `0x63855505` (Thumb bit set) and the preceding function's `pop {.., pc}` and literal pool indicate this.
- Under the usual C++ ABI r0 is `this` of the `BLSequencerState_Focus` object. The function only passes r0 through; the gated fields are read through r1. No caller was found to confirm the roles of r0 and r1.

## Not established

Which code calls virtual slot +8 of `0x644fc540`, and with which r2 values; the meaning of r1, r2 and of the object fields +8, +0xc, +0x47, +0x49, +0x4b, +0x4c, +0x59, +0x5a; whether 0x3a9 is a line number or a code; what the tail-call targets `0x63855454`, `0x638553d4`, `0x63855380`, `0x63d1204a` and `0x63d12062` do; what the other `BLSequencerState_Focus` virtual methods do; any link to lens timing; logger internals and camera effects.
