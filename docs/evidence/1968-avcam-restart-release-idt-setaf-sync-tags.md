# E1968: RESTART name mapper, gated Release print and idt_SetAF_sync validator

- **ID:** E1968
- **Date:** 2026-11-29
- **Claim:** Bounded original Thumb/ARM replays cover the complete observed code of two LOCATED tags in shard 2A, the `RESTART` leaf name mapper `0x639d48e8` and the gated `IMG:[Release]` print `0x6377e780` with its getter `0x63cd6814`. They also run every branch of the shard 2B `idt_SetAF_sync` validator `0x63b26394` and its setter `0x63b267a0` as original code, except the rejected-call tail after the logger, which runs only behind a faked logger return. 82 cases pass. RESTART and Release move from LOCATED to SPEC_READY; idt_SetAF_sync moves from LOCATED to DECOMPILED.
- **Status:** verified offline (static disassembly and Unicorn replay; no camera, no QEMU)
- **Input:** extracted ILCE-6400 2.00 `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat ORIL image at base `0x635c6000`. The Phase 0 SQLite map (`call_edge` table) served as a lead for callers.
- **Tools:** capstone Thumb/ARM disassembly; Unicorn 2.1.4 under Python 3.14.5.

## Provenance

The three tags were located by [E1913](1913-avcam-2a-2b-tags-and-dfe-mmio.md). Their LOCATED notes ended in "(E1841)", the id the E1913 file had before commit c4dd2bbf renamed it; the notes give the functions and strings. Each function below was re-decoded with capstone from its first instruction: `0x639d48e8`, `0x6377e780`, `0x63cd6814`, `0x63b26394`, `0x63b267a0`, `0x63db250e`, `0x63b3c410` (Thumb) and `0x63ab8098` (ARM, reached by BLX). Every PC-relative address below is recomputed from the literal-pool word in the image. Reproduce any listing with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

The replay maps a private copy of the whole image, a private stack, a private input buffer and a return sentinel. Execution may only fetch from the listed code windows. Writes outside the stack must land in the listed destination ranges. Each case has a 2000-instruction ceiling and must stop exactly once, at the return sentinel or at a listed external entry. No external call is executed. Twelve labelled cases give the logger `0x637645e0` a faked AAPCS return (see idt_SetAF_sync); no other external call returns. The callee-saved registers r4..r11 hold distinct values at entry. Constructed state (gate bytes, override pointers, input buffers) is written into the private copy before each case. The harness asserts that the base registers of the four LDM/STM instructions in the idt setter are word-aligned, because ARMv7 faults on an unaligned LDM/STM base and Unicorn does not.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| RESTART | Leaf `0x639d48e8`: 0, 1 and every other u32 map to three name pointers | 9 | SPEC_READY |
| Release | `0x6377e780` gate on bit 0 of byte `[0x645aba54]+0xa`, getter `0x63cd6814`, tail branch to print helper `0x6393ff0c` | 18 | SPEC_READY |
| idt_SetAF_sync | Validator `0x63b26394` (flag normalization, trace gate, parameter check, error log) and setter `0x63b267a0` (three copies, flag byte, override block, send condition, two `+0x69` bit fields): every branch replayed as original code; the rejected-call tail `0x63b263f4`..`0x63b263f6` runs only behind a faked logger return | 55 | DECOMPILED |

## RESTART

`0x639d48e8` is a leaf with no stack use. CBZ r0 at `0x639d48e8` goes to `0x639d48f0`, which loads pool `0x639d4904` (0x00574c9c) and adds pc at `0x639d48f2`: r0 = `0x63f49592` "[NORMAL]/RESTART". CMP r0,#1 at `0x639d48ea` and BNE at `0x639d48ec` send other values to `0x639d48f6`: pool `0x639d4908` (0x004d4e7c) plus pc at `0x639d48f8` gives `0x63ea9778` "undefined?". The value 1 takes B at `0x639d48ee` to `0x639d48fc`: pool `0x639d490c` (0x00574ca1) plus pc at `0x639d48fe` gives `0x63f495a3` "NORMAL/[RESTART]". Each path ends with BX lr (`0x639d48f4`, `0x639d48fa`, `0x639d4900`). The comparison uses the full 32-bit r0: the cases 0, 1, 2, 3, 0x100, 0x101, 0x7fffffff, 0x80000000 and 0xffffffff return the expected pointer, leave r1..r3 and SP unchanged and write no memory outside the stack (the write hook rejects any such write). The Phase 0 call-edge table lists two callers, BL `0x63658b5e` in `0x63658758` and BL `0x639e0528` in `0x639e0258`.

## Release

The entry `0x6377e780` loads two literals before its PUSH: LDR r3 (pool `0x6377e7a8` = 0x00e23a5c), LDR r2 (pool `0x6377e7ac` = 0x00009870), ADD r3,pc at `0x6377e784` gives r3 = `0x645a21e4`. PUSH {r4,lr} is at `0x6377e786`. LDR r3,[r3,r2] at `0x6377e788` reads the word at `0x645aba54`, which is `0x64040240` in the image. LDRB at `0x6377e78a` reads the byte at +0xa (`0x6404024a`), and TST.W #1 at `0x6377e78c` with BEQ at `0x6377e790` returns through POP {r4,pc} at `0x6377e7a6` when bit 0 is clear. With bit 0 set, MOV r0,r1 at `0x6377e792` and BL `0x63cd6814` at `0x6377e794` load the first word of the object at r1 (getter: LDR r0,[r0]; BX lr). MOV r1,r0 at `0x6377e798`, LDR at `0x6377e79a` (pool `0x6377e7b0` = 0x00773ff8) and ADD r0,pc at `0x6377e79c` give r0 = `0x63ef2798` "IMG:[Release]id%d". POP.W {r4,lr} at `0x6377e79e` restores LR and B.W at `0x6377e7a2` tail-branches to the print helper `0x6393ff0c`.

Gate bytes 0x00, 0x01, 0x02, 0x03, 0xfe and 0xff were combined with object first words 0, 7 and 0xffffffff. Odd gate bytes stop at `0x6393ff0c` with r0 = `0x63ef2798`, r1 = the first word, SP equal to the entry SP and LR equal to the caller's return address. Even gate bytes return to the caller with r0 and r1 unchanged (the function returns no value of its own). No memory outside the stack is written on either path. The image itself holds 0x00 at `0x6404024a`; the replay writes the gate byte as constructed state. The Phase 0 call-edge table lists one caller of `0x6377e780`, BL `0x6377f3e2` in `0x6377f3d4`. Domain note: the IMG Acquire/Release/SetParam strings concern image-pipeline resource ids, not the mode sequencer; the tag stays in shard 2A and the owning domain is not established.

## idt_SetAF_sync

Validator `0x63b26394` (PUSH.W {r3-r9,lr}). SUBS/IT NE/MOVNE at `0x63b26398`, `0x63b263a0` and `0x63b263a8` turn r0, r1, r2 into 0/1 flags r6, r5, r4; the originals stay in r7, r8, sb. The word at `0x645a713c` (pool `0x63b263fc` plus pc at `0x63b263ac` gives `0x645a21e4`, plus r2 = 0x4f58 from pool `0x63b26400`) is `0x64439f1e` in the image. LDRB.W at `0x63b263b8` reads its byte +0xc1; when nonzero, BL `0x6376464c` at `0x63b263c8` receives (1, 0x8a, r6, r4 + (r5 << 4)). The check at `0x63b263cc..0x63b263d4` accepts r6 = 1 with exactly one of r5, r4 set. Accepted calls run BL `0x63b267a0` at `0x63b263dc` with the original r0, r1, r2, then return 0 (MOVS at `0x63b263e0`). Rejected calls load pool `0x63b26404` (0x0044dc44), add pc at `0x63b263ee` (r0 = `0x63f74036`, "[IDT]: [idt_SetAF_sync] ParamError. isCommon: %d, isAstra: %d, isLeo: %d"), pass r6, r5, r4 in r1..r3 and BL `0x637645e0` at `0x63b263f0`. When the logger returns, MOVS r0,#1 at `0x63b263f4` and POP.W {r3-r9,pc} at `0x63b263f6` return 1.

Setter `0x63b267a0` (PUSH {r0-r2,r4-r7,lr}):

1. BLX `0x63ab8098` at `0x63b267b2` copies 0x140 bytes from r0 to `0x643cd938`. `0x63ab8098` is an ARM memcpy (r0 dst, r1 src, r2 length); the replay runs it for source offsets 0..3, which exercises its aligned path and its three misaligned paths.
2. STRB at `0x63b267c0` writes 1 to `0x6449a959`.
3. If r1 is nonzero (CBZ at `0x63b267c2`), LDM.W/STM.W at `0x63b267c4`/`0x63b267cc` copy 16 bytes from r1 to `0x643cd880`. On ARMv7 the LDM.W needs a word-aligned r1.
4. If r2 is nonzero (CBZ at `0x63b267d0`), BLX `0x63ab8098` at `0x63b267da` copies 6 bytes from r2 to `0x6449a95e`.
5. LDR r4,[r4,r3] at `0x63b267e0` reloads the word `0x64439f1e` from `0x645a713c`. If bit 0 of byte +0x73 is set (TST.W at `0x63b267e6`), the setter reads three pointer words, and when a word is nonzero the buffer it points to is copied over the matching destination: the word at `0x643cd8a4` gives 0x140 bytes to `0x643cd938` (BLX at `0x63b267fc`), the word at `0x643cdafc` gives 16 bytes to `0x643cd880` (LDM/STM at `0x63b26808`/`0x63b2680e`), and the word at `0x643cd87c` gives 6 bytes to `0x6449a95e` (BLX at `0x63b26820`).
6. BL `0x63db250e` at `0x63b26824` is a B.W to the getter `0x63b3c410`, which returns the word at `0x643d12bc`. If bit 0x400000 is set (TST.W at `0x63b26828`), the setter builds {u16 0x16, u8 byte `0x6449a959`} at sp+4 (STRH.W at `0x63b26830`, STRB.W at `0x63b2683e`) and calls BL `0x6376472c` at `0x63b26842` with (sp+4, 4). The setter does not write the fourth byte, sp+7: it holds the top byte of the setter's r1 argument, which PUSH {r0-r2,r4-r7,lr} at `0x63b267a0` saved at sp+4.
7. LDRB.W at `0x63b26846` reads byte +0x69 of `0x64439f1e`. If bit 1 is set, bit 0 is stored as a byte at `0x643cd938`+0xb (STRB at `0x63b26858`). If bit 3 is set, (byte AND 4) is stored as a word at `0x643cd938`+0x3c (STR at `0x63b26868`).
8. MOVS r0,#1 at `0x63b2686a` and POP at `0x63b2686c`; the validator discards this value and returns 0.

Correction to the LOCATED note: that note listed steps 1 to 4 only. Steps 5 to 7 (override block, send condition and `+0x69` bit fields) are new here.

Cases (55): the validator truth table for (r0, r1, r2) over zero/nonzero with buffer pointers (8 cases) and with the operand values 1, 0x80000000, 0xffffffff for the six rejected combinations (6 cases); every rejected case stops at `0x637645e0` with (`0x63f74036`, r6, r5, r4) and leaves all four destinations (0x140, flag, 16 and 6 bytes) at their 0xcc fill. Twelve faked-return cases rerun the six rejected combinations in both operand styles with `0x637645e0` modelled as an AAPCS callee: at its entry the hook records r0-r3, sets r0-r3 and r12 to 0xa5a5a5a5 (buffer style) or 0 (operand style) and returns to LR, so MOVS r0,#1 and POP.W at `0x63b263f4`/`0x63b263f6` run as original code. Each case returns to the sentinel with r0 = 1, SP and r4-r11 equal to their entry values, exactly one logger call with (`0x63f74036`, r6, r5, r4) and all four destinations unchanged. Three cases with byte +0xc1 = 1 stop at `0x6376464c` with the expected four arguments. Eight copy cases shift the memcpy sources by 0..3 bytes: r0 alone with a word-aligned r1, and r0 and r2 together. r1 stays word-aligned because it is the LDM.W base at `0x63b267c4`. Five override cases combine byte +0x73 values 0x01, 0xfe, 0xff with zero and nonzero override pointers. Nine `+0x69` cases use 0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x0c, 0x0f and 0xf5. Four send-condition cases use getter words 0x400000 and 0xffffffff (stop at `0x6376472c` with r0 = sp+4, r1 = 4 and bytes 16 00 01 20 at r0, where 0x20 is the top byte of r1 = 0x20000400) and 0x3fffff and 0xffbfffff (return 0, no call).

Grades. RESTART and Release are SPEC_READY: every path runs as original code to the return sentinel or to the tail-call boundary `0x6393ff0c`, with no code after it. idt_SetAF_sync is DECOMPILED. Every branch of the validator and the setter runs as original code. The code after the trace call (`0x63b263cc`) and after the send call (`0x63b26846`) is shared code that the trace-clear and no-send cases replay, the rule E0776 applies to the FOPD continuation. The rejected-call tail (MOVS r0,#1 and POP.W at `0x63b263f4`/`0x63b263f6`) is reached only after the logger returns, and here it runs only behind the faked return. The logger is a real formatter, not the stub: it calls `0x63abea24` at `0x637645f6` and, after a length and gate test, `0x637644a4` at `0x63764622`; it is not executed here. [E0776](0776-avcam-display-sample-and-raw-geometry.md) synthesizes no logger return and grades DepthMap DECOMPILED, where the instructions after a normal logger return are read statically and first-occurrence logger execution remains open. In this batch, E1969 grades SIO DECOMPILED for post-call paths replayed only with constructed results, and E1967 grades SFR_ERR_NOTREADY DECOMPILED for a final `movs r0, #0` read statically. A repository rule that accepts a faked AAPCS return when the following code reads no result of the callee (the cases above clobber r0-r3 and r12 with two patterns, and r0 is 1 with both), or a replay of `0x637645e0` through its return, would raise idt_SetAF_sync to SPEC_READY.

## Standalone verification

From the checkout root, run the snippet with a Python that has Unicorn 2.1.4 and pass the path of the locally extracted `av-cam.bin`. It checks the image length and SHA-256 first, then runs all 82 cases and prints 79 lines: one per case, one per pair of copy cases, and a final line.

```sh
python - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn import arm_const as a

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, BUF, SENT = 0x635c6000, 0x10000000, 0x20000000, 0x30000000
REGS = [getattr(a, "UC_ARM_REG_R%d" % i) for i in range(13)]
SAVED = [0x5a5a0000 | i for i in range(4, 12)]   # r4..r11 at entry
SIZE = (len(data) + 0xfff) & ~0xfff
# LDM/STM bases in the idt setter; ARMv7 faults on an unaligned LDM/STM base, Unicorn does not
LDM = {0x63b267c4: a.UC_ARM_REG_R7, 0x63b267cc: a.UC_ARM_REG_R6,
       0x63b26808: a.UC_ARM_REG_R3, 0x63b2680e: a.UC_ARM_REG_R5}


def run(entry, args, code, stops, writable, init=(), limit=2000, fake=(), clobber=0, calls=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, SIZE)                      # private copy of the image
    vm.mem_write(BASE, data)
    for page, n in ((STACK, 0x10000), (BUF, 0x10000), (SENT, 0x1000)):
        vm.mem_map(page, n)
    for addr, blob in init:                     # constructed state
        vm.mem_write(addr, blob)
    for reg, val in zip(REGS[4:12], SAVED):
        vm.reg_write(reg, val)
    for reg, val in zip(REGS, args):
        vm.reg_write(reg, val)
    sp0 = STACK + 0x8000
    vm.reg_write(a.UC_ARM_REG_SP, sp0)
    vm.reg_write(a.UC_ARM_REG_LR, SENT | 1)
    seen, writes = [], []

    def on_code(m, pc, n, _):
        if pc in fake:                          # faked AAPCS return, labelled cases only
            calls.append((pc,) + tuple(m.reg_read(x) for x in REGS[:4]))
            for x in REGS[:4] + [REGS[12]]:
                m.reg_write(x, clobber)
            m.reg_write(a.UC_ARM_REG_PC, m.reg_read(a.UC_ARM_REG_LR))
            return
        if pc == SENT or pc in stops:
            seen.append(pc)
            m.emu_stop()
            return
        assert any(lo <= pc < hi for lo, hi in code), hex(pc)
        if pc in LDM:
            assert m.reg_read(LDM[pc]) & 3 == 0, ("unaligned LDM/STM base", hex(pc))

    def on_write(m, acc, addr, n, val, _):
        if STACK <= addr < STACK + 0x10000:
            return
        assert any(lo <= addr and addr + n <= hi for lo, hi in writable), (hex(addr), n)
        writes.append(addr)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.emu_start(entry | 1, 0, count=limit)
    assert len(seen) == 1, "no stop within limit"
    r = [vm.reg_read(x) for x in REGS[:4]]
    return seen[0], r, vm, sp0


# RESTART: leaf 0x639d48e8 maps r0 to a name pointer
code = [(0x639d48e8, 0x639d4902)]
names = {0: 0x63f49592, 1: 0x63f495a3}
for r0 in (0, 1, 2, 3, 0x100, 0x101, 0x7fffffff, 0x80000000, 0xffffffff):
    pc, r, vm, sp0 = run(0x639d48e8, (r0, 0x1111, 0x2222, 0x3333), code, (), ())
    assert pc == SENT and r[0] == names.get(r0, 0x63ea9778), (hex(r0), hex(r[0]))
    assert r[1:] == [0x1111, 0x2222, 0x3333] and vm.reg_read(a.UC_ARM_REG_SP) == sp0
    print("RESTART r0=%#x -> %#x %s" % (r0, r[0], bytes(vm.mem_read(r[0], 16)).split(b"\0")[0].decode()))

# Release: 0x6377e780 gate byte at [0x645aba54]+0xa (image word 0x64040240)
code = [(0x6377e780, 0x6377e7a8), (0x63cd6814, 0x63cd6818)]
assert unpack("<I", data[0x645aba54 - BASE:][:4])[0] == 0x64040240
for gate in (0x00, 0x01, 0x02, 0x03, 0xfe, 0xff):
    for ident in (0, 7, 0xffffffff):
        init = [(0x6404024a, bytes([gate])), (BUF, pack("<I", ident))]
        pc, r, vm, sp0 = run(0x6377e780, (0xa5a5a5a5, BUF, 0x2222), code, (0x6393ff0c,), (), init)
        sp = vm.reg_read(a.UC_ARM_REG_SP)
        lr = vm.reg_read(a.UC_ARM_REG_LR)
        if gate & 1:
            assert pc == 0x6393ff0c and r[0] == 0x63ef2798 and r[1] == ident
            assert sp == sp0 and lr == SENT | 1
        else:
            assert pc == SENT and r[0] == 0xa5a5a5a5 and r[1] == BUF and sp == sp0
        print("Release gate=%#04x id=%#x -> stop %#x r0=%#x r1=%#x" % (gate, ident, pc, r[0], r[1]))

# idt_SetAF_sync: validator 0x63b26394, setter 0x63b267a0
CFG = 0x64439f1e                     # word at 0x645a713c in the image
assert unpack("<I", data[0x645a713c - BASE:][:4])[0] == CFG
D140, FLAG, D16, D6, GET = 0x643cd938, 0x6449a959, 0x643cd880, 0x6449a95e, 0x643d12bc
P140, P16, P6 = 0x643cd8a4, 0x643cdafc, 0x643cd87c   # override pointer words
code = [(0x63b26394, 0x63b263fa), (0x63b267a0, 0x63b2686e), (0x63ab8098, 0x63ab8300),
        (0x63db250e, 0x63db2512), (0x63b3c410, 0x63b3c418)]
STOPS = (0x6376464c, 0x637645e0, 0x6376472c)
WR = [(D140, D140 + 0x140), (FLAG, FLAG + 1), (D16, D16 + 16), (D6, D6 + 6)]
src = bytes((i * 7 + 1) & 0xff for i in range(0x200))
ovr = bytes((i * 13 + 5) & 0xff for i in range(0x200))
# inputs repeat src every 0x200 bytes; override blocks repeat ovr every 0x200 bytes
A0, A1, A2, O0, O1, O2 = BUF, BUF + 0x400, BUF + 0x600, BUF + 0x800, BUF + 0xc00, BUF + 0xe00


def idt(r0, r1, r2, trace=0, c73=0, c69=0, get=0, ptrs=(0, 0, 0), fake=(), clobber=0, calls=None):
    init = [(BUF, src * 0x20), (O0, ovr * 4), (D140, b"\xcc" * 0x140), (FLAG, b"\xcc"),
            (D16, b"\xcc" * 16), (D6, b"\xcc" * 6), (CFG + 0xc1, bytes([trace])),
            (CFG + 0x73, bytes([c73])), (CFG + 0x69, bytes([c69])), (GET, pack("<I", get)),
            (P140, pack("<I", ptrs[0])), (P16, pack("<I", ptrs[1])), (P6, pack("<I", ptrs[2]))]
    stops = tuple(x for x in STOPS if x not in fake)
    pc, r, vm, sp0 = run(0x63b26394, (r0, r1, r2), code, stops, WR, init, fake=fake, clobber=clobber, calls=calls)
    m = lambda x, n: bytes(vm.mem_read(x, n))
    return pc, r, vm, sp0, m


# validator truth table, trace gate clear: 8 nonzero-pattern combinations x 2 operand styles
for style in ((A0, A1, A2), (1, 0x80000000, 0xffffffff)):
    for k in range(8):
        r0, r1, r2 = [v if k >> i & 1 else 0 for i, v in enumerate(style)]
        ok = bool(r0) and (bool(r1) != bool(r2))
        if ok and style[0] == 1:
            continue                              # setter needs readable buffers
        pc, r, vm, sp0, m = idt(r0, r1, r2)
        if ok:
            assert pc == SENT and r[0] == 0
        else:
            assert pc == 0x637645e0 and r == [0x63f74036, int(bool(r0)), int(bool(r1)), int(bool(r2))]
            assert m(D140, 0x140) == b"\xcc" * 0x140 and m(FLAG, 1) == b"\xcc"
            assert m(D16, 16) == b"\xcc" * 16 and m(D6, 6) == b"\xcc" * 6
        print("idt k=%d style=%#x -> stop %#x r0..r3=%s" % (k, style[0], pc, [hex(x) for x in r]))

# FAKED logger return (labelled assumption, not firmware behavior): 0x637645e0 is modelled as an
# AAPCS callee that clobbers r0-r3 and r12 and returns to LR, so the rejected-call tail
# MOVS r0,#1 at 0x63b263f4 and POP.W at 0x63b263f6 runs as original code
for style, clobber in (((A0, A1, A2), 0xa5a5a5a5), ((1, 0x80000000, 0xffffffff), 0)):
    for k in range(8):
        r0, r1, r2 = [v if k >> i & 1 else 0 for i, v in enumerate(style)]
        if bool(r0) and (bool(r1) != bool(r2)):
            continue
        calls = []
        pc, r, vm, sp0, m = idt(r0, r1, r2, fake=(0x637645e0,), clobber=clobber, calls=calls)
        assert calls == [(0x637645e0, 0x63f74036, int(bool(r0)), int(bool(r1)), int(bool(r2)))]
        assert pc == SENT and r[0] == 1 and vm.reg_read(a.UC_ARM_REG_SP) == sp0
        assert [vm.reg_read(x) for x in REGS[4:12]] == SAVED
        assert m(D140, 0x140) == b"\xcc" * 0x140 and m(FLAG, 1) == b"\xcc"
        assert m(D16, 16) == b"\xcc" * 16 and m(D6, 6) == b"\xcc" * 6
        print("idt faked logger return k=%d style=%#x clobber=%#x -> r0=%#x, SP and r4-r11 restored"
              % (k, style[0], clobber, r[0]))

# trace gate set: trace call (1, 0x8a, r6, r4 + (r5 << 4)) precedes validation
for r0, r1, r2 in ((A0, A1, 0), (A0, A1, A2), (0, 0, A2)):
    pc, r, vm, sp0, m = idt(r0, r1, r2, trace=1)
    assert pc == 0x6376464c and r == [1, 0x8a, int(bool(r0)), int(bool(r2)) + (int(bool(r1)) << 4)]
    print("idt trace (%d,%d,%d) -> %s" % (bool(r0), bool(r1), bool(r2), [hex(x) for x in r]))

# setter body: copies, override block, send condition and +0x69 bits
# memcpy sources r0 and r2 take shifts 0..3; r1 stays word-aligned (LDM.W base at 0x63b267c4)
for sh in (0, 1, 2, 3):
    pc, r, vm, sp0, m = idt(A0 + sh, A1, 0)
    assert pc == SENT and r[0] == 0
    assert m(D140, 0x140) == src[sh:sh + 0x140] and m(FLAG, 1) == b"\x01"
    assert m(D16, 16) == src[:16] and m(D6, 6) == b"\xcc" * 6
    pc, r, vm, sp0, m = idt(A0 + sh, 0, A2 + sh)
    assert pc == SENT and r[0] == 0 and m(D140, 0x140) == src[sh:sh + 0x140]
    assert m(D16, 16) == b"\xcc" * 16 and m(D6, 6) == src[sh:sh + 6]
    print("idt copy shift=%d ok" % sh)
for c73, ptrs in ((1, (O0, O1, O2)), (1, (0, 0, 0)), (1, (O0, 0, O2)), (0xfe, (O0, O1, O2)), (0xff, (0, O1, 0))):
    pc, r, vm, sp0, m = idt(A0, A1, 0, c73=c73, ptrs=ptrs)
    on = c73 & 1
    assert pc == SENT and r[0] == 0
    assert m(D140, 0x140) == (ovr[:0x140] if on and ptrs[0] else src[:0x140])
    assert m(D16, 16) == (ovr[:16] if on and ptrs[1] else src[:16])
    assert m(D6, 6) == (ovr[:6] if on and ptrs[2] else b"\xcc" * 6)
    print("idt override c73=%#x ptrs=%s ok" % (c73, [hex(x) for x in ptrs]))
for c69 in (0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x0c, 0x0f, 0xf5):
    pc, r, vm, sp0, m = idt(A0, A1, 0, c69=c69)
    out = bytearray(src[:0x140])
    if c69 & 2:
        out[0xb] = c69 & 1
    if c69 & 8:
        out[0x3c:0x40] = pack("<I", c69 & 4)
    assert pc == SENT and r[0] == 0 and m(D140, 0x140) == bytes(out)
    print("idt c69=%#04x -> byte+0xb=%#x word+0x3c=%#x" % (c69, out[0xb], unpack("<I", out[0x3c:0x40])[0]))
for get in (0x400000, 0xffffffff, 0x3fffff, 0xffbfffff):
    pc, r, vm, sp0, m = idt(A0, A1, 0, get=get)
    if get & 0x400000:
        sp = vm.reg_read(a.UC_ARM_REG_SP)
        assert pc == 0x6376472c and r[0] == sp + 4 and r[1] == 4
        # sp+7 is the top byte of the setter's r1, saved by PUSH at 0x63b267a0
        assert m(sp + 4, 4) == b"\x16\x00\x01" + bytes([A1 >> 24])
        print("idt get=%#x -> stop %#x, bytes at r0: %s" % (get, pc, m(sp + 4, 4).hex()))
    else:
        assert pc == SENT and r[0] == 0
        print("idt get=%#x -> stop %#x" % (get, pc))
print("all cases passed")
PYTHON
```

## Receipts

- Command: `python -I replay.py <av-cam.bin>` (Python with Unicorn 2.1.4) with the snippet above saved as `replay.py` (SHA-256 `40cb1f4cb592a649d6ee0ba585199683661e83f230d0913d438a84c287d59025`, the snippet plus its trailing newline), run twice.
- Both runs exit 0 and print 79 lines ending in "all cases passed".
- stdout SHA-256 of both runs: `0c3dabe4b0f99ef30a8cb817108f2586b37b6e04e3abb864dfdad527e9693d51` (identical).

## Assumptions

- The external entries `0x6393ff0c` (print helper), `0x637645e0` (logger), `0x6376464c` (trace) and `0x6376472c` (send) are boundaries. Their bodies are not part of this contract and are not executed.
- In the twelve faked-return cases, `0x637645e0` is assumed to follow the AAPCS: it preserves r4-r11 and SP and returns to LR. That return is constructed for the replay, not observed firmware behavior.
- The code after the trace and send calls is taken from static disassembly: in the validator, the trace call returns to `0x63b263cc`, the same validation sequence every trace-clear case replays (r4..r6 are callee-saved under the AAPCS); in the setter, the send call returns to `0x63b26846`, the `+0x69` block replayed in the no-send cases.
- Gate bytes, override pointers, the getter word and input buffers are constructed state written into a private copy of the image. Their run-time values on a camera are not observed.

## Not established

- What the RESTART 0/1 value means and who owns the `+0x48` field the callers pass (LDR.W sb,[r7,#0x48] at `0x63658b50` and LDR.W r8,[r5,#0x48] at `0x639e0520`, moved to r0 at `0x63658b5a` and `0x639e0526`).
- What the Release object is, what its first word identifies, what sets bit 0 of the byte at `0x6404024a` at run time, and where the print output goes.
- The field layouts of the 0x140-, 16- and 6-byte idt structures, the meaning of byte `0x6449a959`, of the override pointers and of the getter word `0x643d12bc`, the receiver of the 0x16 message sent through `0x6376472c` and the meaning of its fourth byte, and the readers of the destination buffers.
- Whether the logger `0x637645e0` returns to the validator on the camera, so the rejected-call return value 1 rests on static disassembly and on the faked return.
- Behavior of the four external helpers, and any camera-side effect.
