# E2702 - Panorama completion callbacks replayed from entry to return

2026-11-29. Three S2A tags that [E1809](1809-avcam-panorama-callback-results.md) located (`seqSRotateCallBack`, `seqStitchCallBack`, `seqClippingDecCallback`). Input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Offline analysis only: no camera, USB or network. Tools: Unicorn 2.1.4 for the replay, capstone (Thumb mode) and `tools.research.bl_disasm` for the static reading. Every cited instruction was decoded from the entry of its callback (entries identified by E1809) or wrapper.

E1809 replayed each callback in three separate slices (stores, set-up of the second call, post-call branch), each stopping at a service wrapper entry, the logger entry or the zero-result target. It never executed the wrapper code, MOVS r0,#0 / POP at 0x638bcac6/0x638bcac8 and 0x638bcaf8/0x638bcafa, or POP 0x638bcb2c (for clipping, no code follows the logger), and it gives no reason for its LOCATED grade. [E2001](2001-avcam-panorama-callback-registration-and-consumers.md) then replayed the caller-side pointer setup and two consumers of the saved first word (see Callers below) and, inside the callbacks, the result stores up to the sns_ctx wrapper entry, the post-call branch from the MOV r1,r0 (0x638bcaba, 0x638bcaec, 0x638bcb1c) to the logger or the return, and, for rotate and stitch, the MOVS/POP after a returning logger; it kept the tags LOCATED. Neither record executed the set_flg argument set-up (0x638bcab0..0x638bcab6, 0x638bcae2..0x638bcae8, 0x638bcb12..0x638bcb18) in the same run as the stores, or any wrapper code. This record runs each callback as one continuous execution from its entry to its return, through the original code of the two av-cam service wrappers it calls.

Callees and how they are treated:

- `0x635dd27c` and `0x635dcf30` are the av-cam wrappers of the liro.ko services `sns_ctx` and `set_flg` ([E1916](1916-avcam-task-semaphore-flag-service-contract.md) section 1 table; wrapper shape in [E1906](1906-avcam-liro-task-sync-and-irq-delivery-abi.md)). Their original instructions run in this replay: GOT slot 0x645a8af8 holds 0x635c6000 in the image, the header word 0x635c6014 holds the descriptor 0x635c60b4, and the wrappers load `[0x635c60b4 + 0x16c]` (sns_ctx, slot +0x148 + 0x24) and `[0x635c60b4 + 0x9c]` (set_flg, slot +0x78 + 0x24) and BLX to it. Both slot words are zero in the image, because liro.ko fills the table at run time (E1906, E1916). The replay writes two fixture entry addresses into a private copy of the header page and treats each service as an AAPCS callee with a faked return: r0 = supplied value, r1-r3 and r12 overwritten with 0xdeadbeef, PC = LR. The supplied values are the results E1916 replayed for these services in liro.ko: `sns_ctx` 0 and 1; `set_flg` 0, -18 and -42.
- `0x638bb910` is the logger of [E0782](0782-avcam-panorama-and-image-fill-diagnostics.md). Its page is not mapped, so execution stops at its entry with the operands in r0/r1. For `seqSRotateCallBack` and `seqStitchCallBack`, tag code follows the logger call (MOVS r0,#0 and POP), so the logger is also modelled as an AAPCS callee with a faked return (r0 = 0x7fffffff, r1-r3/r12 clobbered) and the replay continues to the return. That code (0x638bcac6/0x638bcac8 and 0x638bcaf8/0x638bcafa) is also the CBZ target of the zero-result path, so it also runs without a faked logger return; it still runs only after the faked service returns. For `seqClippingDecCallback` the logger is reached by a tail branch after the frame is popped; at its entry LR is the caller's return sentinel and SP equals the entry SP, so no code of the tag follows it and no return is faked.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| seqSRotateCallBack | 15 instructions 0x638bcaa4..0x638bcac8, both CBZ outcomes, through return | 12 | DECOMPILED |
| seqStitchCallBack | 16 instructions 0x638bcad4..0x638bcafa, both CBZ outcomes, through return | 12 | DECOMPILED |
| seqClippingDecCallback | 16 instructions 0x638bcb04..0x638bcb2c, zero path through return, nonzero path to the logger tail call | 12 | DECOMPILED |

Cases per tag: two incoming argument pairs (r0,r1) = (0, 0x01020304) and (0xe0000003, 0x12345678), times sns_ctx result 0/1, times set_flg result 0, 0xffffffee (-18), 0xffffffd6 (-42). The verifier walks Thumb-2 instruction boundaries from each entry to the last instruction (a halfword whose bits 15..11 are 0b11101 or higher starts a 32-bit instruction) and asserts that the union of executed addresses equals that list, so every instruction of each callback ran.

Grade: DECOMPILED. Every instruction runs, but everything from 0x638bcab0, 0x638bcae2 and 0x638bcb12 onward runs only after the faked return of the sns_ctx service, and the only branch of each callback (CBZ at 0x638bcabc, 0x638bcaee and 0x638bcb1e) tests a constructed set_flg result. [E0776](0776-avcam-display-sample-and-raw-geometry.md) synthesizes no logger return or external callback, and no repository record accepts a constructed service result as a replay boundary; E2701, E2703 and E2704 in this batch apply the same rule. The 36 cases stay here as supporting evidence for the callback code under those labelled service results. The grade would rise if the original liro.ko service bodies ran to their returns in the same replay, or if a maintainer rule accepted the service contracts that E1916 replayed in liro.ko as boundaries.

## Callers

Seven PIC pairs build the entry pointers, each an LDR or LDR.W literal load and an ADD rX,pc with no other write to rX in between: `0x638bcaa5` at 0x638bdd1e/0x638bdd24, 0x638be2fc/0x638be302 and 0x638be63a/0x638be63e; `0x638bcad5` at 0x638bd86c/0x638bd872, 0x638bde58/0x638bde5c and 0x638bde8c/0x638bde90; `0x638bcb05` at 0x638bdbc0/0x638bdbd0. The PIC scan tested every 4-aligned word of the image as a literal for an ADD rX,pc at the address it implies, and confirmed a load of that word into the same register within 4,100 bytes before the ADD. Whole-image scans found no data word (any byte alignment), no MOVW/MOVT pair and no BL, BLX, B.W or B<cond>.W encoding that targets an entry, and no reference of any of these kinds to 0x638bcb07 (the PUSH of the clipping callback), which supports the LDR-before-PUSH entry 0x638bcb04.

E2001 already follows one site per callback: at 0x638be640 the caller stores 0x638bcaa5 at stack +8 and calls 0x63d2a99e; at 0x638bd876 it stores 0x638bcad5 at stack +16 and calls 0x63d2a9b2; 0x638bdbd2 stores 0x638bcb05 at stack +8 and the BL at 0x638bdbdc enters 0x638bd480, which invokes the clipping callback (BLX r3 at 0x638bd4aa) at the first zero record dimension. E2001 also replays the consumers of the saved first word at 0x638be672 (0x6432e5ec) and 0x638bd8b6 (0x6432e8d8). This record adds the four other PIC sites (0x638bdd1e/0x638bdd24, 0x638be2fc/0x638be302, 0x638bde58/0x638bde5c, 0x638bde8c/0x638bde90) and the whole-image negative scans above. What 0x63d2a99e, 0x63d2a9b2 and the code at the four other sites do with the pointers is not established.

## seqSRotateCallBack

Entry 0x638bcaa4 `push {r3, lr}`. LDR 0x638bcaa6 reads pool word 0x638bcacc (0x00a71b40); ADD r3,pc at 0x638bcaa8 gives 0x6432e5ec; STR at 0x638bcaaa stores the incoming r0 as a 32-bit word there. BL at 0x638bcaac calls the sns_ctx wrapper 0x635dd27c. MOV.W r1,#0x4000000 at 0x638bcab0 sets the second argument and MOVS r0,#0xe at 0x638bcab4 overwrites the sns_ctx result in r0 without reading it; BL at 0x638bcab6 calls the set_flg wrapper 0x635dcf30, so the service receives (0xe, 0x04000000). MOV r1,r0 at 0x638bcaba and CBZ r0 at 0x638bcabc: zero branches to 0x638bcac6. Nonzero: LDR 0x638bcabe (pool 0x638bcad0 = 0x0064cac4) and ADD r0,pc at 0x638bcac0 give 0x63f09588 "[seqSRotateCallBack] ercd: 0x%08x", and BL at 0x638bcac2 calls the logger with r1 = the set_flg result. Both paths end with MOVS r0,#0 at 0x638bcac6 and POP {r3, pc} at 0x638bcac8.

Replay result: in all 12 cases the only non-stack write is one 4-byte store of r0 at 0x6432e5ec (8 bytes before and 12 after keep their fill), the services are called in the order sns_ctx, set_flg with (0xe, 0x04000000), the logger is called exactly when the set_flg result is nonzero with (0x63f09588, result) and LR 0x638bcac7, and the callback returns r0 = 0 with SP and r4-r11 equal to their entry values. The receipts for sns_ctx 0 and 1 are identical for each argument pair and set_flg result.

## seqStitchCallBack

Entry 0x638bcad4 `push {r3, lr}`. LDR 0x638bcad6 (pool 0x638bcafc = 0x00a71dfc) and ADD r3,pc at 0x638bcad8 give 0x6432e8d8; STR at 0x638bcada stores r0 there and STR at 0x638bcadc stores r1 at 0x6432e8dc. BL at 0x638bcade calls 0x635dd27c (sns_ctx). MOV.W r1,#0x8000000 at 0x638bcae2 and MOVS r0,#0xe at 0x638bcae6 precede BL 0x638bcae8 to 0x635dcf30 (set_flg). MOV r1,r0 at 0x638bcaec, CBZ at 0x638bcaee to 0x638bcaf8. Nonzero: LDR 0x638bcaf0 (pool 0x638bcb00 = 0x0064cab4) and ADD r0,pc at 0x638bcaf2 give 0x63f095aa "[seqStitchCallBack] ercd: 0x%08x"; BL at 0x638bcaf4 to the logger. MOVS r0,#0 at 0x638bcaf8, POP {r3, pc} at 0x638bcafa.

Replay result: two 4-byte stores (r0 at 0x6432e8d8, r1 at 0x6432e8dc) and no other non-stack write; set_flg receives (0xe, 0x08000000); the logger receives (0x63f095aa, result) with LR 0x638bcaf9 exactly when the result is nonzero; return r0 = 0 with balanced SP and preserved r4-r11 in all 12 cases; sns_ctx 0 and 1 give identical receipts.

## seqClippingDecCallback

Entry 0x638bcb04 is an LDR before the PUSH: LDR 0x638bcb04 (pool 0x638bcb30 = 0x00a71acc), PUSH {r4, lr} at 0x638bcb06, ADD r3,pc at 0x638bcb08 gives 0x6432e5d8. STR at 0x638bcb0a stores r0 there and STR at 0x638bcb0c stores r1 at 0x6432e5dc. BL at 0x638bcb0e calls 0x635dd27c (sns_ctx). MOV.W r1,#0x2000000 at 0x638bcb12 and MOVS r0,#0xe at 0x638bcb16 precede BL 0x638bcb18 to 0x635dcf30 (set_flg). MOV r1,r0 at 0x638bcb1c, CBZ at 0x638bcb1e to 0x638bcb2c. Zero: POP {r4, pc} at 0x638bcb2c returns the zero set_flg result in r0. Nonzero: LDR 0x638bcb20 (pool 0x638bcb34 = 0x0064caa5) and ADD r0,pc at 0x638bcb22 give 0x63f095cb "[seqClippingDecCallback] ercd: 0x%08x", POP.W {r4, lr} at 0x638bcb24 restores the caller's r4 and LR, and B.W at 0x638bcb28 tail-branches to the logger.

Replay result: two 4-byte stores (r0 at 0x6432e5d8, r1 at 0x6432e5dc) and no other non-stack write; set_flg receives (0xe, 0x02000000). With a zero set_flg result (4 cases) the callback returns r0 = 0 with balanced SP and preserved r4-r11. With a nonzero result (8 cases) execution reaches 0x638bb910 with r0 = 0x63f095cb, r1 = the result, LR = the caller's return sentinel, SP = the entry SP and r4-r11 equal to their entry values; on this path the callback's return value is whatever the logger returns. sns_ctx 0 and 1 give identical receipts.

## Standalone verification

From the checkout root, supply the path of the locally extracted ILCE-6400 2.00 `av-cam.bin` and a Python with Unicorn 2.1.4: `python verify.py /path/to/av-cam.bin`. The script pins the image size and hash and maps only: the callback page 0x638bc000, the wrapper pages 0x635dc000 and 0x635dd000 and the GOT page 0x645a8000 (original bytes, read and execute), the header page 0x635c6000 (original bytes plus the two fixture slot words), one private 4 KiB data page around the result words (filled with 0xa5) and a private 4 KiB stack (SP 0x10000800, 8-byte aligned). Execution is confined to the callback window and the two wrapper windows (including their literal pools); reads are confined to those windows, the stack, the GOT word, the header word and the two slot words; writes are confined to the stack and the tag's result words. Every segment must end in exactly one unmapped instruction fetch: a fixture service entry (0x20000000 sns_ctx, 0x20000010 set_flg), the logger entry 0x638bb910, or the return sentinel 0x10001000. At most 64 instructions run per segment and 8 segments per case. Alignment matches what ARMv7 requires: the only multiple-register transfers are PUSH/POP on the 8-byte aligned SP, there is no LDRD/STRD, and every word load and store uses a 4-byte aligned address.

### verify.py

```python
"""E2702: replay the three panorama completion callbacks from entry to return."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
)

BASE, SIZE = 0x635C6000, 16674456
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RETURN = 0x10000000, 0x10001000          # private stack page; LR sentinel (unmapped)
SNS_SVC, SET_SVC = 0x20000000, 0x20000010       # fixture service entries (unmapped)
LOGGER = 0x638BB910                              # logger of E0782 (page left unmapped)
GOT_SLOT, HDR_DESC = 0x645A8AF8, 0x635C6014      # GOT -> ORIL header; header+0x14 -> descriptor
DESC = 0x635C60B4
SLOT_SET, SLOT_SNS = DESC + 0x9C, DESC + 0x16C   # set_flg / sns_ctx slots (zero in the image)
WRAP_SET, WRAP_SNS = (0x635DCF30, 0x635DCF4C), (0x635DD27C, 0x635DD298)
CALLEE_SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
                UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)
# tag, entry, end of code+pool, result address, saved words, set_flg mask,
# format, BL/B.W to logger, tail call, last instruction
ROWS = (
    ("seqSRotateCallBack", 0x638BCAA4, 0x638BCAD4, 0x6432E5EC, 1, 0x04000000,
     0x63F09588, 0x638BCAC2, False, 0x638BCAC8),
    ("seqStitchCallBack", 0x638BCAD4, 0x638BCB04, 0x6432E8D8, 2, 0x08000000,
     0x63F095AA, 0x638BCAF4, False, 0x638BCAFA),
    ("seqClippingDecCallback", 0x638BCB04, 0x638BCB38, 0x6432E5D8, 2, 0x02000000,
     0x63F095CB, 0x638BCB28, True, 0x638BCB2C),
)


def instruction_starts(image, start, last):
    """Thumb-2 instruction boundaries from a known entry (32-bit if hw[15:11] >= 0b11101)."""
    starts, pc = [], start
    while pc <= last:
        starts.append(pc)
        hw = int.from_bytes(image[pc - BASE:pc - BASE + 2], "little")
        pc += 4 if hw >> 11 >= 0b11101 else 2
    expect(starts[-1], last, "boundary walk ends on the last instruction")
    return starts


def expect(actual, expected, what):
    if actual != expected:
        raise AssertionError((what, actual, expected))


def run(image, row, args, sns_ret, set_ret):
    tag, entry, end, result, words, mask, fmt, log_site, tail, _ = row
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code = [(entry, end), WRAP_SET, WRAP_SNS]
    for page in sorted({entry & ~4095, WRAP_SET[0] & ~4095, WRAP_SNS[0] & ~4095, GOT_SLOT & ~4095}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page - BASE:page - BASE + 4096])
    # Header page: original bytes; the two service slots hold fixture entries,
    # because liro.ko fills the descriptor at run time (E1906, E1916).
    vm.mem_map(BASE, 4096, u.UC_PROT_READ)
    vm.mem_write(BASE, image[:4096])
    expect((image[SLOT_SET - BASE:SLOT_SET - BASE + 4], image[SLOT_SNS - BASE:SLOT_SNS - BASE + 4]),
           (bytes(4), bytes(4)), "slots zero in image")
    vm.mem_write(SLOT_SET, pack("<I", SET_SVC | 1))
    vm.mem_write(SLOT_SNS, pack("<I", SNS_SVC | 1))
    vm.mem_map(result & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(result - 8, b"\xa5" * 24)
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    sp0 = STACK + 0x800
    for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
        vm.reg_write(reg, value)
    for i, reg in enumerate(CALLEE_SAVED):
        vm.reg_write(reg, 0x4A000000 + i)
    vm.reg_write(UC_ARM_REG_SP, sp0)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    readable = code + [(STACK, STACK + 4096), (GOT_SLOT, GOT_SLOT + 4), (HDR_DESC, HDR_DESC + 4),
                       (SLOT_SET, SLOT_SET + 4), (SLOT_SNS, SLOT_SNS + 4)]
    writable = [(STACK, STACK + 4096), (result, result + 4 * words)]
    stores, fault, executed = [], [], set()

    def inside(addr, n, ranges):
        return any(lo <= addr and addr + n <= hi for lo, hi in ranges)

    def on_code(machine, pc, n, _):
        if not inside(pc, n, code):
            raise AssertionError(f"execution outside windows at {pc:#x}")
        if entry <= pc < end:
            executed.add(pc)

    def on_read(machine, kind, addr, n, value, _):
        if not inside(addr, n, readable):
            raise AssertionError(f"read outside windows at {addr:#x}")

    def on_write(machine, kind, addr, n, value, _):
        if not inside(addr, n, writable):
            raise AssertionError(f"write outside windows at {addr:#x}")
        if not STACK <= addr < STACK + 4096:
            stores.append((addr, n, value & 0xFFFFFFFF))

    def on_invalid(machine, kind, addr, n, value, _):
        fault.append((kind, addr))
        return False

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, on_invalid)
    calls, pc, steps = [], entry | 1, 0
    while True:
        fault.clear()
        try:
            vm.emu_start(pc, 0, count=64)
        except u.UcError as err:
            expect(err.errno, u.UC_ERR_FETCH_UNMAPPED, "stop kind")
        expect(len(fault), 1, "one boundary per segment")
        expect(fault[0][0], u.UC_MEM_FETCH_UNMAPPED, "boundary is a fetch")
        stop = fault[0][1]
        r = [vm.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR, UC_ARM_REG_SP)]
        steps += 1
        if stop == RETURN:
            break
        name = {SNS_SVC: "sns_ctx", SET_SVC: "set_flg", LOGGER: "logger"}[stop]
        calls.append({"callee": name, "r0": hex(r[0]), "r1": hex(r[1]), "lr": hex(r[2]),
                      "sp_delta": r[3] - sp0})
        if name == "logger" and tail:
            # B.W tail call: the callback has already returned its frame.
            expect((r[2], r[3]), (RETURN | 1, sp0), "tail call leaves caller LR and SP")
            expect([vm.reg_read(x) for x in CALLEE_SAVED],
                   [0x4A000000 + i for i in range(8)], "callee-saved registers restored")
            return {"stop": "logger tail call", "calls": calls, "stores": stores, "vm": vm,
                    "executed": executed}
        # Faked AAPCS return: r0 = supplied value, r1-r3/r12 clobbered, PC = LR.
        ret = {"sns_ctx": sns_ret, "set_flg": set_ret, "logger": 0x7FFFFFFF}[name]
        vm.reg_write(UC_ARM_REG_R0, ret)
        for reg in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12):
            vm.reg_write(reg, 0xDEADBEEF)
        pc = r[2]
        expect(steps < 8, True, "bounded segments")
    expect(vm.reg_read(UC_ARM_REG_SP), sp0, "balanced stack at return")
    expect([vm.reg_read(x) for x in CALLEE_SAVED], [0x4A000000 + i for i in range(8)],
           "callee-saved registers preserved")
    return {"stop": "return", "r0": hex(vm.reg_read(UC_ARM_REG_R0)), "calls": calls,
            "stores": stores, "vm": vm, "executed": executed}


def verify(image):
    expect(len(image), SIZE, "size")
    expect(sha256(image).hexdigest(), DIGEST, "digest")
    expect(image[GOT_SLOT - BASE:GOT_SLOT - BASE + 4], pack("<I", BASE), "GOT slot")
    expect(image[HDR_DESC - BASE:HDR_DESC - BASE + 4], pack("<I", DESC), "header +0x14")
    out = []
    for row in ROWS:
        tag, entry, end, result, words, mask, fmt, log_site, tail, last = row
        covered, by_sns = set(), {}
        expect(image[fmt - BASE:].split(b"\0", 1)[0], f"[{tag}] ercd: 0x%08x".encode(), "format")
        cases = []
        for args in ((0, 0x01020304), (0xE0000003, 0x12345678)):
            for sns_ret in (0, 1):
                for set_ret in (0, 0xFFFFFFEE, 0xFFFFFFD6):   # E_OK, -18, -42 (E1916)
                    res = run(image, row, args, sns_ret, set_ret)
                    vm = res.pop("vm")
                    covered |= res.pop("executed")
                    expect(res["stores"], [(result + 4 * i, 4, args[i]) for i in range(words)], "stores")
                    expect(bytes(vm.mem_read(result - 8, 24)),
                           b"\xa5" * 8 + pack(f"<{words}I", *args[:words]) + b"\xa5" * (16 - 4 * words),
                           "neighbours untouched")
                    names = [c["callee"] for c in res["calls"]]
                    want = ["sns_ctx", "set_flg"] + (["logger"] if set_ret else [])
                    expect(names, want, "call order")
                    expect((res["calls"][1]["r0"], res["calls"][1]["r1"]), ("0xe", hex(mask)), "set_flg args")
                    if set_ret:
                        log = res["calls"][2]
                        expect((log["r0"], log["r1"]), (hex(fmt), hex(set_ret)), "logger args")
                        if not tail:
                            expect(log["lr"], hex((log_site + 4) | 1), "logger returns into callback")
                    if res["stop"] == "return":
                        expect(res["r0"], "0x0", "callback result")
                    else:
                        expect((tail, set_ret != 0), (True, True), "tail call only for nonzero ercd")
                    key = (args, set_ret)
                    view = json.dumps([res.get("r0"), res["stop"], res["calls"], res["stores"]])
                    expect(by_sns.setdefault(key, view), view, "sns_ctx result has no effect")
                    cases.append({"args": [hex(a) for a in args], "sns_ctx": sns_ret,
                                  "set_flg": hex(set_ret), "stop": res["stop"],
                                  "r0": res.get("r0"), "calls": res["calls"],
                                  "stores": [[hex(a), n, hex(v)] for a, n, v in res["stores"]]})
        starts = instruction_starts(image, entry, last)
        expect(sorted(covered), starts, "every instruction of the callback executed")
        out.append({"tag": tag, "entry": hex(entry), "instructions_covered": len(starts),
                    "cases": cases})
    return {"image_sha256": DIGEST, "cases": sum(len(t["cases"]) for t in out), "tags": out}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=1))
```

## Receipts

Two runs of `python -I verify.py <av-cam.bin>` with the venv Python (Unicorn 2.1.4) produced byte-identical stdout, SHA-256 `11179f9c2b04a932ecdd213eecf80c16f13cb6b1bcbf092a0695b5b510fbdb3f` for both runs (36 cases; `instructions_covered` 15, 16, 16).

## Assumptions

- The callback entries 0x638bcaa4, 0x638bcad4 and 0x638bcb04 are the ones E1809 identified; the seven PIC pairs in the Callers section build exactly these addresses with the Thumb bit.
- Each service and the logger behave as AAPCS callees: they return to LR and preserve r4-r11 and SP. The faked service results are limited to the values E1916 replayed (sns_ctx 0/1, set_flg 0/-18/-42); the callback tests only zero versus nonzero (CBZ), so any other nonzero result would take the replayed nonzero path.
- The fixture slot words stand for the run-time values liro.ko writes into the descriptor; their numeric values have no meaning beyond marking the boundary.

## Not established

What 0x63d2a99e, 0x63d2a9b2 and the code at the four PIC sites not followed by E2001 do with the entry pointers, who finally calls the rotate and stitch callbacks with which r0/r1 values, and the run-time callers of 0x638bd480; what reads the words at 0x6432e5d8/0x6432e5dc and 0x6432e8dc, and what else reads 0x6432e5ec and 0x6432e8d8 beyond the E2001 consumers; which event flag object ID 0xe is and which tasks wait on bits 0x02000000, 0x04000000 and 0x08000000; why sns_ctx is called when its result is discarded; the logger body and the value it returns on the clipping nonzero path; any rendering or stitch effect. The roles suggested by the tag names (rotation, stitch, clipping completion) are not proven by this replay.
