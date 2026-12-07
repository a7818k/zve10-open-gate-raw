# E2731 - DISCARDCTRL decision function, with ACTSENS_R_I sensor rows as supporting cases

Date: 2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. Input is the extracted ORIL image `nflasha3/av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Instructions were decoded with capstone from function entries and executed with Unicorn 2.1.4. The Phase 0 SQLite index (`avcam_map.sqlite`, local build, not committed) was a lead for string sites, function starts and call edges. Every address below can be re-decoded with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

One shard 9R tag that was LOCATED, plus supporting cases for a second. [E1933](1933-avcam-9r-jpeg-ctrl-iml-tags.md) located DISCARDCTRL (function 0x636791e0); the shard note's trailing "E1924" suffix does not match the current E1924, which is about photographic settings. On main, [E2169](2169-avcam-motion-sample-matrices-and-signed-report-operands.md) already grades ACTSENS_R_I DECOMPILED from the same direct entries 0x63a615f0/0x63a616f0 and the same stop at 0x63a6137c. This record adds no grade and no shard change for ACTSENS_R_I; its 48 ACTSENS_R_I cases are supporting evidence for E2169. The table follows the E0776 grading as applied in [E1969](1969-avcam-glee-reg-pnlevf-sio-tag-replay.md): SPEC_READY when every path of the tag's code runs as original code with no synthesized callee return or constructed callee result, DECOMPILED when all paths are decompiled but some path ends at a callee that is neither replayed nor an accepted logger stop. The standalone replay below runs 90 bounded cases. No callee return or result is synthesized anywhere in it: every callee that runs is original code, and the only stops are the trace-transport entry 0x63a6137c and the store to address 0 inside the zero-divisor path.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| DISCARDCTRL | Decision function 0x636791e0 (both report paths, both arithmetic paths, every return), with its callees run as original code: singleton getter 0x639d3d68 (guard-set path), 0x63c15e4a, typed logger 0x63d5ad58 to its two suppression returns in 0x639d3e04, 0x63ac4100 and 0x63d5a8f8 with the helpers they reach (code windows listed in the script) | 42 | SPEC_READY |
| ACTSENS_R_I | Both string functions, accel 0x63a615f0 and gyro 0x63a616f0, every path; the flag-set path ends at the call to 0x63a6137c, which formats the text into an OSAL message and sends it | 48 | DECOMPILED by E2169 (unchanged here; supporting cases) |

## String-site and caller scans

Method: (a) 4-byte-aligned words equal to the string address in the whole file; (b) PIC pairs, i.e. a 16-bit `ADD Rd, PC` whose preceding PC-relative LDR (16-bit or LDR.W, searched back up to 1,100 bytes for the same Rd) loads the string address minus (ADD address + 4); (c) MOVW/MOVT pairs forming the address. Caller scans: decode of 32-bit BL, BLX, B.W and B<cond>.W encodings at every halfword of the code region 0x635c6000..0x63dd6000, 4-byte words at any byte alignment equal to the Thumb pointer (absolute or base-relative) in the whole file, and the PIC-pair and MOVW/MOVT scans for the Thumb pointer.

- DISCARDCTRL, two strings. 0x63eb1cdd ("[DISCARDCTRL]there is no yc pin"): one PIC pair, LDR r3 at 0x63679214 (literal 0x636792f4 = 0x00838ac3) and ADD r3,pc at 0x63679216. 0x63eb1cfd ("[DISCARDCTRL]discard by samplingrate and framerate is not supported"): one PIC pair, LDR r3 at 0x6367924a (literal 0x636792fc = 0x00838aad) and ADD r3,pc at 0x6367924c. No aligned data word and no MOVW/MOVT pair for either. This corrects E1933 and the earlier shard text, which said the first string has no literal load. Callers of 0x636791e0: the BL at 0x6367a942 is the only branch found; no data word, PIC pair or MOVW/MOVT pair forms 0x636791e1.
- ACTSENS_R_I, two strings. 0x63f5efa1 ("[ACTSENS_R_I]: %s %d accel x[%06d],y[%06d],z[%06d]"): one PIC pair, LDR r3 at 0x63a616a2 and ADD r3,pc at 0x63a616aa. 0x63f5efd4 ("[ACTSENS_R_I]: %s %d gyro x[%06d],y[%06d],z[%06d]"): one PIC pair, LDR r3 at 0x63a6178a and ADD r3,pc at 0x63a61792. No aligned data word and no MOVW/MOVT pair for either. Callers: the BL at 0x63a60c72 is the only branch found to 0x63a615f0 and the BL at 0x635d37b2 the only one to 0x63a616f0; no branch targets the Phase 0 starts 0x63a615f2 or 0x63a616f2, and no data word, PIC pair or MOVW/MOVT pair forms either Thumb pointer. Callers of 0x63a6137c: the branch and data-word scans (PIC and MOVW/MOVT not run for this pointer) find only the BLs at 0x63a616b2 and 0x63a6179a.

## DISCARDCTRL

Entry 0x636791e0 (PUSH.W {r4-r8,sb,lr}); r6 = r0 (MOV at 0x636791e4), the object. Field names below are offsets in that object; the object must be word aligned for its LDRD loads, and the replay keeps it aligned.

- LDRB r0,[r0,#4] at 0x636791e6, CMP/BEQ at 0x636791ea/0x636791ec: byte +4 zero returns 0 at once (0x636792ea).
- LDRD r0,r1,[r6,#8] at 0x636791ee and ORRS.W at 0x636791f2: if u64 A = +8 is zero (BNE at 0x636791f6 not taken), the "no yc pin" report follows. BL 0x639d3d68 at 0x636791f8 gives r4; LDR r3,[r6] at 0x636791fc, LDR r0,[r3] at 0x63679200 and BL 0x63c15e4a at 0x63679202 (`ldr r0,[r0,#4]; bx lr`) read the u32 at +4 of the object two pointers away from +0; SXTB at 0x63679218 stores its signed low byte at [sp,#4]. [sp] = 1 (0x63679208), [sp,#8] = 0x63eb1cb6 "enc/sfmc_enc_input_yc_discard_ctrl.cpp" (LDR/ADD 0x6367920a/0x6367920c), [sp,#0xc] = 0x54 (MOVS 0x63679210), [sp,#0x10] = format 0x63eb1cdd (STR at 0x63679252 after B at 0x6367921c). r0 = r4, r1 = 0x57, r2 = 0, r3 = 6 (0x63679254..0x6367925a), BL 0x63d5ad58 at 0x6367925c, then B 0x636792e8 at 0x63679260: MOVS r0,#0 and return.
- A nonzero: LDR r2,[r6,#0x20] at 0x6367921e (u32 D) and LDRD r4,r5,[r6,#0x30] at 0x63679220 (u64 F). D == 1 (CMP/BEQ 0x63679224/0x63679226) goes to 0x6367927e. Otherwise F nonzero (ORRS.W 0x63679228, BEQ 0x6367922c not taken) gives the "not supported" report with the same sequence: BL 0x639d3d68 at 0x6367922e, BL 0x63c15e4a at 0x63679238, file LDR/ADD 0x63679240/0x63679242, line 0x59 (MOVS 0x63679246), format LDR/ADD 0x6367924a/0x6367924c, SXTB 0x6367924e, joining 0x63679252; return 0.
- D != 1 and F zero (0x63679262): ADDS.W/ADC.W at 0x6367926a/0x6367926e form A - 1 (64-bit), MOVS r3,#0 at 0x63679272 makes the divisor the zero-extended D, BL 0x63ac4100 at 0x63679274, ORRS.W r1,r2,r3 at 0x63679278 tests r2:r3. Nonzero (BNE 0x6367927c) returns 1 (0x636792e4); zero falls to 0x6367927e, where F is zero, so BEQ at 0x63679282 returns 0. Across the replayed cases r0:r1 and r2:r3 after 0x63ac4100 equal the 64-bit unsigned quotient and remainder, so this path returns ((A - 1) mod D) != 0.
- D == 0 on that path: 0x63ac4100 finds r2 and r3 zero (CBNZ at 0x63ac4100/0x63ac4102) and branches B.W at 0x63ac4112 to 0x63c01df4, whose BL at 0x63c01df6 reaches MOVS r3,#0 / STRB r3,[r3] at 0x63c01de4/0x63c01de6, a byte store to address 0. The replay stops on that store. 0x63c01de4 (MOVS r3,#0; STRB r3,[r3]) has no return instruction and falls into 0x63c01de8 (PUSH {r3,lr}; BL 0x63c01de4 at 0x63c01dea), so this path never returns to 0x636791e0.
- D == 1 (0x6367927e): F zero returns 0. Otherwise LDR r0,[r6,#0x28] at 0x63679286 and r1 = low word of F (MOV at 0x63679284) go to BL 0x63d5a8f8 at 0x63679288; r7 = result (0x6367929a). 0x63d5a8f8 returns 0 when either input is zero (CBZ at 0x63d5a8fe/0x63d5a900), else divides the first input by the result of the subtraction loop 0x63d5a8de (BL at 0x63d5a902) with BL 0x635d9b28 at 0x63d5a90a and multiplies by the second (MULS at 0x63d5a90e); the replayed values equal lcm(a, b) mod 2^32. Then BL 0x63ac4100 at 0x6367929c divides r7 (zero-extended) by u64 E = +0x28 (LDRD at 0x6367928e), the quotient times (u64 B = +0x10, minus 1; LDRD 0x636792a0, ADDS.W/ADC.W 0x636792a4/0x636792a8) gives X (low 64 bits, 0x636792ac..0x636792be); BL 0x63ac4100 at 0x636792c2 divides r7 by F (LDRD at 0x636792b8), and that quotient times u64 C = +0x18 (LDR at 0x636792c6/0x636792c8, MUL/MLA/UMULL 0x636792ca..0x636792d4) gives Y. CMP/SBCS.W at 0x636792d6/0x636792d8 and ITE HS at 0x636792dc return 0 when X >= Y (unsigned) and 1 when X < Y. E zero reaches the same store to address 0 through 0x63ac4100.

Logger path. 0x639d3d68 forms 0x64386fac (LDR/ADD at 0x639d3d6a/0x639d3d6e), tests bit 0 of that word (LDR at 0x639d3d72, TST.W at 0x639d3d74) and, when set, branches (BNE 0x639d3d78) to 0x639d3d96, which returns 0x6438569c (LDR/ADD 0x639d3d96/0x639d3d98). The bit-clear path calls 0x639d3ba4 and 0x63ab27c4 and is not replayed; the replay sets the bit. 0x63d5ad58 copies its stack arguments and calls 0x639d3e04 (BL at 0x63d5ad78), then returns (0x63d5ad7c/0x63d5ad7e). 0x639d3e04 returns through 0x639d3f24 when the byte at r0+0x1908 is nonzero (ADD.W at 0x639d3e08, LDRB.W at 0x639d3e12, CMP/BNE at 0x639d3e20/0x639d3e22) or, when it is zero, when the byte at r0 + (r2 + 0x300) * 8 + 4 is zero (0x639d3e24..0x639d3e30; r2 = 0 here, so r0+0x1804). E0776 ran the SFD methods to return through the same +0x1908 suppression branch. The rest of 0x639d3e04, the formatting and output, is not replayed; the replay sees the report as the arguments at 0x63d5ad58.

Replay (42 cases): byte +4 zero (2 runs) returns 0 with no logger entry; 6 report runs (each report under three logger states: +0x1908 set with category low byte 0xf9, the same with 0x7f, and +0x1908 clear with byte +0x1804 clear) give exactly one logger entry with (0x6438569c, 0x57, 0, 6) and stack (1, sign-extended category, 0x63eb1cb6, line, format) and return 0; 7 runs with D != 1 and F zero return ((A - 1) mod D) != 0, including A = 2^32, A = 2^32 + 1, A = 2^64 - 1 and D = 0xffffffff; one run with D = 0 stops at the store to address 0; 26 runs with D == 1 (F zero, 24 seeded combinations of E, F, B, C including E and F with a zero low word, and E zero) match the model above, with both results 0 and 1 seen and E zero stopping at the store to address 0. Domain note: the source-file string names an encoder-input module (sfmc enc input yc discard ctrl), so this function belongs with the movie encoder; the tag stays in shard 9R.

## ACTSENS_R_I (supporting cases; graded DECOMPILED by E2169)

Accel entry 0x63a615f0: LDR r3 at 0x63a615f0 (literal 0x63a616bc = 0x0093e298) precedes the PUSH at 0x63a615f2 (the Phase 0 start), and ADD r3,pc at 0x63a615f4 gives the block base 0x6439f890. Gyro entry 0x63a616f0: LDR r3 at 0x63a616f0 (literal 0x63a617a4 = 0x0093e198), PUSH at 0x63a616f2, ADD r3,pc at 0x63a616f4 gives the same base 0x6439f890.

- Both read the same three little-endian u16 values from block bytes +0x91/+0x92, +0x93/+0x94, +0x95/+0x96 (LDRB.W and ORR.W at 0x63a615f8..0x63a6161c and 0x63a616f8..0x63a6171e).
- Accel masks each value with 0xfff0 (AND.W at 0x63a61624, 0x63a6162c, 0x63a61634). Row i (i = 0, 1, 2) is the low 16 bits of v0*k[3i] + v1*k[3i+1] + v2*k[3i+2] with signed coefficient bytes k = block +0xb4..+0xbc (LDRSB.W from 0x63a61618); STRH at 0x63a6164c, 0x63a61666 and 0x63a61682 store rows 0, 1, 2 at r0+0, r0+2, r0+4.
- Gyro uses the unmasked values and coefficients +0xbd..+0xc5 (LDRSB.W from 0x63a61718); STRH at 0x63a61734, 0x63a6174e, 0x63a6176a.
- Flag byte +0xc7 (LDRB.W at 0x63a61684 and 0x63a6176c): accel tests bit 0 (TST.W at 0x63a61688, BEQ 0x63a6168c), gyro bit 1 (TST.W at 0x63a61770, BEQ 0x63a61774). Clear: MOVS r0,#0 and return (0x63a616b6..0x63a616ba, 0x63a6179e..0x63a617a2). Set: r0 = 0x197 (MOVW at 0x63a61692 / 0x63a6177a), r1 = 0, r2 = 4, r3 = the format (LDR/ADD above), [sp] = function-name string 0x63f5ef87 "api_get_acc_act_sens_rsrc" (LDR/ADD 0x63a6168e/0x63a61698) or 0x63f5f006 "api_get_gyro_act_sens_rsrc" (LDR/ADD 0x63a61776/0x63a61780), [sp,#4] = 0x374 (MOV.W at 0x63a6169c) or 0x3b6 (MOVW at 0x63a61784), and [sp,#8], [sp,#0xc], [sp,#0x10] = rows 0, 1, 2 sign-extended (SXTH at 0x63a616a8, 0x63a616ac, 0x63a61690 and 0x63a61790, 0x63a61794, 0x63a61778); BL 0x63a6137c at 0x63a616b2 / 0x63a6179a. The instruction after each BL is the same MOVS r0,#0 that the flag-clear path reaches, so the continuation is replayed without a callee return.

The callee 0x63a6137c calls 0x635dd4ac (BL at 0x63a6139a) with r0 = 0x008f0139, r1 = sp+0x20, r2 = 0x9a; on a zero result it fills a header in the returned buffer (stores at 0x63a613ae..0x63a613c0), calls BLX 0x63ab877c at 0x63a613c4 and BL 0x635dd420 at 0x63a613ce, formats the text into buffer+0x14 through 0x63abea24 (BL at 0x63a613e4, r1 = 0x81), then either calls 0x635dd4c8 (BL at 0x63a613f0, negative length) or caps the length at 0x80, appends byte 0x0a, and calls 0x635dd3e8 (BL at 0x63a61410). The E1969 SIO report strings name 0x635dd4ac, 0x635dd3e8 and 0x635dd4c8 osal_valloc_msg, osal_snd_msg and osal_free_msg. [E1904](1904-avcam-setting-dispatch-boundaries.md) does not treat the record posters 0x63d403e0/0x63d4040c, which post through 0x6393f640 using 0x635dd4ac and 0x635dd3e8, as logger stops; the same reasoning applies to 0x63a6137c. The flag-set path therefore ends at an unreplayed callee, which agrees with the DECOMPILED grade E2169 already gives the tag; these cases do not change it. Replaying 0x63a6137c to its return as original code, which needs the OSAL message service behind 0x635dd4ac and 0x635dd3e8, would be needed to raise it to SPEC_READY.

Replay (48 cases): for each entry, 6 value sets (one fixed set 0x000f, 0x8001, 0xffff that shows the accel mask and 16-bit wrap, five seeded) with seeded signed coefficients, each under flag values 0, the tag's own bit, the other bit, and 0xff. The three stored halfwords equal the model in every run, the two bytes after them stay untouched, reads stay inside block +0x91..+0xc7, the other function's flag bit has no effect, and the call to 0x63a6137c occurs exactly when the own bit is set, with the register and stack arguments listed above.

### Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 image and a Python with Unicorn 2.1.4. The script maps only the original code pages listed per tag, constructed private state, a stack and a return sentinel, and asserts that every fetch, read and write stays inside the listed windows; it does not modify the image.

```sh
python -I - path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, STOP = 0x635c6000, 0x10000000, 0x0e000000, 0x0f000000
OBJ, CHAIN, OUT = 0x20000000, 0x20001000, 0x20002000   # private constructed state (word aligned)
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
M32, M64 = (1 << 32) - 1, (1 << 64) - 1
cases = 0

def cstr(va):
    o = va - BASE
    return data[o:data.index(b"\0", o)].decode()

def run(entry, regs, code, rd=(), wr=(), mem=None, stops=(), watch=()):
    """Bounded run of original code; returns (end, r0, offers, vm)."""
    global cases
    cases += 1
    mem = mem or {}
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = set()
    for lo, hi in list(code) + list(rd) + list(wr) + [(a, a + 2) for a in stops]:
        pages.update(range(lo & ~0xfff, (hi + 0xfff) & ~0xfff, 0x1000))
    for p in sorted(pages):
        vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
        if BASE <= p < BASE + len(data):
            vm.mem_write(p, data[p - BASE:p - BASE + 0x1000])
    for a, b in mem.items():
        vm.mem_write(a, b)
    vm.mem_map(STACK, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for reg, val in zip(R, regs):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x1800)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    inside = lambda a, n, rs: any(lo <= a and a + n <= hi for lo, hi in rs)
    stk = [(STACK, STACK + 0x2000)]
    offers, end = [], []

    def on_code(m, pc, n, _):
        if pc in stops:
            sp = vm.reg_read(UC_ARM_REG_SP)
            end.append(("stop", pc) + tuple(vm.reg_read(r) for r in R)
                       + unpack_from("<5I", bytes(vm.mem_read(sp, 20))))
            vm.reg_write(UC_ARM_REG_PC, STOP | 1)
            return
        assert inside(pc, n, code), ("fetch", hex(pc))
        if pc in watch:
            sp = vm.reg_read(UC_ARM_REG_SP)
            offers.append((pc,) + tuple(vm.reg_read(r) for r in R)
                          + unpack_from("<5I", bytes(vm.mem_read(sp, 20))))

    def on_read(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, code) or inside(a, n, rd), ("read", hex(a), n, hex(vm.reg_read(UC_ARM_REG_PC)))

    def on_write(m, k, a, n, v, _):
        if a == 0 and vm.reg_read(UC_ARM_REG_PC) == 0x63c01de6:
            end.append(("trap", 0x63c01de6))     # original STRB to address 0
            return
        assert inside(a, n, stk) or inside(a, n, wr), ("write", hex(a), n)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    try:
        vm.emu_start(entry | 1, 0, count=20000)
    except u.UcError as err:
        assert err.errno in (u.UC_ERR_FETCH_UNMAPPED, u.UC_ERR_WRITE_UNMAPPED), err
    pc = vm.reg_read(UC_ARM_REG_PC)
    if end:
        assert (end[0][0] == "stop" and pc == STOP) or (end[0][0] == "trap" and pc == 0x63c01de6), hex(pc)
        return end[0], None, offers, vm
    assert pc == SENT, hex(pc)                  # normal return to the synthetic caller
    return ("ret",), vm.reg_read(UC_ARM_REG_R0), offers, vm

# ---------------- DISCARDCTRL: 0x636791e0 ----------------
FN = 0x636791e0
GUARD, SINGLE = 0x64386fac, 0x6438569c     # PIC values formed at 0x639d3d6e and 0x639d3d98
LOGGER, TYPED = 0x63d5ad58, 0x639d3e04
DCODE = [(0x636791e0, 0x63679300),          # decision function and its literal pool
         (0x639d3d68, 0x639d3d7a), (0x639d3d96, 0x639d3db4),   # singleton getter, guard-set path + pool
         (0x63c15e4a, 0x63c15e4e),          # ldr r0,[r0,#4]; bx lr
         (0x63d5ad58, 0x63d5ad80),          # typed-logger wrapper
         (0x639d3e04, 0x639d3e42), (0x639d3f24, 0x639d3f2c),   # logger suppression checks and return
         (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194), (0x63ac4510, 0x63ac4858),  # 64-bit divide
         (0x63d5a8de, 0x63d5a918),          # gcd loop and its caller 0x63d5a8f8
         (0x635d9b28, 0x635d9d9e),          # 32-bit unsigned divide and modulo helpers
         (0x63c01de4, 0x63c01dfa)]          # zero-divisor path
NO_PIN, NOT_SUP, SRC = 0x63eb1cdd, 0x63eb1cfd, 0x63eb1cb6
assert cstr(NO_PIN) == "[DISCARDCTRL]there is no yc pin"
assert cstr(NOT_SUP) == "[DISCARDCTRL]discard by samplingrate and framerate is not supported"
assert cstr(SRC) == "enc/sfmc_enc_input_yc_discard_ctrl.cpp"

def discard(en, A, B, C, D, E, F, cat=0x1234_56f9, gate=1, chan=1):
    obj = pack("<IB3xQQQI4xQQ", CHAIN, en, A, B, C, D, E, F)
    assert len(obj) == 0x38
    mem = {OBJ: obj, CHAIN: pack("<II", CHAIN + 8, 0) + pack("<II", 0, cat),
           GUARD: pack("<I", 1), SINGLE + 0x1908: bytes([gate]), SINGLE + 0x1804: bytes([chan])}
    rd = [(OBJ, OBJ + 0x38), (CHAIN, CHAIN + 0x10), (GUARD, GUARD + 4),
          (SINGLE + 0x1908, SINGLE + 0x1909), (SINGLE + 0x1804, SINGLE + 0x1805)]
    return run(FN, (OBJ, 0, 0, 0), DCODE, rd=rd, mem=mem, watch=(LOGGER,))

def lcm32(a, b):
    if a == 0 or b == 0:
        return 0
    x, y = a, b
    while x != y:
        x, y = (x - y, y) if x > y else (x, y - x)
    return (a // x) * b & M32

def model(en, A, B, C, D, E, F):
    if en & 0xff == 0:
        return 0, None
    if A == 0:
        return 0, (NO_PIN, 0x54)
    if D != 1:
        if F:
            return 0, (NOT_SUP, 0x59)
        if D == 0:
            return "trap", None
        return (1 if ((A - 1) & M64) % D else 0), None
    if F == 0:
        return 0, None
    l = lcm32(E & M32, F & M32)
    if E == 0:
        return "trap", None
    X = (l // E) * ((B - 1) & M64) & M64
    Y = (l // F) * C & M64
    return (1 if X < Y else 0), None

def check(*f, **kw):
    end, r0, offers, vm = discard(*f, **kw)
    want, log = model(*f)
    if want == "trap":
        assert end == ("trap", 0x63c01de6) and not offers, (f, end)
        return "trap"
    assert end == ("ret",) and r0 == want, (f, end, r0, want)
    if log is None:
        assert offers == []
    else:
        fmt, line = log
        cat = kw.get("cat", 0x123456f9) & 0xff
        cat = cat - 256 if cat & 0x80 else cat
        assert offers == [(LOGGER, SINGLE, 0x57, 0, 6, 1, cat & M32, SRC, line, fmt)], offers
    return r0

r = [check(0, 0, 0, 0, 0, 0, 0), check(0, 5, 2, 3, 4, 6, 7)]
assert r == [0, 0]
print("DISCARDCTRL enable byte +4 zero: 2 runs return 0 with no call")
for kw in ({}, {"cat": 0x7f}, {"gate": 0, "chan": 0}):
    assert check(1, 0, 9, 9, 3, 9, 9, **kw) == 0
    assert check(0xff, 1, 0, 0, 2, 0, 5, **kw) == 0
print("DISCARDCTRL reports: 6 runs, u64 +8 zero -> 'no yc pin' line 0x54; +0x20 != 1 and u64 +0x30 nonzero -> "
      "'not supported' line 0x59; logger(singleton, 0x57, 0, 6, 1, sxtb category, file, line, format); return 0")
vals = [(1, 3, 0), (7, 3, 0), (8, 3, 1), (1 << 32, 5, 0), ((1 << 32) + 1, 5, 1), (M64, 2, 0), (2, 0xffffffff, 1)]
for A, D, want in vals:
    assert check(1, A, 0, 0, D, 0, 0) == want
print("DISCARDCTRL +0x20 != 1, u64 +0x30 zero: 7 runs return ((u64 +8) - 1) mod (u32 +0x20) != 0")
assert check(1, 7, 0, 0, 0, 0, 0) == "trap"
print("DISCARDCTRL +0x20 == 0 with u64 +0x30 zero: divide helper reaches the STRB to address 0 at 0x63c01de6")
assert check(1, 1, 5, 5, 1, 30, 0) == 0
rng = Random(2114)
seen = set()
for i in range(24):
    E = rng.choice([24, 25, 30, 48, 50, 60, 120, 1 << 33, 7])
    F = rng.choice([24, 25, 30, 48, 50, 60, 120, 1 << 32, 1000])
    B = rng.choice([0, 1, 2, 3, 100, 1 << 40])
    C = rng.choice([0, 1, 2, 3, 100, 1 << 40])
    seen.add(check(1, 1, B, C, 1, E, F))
assert seen == {0, 1}
assert check(1, 1, 2, 2, 1, 0, 30) == "trap"
print("DISCARDCTRL +0x20 == 1: 26 runs match lcm/quotient comparison model, E zero traps")

# ---------------- ACTSENS_R_I: 0x63a615f0 (accel), 0x63a616f0 (gyro) ----------------
SENS = 0x6439f890                           # PIC value formed at 0x63a615f4 and 0x63a616f4
TRANSPORT = 0x63a6137c
ACODE = [(0x63a615f0, 0x63a616c8), (0x63a616f0, 0x63a617b0)]
FMT_A, FMT_G, NAME_A, NAME_G = 0x63f5efa1, 0x63f5efd4, 0x63f5ef87, 0x63f5f006
assert cstr(FMT_A) == "[ACTSENS_R_I]: %s %d accel x[%06d],y[%06d],z[%06d]"
assert cstr(FMT_G) == "[ACTSENS_R_I]: %s %d gyro x[%06d],y[%06d],z[%06d]"
assert cstr(NAME_A) == "api_get_acc_act_sens_rsrc" and cstr(NAME_G) == "api_get_gyro_act_sens_rsrc"

def sens(entry, raw, coef_a, coef_g, flag):
    blk = bytearray(0x100)
    blk[0x91:0x97] = pack("<3H", *raw)
    blk[0xb4:0xbd] = pack("<9b", *coef_a)
    blk[0xbd:0xc6] = pack("<9b", *coef_g)
    blk[0xc7] = flag
    mem = {SENS + 0x91: bytes(blk[0x91:0xc8]), OUT: b"\xcc" * 8}
    end, r0, offers, vm = run(entry, (OUT, 0, 0, 0), ACODE, rd=[(SENS + 0x91, SENS + 0xc8)],
                              wr=[(OUT, OUT + 6)], mem=mem, stops=(TRANSPORT,))
    return end, r0, unpack_from("<3H", bytes(vm.mem_read(OUT, 6))), bytes(vm.mem_read(OUT + 6, 2))

def smodel(raw, coef, mask):
    v = [x & mask for x in raw]
    return tuple(sum(v[j] * coef[3 * i + j] for j in range(3)) & 0xffff for i in range(3))

sx = lambda h: (h - 0x10000 if h & 0x8000 else h) & M32
rng = Random(14)
n = 0
for entry, bit, base_off, mask, fmt, name, line in ((0x63a615f0, 1, 0, 0xfff0, FMT_A, NAME_A, 0x374),
                                                    (0x63a616f0, 2, 9, 0xffff, FMT_G, NAME_G, 0x3b6)):
    for trial in range(6):
        raw = [rng.randrange(0x10000) for _ in range(3)] if trial else [0x000f, 0x8001, 0xffff]
        ca = [rng.randrange(-128, 128) for _ in range(9)]
        cg = [rng.randrange(-128, 128) for _ in range(9)]
        for flag in (0, bit, 3 - bit, 0xff):
            end, r0, out, rest = sens(entry, raw, ca, cg, flag)
            want = smodel(raw, cg if base_off else ca, mask)
            assert out == want and rest == b"\xcc\xcc", (out, want)
            if flag & bit:
                assert end == ("stop", TRANSPORT, 0x197, 0, 4, fmt, name, line) + tuple(sx(h) for h in want), end
            else:
                assert end == ("ret",) and r0 == 0
            n += 1
print("ACTSENS_R_I: %d runs, three u16 rows of masked raw x signed coefficients stored at r0+0/+2/+4;" % n)
print("  accel masks raw with 0xfff0 and uses bytes +0xb4..+0xbc, gyro uses raw unmasked and +0xbd..+0xc5;")
print("  flag +0xc7 bit0/bit1 set -> stop at 0x63a6137c(0x197, 0, 4, format, name, line, x, y, z), clear -> return 0")
print("cases", cases)
PYTHON
```

## Receipts

Two runs of the script (saved as a file, SHA-256 `0c271e75ac50558fdc7e4e518c3ed6a0414af623e086eac902c6641fff63241a` for the snippet plus its trailing newline) with the same image exited 0 and produced identical stdout, SHA-256 `ae9a86b21efab97b960f6a247b5ab24a640294a492ba03dc9b1b3eaee7b608b2`:

```text
DISCARDCTRL enable byte +4 zero: 2 runs return 0 with no call
DISCARDCTRL reports: 6 runs, u64 +8 zero -> 'no yc pin' line 0x54; +0x20 != 1 and u64 +0x30 nonzero -> 'not supported' line 0x59; logger(singleton, 0x57, 0, 6, 1, sxtb category, file, line, format); return 0
DISCARDCTRL +0x20 != 1, u64 +0x30 zero: 7 runs return ((u64 +8) - 1) mod (u32 +0x20) != 0
DISCARDCTRL +0x20 == 0 with u64 +0x30 zero: divide helper reaches the STRB to address 0 at 0x63c01de6
DISCARDCTRL +0x20 == 1: 26 runs match lcm/quotient comparison model, E zero traps
ACTSENS_R_I: 48 runs, three u16 rows of masked raw x signed coefficients stored at r0+0/+2/+4;
  accel masks raw with 0xfff0 and uses bytes +0xb4..+0xbc, gyro uses raw unmasked and +0xbd..+0xc5;
  flag +0xc7 bit0/bit1 set -> stop at 0x63a6137c(0x197, 0, 4, format, name, line, x, y, z), clear -> return 0
cases 90
```

## Assumptions

- Object fields, the pointer chain to the category word, the singleton guard word 0x64386fac, the suppression bytes 0x6438569c+0x1908 and +0x1804, the sensor block bytes 0x6439f890+0x91..+0xc7 and the output buffers are constructed fixtures. They drive the original branches; they are not observed camera state.
- The logger 0x63d5ad58 runs as original code only up to the suppression returns in 0x639d3e04. A report is recorded as the register and stack arguments at the entry of 0x63d5ad58.
- The models in the script (64-bit modulo, lcm modulo 2^32, quotient products modulo 2^64, signed 3x3 row sums modulo 2^16) are checks against the replayed original code, not replacements for it.
- The store to address 0 at 0x63c01de6 is treated as the end of the zero-divisor path. Unicorn faults there because page 0 is not mapped.

## Not established

- What the DISCARDCTRL object is, what the fields +4, +8, +0x10, +0x18, +0x20, +0x28 and +0x30 mean (the report text suggests sampling rate and frame rate), what a return of 1 or 0 causes in the caller 0x6367a858 (BL at 0x6367a942), and what a store to address 0 does on the camera.
- The output of the typed logger 0x639d3e04 when neither suppression byte stops it, and the singleton construction behind 0x639d3ba4.
- What the ACTSENS_R_I block at 0x6439f890 holds, why both functions read the same raw bytes +0x91..+0x96, what 0x197, 4, 0x374 and 0x3b6 mean, what the callers at 0x63a60c72 and 0x635d37b2 do with the three rows, and what receives the message posted through 0x635dd3e8.
- No camera behavior was observed.
