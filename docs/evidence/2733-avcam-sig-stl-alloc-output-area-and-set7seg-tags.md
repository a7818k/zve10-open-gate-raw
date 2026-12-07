# E2733 - SIG_STL position words, allocOutputArea ring placement and set7seg console usage

Date: 2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. Input is the extracted ORIL image `nflasha3/av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Instructions were decoded with capstone from function entries and executed with Unicorn 2.1.4. The Phase 0 SQLite index (`avcam_map.sqlite`, local build, not committed; E0759) was a lead for string sites and call edges. Every address below can be re-decoded with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

Three tags of shard 9R were LOCATED by the shard notes on main only; no evidence record on main cites their strings or functions (text search of `docs/evidence` for the tag names SIG_STL, allocOutputArea and set7seg, the three string addresses and the three function entries). The table follows the E0776 and E1969 grading: SPEC_READY when every path of the tag's code runs as original code without a synthesized callee return, DECOMPILED when all paths are decompiled and some are replayed only with constructed boundary returns. E0776 states that the repository does not synthesize logger returns, so code that follows a real logger call and is reached only through such a return keeps a tag at DECOMPILED (the DepthMap precedent in E0776).

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| SIG_STL | Function 0x63762348 (sole string site), its callee 0x63cd07e4 and the runtime divide routines: 21 output words, the logger stop and the zero-divisor stop | 262 inputs, 390 runs | DECOMPILED |
| allocOutputArea | Function 0x638bb9c8 (sole string site) and its callee 0x63d2b0cc: argument checks, rounding, logger stop, three placement forms and the 20-byte ring header | 182 inputs, 259 runs | DECOMPILED |
| area | set7seg console handler 0x636d6850 (sole string site): usage path through the stub logger, and the argc 4 path through the mode parser 0x636d62c0, 0x63aba128, 0x63abb2d4 and dispatcher 0x636d75cc | 237 inputs, 468 runs | DECOMPILED |

## String-site scans

Method for every tag: (a) the whole file was searched for the 4-byte little-endian string address at every byte offset; (b) PIC pairs: every PC-relative LDR (16-bit LDR literal and LDR.W literal, decoded at every halfword of the code region 0x635c6000..0x63dd6000) whose next ADD Rd,PC with the same Rd within 40 bytes forms the string address. Caller scans: 32-bit BL, BLX, B.W and B<cond>.W encodings decoded at every halfword of the code region, and the whole file searched at every byte offset for the Thumb entry address.

- SIG_STL, string 0x63eead4f ("FW: Error  : [SIG_STL] next_pos < in_pos"): one pair, LDR r0 at 0x6376241e (literal 0x63762544) and ADD r0,pc at 0x63762422; no data word. The image holds four more strings containing SIG_STL, without brackets and not part of this tag: 0x63f20cec "YC: SIG_STL0 Offset %08x", 0x63f20d05 "YC: SIG_STL1 Offset %08x", 0x63f20eb2 and 0x63f20edd ("YC: SIG_STL_0/_1 Offset ... %08x") (whole-file byte search). Entry 0x63762348: one caller found, BL at 0x63cd141a; no data word equals 0x63762349.
- allocOutputArea, string 0x63f08de3 ("[allocOutputArea] Size over!: data[0x%08x] ram[0x%08x]: %s:%d"): one pair, LDR r0 at 0x638bba16 (literal 0x638bbad0) and ADD r0,pc at 0x638bba1e; no data word. A wider window scan also reported ADD r3,pc at 0x638bb6fa; decoded from 0x638bb6f8, that LDR reads literal 0x638bb700 and resolves to 0x6432da10, so it is a scanner false positive. Entry 0x638bb9c8: two callers found, BL at 0x638bdb06 and BL at 0x638bdca2; no data word equals 0x638bb9c9.
- area, string 0x63ecf6ca ("disp_set7seg [lt] [area] [c]"): one pair, LDR r0 at 0x636d6880 (literal 0x636d68a8) and ADD r0,pc at 0x636d6882; no data word. Entry 0x636d6850: no branch encoding targets 0x636d6850 or 0x636d6852; the only data word equal to 0x636d6851 (or 0x636d6853) is at 0x6452039c, the handler word of the console table entry 0x64520394..0x6452039c (name 0x63ecf715 "set7seg", help 0x63ecf710 "disp_set7seg").

## SIG_STL

Entry 0x63762348 (PUSH.W {r4-r11,lr}) follows `pop {r4,pc}` at 0x63762340, a nop and the literal at 0x63762344. Inputs are r0-r3 and the stack words at entry SP+0x00 (LDR r6,[sp,#0x60] at 0x63762354), +0x08 (LDR r1,[sp,#0x68] at 0x637623f8), +0x0c (LDR.W lr,[sp,#0x6c] at 0x63762356), +0x14 (low byte, LDRB.W r5,[sp,#0x74] at 0x63762350) and +0x18 (LDR r4,[sp,#0x78] at 0x6376235a); the frame below the entry SP is 0x24 (PUSH.W of nine registers) + 0x3c (SUB at 0x6376234c) = 0x60. The decoded body loads no other stack argument. Call these w0, w2, w3, b and P. P is the output pointer: the function writes the 21 words P+0x00..P+0x50 and returns the value of P+0x50 in r0. Arithmetic is modulo 2^32.

- Setup 0x6376234e..0x637623bc. If r0 == 5, let e = (w0 != 0) and r6 = 1: r3 != 0 with e gives r8 = ((w0 + r1) >> 1) - 1, sl = 1, fp = (w0 >> 1) - 1, ip = w0 (0x6376237c, 0x637623a4); r3 != 0 without e gives r8 = (r1 >> 1) - 1, sl = 1, fp = ip = 0 (0x6376238e); r3 == 0 with e gives r8 = sl = 0, fp = (w0 >> 1) - 1, ip = w0 (0x637623a0); r3 == 0 without e gives r8 = sl = fp = ip = 0 (0x63762372). Any other r0 sets r3, r5, r6, r8, sl, fp and ip to 0 (0x637623b0).
- 0x637623be..0x637623ee: q = (ip + r3 + r1) >> 1, x = q - 1, y = r2 + 6, z = r2 - 1. The two compute paths at 0x637623d8 and 0x637623e8 give the same stack words because ip = r3 = 0 whenever r0 != 5.
- 0x637623f0..0x63762432 compare w3 and w2 as signed words. w3 >= 0x4000 (BGE at 0x637623f6) or w3 == w2 (CBNZ at 0x63762404) gives flag 0 and t = 0. w3 > w2 gives flag 1 and t = fp + (w3 - w2) / 2 rounded toward zero (0x6376240a..0x6376241a). Otherwise the BLE at 0x63762408 reaches the string site and BL 0x6393ff0c at 0x63762424 with r0 = 0x63eead4f; no output word has been stored at that point. After that call 0x63762428..0x6376242c reload the 0 saved at SP+0xc into ip, which gives flag 0 and t = 0.
- 0x63762436..0x63762496: b != 0 calls 0x63cd07e4 with (x, y, 0x31, 4) at 0x6376244e and (x, y, 0x30, 4) at 0x63762462 and sets r0 = 1 and the constant pair 0x13/4; b == 0 calls it with (x, y, 0x3e, 6) at 0x6376247e and (x, y, 0x30, 4) at 0x63762492 and sets r0 = 0 and 0x20/6.
- Callee 0x63cd07e4(x, y, d, k) stores two words through its two stack arguments. With n = x + 1: n > d gives (n - d, y - k); otherwise 0x635d9d84 and 0x635d9b28 divide d by n, and remainder 0 gives (0, y - k - d/n + 1), any other remainder (n - rem, y - k - d/n). n == 0 makes 0x635d9d84 branch to 0x635d9d7a, which sets r0 = -1 and branches (B.W at 0x635d9d80) to 0x63c01dee. Its d == 0 path 0x63cd07f4..0x63cd07fe is not reachable from 0x63762348, which passes d = 0x31, 0x30 or 0x3e.
- Stores 0x637624aa..0x6376252a: P+0x00 = x<<16 + y, +0x04 = 0, +0x08 = x<<16 + z, +0x0c = 0, +0x10 = x<<16 + z, +0x14 and +0x18 = first<<16 + second of the two callee results, +0x1c = 0x00130004 or 0x00200006, +0x20 = sl<<16 + e, +0x24 = r8<<16 + fp, +0x28 = r6, +0x2c = 2q, +0x30 = z<<16 + 4, +0x34 = 0x00040004, +0x38 = 0x00080007, +0x3c = z<<16 + 2, +0x40 = 0x00020002, +0x44 = 0x00080005, +0x48 = t, +0x4c = 0x00040000, +0x50 = flag<<16 + r0. POP.W at 0x6376252e returns.

Replay: 262 inputs (96 structured over r0, r3, w0, b and both comparison signs, 6 edge inputs, 160 drawn from a fixed-seed generator). Without any constructed result, 119 return and all 21 words and r0 equal the model above, 128 stop at 0x6393ff0c with r0 = 0x63eead4f and P untouched, and 15 stop at 0x63c01dee with r0 = 0xffffffff. Each of the 128 logger inputs is run again with a constructed return from 0x6393ff0c (r0 = 0x77, labelled assumption); 8 of those runs stop at 0x63c01dee and the other 120 return the model words. Coverage: all 198 instructions of 0x63762348..0x63762538 ran; 0x63762428, 0x6376242a and 0x6376242c ran only after the constructed logger return.

Grade: DECOMPILED. The three instructions after the logger call are reached only through a logger return, and 0x6393ff0c is not replayed here: it first clears a 0x81-byte stack buffer (BLX 0x63ab877c at 0x6393ff1e with r0 = sp, r1 = 0, r2 = 0x81), passes the buffer, its size 0x81, the format and its arguments to 0x63abea24 (BL at 0x6393ff2c), and calls 0x6393f794 (BL at 0x6393ff46) only when 0x63abea24 returns >= 0 (CMP/BLT 0x6393ff6a at 0x6393ff30/0x6393ff32). An exploratory full-image run, not part of the receipts, reached BL 0x635dd4ac at 0x6393f7ae inside 0x6393f794. An original-code replay of 0x6393ff0c through return, or a repository rule accepting that return, would raise the grade.

## allocOutputArea

Entry 0x638bb9c8 (PUSH.W {r4-r11,lr}) follows `bx lr` at 0x638bb9be and the literals 0x638bb9c0..0x638bb9c7. Inputs: r0 = object O, r1 = value v, r2 = output pointer A, r3 = output pointer B and stack word 0 = output pointer C. O is read at +0x00, +0x04, +0x08, +0x0c, +0x14, +0x18, +0x1c and +0x20; +0x10 is not read. Unsigned arithmetic modulo 2^32 unless stated.

- O, A, B or C equal to 0 returns 1 (CMP/BEQ 0x638bb9d8..0x638bb9e6 to 0x638bbabc).
- BL 0x63d2b0cc at 0x638bb9ec with (SP+0x14, v, O+0x20 word). 0x63d2b0cc stores 0 and returns 1 when that word is 0, so 0x638bb9c8 returns 1 with no output store (BNE at 0x638bb9f4). Otherwise it stores al = ((v - 1 + O[0x20]) / O[0x20]) * O[0x20] through 0x635d9b28 and returns 0.
- ip = al + O[0x14], s = ip + O[0x1c], ram = O[4] - O[0]. If s > ram as signed words (BLE at 0x638bba10 not taken), BL 0x638bb910 at 0x638bba26 receives r0 = 0x63f08de3, r1 = s, r2 = ram, r3 = 0x63f08e21 ("still_csl_ring_buff.cpp") and stack word 0x1b8; ip is saved at SP+8 (0x638bba20) and reloaded at 0x638bba2a after the call. No output word has been stored at that point.
- Placement, unsigned. O[8] > O[0xc] (0x638bba32): s > O[8] - O[0xc] gives zero, else form B. Otherwise, with r2 = O[4] - O[0xc] and r0 = O[8] - O[0]: ip > r2 and O[0x14] > r2 returns 0x20 with no output store (0x638bbac8); ip > r2 and O[0x1c] + al > r0 gives zero; ip > r2 otherwise gives form C; ip <= r2 and s <= r2 gives form B; ip <= r2, s > r2 and O[0x1c] > r0 (CMP at 0x638bba48) gives zero, else form B.
- Form B (0x638bba70): A[0] = O[0xc], B[0] = O[0xc] + 0x14, B[1] = O[0x18], C[0] = O[0xc] + O[0x14], C[1] = v. Form C (0x638bba5c): the same except C[0] = O[0]. Zero (0x638bba88): A[0], B[0], B[1], C[0] and C[1] = 0.
- 0x638bba94: if A[0] != 0, the bytes 0x52 0x42 0x48 0x44 ("RBHD") are stored at A[0]+0..3, C[0] and C[1] at +4 and +8 (LDM.W at 0x638bbaa8, STM.W at 0x638bbaae), 0 at +0xc and B[1] at +0x10. Every placement outcome returns 0.

Replay: 182 inputs (55 structured objects and values, 3 targeted placement inputs, 4 null-pointer inputs, 120 from the fixed-seed generator). Without any constructed result, all inputs that do not log return the model value with the model output words and ring header, and 77 stop at 0x638bb910 with the listed arguments and A, B, C untouched; those 77 run again with a constructed return from 0x638bb910 (r0 = 0x77, labelled assumption) and match the model. Final outcomes over all 182 inputs, the 77 logger inputs counted after their constructed return: return 1 (32), return 0x20 (12), zero (17), form B with header (116), form B with A[0] = 0 and no header (2), form C with header (3). Fixtures keep C and the ring base word-aligned, as ARMv7 LDM/STM require. Coverage: all 113 instructions of 0x638bb9c8..0x638bbacc ran; 0x638bba2a ran only after the constructed logger return.

Grade: DECOMPILED. The reload at 0x638bba2a follows the logger call and is reached only through its return. 0x638bb910 passes its arguments to 0x63abea24 (BL at 0x638bb922) and was not replayed.

## area

Handler 0x636d6850 starts with CMP r0,#4 before the PUSH at 0x636d6852 and follows the literal pool ending at 0x636d684f. r0 is the argument count and r1 the argument vector.

- r0 != 4 (BNE at 0x636d6856): four calls to the logger stub 0x63c154f4 (push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr) with r0 = 0x63ecf6ca, 0x63ecf5b1 ("lt  : on/off/blink"), 0x63ecf6e7 ("area: 0-9( refer to sublcd_disp.h") and 0x63ecf6bf ("c   : char") (BLs at 0x636d6884, 0x636d688c, 0x636d6894, 0x636d689c), then r0 = -1 (0x636d68a0) and return.
- r0 == 4: BL 0x636d62c0 at 0x636d685a with argv[1]. 0x636d62c0 calls the ARM routine 0x63aba128 with "off" (0x63e9a9a4) and then "blink" (0x63ecf5be); it returns 0 for "off", 2 for "blink" and 1 for anything else. BL 0x63abb2d4 at 0x636d6866 converts argv[2] with r1 = 0 and r2 = 10. LDRB at 0x636d686c reads the first byte ch of argv[3]. BL 0x636d75cc at 0x636d6872 with (mode, number, ch), then BL 0x636d7b80 at 0x636d6878 with r0 = 0, then r0 = 0 (0x636d687c) and return.
- Dispatcher 0x636d75cc: mode 1 gives (r0, r1) = (ch, 0x20), mode 2 gives (ch, ch), mode 0 gives (0x20, 0x20). number - 1 <= 9 unsigned (CMP/BHI at 0x636d75e4/0x636d75e6) calls entry number - 1 of the word table at 0x64520418 (LDR.W at 0x636d75ec, BLX r3 at 0x636d75f2); entries 1..10 are 0x636d7599, 0x636d7565, 0x636d7531, 0x636d74fd, 0x636d74c9, 0x636d7495, 0x636d7461, 0x636d742d, 0x636d73f9 and 0x636d73c5. Number 0 and numbers above 10 return without a call. The mode-other branch (CBNZ at 0x636d75d6) is not reachable from this handler, which passes only 0, 1 or 2. The help string says "0-9", while the code calls a table entry for 1..10.

Replay: 6 argument counts other than 4 (0, 1, 3, 5, 0x104, 0xffffffff) run as original code through the stub and return -1 with the four reports in order. 231 argc 4 inputs (7 mode strings, 11 number strings, 3 characters) run 0x636d62c0, 0x63aba128, 0x63abb2d4 and 0x636d75cc as original code; without a constructed result each stops at the table entry selected by the model with the model (r0, r1), or, for numbers outside 1..10, at 0x636d7b80 with r0 = 0. The script checks the dispatch that follows from the C strtoul results of these strings ("1", "5", "10" and "11" give their value, " 7x" gives 7, "0x5" and "abc" give 0, "4294967295", "99999999999" and "-1" give 0xffffffff); it does not read the converted value directly. Its write window admits one word outside the fixtures, 0x644d30f4, which the conversion path wrote in the exploratory discovery runs. Each input runs again with constructed returns from the table entry and from 0x636d7b80 (r0 = 0x77, labelled assumption); those runs make the model calls in order and return 0. Coverage: all 34 instructions of 0x636d6850..0x636d68a4 and all 20 of 0x636d75cc..0x636d75f4 ran; 0x636d687c and 0x636d687e ran only after constructed returns.

Grade: DECOMPILED. Every argc 4 path calls 0x636d7b80, and the handler's final instructions run only after its return. In an exploratory full-image run with the image contents at 0x641b07e0, not part of the receipts, 0x636d7b80 reached BL 0x635dd4ac at 0x636d7296. Domain note: the help strings name sublcd_disp.h, a display-side header; the tag stays in shard 9R.

### Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 image and a Python with Unicorn 2.1.4. The script maps only the original pages covering the listed code and data windows, constructed private state, a stack and a return sentinel; it does not modify the image. Every fetch, read and write is checked against the listed windows, stops are listed entry addresses, and constructed returns are used only where the case says so.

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
BASE, STACK, SENT, STOP, PRIV = 0x635c6000, 0x10000000, 0x0e000000, 0x0f000000, 0x20000000
M = 0xffffffff
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
UDIV = (0x635d9b28, 0x635d9d9e)       # runtime divide routines 0x635d9b28 / 0x635d9d84, original code
cases = 0
seen = {False: set(), True: set()}      # executed PCs: [constructed return used?]

def insns(lo, hi):
    """Linear Thumb sweep (no embedded data in the swept ranges)."""
    out, a = [], lo
    while a < hi:
        out.append(a)
        a += 4 if unpack_from("<H", data, a - BASE)[0] >> 11 in (0x1d, 0x1e, 0x1f) else 2
    return out

def coverage(lo, hi):
    every = insns(lo, hi)
    orig = [a for a in every if a not in seen[False]]
    both = [a for a in every if a not in seen[False] | seen[True]]
    return len(every), orig, both

def run(entry, regs, code, stack_args=(), rd=(), wr=(), mem=None, stops=(), returns=None):
    """Bounded run of original code; returns (stop, offers, calls, vm)."""
    global cases
    cases += 1
    mem, returns = mem or {}, returns or {}
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = set()
    for lo, hi in list(code) + list(rd) + list(wr) + [(a, a + len(b)) for a, b in mem.items()] + [(a, a + 2) for a in stops]:
        pages.update(range(lo & ~0xfff, (hi + 0xfff) & ~0xfff, 0x1000))
    for p in sorted(pages):
        vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
        if BASE <= p < BASE + len(data):
            vm.mem_write(p, data[p - BASE:p - BASE + 0x1000])
    for a, b in mem.items():
        vm.mem_write(a, b)
    vm.mem_map(STACK, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    sp = STACK + 0x1800
    vm.mem_write(sp, b"".join(pack("<I", v & M) for v in stack_args))
    for reg, val in zip(R, regs):
        vm.reg_write(reg, val & M)
    vm.reg_write(UC_ARM_REG_SP, sp)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    inside = lambda a, n, rs: any(lo <= a and a + n <= hi for lo, hi in rs)
    stk = [(STACK, STACK + 0x2000)]
    offers, calls, stop = [], [], []

    def on_code(m, pc, n, _):
        if pc in stops:
            args = tuple(vm.reg_read(r) for r in R)
            if pc in returns:                 # constructed boundary return (labelled in the note)
                calls.append((pc,) + args)
                vm.reg_write(UC_ARM_REG_R0, returns[pc])
                vm.reg_write(UC_ARM_REG_PC, vm.reg_read(UC_ARM_REG_LR))
            else:
                stop.append((pc,) + args)
                vm.reg_write(UC_ARM_REG_PC, STOP | 1)
            return
        assert inside(pc, n, code), hex(pc)
        seen[bool(returns)].add(pc)
        if pc == 0x63c154f4:
            offers.append(vm.reg_read(UC_ARM_REG_R0))

    def on_read(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, code) or inside(a, n, rd), ("read", hex(a), n)

    def on_write(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, wr), ("write", hex(a), n)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    try:
        vm.emu_start(entry | 1, 0, count=4000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED, err
    pc = vm.reg_read(UC_ARM_REG_PC)
    if not stop:
        assert pc == SENT, hex(pc)            # normal return to the synthetic caller
        stop = [(SENT, vm.reg_read(UC_ARM_REG_R0))]
    else:
        assert pc == STOP
    if stop[0][0] == SENT:
        assert vm.reg_read(UC_ARM_REG_SP) == sp
    return stop[0], offers, calls, vm

s32 = lambda v: v - (1 << 32) if v & 0x80000000 else v

# ---- SIG_STL: 0x63762348, string 0x63eead4f, logger 0x6393ff0c ----
SIG, SIG_LOG, DIV0 = 0x63762348, 0x6393ff0c, 0x63c01dee
SIG_CODE = [(0x63762348, 0x63762548), (0x63cd07e4, 0x63cd0846), UDIV]

def span(x, y, d, k):
    """Model of 0x63cd07e4 for d != 0: (word stored through stack arg 0, word through stack arg 1)."""
    n = (x + 1) & M
    if n > d:
        return n - d, (y - k) & M
    if n == 0:
        return None                           # reaches the divide-by-zero branch 0x63c01dee
    q, rem = divmod(d, n)
    return (0, (y - k - q + 1) & M) if rem == 0 else (n - rem, (y - k - q) & M)

def sig_model(a0, a1, a2, a3, s0, s2, s3, s5):
    if a0 == 5:
        r5, ip, r3, r6 = int(s0 != 0), s0, a3, 1
        if a3 and r5:
            r8, sl, fp = ((((s0 + a1) & M) >> 1) - 1) & M, 1, ((s0 >> 1) - 1) & M
        elif a3:
            r8, sl, fp, ip = ((a1 >> 1) - 1) & M, 1, 0, 0
        elif r5:
            r8, sl, fp = 0, 0, ((s0 >> 1) - 1) & M
        else:
            r8, sl, fp, ip = 0, 0, 0, 0
    else:
        r5 = ip = r3 = r6 = r8 = sl = fp = 0
    t14, sb = (a2 - 1) & M, (a2 + 6) & M
    r1 = (((ip + r3) & M) + a1 & M) >> 1
    r7 = (r1 - 1) & M
    t18, t1c = (r7, 0) if a0 == 5 else ((r7 - (r3 >> 1)) & M, ip >> 1)
    log = False
    if s32(s3) >= 0x4000 or s2 == s3:
        flag, t10 = 0, 0
    elif s32(s3) > s32(s2):
        dd = (s3 - s2) & M
        dd = (dd + (dd >> 31)) & M
        flag, t10 = 1, (fp + (s32(dd) >> 1)) & M
    else:
        log, flag, t10 = True, 0, 0
    b5 = s5 & 0xff
    first = span(r7, sb, 0x31, 4) if b5 else span(r7, sb, 0x3e, 6)
    if first is None:
        return log, None
    second = span(r7, sb, 0x30, 4)
    r0, r2, r3x = (1, 0x13, 4) if b5 else (0, 0x20, 6)
    hi = lambda a, b: ((a << 16) + b) & M
    out = [hi(r7, sb), 0, hi(r7, t14), (t1c << 16) & M, hi(t18, t14), hi(*first), hi(*second),
           hi(r2, r3x), hi(sl, r5), hi(r8, fp), r6, (r1 << 1) & M, hi(t14, 4), 0x40004, 0x80007,
           hi(t14, 2), 0x20002, 0x80005, t10, 0x40000, hi(flag, r0)]
    return log, out

def sig_run(a0, a1, a2, a3, s0, s2, s3, s5, fake_log=False):
    OUT = PRIV + 0x100
    return run(SIG, (a0, a1, a2, a3), SIG_CODE, stack_args=(s0, 0x5a5a5a5a, s2, s3, 0x5a5a5a5a, s5, OUT),
               wr=[(OUT, OUT + 0x54)], mem={OUT: b"\xcc" * 0x54}, stops=(SIG_LOG, DIV0),
               returns={SIG_LOG: 0x77} if fake_log else None), OUT

rng = Random(0x5167)
pick = lambda: rng.choice((0, 1, 2, 3, 5, 0x1e, 0x3fff, 0x4000, 0x7fffffff, 0x80000000, M, rng.getrandbits(32), rng.getrandbits(12)))
inputs = []
for a0 in (5, 0, 4, M):
    for a3 in (0, 7):
        for s0 in (0, 9):
            for s5 in (0, 1, 0x100):
                inputs.append((a0, 100, 50, a3, s0, 0x40, 0x30, s5))       # s3 < s2: logger path
                inputs.append((a0, 101, 51, a3, s0, 0x30, 0x41, s5))       # s3 > s2: positive offset
inputs += [(5, 100, 50, 0, 9, 0x30, 0x30, 1), (5, 100, 50, 0, 9, 0x30, 0x4000, 1), (5, 100, 50, 0, 9, 0x30, M, 1),
           (0, 0, 50, 0, 0, 1, 2, 0), (0, 1, 50, 0, 0, 1, 2, 1), (5, M, 2, 1, 0, 5, 6, 0)]
inputs += [tuple(pick() for _ in range(8)) for _ in range(160)]
counts = {"return": 0, "logger": 0, "div0": 0, "after-logger": 0, "div0-after-logger": 0}
for args in inputs:
    log, want = sig_model(*args)
    (stop, _, _, vm), out = sig_run(*args)
    if log:
        assert stop[:2] == (SIG_LOG, 0x63eead4f), (args, stop)
        assert bytes(vm.mem_read(out, 0x54)) == b"\xcc" * 0x54   # no output store before the logger
        counts["logger"] += 1
        (stop, _, calls, vm), out = sig_run(*args, fake_log=True)
        assert len(calls) == 1
        counts["after-logger"] += 1
    if want is None:
        assert stop[0] == DIV0 and stop[1] == M, (args, stop)
        counts["div0-after-logger" if log else "div0"] += 1
        continue
    assert stop[0] == SENT and stop[1] == want[-1], (args, stop, want[-1])
    assert list(unpack_from("<21I", bytes(vm.mem_read(out, 0x54)))) == want, args
    counts["return" if not log else "after-logger"] += 0 if log else 1
print("SIG_STL: %d inputs, %d return without a callee result, %d stop at logger 0x6393ff0c before any output store, "
      "%d stop at 0x63c01dee; the %d logger inputs rerun with a constructed logger return: %d stop at 0x63c01dee, "
      "the others return; 21 output words and r0 match the model" % (len(inputs), counts["return"], counts["logger"],
      counts["div0"], counts["after-logger"], counts["div0-after-logger"]))

# ---- allocOutputArea: 0x638bb9c8, string 0x63f08de3, logger 0x638bb910 ----
ALLOC, ALLOC_LOG = 0x638bb9c8, 0x638bb910
ALLOC_CODE = [(0x638bb9c8, 0x638bbad8), (0x63d2b0cc, 0x63d2b0ec), UDIV]
OBJ, PA, PB, PC_, RING = PRIV, PRIV + 0x100, PRIV + 0x200, PRIV + 0x300, PRIV + 0x1000

def alloc_model(o, fpv, ptrs):
    o0, o4, o8, oc, o14, o18, o1c, o20 = o
    if 0 in ptrs:
        return 1, None, None
    if o20 == 0:
        return 1, None, None
    al = ((((fpv - 1) & M) + o20 & M) // o20 * o20) & M
    ip = (al + o14) & M
    sb = (ip + o1c) & M
    log = s32(sb) > s32((o4 - o0) & M)
    if o8 > oc:
        path = "zero" if sb > ((o8 - oc) & M) else "B"
    else:
        r2, r0 = (o4 - oc) & M, (o8 - o0) & M
        if ip > r2:
            if o14 > r2:
                return 0x20, log, None
            path = "zero" if ((o1c + al) & M) > r0 else "C"
        else:
            path = "B" if sb <= r2 else ("zero" if o1c > r0 else "B")
    if path == "zero":
        a, b, c = (0, 0), (0, 0), (0, 0)
    else:
        a, b = (oc,), (oc + 0x14 & M, o18)
        c = ((oc + o14) & M if path == "B" else o0, fpv)
    return 0, log, (a[0], b, c, path)

def alloc_run(o, fpv, ptrs, fake_log=False):
    mem = {OBJ: pack("<9I", o[0], o[1], o[2], o[3], 0, o[4], o[5], o[6], o[7]),
           PA: b"\xcc" * 4, PB: b"\xcc" * 8, PC_: b"\xcc" * 8, RING: b"\xcc" * 0x14}
    return run(ALLOC, (ptrs[0], fpv, ptrs[1], ptrs[2]), ALLOC_CODE, stack_args=(ptrs[3],),
               rd=[(OBJ, OBJ + 0x24), (PA, PA + 4), (PB, PB + 8), (PC_, PC_ + 8)],
               wr=[(PA, PA + 4), (PB, PB + 8), (PC_, PC_ + 8), (RING, RING + 0x14)], mem=mem,
               stops=(ALLOC_LOG,), returns={ALLOC_LOG: 0x77} if fake_log else None)

base_obj = (0x40000000, 0x40010000, 0x40000000, RING, 0x100, 0x55, 0x200, 0x40)
objs = [base_obj,
        (0x40000000, 0x40010000, 0x40000000, RING, 0x100, 0x55, 0x200, 0),           # zero alignment
        (RING - 0x8000, RING + 0x8000, RING + 0x4000, RING, 0x100, 0x55, 0x200, 0x40),  # o8 > oc
        (RING - 0x8000, RING + 0x8000, RING - 0x10, RING, 0x100, 0x55, 0x200, 0x40),
        (RING - 0x80, RING + 0x300, RING - 0x80, RING, 0x100, 0x55, 0x40, 0x40),      # ip > o4-oc
        (RING - 0x80, RING + 0x80, RING - 0x80, RING, 0x100, 0x55, 0x40, 0x40),       # o14 > o4-oc
        (RING - 0x400, RING + 0x200, RING - 0x80, RING, 0x100, 0x55, 0x40, 0x40),
        (RING - 0x400, RING + 0x4000, RING - 0x400, RING, 0x100, 0x55, 0x400, 0x10),
        (0, 0x100, 0, RING, 0x100, 0x55, 0x200, 0x40),                               # sb > o4-o0: logger
        (0, 0, 0, 0, 0, 0, 0, 0x40),                                                  # ring base 0
        (0x10, 0x8, 0x10, RING, 4, 0x55, 4, 1)]                                       # o4-o0 negative
ok_ptrs = (OBJ, PA, PB, PC_)
alloc_in = [(o, f, ok_ptrs) for o in objs for f in (0, 1, 0x41, 0x1000, M)]
alloc_in += [((RING - 0x400, RING + 0x200, RING, RING, 0x100, 0x55, 0x40, 0x40), 0x141, ok_ptrs),          # path C
             ((RING - 0x400, RING + 0x200, RING - 0x100, RING, 0x100, 0x55, 0x100, 0x40), 0x41, ok_ptrs),  # 0x638bba48 -> B
             ((RING - 0x400, RING + 0x200, RING - 0x100, RING, 0x100, 0x55, 0x380, 0x40), 0x41, ok_ptrs)]  # 0x638bba48 -> zero
alloc_in += [(base_obj, 0x41, p) for p in ((0, PA, PB, PC_), (OBJ, 0, PB, PC_), (OBJ, PA, 0, PC_), (OBJ, PA, PB, 0))]
for _ in range(120):
    o = tuple(rng.choice((RING + rng.choice((-0x400, -0x80, 0, 0x80, 0x400)), rng.getrandbits(12), rng.getrandbits(32), 0))
              for _ in range(3)) + (RING, rng.getrandbits(10), rng.getrandbits(32), rng.getrandbits(10),
                                    rng.choice((0, 1, 4, 0x40, 0x1000, rng.getrandbits(8))))
    alloc_in.append((o, rng.choice((0, 1, 0x41, rng.getrandbits(12), rng.getrandbits(32))), ok_ptrs))
tally = {}
for o, fpv, ptrs in alloc_in:
    ret, log, res = alloc_model(o, fpv, ptrs)
    (stop, _, _, vm) = alloc_run(o, fpv, ptrs)
    if log:
        sb = (((((fpv - 1) & M) + o[7] & M) // o[7] * o[7]) + o[4] + o[6]) & M
        assert stop[:4] == (ALLOC_LOG, 0x63f08de3, sb, (o[1] - o[0]) & M), (o, fpv, stop)
        sp = STACK + 0x1800 - 0x24 - 0x1c
        assert unpack_from("<I", bytes(vm.mem_read(sp, 4)))[0] == 0x1b8 and stop[4] == 0x63f08e21
        assert bytes(vm.mem_read(PA, 4)) == b"\xcc" * 4       # no output store before the logger
        tally["logger"] = tally.get("logger", 0) + 1
        (stop, _, calls, vm) = alloc_run(o, fpv, ptrs, fake_log=True)
        assert len(calls) == 1
    assert stop[:2] == (SENT, ret), (o, fpv, ptrs, stop, ret)
    if res is None:
        assert bytes(vm.mem_read(PA, 4)) == b"\xcc" * 4
        key = "ret%#x" % ret
    else:
        a, b, c, path = res
        got = unpack_from("<5I", bytes(vm.mem_read(PA, 4)) + bytes(vm.mem_read(PB, 8)) + bytes(vm.mem_read(PC_, 8)))
        assert got == (a,) + b + c, (o, fpv, got, res)
        ring = bytes(vm.mem_read(RING, 0x14))
        if a:
            assert ring == b"RBHD" + pack("<4I", c[0], c[1], 0, b[1]), (o, fpv)
        else:
            assert ring == b"\xcc" * 0x14
        key = path + ("+hdr" if a else "")
    tally[key] = tally.get(key, 0) + 1
print("allocOutputArea: %d inputs, outcomes %s; the logger stop precedes every output store" %
      (len(alloc_in), ", ".join("%s=%d" % kv for kv in sorted(tally.items()))))

# ---- area: console handler 0x636d6850, string 0x63ecf6ca, stub logger 0x63c154f4 ----
AREA, SEG = 0x636d6850, 0x636d7b80
TAB = [w & ~1 for w in unpack_from("<10I", data, 0x64520418 - BASE)]
AREA_CODE = [(0x636d6850, 0x636d68b8), (0x63c154f4, 0x63c154fc), (0x636d62c0, 0x636d62ec), (0x636d75cc, 0x636d75fc),
             (0x63aba128, 0x63aba144), (0x63abb2d4, 0x63abb474), (0x63ab6814, 0x63ab6832), UDIV]
AREA_RD = [(0x63e39700, 0x63e39790), (0x63e9a9a4, 0x63e9a9a8), (0x63ecf5be, 0x63ecf5c4), (0x643a98f4, 0x643a98f8),
           (0x64520418, 0x64520440), (0x6455e590, 0x6455e594)]
ERRNO = (0x644d30f4, 0x644d30f8)
USAGE = [0x63ecf6ca, 0x63ecf5b1, 0x63ecf6e7, 0x63ecf6bf]
for argc in (0, 1, 3, 5, 0x104, M):
    stop, offers, _, _ = run(AREA, (argc, PRIV), AREA_CODE)
    assert stop == (SENT, M) and offers == USAGE
print("area usage: 6 argc values != 4 make four stub reports in order %s and return -1" %
      ", ".join(hex(a) for a in USAGE))

def area_run(lt, num, ch, returns=None):
    av = pack("<4I", 0, PRIV + 0x100, PRIV + 0x140, PRIV + 0x180)
    mem = {PRIV: av, PRIV + 0x100: lt + b"\0" * (0x40 - len(lt)), PRIV + 0x140: num + b"\0" * (0x40 - len(num)),
           PRIV + 0x180: bytes([ch]) + b"\0" * 0x3f}
    return run(AREA, (4, PRIV), AREA_CODE, rd=AREA_RD + [(PRIV, PRIV + 0x1c0)], wr=[ERRNO], mem=mem,
               stops=[SEG] + TAB, returns=returns)

lts = {b"off": 0, b"blink": 2, b"on": 1, b"": 1, b"of": 1, b"blinks": 1, b"OFF": 1}
nums = {b"1": 1, b"5": 5, b"10": 10, b"0": 0, b"11": 11, b"4294967295": M, b"99999999999": M, b"-1": M,
        b" 7x": 7, b"0x5": 0, b"abc": 0}
n = 0
for lt, mode in lts.items():
    for num, val in nums.items():
        for ch in (0x41, 0x80, 0):
            r0, r1 = {0: (0x20, 0x20), 1: (ch, 0x20), 2: (ch, ch)}[mode]
            stop, offers, _, _ = area_run(lt, num, ch)
            assert offers == []
            if 1 <= val <= 10:
                assert stop[:3] == (TAB[val - 1], r0, r1), (lt, num, ch, stop)
                stop, _, calls, _ = area_run(lt, num, ch, returns={TAB[val - 1]: 0x77, SEG: 0x77})
                assert [c[:3] for c in calls] == [(TAB[val - 1], r0, r1), (SEG, 0, calls[1][2])]
            else:
                assert stop[:2] == (SEG, 0), (lt, num, ch, stop)
                stop, _, calls, _ = area_run(lt, num, ch, returns={SEG: 0x77})
                assert [c[:2] for c in calls] == [(SEG, 0)]
            assert stop == (SENT, 0)
            n += 1
print("area argc 4: %d inputs; off/blink/other -> mode 0/2/1, base-10 values 1..10 call table entry value-1 "
      "with (0x20,0x20)/(ch,ch)/(ch,0x20), then 0x636d7b80(0); constructed returns give r0=0" % n)
print("table", " ".join(hex(t) for t in TAB))
for name, lo, hi in (("SIG_STL 0x63762348", 0x63762348, 0x6376253a), ("callee 0x63cd07e4", 0x63cd07e4, 0x63cd0846),
                     ("allocOutputArea 0x638bb9c8", 0x638bb9c8, 0x638bbace), ("callee 0x63d2b0cc", 0x63d2b0cc, 0x63d2b0ec),
                     ("area 0x636d6850", 0x636d6850, 0x636d68a6), ("callee 0x636d75cc", 0x636d75cc, 0x636d75f6)):
    total, orig, both = coverage(lo, hi)
    print("%s: %d instructions; not run without constructed returns: %s; never run: %s" % (
        name, total, " ".join(hex(a) for a in orig) or "none", " ".join(hex(a) for a in both) or "none"))
print("cases", cases)
PYTHON
```

## Receipts

Two runs of the script (saved as a file, SHA-256 `8d02d7c9355d801090ff6c3092581bcae9d7458d64faebc12bdb2f861766fb2e` for the snippet plus its trailing newline) with the same image exited 0 and produced identical stdout, SHA-256 `754cfa772c73b74d2d291a2b71be8f66cd0afa5252c56d8046c06f4eb3f957fd`:

```text
SIG_STL: 262 inputs, 119 return without a callee result, 128 stop at logger 0x6393ff0c before any output store, 15 stop at 0x63c01dee; the 128 logger inputs rerun with a constructed logger return: 8 stop at 0x63c01dee, the others return; 21 output words and r0 match the model
allocOutputArea: 182 inputs, outcomes B=2, B+hdr=116, C+hdr=3, logger=77, ret0x1=32, ret0x20=12, zero=17; the logger stop precedes every output store
area usage: 6 argc values != 4 make four stub reports in order 0x63ecf6ca, 0x63ecf5b1, 0x63ecf6e7, 0x63ecf6bf and return -1
area argc 4: 231 inputs; off/blink/other -> mode 0/2/1, base-10 values 1..10 call table entry value-1 with (0x20,0x20)/(ch,ch)/(ch,0x20), then 0x636d7b80(0); constructed returns give r0=0
table 0x636d7598 0x636d7564 0x636d7530 0x636d74fc 0x636d74c8 0x636d7494 0x636d7460 0x636d742c 0x636d73f8 0x636d73c4
SIG_STL 0x63762348: 198 instructions; not run without constructed returns: 0x63762428 0x6376242a 0x6376242c; never run: none
callee 0x63cd07e4: 40 instructions; not run without constructed returns: 0x63cd07f4 0x63cd07f6 0x63cd07f8 0x63cd07fa 0x63cd07fc 0x63cd07fe; never run: 0x63cd07f4 0x63cd07f6 0x63cd07f8 0x63cd07fa 0x63cd07fc 0x63cd07fe
allocOutputArea 0x638bb9c8: 113 instructions; not run without constructed returns: 0x638bba2a; never run: none
callee 0x63d2b0cc: 15 instructions; not run without constructed returns: none; never run: none
area 0x636d6850: 34 instructions; not run without constructed returns: 0x636d687c 0x636d687e; never run: none
callee 0x636d75cc: 20 instructions; not run without constructed returns: none; never run: none
cases 1117
```

## Assumptions

- The logger stub 0x63c154f4 is executed as original code; it returns 0 and does not read its arguments in this firmware. Report "offers" are r0 at its entry.
- The runtime routines 0x635d9b28 and 0x635d9d84, the ARM routine 0x63aba128 and the conversion routine 0x63abb2d4 (with 0x63ab6814) are executed as original code; the role names in the text above describe only the observed results.
- Arguments, the allocOutputArea object and outputs, the ring base, and the console argument strings are constructed fixtures. The stack words SIG_STL does not load are filled with 0x5a5a5a5a.
- The constructed returns (r0 = 0x77 from 0x6393ff0c, 0x638bb910, the set7seg table entries and 0x636d7b80) are inputs chosen to reach the code after those calls, not observed firmware results. The constructed return sets only r0 and PC; the original code after each of these calls writes r0-r3 before it reads them (0x63762428..0x6376249a, 0x638bba2a..0x638bba38, 0x636d75f4 and 0x636d6876, 0x636d687c), so the constructed value reaches no output word or return value.
- The exploratory full-image runs cited for 0x6393ff0c, 0x636d7b80 and the 0x644d30f4 write used the image contents as data and are not part of the receipts.

## Not established

- What in_pos and next_pos are, what the SIG_STL inputs and the 21 output words mean, what the caller at 0x63cd141a passes, and what 0x63c01dee does.
- What the allocOutputArea object fields denote, the callers' use of the A, B and C outputs and the "RBHD" header, and the body of 0x638bb910.
- The bodies of the set7seg table entries 0x636d73c4..0x636d7598 and of 0x636d7b80, who dispatches the console table at 0x64520394, and the sub-LCD effect of the command.
- The body and return of 0x6393ff0c beyond the instructions cited, so the three SIG_STL instructions after it remain replayed only with a constructed return.
- No camera behavior was observed.
