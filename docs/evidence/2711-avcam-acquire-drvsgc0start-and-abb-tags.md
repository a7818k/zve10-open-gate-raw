# E2711 - Acquire, DrvSgc0Start and ABB tag routines replayed

- **Date:** 2026-11-29

Three S9R_residue tags whose code is one short routine each. Input is the
extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at 0x635c6000, 16,674,456
bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Instructions were decoded with capstone from each routine's entry. The
replay uses Unicorn 2.1.4 on the original image bytes. The Phase 0 SQLite
map supplied function bounds, call edges and string references as leads.
The three tags were located by shard notes without an evidence record
(commits d21380d1 for Acquire, 1d0dddc0 for DrvSgc0Start and 752d58c5 for
ABB). This record changes only their state and notes in
`docs/avcam-map/shards/S9R_residue.json`.

The verifier maps the whole image, but a code hook rejects any instruction
outside the listed code windows. Read and write hooks reject any access
outside the listed literal pools, state words, a private argument page and
the stack. Every case either returns to a sentinel LR or stops at a listed
callee entry. A stop records r0-r3, LR, SP and the two stack argument
words. Where a case continues past the print helper 0x6393ff0c, that helper
is a faked return: the hook records the arguments, overwrites r0-r3 and r12
with 0xbad0bad0 (AAPCS scratch) and returns to LR. A similar stub method
is used by E1908, which scripts r0 instead. No other callee return is
synthesized, except a caller-supplied callback pointer in ABB, which is
also labelled as a faked return. Faked-return cases are supporting
evidence only; the grades rest on the cases without them.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| Acquire | Gate byte test, two original field getters and the tail call to the print helper | 8 | SPEC_READY |
| DrvSgc0Start | Two gated prints, change test and store of a cached word, three gated dispatches | 41 | SPEC_READY |
| ABB | Unsigned count check, optional callback, original 0x639ed280 with its guard set, stop at 0x63d65a0e | 9 | DECOMPILED |

Grading rule (the same words in E2711, E2712, E2713, E2715 and E2716): a tag is SPEC_READY only when every instruction of its own code runs as original code in a case with no synthesized callee return and no constructed callee result ([E0776](0776-avcam-display-sample-and-raw-geometry.md): "No logger return or external callback is synthesized"). A run may stop at the entry of a logger or of another callee whose body is outside the tag. Code after such a call counts only when it is shared code that a case without any synthesized return also executes (the E0776 FOPD continuation). Code reached only after a faked return keeps the tag DECOMPILED (E0776 DepthMap; [E1968](1968-avcam-restart-release-idt-setaf-sync-tags.md) idt_SetAF_sync). Constructed state is allowed, for example a set singleton guard word or the logger suppression byte at singleton+0x1908 that E0776 uses for SFD_IN_A_SAMPLE. Faked-return cases are kept only as labelled supporting evidence.

Under this rule Acquire needs no faked return: its print helper call is a
tail call (B.W at 0x6377e76e), so no instruction of the routine follows it.
DrvSgc0Start has two print calls and six dispatch calls. The code after
each is a branch target that cases without any faked return execute:
0x6377ea36 is the target of BEQ at 0x6377ea1e, 0x6377ea88 of BEQ at
0x6377ea72, and 0x6377ea44, 0x6377ea52, 0x6377ea60, 0x6377ea96,
0x6377eaa4 and 0x6377eab2 of the BEQs at 0x6377ea3c, 0x6377ea4a,
0x6377ea58, 0x6377ea8e, 0x6377ea9c and 0x6377eaaa. ABB stays DECOMPILED
because its tail after the non-logger callee 0x63d65a0e is unique and is
executed by no case, as E0776 graded DepthMap.

## Acquire

Entry is 0x6377e740, not the Phase 0 start 0x6377e746. Phase 0 lists one
call edge, BL 0x6377e740 at 0x6377f63e (function 0x6377f56c). A
whole-image scan of BL, B.W, BLX and B<cond>.W encodings, aligned data
words and 16-bit LDR-literal + ADD Rd,pc pairs found that BL and no
reference to 0x6377e746.

- 0x6377e740 LDR r3 (literal 0x6377e774 = 0xe23a9c), 0x6377e742 LDR r2
  (literal 0x6377e778 = 0x9870) and ADD r3,pc at 0x6377e744 form 0x645a21e4.
  LDR r3,[r3,r2] at 0x6377e74a reads the image word at 0x645aba54, which
  holds 0x64040240.
- LDRB r3,[r3,#0xa] at 0x6377e74c, TST.W #1 at 0x6377e74e and BEQ at
  0x6377e752: if bit 0 of the byte at 0x6404024a is clear, POP at 0x6377e772
  returns with r0 unchanged from entry.
- If the bit is set, BL 0x63cd6814 at 0x6377e756 (body `ldr r0,[r0]; bx
  lr`) is called with r0 = the incoming r1, and BL 0x63cd645c at 0x6377e75e
  (body `ldr r0,[r0,#4]; bx lr`) is called with the saved incoming r1.
  r1 = [arg1] and r2 = [arg1+4]. LDR r0 at 0x6377e766 (literal 0x6377e77c =
  0x774012) and ADD r0,pc at 0x6377e768 give 0x63ef277e
  "IMG:[Acquire]id%d, mode%d". POP.W at 0x6377e76a restores r4-r6 and LR, then B.W at
  0x6377e76e tail-calls 0x6393ff0c.

The replay covers gate bytes 0x00, 0xfe, 0x01 and 0xff with two field
pairs, including 0xffffffff and 0. With bit 0 set, the stop at 0x6393ff0c
shows r0 = 0x63ef277e, r1 = [arg1], r2 = [arg1+4], r3 = the gate byte, LR
= the caller's LR and SP equal to the entry SP. The transfer is a tail
call, so no instruction of this routine follows it. Both getters run as
original code. A whole-image scan for 16-bit LDR-literal + ADD Rd,pc pairs
and aligned data words found one reference to 0x63ef277e, the pair at
0x6377e766/0x6377e768.

## DrvSgc0Start

Entry is 0x6377ea08. The scan described under Acquire finds one
reference to it, BL 0x6377ea08 at 0x6377d87a, and none to 0x6377ea0a.
The entry and that BL were first recorded in the LOCATED note by commit
6b4aacb8 (PR #375), not by the locating commit. The routine
takes r0 (kept in r6), r1 (kept in r7) and r2 (kept in r4). r5 is the
word at 0x645aba54 (0x64040240), formed by LDR r3 at 0x6377ea08 (literal
0x6377eabc = 0xe237d0), LDR r2 at 0x6377ea0e (literal 0x6377eac0 =
0x9870), ADD r3,pc at 0x6377ea10 and LDR r5,[r3,r2] at 0x6377ea16.

- Byte [r5,#3] (0x64040243) is re-read before each test. Bit 0 (TST.W at
  0x6377ea1a, BEQ at 0x6377ea1e) gates the first print. LDR r3,[r1,#0x3c]
  at 0x6377ea20 is stored to [sp] at 0x6377ea28, and LDM.W r4,{r1,r2} at
  0x6377ea24 loads [r2] and [r2+4]. LDRH r3,[r4,#8] at 0x6377ea2c is
  stored to [sp,#4] at 0x6377ea2e, and LDR r3,[r7,#0x38] is at 0x6377ea30.
  LDR r0 at 0x6377ea22 (literal 0x6377eac4) and ADD r0,pc at 0x6377ea2a
  give 0x63ef2814 "IMG:[DrvSgc0Start]mode%d,syncMode%d,H%d,V%d,VdNum%d ".
  The BL to 0x6393ff0c is at 0x6377ea32. Bits 1, 2 and 3 (TST.W at
  0x6377ea38, 0x6377ea46, 0x6377ea54) call 0x6377df9c, 0x6377e1a8 and
  0x6377e420 with r0 = the original r0 (BL at 0x6377ea40, 0x6377ea4e,
  0x6377ea5c).
- LDR r3 at 0x6377ea60 (literal 0x6377eac8 = 0xdad6c8) and ADD r3,pc at
  0x6377ea64 give 0x6452c130. The image holds 0xaf in that word. If its
  value equals [r2] (CMP at 0x6377ea68, BEQ at 0x6377ea6a), the routine
  returns via POP at 0x6377eaba.
- Otherwise byte [r5,#2] (0x64040242) gates the same print layout at BL
  0x6377ea84 (bit 0, TST.W at 0x6377ea6e; r1 = [r2] is still live from
  0x6377ea62). Bits 1, 2 and 3 call the same three routines (BL at
  0x6377ea92, 0x6377eaa0, 0x6377eaae). STR r2,[r3] at 0x6377eab8 then
  stores [r2] to 0x6452c130 (LDR/ADD at 0x6377eab2/0x6377eab6).

The replay runs all 32 combinations of bytes [r5,#3] and [r5,#2] in {0x00,
0x01, 0xf0, 0xf1} and of a cached word equal or unequal to [r2]. Each
print is checked for helper arguments (0x63ef2814, [r2], [r2+4],
[r1+0x38]; stack [r1+0x3c], zero-extended halfword [r2+8]) and for its
return address. The cached word is rewritten with [r2] only when it
differed (the write hook rejects any write in the equal cases). Bits 4-7
have no effect. The routine has no return value (POP {r1-r7,pc} at
0x6377eaba leaves r0 alone), so in cases with a print the r0 check at the
sentinel tests the synthesized 0xbad0bad0, not firmware behaviour; the
12 combinations without a print return the caller's r0 unchanged. Nine further
cases set bit 1, 2 or 3 of either byte. Six of them stop at the expected
routine entry with r0 = the original r0 and LR = the instruction after
the BL. The other three set a bit of [r5,#2] with a cached word equal to
[r2]; they return with no call, because BEQ at 0x6377ea6a goes to POP at
0x6377eaba. The stop census over the 41 cases is: return 35, 0x6377df9c
2, 0x6377e1a8 2, 0x6377e420 2. The routine's code after those calls is
the shared test sequence executed in the other cases (r4-r7 are
callee-saved, and each test re-reads its byte), so the stops are accepted
under the rule above; the callees' memory effects are not modelled. Out
of scope: the bodies of 0x6377df9c, 0x6377e1a8 and 0x6377e420. They are
register-dump routines that print other "IMG:" formats through
0x6393ff0c, not this tag: Phase 0 lists string references
("IMG:HVcnt...", "IMG:Satus...", "IMG:Start...") for 0x6377df9c and for
0x6377e1ac (the PUSH of 0x6377e1a8), and 0x6377e420 has no string_ref
row but calls 0x6393ff0c (BL at 0x6377e4c4, 0x6377e530 and 0x6377e590). The
string scan described under Acquire found two references to 0x63ef2814,
the pairs at 0x6377ea22/0x6377ea2a and 0x6377ea76/0x6377ea7c.

## ABB

Entry is 0x639e9150, two bytes before the Phase 0 start 0x639e9152. Phase
0 lists one call edge, BL 0x639e9150 at 0x639e9242 (function 0x639e923c).
The scan described under Acquire found that BL and no reference to
0x639e9152.

- LDR r3,[r1] at 0x639e9150 precedes PUSH {r0,r1,r2,lr} at 0x639e9152.
  CMP r3,#2 at 0x639e9154 and BLS at 0x639e9156: if the word is 2 or less
  (unsigned), MOVS r0,#0 at 0x639e9182 and POP at 0x639e9184 return 0 with
  no call.
- Otherwise LDR r3,[r1,#4] at 0x639e9158 and CBZ at 0x639e915a. If that
  word is nonzero it is called by BLX r3 at 0x639e9160 with r0 = 0x1001
  (MOVW at 0x639e915c).
- BL 0x639ed280 at 0x639e9162. When bit 0 of the word at 0x6438c60c is set
  (TST.W at 0x639ed28c, BNE at 0x639ed290), 0x639ed280 returns r0 =
  0x6438c608 (LDR/ADD at 0x639ed2ae/0x639ed2b0). When the bit is clear it
  calls 0x639ed268 (BL at 0x639ed298), sets the word to 1 (STR at
  0x639ed29e) and calls 0x63ab27c4 (BL at 0x639ed2aa) before that return.
  That branch was not executed.
- MOVS r2,#0 at 0x639e9166, LDR r1 at 0x639e9168 (literal 0x639e9188 =
  0x30401000), MOVW r3,#0x1001 at 0x639e916a and STR r2,[sp] at 0x639e916e,
  then BL 0x63d65a0e at 0x639e9170.
- Not executed: LDR r0 at 0x639e9174 (literal 0x639e918c = 0x56c623) and
  ADD r0,pc at 0x639e9176 give 0x63f5579d
  "[ABB][RSW][ERR][SetRswConfigExecGard] Err Param". BL 0x63c154f4 at 0x639e9178 calls the
  stub log helper (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`, as
  in E0776). MOVW r0,#0x1001 at 0x639e917c then returns 0x1001 through
  0x639e9184.

The replay covers counts 0, 1 and 2, and counts 3, 0x80000000 and
0xffffffff with and without a callback (9 cases). The callback is a
private address modelled as a faked return. Counts 0-2 return 0 (BLS at
0x639e9156 to MOVS at 0x639e9182 and POP at 0x639e9184). The six cases
above 2 stop at
0x63d65a0e with r0 = 0x6438c608, r1 = 0x30401000, r2 = 0, r3 = 0x1001,
[sp] = 0, [sp,#4] = the saved incoming r1 and LR = 0x639e9175. The
callback, when present, receives r0 = 0x1001 and returns to 0x639e9162.
The string scan described under Acquire found one reference to
0x63f5579d, the pair at 0x639e9174/0x639e9176. The grade stays
DECOMPILED under the rule above: 0x63d65a0e is not a logger, and the tail
after it (0x639e9174..0x639e9180) is unique to this routine and executed
by no case. The callback continuation 0x639e9162 is shared with the CBZ
target and runs in the cases without a callback. An original replay of
0x63d65a0e (it calls 0x639ed170 and 0x63d658b4) through its return would
raise the grade. [E2713](2713-avcam-s9r-nof-rsw-gate-and-dfm-avio-functions.md)
replays the same routine for the SetRswConfigExecGard tag, with faked
returns for 0x639ed280 and 0x63d65a0e; here 0x639ed280 runs as original
code. [E1980](1980-avcam-2e-audioip-abb-rsw-routing-switch-page.md)
describes its caller 0x639e923c from the S2E side.

### Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 image
and a Python environment with Unicorn 2.x. The script reads the image from
the path given as its first argument and checks the SHA-256. It needs no
other input.

```sh
.venv/bin/python -I - firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, ARGS, CB, SENTINEL = 0x10000000, 0x10010000, 0x10020000, 0x10030000
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
PRINT = 0x6393ff0c          # print helper, never executed here
GOT_SLOT, STATE = 0x645aba54, 0x64040240   # image word at GOT_SLOT holds STATE
CACHED = 0x6452c130


def word(va):
    return unpack_from("<I", data, va - BASE)[0]


def run(entry, regs, code, reads, writes, stops, fake=(), state=(), args=b"", limit=400):
    """Execute original Thumb code from entry. code/reads/writes are lists of
    half-open ranges; stops are entry addresses where execution is halted and
    recorded; fake are addresses where an AAPCS return is synthesized."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(data) + 0xfff) & ~0xfff, u.UC_PROT_ALL)
    vm.mem_write(BASE, data)
    for page in (STACK, ARGS, CB, SENTINEL):
        vm.mem_map(page, 0x1000, u.UC_PROT_ALL)
    vm.mem_write(ARGS, args)
    for va, raw in state:
        vm.mem_write(va, raw)
    for reg, val in zip(R, regs):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    rd = reads + [(STACK, STACK + 0x1000), (ARGS, ARGS + 0x100)]
    wr = writes + [(STACK, STACK + 0x1000)]
    log, out = [], {}

    def inside(ranges, a, n):
        return any(s <= a and a + n <= e for s, e in ranges)

    def on_code(vm_, pc, n, _):
        if pc == SENTINEL:
            out["stop"] = ("return", vm.reg_read(UC_ARM_REG_R0))
            vm.emu_stop()
            return
        sp = vm.reg_read(UC_ARM_REG_SP)
        regs_ = tuple(vm.reg_read(r) for r in R)
        lr = vm.reg_read(UC_ARM_REG_LR)
        if pc in stops:
            out["stop"] = (hex(pc), regs_, hex(lr), sp - (STACK + 0x800),
                           unpack_from("<II", vm.mem_read(sp, 8)))
            vm.emu_stop()
            return
        if pc in fake:
            log.append((hex(pc), regs_, unpack_from("<II", vm.mem_read(sp, 8)), hex(lr)))
            for r in R + (UC_ARM_REG_R12,):
                vm.reg_write(r, 0xbad0bad0)          # caller-saved clobber
            vm.reg_write(UC_ARM_REG_PC, lr)           # faked AAPCS return
            return
        assert inside(code, pc, n), hex(pc)

    def on_read(vm_, acc, a, n, v, _):
        assert inside(rd, a, n), ("read", hex(a), n)

    def on_write(vm_, acc, a, n, v, _):
        assert inside(wr, a, n), ("write", hex(a), n)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.emu_start(entry | 1, 0, count=limit)
    assert "stop" in out
    sp = vm.reg_read(UC_ARM_REG_SP)
    mem = {va: bytes(vm.mem_read(va, len(raw))) for va, raw in state}
    return out["stop"], log, mem, sp - (STACK + 0x800)


# ---- Acquire: entry 0x6377e740 (BL at 0x6377f63e), getters 0x63cd6814 / 0x63cd645c
assert word(GOT_SLOT) == STATE
code = [(0x6377e740, 0x6377e774), (0x63cd6814, 0x63cd6818), (0x63cd645c, 0x63cd6460)]
reads = [(0x6377e774, 0x6377e780), (GOT_SLOT, GOT_SLOT + 4), (STATE + 0xa, STATE + 0xb)]
for flag in (0x00, 0xfe, 0x01, 0xff):
    for f0, f1 in ((0x12345678, 0x9abcdef0), (0xffffffff, 0)):
        stop, log, _, dsp = run(0x6377e740, (0xa5a5a5a5, ARGS), code, reads, [],
                                {PRINT}, state=[(STATE + 0xa, bytes([flag]))],
                                args=pack("<II", f0, f1))
        assert dsp == 0
        if flag & 1:
            assert stop[:4] == (hex(PRINT), (0x63ef277e, f0, f1, flag), hex(SENTINEL | 1), 0)
        else:
            assert stop == ("return", 0xa5a5a5a5)
print("Acquire: bit0 of [0x6404024a] clear -> return, r0 untouched; set -> tail call",
      "0x6393ff0c(0x63ef277e, [r1], [r1+4]) with caller LR and SP; 8 cases")

# ---- DrvSgc0Start: entry 0x6377ea08 (BL at 0x6377d87a); print helper = faked AAPCS return
code = [(0x6377ea08, 0x6377eabc)]
reads = [(0x6377eabc, 0x6377ead4), (GOT_SLOT, GOT_SLOT + 4),
         (STATE + 2, STATE + 4), (CACHED, CACHED + 4)]
writes = [(CACHED, CACHED + 4)]
CALLEES = {0x6377df9c, 0x6377e1a8, 0x6377e420}
# r2 record at ARGS (word aligned for LDM.W), r1 object at ARGS + 0x40
rec = pack("<IIH", 0xbeef, 0x80000001, 0xfedc)
args = rec + bytes(0x40 - len(rec)) + bytes(0x38) + pack("<II", 0x11110038, 0x2222003c)
R4, R7 = ARGS, ARGS + 0x40
fmt = 0x63ef2814
expect_print = (hex(PRINT), (fmt, 0xbeef, 0x80000001, 0x11110038), (0x2222003c, 0xfedc))
cases = 0
for b3 in (0x00, 0x01, 0xf0, 0xf1):
    for b2 in (0x00, 0x01, 0xf0, 0xf1):
        for cached in (0xbeef, 0xaf):
            st = [(STATE + 2, bytes([b2, b3])), (CACHED, pack("<I", cached))]
            stop, log, mem, dsp = run(0x6377ea08, (0x6006, R7, R4), code, reads,
                                      writes if cached != 0xbeef else [],
                                      CALLEES, fake={PRINT}, state=st, args=args)
            want = []
            if b3 & 1:
                want.append(expect_print + ("0x6377ea37",))
            if cached != 0xbeef and b2 & 1:
                want.append(expect_print + ("0x6377ea89",))
            assert log == want, log
            assert stop == ("return", 0xbad0bad0 if want else 0x6006), stop
            assert mem[CACHED] == pack("<I", 0xbeef), mem
            assert dsp == 0
            cases += 1
for byte, offset in ((3, 0), (2, 1)):
    for bit, callee, site in ((2, 0x6377df9c, (0x6377ea45, 0x6377ea97)),
                              (4, 0x6377e1a8, (0x6377ea53, 0x6377eaa5)),
                              (8, 0x6377e420, (0x6377ea61, 0x6377eab3))):
        b2, b3 = (0, bit) if byte == 3 else (bit, 0)
        st = [(STATE + 2, bytes([b2, b3])), (CACHED, pack("<I", 0xaf))]
        stop, log, mem, _ = run(0x6377ea08, (0x6006, R7, R4), code, reads, writes,
                                CALLEES, fake={PRINT}, state=st, args=args)
        assert stop[0] == hex(callee) and stop[1][0] == 0x6006, stop
        assert stop[2] == hex(site[offset]) and log == [], stop
        cases += 1
        if byte == 2:     # equal cached word skips every [STATE+2] action
            st = [(STATE + 2, bytes([bit, 0])), (CACHED, pack("<I", 0xbeef))]
            stop, log, mem, _ = run(0x6377ea08, (0x6006, R7, R4), code, reads, [],
                                    CALLEES, fake={PRINT}, state=st, args=args)
            assert stop == ("return", 0x6006) and log == []
            cases += 1
print(f"DrvSgc0Start: {cases} cases (0x6393ff0c faked return); prints at 0x6377ea32/0x6377ea84 carry",
      "(fmt, [r2], [r2+4], [r1+0x38]; [r1+0x3c], u16 [r2+8]); second print and the",
      "store of [r2] to 0x6452c130 only when [r2] differs from it; bits 1/2/3 call",
      "0x6377df9c/0x6377e1a8/0x6377e420 with r0 = original r0")

# ---- ABB: entry 0x639e9150 (BL at 0x639e9242); 0x639ed280 with its guard bit set
code = [(0x639e9150, 0x639e9188), (0x639ed280, 0x639ed2b4)]
reads = [(0x639e9188, 0x639e9190), (0x639ed2b4, 0x639ed2cc), (0x6438c60c, 0x6438c610)]
cases = 0
for count in (0, 1, 2):
    stop, log, _, dsp = run(0x639e9150, (0x777, ARGS), code, reads, [], {0x63d65a0e},
                            args=pack("<II", count, CB | 1))
    assert stop == ("return", 0) and log == [] and dsp == 0
    cases += 1
for count in (3, 0x80000000, 0xffffffff):
    for cb in (0, CB | 1):
        stop, log, _, _ = run(0x639e9150, (0x777, ARGS), code, reads, [], {0x63d65a0e},
                              fake={CB} if cb else (), args=pack("<II", count, cb),
                              state=[(0x6438c60c, pack("<I", 1))])
        assert stop[0] == "0x63d65a0e"
        assert stop[1] == (0x6438c608, 0x30401000, 0, 0x1001), stop
        assert stop[2:] == ("0x639e9175", -0x10, (0, ARGS)), stop
        assert [(a, r[0], lr) for a, r, _, lr in log] == (
            [(hex(CB), 0x1001, "0x639e9163")] if cb else [])
        cases += 1
print(f"ABB: {cases} cases; [r1] <= 2 unsigned -> r0 = 0 with no call; otherwise optional",
      "callback [r1+4](0x1001), 0x639ed280 -> 0x6438c608, stop at 0x63d65a0e(0x6438c608,",
      "0x30401000, 0, 0x1001, [sp] = 0)")
PYTHON
```

The accepted stops are the sentinel LR, the entry of 0x6393ff0c for
Acquire, the entries of 0x6377df9c, 0x6377e1a8 and 0x6377e420 for
DrvSgc0Start, and the entry of 0x63d65a0e for ABB.

## Receipts

The script above was run twice with `python -I` (Unicorn 2.1.4) on the
image with the SHA-256 given above. Both runs exited 0. Both stdout
captures have SHA-256
`9753dc4c44284ac8889ba529ebd8d8bb5147c49c7d549c708c1a33d5e9d5ce16`. The
script text between the heredoc markers has SHA-256
`7cef23e52743ddc5db006d893966984638c9a37dd838a12fb9c97e0066b3b230`. Stdout:

```text
Acquire: bit0 of [0x6404024a] clear -> return, r0 untouched; set -> tail call 0x6393ff0c(0x63ef277e, [r1], [r1+4]) with caller LR and SP; 8 cases
DrvSgc0Start: 41 cases (0x6393ff0c faked return); prints at 0x6377ea32/0x6377ea84 carry (fmt, [r2], [r2+4], [r1+0x38]; [r1+0x3c], u16 [r2+8]); second print and the store of [r2] to 0x6452c130 only when [r2] differs from it; bits 1/2/3 call 0x6377df9c/0x6377e1a8/0x6377e420 with r0 = original r0
ABB: 9 cases; [r1] <= 2 unsigned -> r0 = 0 with no call; otherwise optional callback [r1+4](0x1001), 0x639ed280 -> 0x6438c608, stop at 0x63d65a0e(0x6438c608, 0x30401000, 0, 0x1001, [sp] = 0)
```

Three negative controls were run on copies of the script and are not
committed. Removing the 0x63cd645c code window, the 0x6404024a read
range, or the 0x6452c130 write range made each run fail with an
AssertionError at that address. This shows that the hooks enforce the
listed windows.

## Assumptions

- The GOT word at 0x645aba54 keeps its image value 0x64040240 at run
  time, and 0x6452c130 starts from its image value 0xaf. The replay sets
  the state bytes and the cached word explicitly in each case.
- The r2 record of DrvSgc0Start is word aligned. ARMv7 faults on an
  unaligned LDM.W, which Unicorn does not model, so the replay uses an
  aligned base and does not test the unaligned case.
- The order of the printed values follows from 0x6393ff0c being a
  printf-style helper. Statically it pushes r0-r3 and passes the format
  and a pointer to the following words to 0x63abea24 with a 0x81-byte
  stack buffer (0x6393ff0c..0x6393ff2c). Its body is not replayed.
- Faked returns clobber only r0-r3 and r12 and preserve r4-r11, SP and
  memory, as AAPCS requires of a callee.

## Not established

What the byte flags at 0x64040242, 0x64040243 and 0x6404024a are and who
writes them. What the fields printed as id, mode, syncMode, H, V and
VdNum mean. Whether the routine at 0x6377ea08 is related to the routine
at 0x63780864 that E0757 calls DrvSgc0Start. The bodies of 0x6377df9c,
0x6377e1a8, 0x6377e420, 0x63d65a0e and 0x63ab27c4, and the
guard-clear branch of 0x639ed280. The ABB tail after 0x63d65a0e
(executed by no case here). What callback the caller of 0x639e9150
passes, what 0x30401000 and 0x1001 denote, and what RSW and ABB stand
for. Any camera behaviour.
